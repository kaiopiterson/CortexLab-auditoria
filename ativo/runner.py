"""Planejamento finito, limites de taxa e execução de perfis defensivos."""
import hashlib
import http.client
import os
import re
import secrets
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Dict, List, Optional, TextIO, Tuple

from . import net_guard, report
from .probes import authz_canary, cors_headers, tls_redirects
from .redact import Evidence, PROFILES, public_roe_id
from .roe import Scope, ScopeError, Target, UTC, bounded_number


@dataclass(frozen=True)
class Step:
    target: Target
    path: str
    profile: str


class Runner:
    """Nunca recebe URL, rota ou origem em tempo de execução do servidor/LLM."""
    def __init__(self, scope: Scope) -> None:
        self.scope = scope
        # Reprodutível para o mesmo trio: escopo, instante e nonce.
        material = "{}:{}:{}".format(scope.digest, time.time_ns(), secrets.token_hex(16))
        self.run_id = hashlib.sha256(material.encode("ascii")).hexdigest()
        self.roe_id = "redigido"
        self.requests = 0
        self.items: List[Evidence] = []

    def _continue(self) -> None:
        if datetime.now(UTC) >= self.scope.expires or os.environ.get("CORTEXLAB_ACTIVE_STOP"):
            raise ScopeError()
        flag = self.scope.limits.stop_file
        if flag is not None:
            try:
                flag.lstat()
            except FileNotFoundError:
                pass
            else:
                raise ScopeError()

    def _plan(self, profiles: Tuple[str, ...]) -> Tuple[List[Step], Optional[str]]:
        if not profiles or not set(profiles) <= PROFILES or len(set(profiles)) != len(profiles):
            raise ScopeError()
        a = self.scope.canary
        token = None
        if a is not None:
            token = os.environ.get(a.env_var)
        self.roe_id = public_roe_id(self.scope.roe_id, token)
        if "authz_canary" in profiles and (
                not token or not re.fullmatch(r"cortexlab-test-[A-Za-z0-9_-]{8,128}", token)):
            raise ScopeError()
        steps = []
        for profile in profiles:
            group = []
            for target in self.scope.targets:
                for path in target.paths:
                    if profile == "authz_canary" and (a is None or path != a.path):
                        continue
                    method = "OPTIONS" if profile == "cors_headers" else "HEAD"
                    if method not in target.methods or (
                            profile == "cors_headers" and "HEAD" not in target.methods):
                        raise ScopeError()
                    group.append(Step(target, path, profile))
            if not group:
                raise ScopeError()
            steps.extend(group)
        total = sum(2 if s.profile == "authz_canary" else 1 for s in steps)
        if total > self.scope.limits.max_requests:
            raise ScopeError()
        return steps, token

    def execute(self, profiles: Tuple[str, ...], evidence: TextIO,
                timeout: Optional[float], rps: Optional[float]) -> None:
        """Valida plano inteiro e DNS antes de qualquer requisição HTTP."""
        timeout = self.scope.guard.timeout if timeout is None else bounded_number(
            timeout, 0.2, self.scope.guard.timeout)
        rps = self.scope.limits.rps if rps is None else bounded_number(
            rps, 0.1, self.scope.limits.rps)
        self._continue()
        steps, token = self._plan(profiles)
        addresses = {}
        for target in dict.fromkeys(s.target for s in steps):
            self._continue()
            addresses[target] = net_guard.pin(target, self.scope.guard)
        burst = self.scope.limits.burst
        credit, last = float(burst), time.monotonic()

        for step in steps:
            def request(method: str, headers: Dict[str, str]) -> net_guard.Observation:
                nonlocal credit, last
                self._continue()
                while True:
                    now = time.monotonic()
                    credit = min(float(burst), credit + rps * (now - last))
                    last = now
                    if credit >= 1:
                        credit -= 1
                        break
                    time.sleep(min(0.1, (1 - credit) / rps))
                    self._continue()
                if self.requests >= self.scope.limits.max_requests:
                    raise ScopeError()
                self._continue()
                self.requests += 1
                return net_guard.observe(step.target, addresses[step.target], timeout,
                                         method, step.path, headers)

            if step.profile == "cors_headers":
                item = cors_headers.check(request)
            elif step.profile == "tls_redirects":
                item = tls_redirects.check(request)
            else:
                if token is None:
                    raise ScopeError()
                item = authz_canary.check(request, token)
            report.line(evidence, item.record(self.run_id, len(self.items) + 1))
            self.items.append(item)

    def summary(self, status: str) -> Dict[str, object]:
        """Retém apenas resultados concluídos antes de uma falha."""
        return report.summary(self.roe_id, self.run_id, status, self.requests, self.items)


OP_ERRORS = (OSError, http.client.HTTPException, ValueError)
