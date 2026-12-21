"""Consentimento e escopo da avaliação ativa autorizada.

O RoE lista a allowlist de alvos (CIDRs), uma denylist opcional, os perfis
permitidos (restritos ao catálogo) e limites. Confirmado pelo hash canônico,
igual aos demais módulos. Deny por padrão: um alvo fora da allowlist bloqueia.
"""
import hmac
import ipaddress
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import FrozenSet, Tuple, Union

from ativo.roe import ScopeError, canonical_digest
from sbom.roe import json_bytes

from . import catalogo

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
HEX = re.compile(r"[0-9a-fA-F]{64}")
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}")
UTC = timezone.utc
STOP_ENV = "CORTEXLAB_ATIVO_AUTORIZADO_STOP"


@dataclass(frozen=True)
class Scope:
    roe_id: str
    expires: datetime
    allow: Tuple[Network, ...]
    deny: Tuple[Network, ...]
    profiles: FrozenSet[str]
    timeout_seconds: int
    max_actions: int

    def check(self) -> None:
        if datetime.now(UTC) >= self.expires or os.environ.get(STOP_ENV):
            raise ScopeError()


def _cidrs(value, minimo: int) -> Tuple[Network, ...]:
    if not isinstance(value, list) or not minimo <= len(value) <= 64:
        raise ScopeError()
    redes = []
    for item in value:
        if not isinstance(item, str):
            raise ScopeError()
        try:
            rede = ipaddress.ip_network(item, strict=True)
        except ValueError:
            raise ScopeError() from None
        if rede.prefixlen == 0:  # recusa 0.0.0.0/0 e ::/0 (amplo demais)
            raise ScopeError()
        redes.append(rede)
    return tuple(redes)


def _read(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as fonte:
        if not stat.S_ISREG(os.fstat(fonte.fileno()).st_mode):
            raise ScopeError()
        raw = fonte.read(65537)
    if len(raw) > 65536:
        raise ScopeError()
    return raw


def load(path: Path, confirm: str) -> Scope:
    """Valida os mesmos bytes usados para confirmar o RoE."""
    try:
        if os.name != "posix":
            raise ScopeError()
        data = json_bytes(_read(path))
        if not HEX.fullmatch(confirm) or not hmac.compare_digest(
                canonical_digest(data), confirm.lower()):
            raise ScopeError()
        if not isinstance(data, dict) or set(data) != {
                "schema_version", "roe_id", "expires_at", "allow_targets",
                "deny_targets", "profiles", "limits"}:
            raise ScopeError()
        if type(data["schema_version"]) is not int or data["schema_version"] != 1:
            raise ScopeError()
        if not isinstance(data["roe_id"], str) or not ID.fullmatch(data["roe_id"]):
            raise ScopeError()
        expires = datetime.strptime(data["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        now = datetime.now(UTC)
        if not now < expires <= now + timedelta(days=7):
            raise ScopeError()
        allow = _cidrs(data["allow_targets"], 1)
        deny = _cidrs(data["deny_targets"], 0)
        perfis = data["profiles"]
        if (not isinstance(perfis, list) or not 1 <= len(perfis) <= len(catalogo.PROFILES)
                or len(perfis) != len(set(perfis))
                or any(p not in catalogo.PROFILES for p in perfis)):
            raise ScopeError()
        limites = data["limits"]
        if not isinstance(limites, dict) or set(limites) != {"timeout_seconds", "max_actions"}:
            raise ScopeError()
        timeout = limites["timeout_seconds"]
        acoes = limites["max_actions"]
        if (type(timeout) is not int or not 1 <= timeout <= 600
                or type(acoes) is not int or not 1 <= acoes <= 200):
            raise ScopeError()
        return Scope(data["roe_id"], expires, allow, deny, frozenset(perfis), timeout, acoes)
    except (OSError, ValueError, TypeError, OverflowError, RecursionError):
        raise ScopeError() from None
