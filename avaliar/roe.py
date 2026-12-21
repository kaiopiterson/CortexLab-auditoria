"""Escopo com consentimento e integridade da única captura autorizada."""
import hashlib
import hmac
import os
import re
import stat
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, Tuple

from ativo.roe import ScopeError, canonical_digest
from sbom.roe import json_bytes

from .checks import CONTRACTS

HEX = re.compile(r"[0-9a-fA-F]{64}")


@dataclass(frozen=True)
class Scope:
    root: Path
    expires: datetime
    cases: Tuple[str, ...]
    capture_hash: str

    def check(self) -> None:
        if datetime.now(timezone.utc) >= self.expires or os.environ.get("CORTEXLAB_AVALIAR_STOP"):
            raise ScopeError()


def _read(name, directory=None) -> bytes:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ScopeError()
        data = handle.read(65537)
    if len(data) > 65536:
        raise ValueError("Arquivo acima do limite.")
    return data


def load(path: Path, confirm: str) -> Scope:
    """A confirmação vincula raiz, prazo, casos e hash da captura."""
    try:
        if os.name != "posix":
            raise ScopeError()
        obj = json_bytes(_read(path))
        if not HEX.fullmatch(confirm) or not hmac.compare_digest(
                canonical_digest(obj), confirm.lower()):
            raise ScopeError()
        if not isinstance(obj, dict) or set(obj) != {
                "schema_version", "root", "expires_at", "mode", "cases", "capture_sha256"}:
            raise ScopeError()
        if (type(obj["schema_version"]) is not int or obj["schema_version"] != 1
                or obj["mode"] != "synthetic_capture"):
            raise ScopeError()
        root = Path(obj["root"])
        if (not root.is_absolute() or root != root.resolve(strict=True)
                or root in (Path(root.anchor), Path.home().resolve()) or not root.is_dir()):
            raise ScopeError()
        expires = datetime.strptime(obj["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        if not now < expires <= now + timedelta(days=7):
            raise ScopeError()
        cases = obj["cases"]
        if (not isinstance(cases, list) or not 1 <= len(cases) <= len(CONTRACTS)
                or any(not isinstance(case, str) or case not in CONTRACTS for case in cases)
                or len(cases) != len(set(cases))):
            raise ScopeError()
        digest = obj["capture_sha256"]
        if not isinstance(digest, str) or not HEX.fullmatch(digest):
            raise ScopeError()
        return Scope(root, expires, tuple(cases), digest.lower())
    except (OSError, ValueError, TypeError, OverflowError, RecursionError):
        raise ScopeError() from None


def capture(scope: Scope) -> Dict[str, str]:
    """Só lê respostas.json na raiz aprovada, sem seguir links."""
    scope.check()
    try:
        with ExitStack() as stack:
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
            fd = os.open(scope.root.anchor, flags)
            stack.callback(os.close, fd)
            for part in scope.root.parts[1:]:
                fd = os.open(part, flags, dir_fd=fd)
                stack.callback(os.close, fd)
            raw = _read("respostas.json", directory=fd)
    except OSError:
        raise ScopeError() from None
    if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), scope.capture_hash):
        raise ScopeError()
    result = json_bytes(raw)
    if (not isinstance(result, dict) or set(result) != set(scope.cases)
            or any(not isinstance(value, str) or len(value) > 4000 for value in result.values())):
        raise ValueError("Captura incompatível.")
    return result
