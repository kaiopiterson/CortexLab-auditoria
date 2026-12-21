"""Autoriza apenas lockfiles locais explícitos, sem resolver dependências."""
import hmac
import json
import os
import re
import stat
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, FrozenSet, Tuple

from ativo.roe import ScopeError, canonical_digest

FILES = {"package-lock.json", "npm-shrinkwrap.json", "Pipfile.lock"}
REL = re.compile(r"(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*/){0,12}[A-Za-z0-9_.-]{1,80}")
LICENSE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .()+-]{0,95}")


@dataclass(frozen=True)
class Scope:
    root: Path
    lockfiles: Tuple[str, ...]
    expires: datetime
    allow: FrozenSet[str]
    deny: FrozenSet[str]

    def check(self) -> None:
        if datetime.now(timezone.utc) >= self.expires or os.environ.get("CORTEXLAB_SBOM_STOP"):
            raise ScopeError()


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Chave duplicada.")
        result[key] = value
    return result


def _constant(_: str):
    raise ValueError("Constante JSON inválida.")


def json_bytes(raw: bytes) -> Any:
    """Não interpreta expressões nem permite duplicatas ou valores não JSON."""
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_constant)
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("JSON inválido.") from exc


def _read_at(name, limit: int, parent=None) -> Any:
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ScopeError()
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("Arquivo acima do limite.")
    return json_bytes(raw)


def _licenses(value: Any) -> FrozenSet[str]:
    if not isinstance(value, list) or len(value) > 256:
        raise ScopeError()
    if any(not isinstance(x, str) or not LICENSE.fullmatch(x) or x != x.strip() for x in value):
        raise ScopeError()
    if len(value) != len(set(value)):
        raise ScopeError()
    return frozenset(value)


def load(path: Path, confirm: str) -> Scope:
    """Confirma o hash canônico da raiz, lockfiles, validade e política."""
    try:
        if os.name != "posix":
            raise ScopeError()
        data = _read_at(path, 65536)
        if not re.fullmatch(r"[0-9a-fA-F]{64}", confirm) or not hmac.compare_digest(
                canonical_digest(data), confirm.lower()):
            raise ScopeError()
        if not isinstance(data, dict) or set(data) != {
                "schema_version", "root", "expires_at", "lockfiles", "policy"}:
            raise ScopeError()
        if type(data["schema_version"]) is not int or data["schema_version"] != 1:
            raise ScopeError()
        root = Path(data["root"])
        if (not root.is_absolute() or root != root.resolve(strict=True)
                or root in (Path(root.anchor), Path.home().resolve()) or not root.is_dir()):
            raise ScopeError()
        expiry = datetime.strptime(data["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        if not now < expiry <= now + timedelta(days=7):
            raise ScopeError()
        files = data["lockfiles"]
        if not isinstance(files, list) or not 1 <= len(files) <= 12:
            raise ScopeError()
        if any(not isinstance(p, str) or len(p) > 200 or not REL.fullmatch(p)
               or p.rsplit("/", 1)[-1] not in FILES for p in files):
            raise ScopeError()
        if len(files) != len(set(files)):
            raise ScopeError()
        policy = data["policy"]
        if not isinstance(policy, dict) or set(policy) != {"allow", "deny"}:
            raise ScopeError()
        allow, deny = _licenses(policy["allow"]), _licenses(policy["deny"])
        if allow & deny:
            raise ScopeError()
        return Scope(root, tuple(files), expiry, allow, deny)
    except (OSError, ValueError, TypeError, OverflowError, RecursionError):
        raise ScopeError() from None


def read_lock(scope: Scope, name: str) -> Any:
    """Abre cada diretório com O_NOFOLLOW e lê no máximo 8 MiB."""
    scope.check()
    if name not in scope.lockfiles:
        raise ScopeError()
    parts = name.split("/")
    directory = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        with ExitStack() as stack:
            current = os.open(scope.root.anchor, directory)
            stack.callback(os.close, current)
            for part in (*scope.root.parts[1:], *parts[:-1]):
                current = os.open(part, directory, dir_fd=current)
                stack.callback(os.close, current)
            return _read_at(parts[-1], 8 * 1024 * 1024, current)
    except OSError:
        raise ScopeError() from None
