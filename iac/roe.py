"""Consentimento explícito e escopo de leitura sem links simbólicos."""
import hmac
import json
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Tuple

from ativo.roe import ScopeError, canonical_digest

FORMATS = {"terraform-plan", "cloudformation", "kubernetes"}
UTC = timezone.utc
MAX = 8 * 1024 * 1024


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Chave duplicada.")
        result[key] = value
    return result


def _constant(value: str) -> Any:
    raise ValueError("Constante JSON inválida.")


def read_json(raw: bytes) -> Any:
    """Recusa chaves repetidas, NaN e JSON inválido."""
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_constant)
    except (UnicodeError, RecursionError) as error:
        raise ValueError("JSON inválido.") from error


@dataclass(frozen=True)
class Scope:
    root: Path
    expires: datetime
    inputs: Tuple[Tuple[str, str], ...]

    def check(self) -> None:
        if datetime.now(UTC) >= self.expires or os.environ.get("CORTEXLAB_IAC_STOP"):
            raise ScopeError()


def load(path: Path, expected: str) -> Scope:
    """Valida os mesmos bytes usados para confirmar o RoE."""
    try:
        if os.name != "posix":
            raise ScopeError()
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise ScopeError()
            raw = source.read(65537)
        if len(raw) > 65536:
            raise ScopeError()
        obj = read_json(raw)
        if not re.fullmatch(r"[0-9a-fA-F]{64}", expected) or not hmac.compare_digest(
                canonical_digest(obj), expected.lower()):
            raise ScopeError()
        if not isinstance(obj, dict) or set(obj) != {
                "schema_version", "expires_at", "root", "inputs"}:
            raise ScopeError()
        if type(obj["schema_version"]) is not int or obj["schema_version"] != 1:
            raise ScopeError()
        expiry = datetime.strptime(obj["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        now = datetime.now(UTC)
        if not now < expiry <= now + timedelta(days=7):
            raise ScopeError()
        root = Path(obj["root"])
        if (os.name != "posix" or not root.is_absolute() or root != root.resolve(strict=True)
                or root in (Path(root.anchor), Path.home().resolve()) or not root.is_dir()):
            raise ScopeError()
        rows = obj["inputs"]
        if not isinstance(rows, list) or not 1 <= len(rows) <= 32:
            raise ScopeError()
        items = []
        used = set()
        for row in rows:
            if not isinstance(row, dict) or set(row) != {"path", "format"}:
                raise ScopeError()
            name, kind = row["path"], row["format"]
            if not isinstance(name, str) or len(name) > 200 or not re.fullmatch(
                    r"(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*\.json", name):
                raise ScopeError()
            if name in used or not isinstance(kind, str) or kind not in FORMATS:
                raise ScopeError()
            used.add(name)
            items.append((name, kind))
        return Scope(root, expiry, tuple(items))
    except (OSError, ValueError, TypeError, OverflowError, RecursionError):
        raise ScopeError() from None


def read_input(scope: Scope, name: str) -> Any:
    """Abre apenas arquivos regulares autorizados, sem seguir links."""
    scope.check()
    if name not in {path for path, _ in scope.inputs}:
        raise ScopeError()
    parts = name.split("/")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    handles = []
    try:
        # Abre cada componente desde /; um link (inclusive na raiz do escopo) falha.
        current = os.open(scope.root.anchor, flags)
        handles.append(current)
        for part in (*scope.root.parts[1:], *parts[:-1]):
            current = os.open(part, flags, dir_fd=current)
            handles.append(current)
        leaf = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=current)
        with os.fdopen(leaf, "rb") as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise ScopeError()
            raw = source.read(MAX + 1)
            if len(raw) > MAX:
                raise ValueError("Documento acima do limite.")
        return read_json(raw)
    except OSError:
        raise ScopeError() from None
    finally:
        for fd in reversed(handles):
            os.close(fd)
