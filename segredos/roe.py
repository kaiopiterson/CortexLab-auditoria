"""Consentimento e escopo para arquivos explícitos de uma cópia local."""
import hmac
import os
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Tuple

from ativo.roe import ScopeError, canonical_digest
from sbom.roe import json_bytes
from supply.local_files import open_regular

from .redact import PATTERNS

REL = re.compile(r"(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*/){0,14}[A-Za-z0-9_.-]{1,120}")
SKIP = {".git", ".svn", ".hg", "node_modules", ".venv", "venv", "__pycache__"}
HEX = re.compile(r"[0-9a-fA-F]{64}")


@dataclass(frozen=True)
class Scope:
    root: Path
    files: Tuple[str, ...]
    expires: datetime
    patterns: Tuple[str, ...] = tuple(PATTERNS.values())

    def check(self) -> None:
        """Verifica prazo e parada sem abrir os arquivos em escopo."""
        if datetime.now(timezone.utc) >= self.expires or os.environ.get("CORTEXLAB_SEGREDOS_STOP"):
            raise ScopeError()


def load(path: Path, confirm: str) -> Scope:
    """Confirma o JSON canônico antes de examinar qualquer arquivo em escopo."""
    try:
        if os.name != "posix":
            raise ScopeError()
        with open_regular(path) as stream:
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise ScopeError()
        data = json_bytes(raw)
        if not HEX.fullmatch(confirm) or not hmac.compare_digest(
                canonical_digest(data), confirm.lower()):
            raise ScopeError()
        if not isinstance(data, dict):
            raise ScopeError()
        base = {"schema_version", "expires_at"}
        optional = {"roe_id", "padroes_permitidos", "validacao_ativa"}
        if (not base <= data.keys()
                or len(data.keys() & {"root", "alvo"}) != 1
                or len(data.keys() & {"files", "arquivos"}) != 1
                or data.keys() - base - optional - {"root", "alvo", "files", "arquivos"}):
            raise ScopeError()
        if data.get("validacao_ativa", False) is not False:
            raise ScopeError()
        identifier = data.get("roe_id", "segredos")
        if not isinstance(identifier, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", identifier):
            raise ScopeError()
        allow = data.get("padroes_permitidos", list(PATTERNS))
        if (not isinstance(allow, list) or not 1 <= len(allow) <= len(PATTERNS)
                or any(not isinstance(p, str) or p not in PATTERNS for p in allow)
                or len(set(allow)) != len(allow)):
            raise ScopeError()
        if type(data["schema_version"]) is not int or data["schema_version"] != 1:
            raise ScopeError()
        root = Path(data.get("root", data.get("alvo")))
        if (not root.is_absolute() or root != root.resolve(strict=True)
                or root in (Path(root.anchor), Path.home().resolve()) or not root.is_dir()):
            raise ScopeError()
        now = datetime.now(timezone.utc)
        expires = datetime.strptime(data["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
        if not now < expires <= now + timedelta(days=7):
            raise ScopeError()
        files = data.get("files", data.get("arquivos"))
        if not isinstance(files, list) or not 1 <= len(files) <= 64:
            raise ScopeError()
        for name in files:
            if (not isinstance(name, str) or len(name) > 240 or not REL.fullmatch(name)
                    or any(part in (".", "..") or part in SKIP for part in name.split("/"))):
                raise ScopeError()
        if len(files) != len(set(files)):
            raise ScopeError()
        return Scope(root, tuple(files), expires, tuple(PATTERNS[p] for p in allow))
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        raise ScopeError() from None
