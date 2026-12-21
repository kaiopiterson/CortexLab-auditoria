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

REL = re.compile(r"(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*/){0,14}[A-Za-z0-9_.-]{1,120}")
SKIP = {".git", ".svn", ".hg", "node_modules", ".venv", "venv", "__pycache__"}
HEX = re.compile(r"[0-9a-fA-F]{64}")


@dataclass(frozen=True)
class Scope:
    root: Path
    files: Tuple[str, ...]
    expires: datetime

    def check(self) -> None:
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
        if not isinstance(data, dict) or set(data) != {"schema_version", "root", "files", "expires_at"}:
            raise ScopeError()
        if type(data["schema_version"]) is not int or data["schema_version"] != 1:
            raise ScopeError()
        root = Path(data["root"])
        if (not root.is_absolute() or root != root.resolve(strict=True)
                or root in (Path(root.anchor), Path.home().resolve()) or not root.is_dir()):
            raise ScopeError()
        now = datetime.now(timezone.utc)
        expires = datetime.strptime(data["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
        if not now < expires <= now + timedelta(days=7):
            raise ScopeError()
        files = data["files"]
        if not isinstance(files, list) or not 1 <= len(files) <= 64:
            raise ScopeError()
        for name in files:
            if (not isinstance(name, str) or len(name) > 240 or not REL.fullmatch(name)
                    or any(part in (".", "..") or part in SKIP for part in name.split("/"))):
                raise ScopeError()
        if len(files) != len(set(files)):
            raise ScopeError()
        return Scope(root, tuple(files), expires)
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        raise ScopeError() from None
