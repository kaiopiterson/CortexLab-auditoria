"""Validação do escopo confirmado; nenhum artefato é aberto durante o validate."""
import hmac
import os
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional, Tuple

from ativo.roe import ScopeError, canonical_digest
from sbom.roe import json_bytes

HEX = re.compile(r"[0-9a-fA-F]{64}")
REL = re.compile(r"(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*/){0,14}[A-Za-z0-9_-][A-Za-z0-9_.-]*")


@dataclass(frozen=True)
class Claim:
    path: str
    sha256: str
    subject: str
    builder: str


@dataclass(frozen=True)
class Artifact:
    path: str
    sha256: str
    provenance: Optional[Claim]


@dataclass(frozen=True)
class Scope:
    root: Path
    expires: datetime
    max_total_bytes: int
    artifacts: Tuple[Artifact, ...]

    def check(self) -> None:
        if datetime.now(timezone.utc) >= self.expires or os.environ.get("CORTEXLAB_SUPPLY_STOP"):
            raise ScopeError()


def fields(value, expected: set) -> dict:
    if not isinstance(value, dict) or set(value) != expected:
        raise ScopeError()
    return value


def _path(value) -> str:
    if not isinstance(value, str) or len(value) > 240 or not REL.fullmatch(value):
        raise ScopeError()
    return value


def _sha(value) -> str:
    if not isinstance(value, str) or not HEX.fullmatch(value):
        raise ScopeError()
    return value.lower()


def _id(value) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 256 or not value.isprintable():
        raise ScopeError()
    return value


def load(file: Path, confirm: str) -> Scope:
    """Valida o mesmo documento usado para confirmar o hash."""
    from .local_files import open_regular
    try:
        if os.name != "posix":
            raise ScopeError()
        with open_regular(file) as source:
            raw = source.read(65537)
        if len(raw) > 65536:
            raise ScopeError()
        data = json_bytes(raw)
        if not HEX.fullmatch(confirm) or not hmac.compare_digest(
                canonical_digest(data), confirm.lower()):
            raise ScopeError()
        data = fields(data, {"schema_version", "root", "expires_at", "max_total_bytes", "artifacts"})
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
        max_bytes = data["max_total_bytes"]
        if type(max_bytes) is not int or not 1 <= max_bytes <= 4 * 1024**3:
            raise ScopeError()
        values = data["artifacts"]
        if not isinstance(values, list) or not 1 <= len(values) <= 24:
            raise ScopeError()
        artifacts = []
        used = set()
        for value in values:
            row = fields(value, {"path", "sha256", "provenance"})
            path = _path(row["path"])
            if path in used:
                raise ScopeError()
            used.add(path)
            proof = row["provenance"]
            claim = None
            if proof is not None:
                p = fields(proof, {"path", "sha256", "subject", "builder"})
                claim = Claim(_path(p["path"]), _sha(p["sha256"]),
                              _id(p["subject"]), _id(p["builder"]))
                if claim.path == path or not claim.path.endswith(".json"):
                    raise ScopeError()
            artifacts.append(Artifact(path, _sha(row["sha256"]), claim))
        if any(a.provenance and a.provenance.path in used for a in artifacts):
            raise ScopeError()
        return Scope(root, expiry, max_bytes, tuple(artifacts))
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        raise ScopeError() from None
