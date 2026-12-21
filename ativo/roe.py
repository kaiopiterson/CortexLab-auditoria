"""Leitura estrita e confirmação de escopo antes de usar a rede."""
import hashlib
import hmac
import ipaddress
import json
import math
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple, Union

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
METHODS = frozenset(("HEAD", "OPTIONS"))
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}")
ROUTE = re.compile(r"/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]*")
ENV = re.compile(r"CORTEXLAB_CANARY_[A-Z0-9_]{1,40}")
UTC = timezone.utc


class ScopeError(Exception):
    """Escopo, limite ou autorização de execução recusados."""


@dataclass(frozen=True)
class Target:
    host: str
    port: int
    scheme: str
    paths: Tuple[str, ...]
    methods: Tuple[str, ...]


@dataclass(frozen=True)
class Guard:
    allow: Tuple[Network, ...]
    deny: Tuple[Network, ...]
    timeout: float


@dataclass(frozen=True)
class Limits:
    rps: float
    burst: int
    max_requests: int
    stop_file: Optional[Path]


@dataclass(frozen=True)
class Canary:
    env_var: str
    path: str


@dataclass(frozen=True)
class Scope:
    digest: str
    roe_id: str
    expires: datetime
    targets: Tuple[Target, ...]
    guard: Guard
    limits: Limits
    canary: Optional[Canary]


def _unique(pairs: list) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ScopeError()
        result[key] = value
    return result


def _invalid(_: str) -> None:
    raise ScopeError()


def canonical_digest(value: Any) -> str:
    """SHA-256 do JSON UTF-8, chaves ordenadas, sem espaços extras ou NaN."""
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                     allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _object(value: Any, required: set, optional: Optional[set] = None) -> Dict[str, Any]:
    if not isinstance(value, dict) or not required <= value.keys():
        raise ScopeError()
    if value.keys() - required - (optional or set()):
        raise ScopeError()
    return value


def _list(value: Any, low: int, high: int) -> list:
    if not isinstance(value, list) or not low <= len(value) <= high:
        raise ScopeError()
    return value


def _integer(value: Any, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ScopeError()
    return value


def bounded_number(value: Any, low: float, high: float) -> float:
    """Recusa booleanos, infinitos e valores fora da faixa."""
    if type(value) not in (int, float) or not low <= value <= high or not math.isfinite(value):
        raise ScopeError()
    return float(value)


def _text(value: Any, pattern: re.Pattern) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ScopeError()
    return value


def _target(value: Any) -> Target:
    obj = _object(value, {"host", "port", "scheme", "allowed_paths", "methods"})
    host = obj["host"]
    if not isinstance(host, str) or len(host) > 45:
        raise ScopeError()
    if host != "localhost":
        ip = ipaddress.ip_address(host)
        if not ip.is_loopback or str(ip) != host:
            raise ScopeError()
    scheme = obj["scheme"]
    if scheme not in ("https", "http"):
        raise ScopeError()
    paths = tuple(_text(p, ROUTE) for p in _list(obj["allowed_paths"], 1, 8))
    methods = tuple(_list(obj["methods"], 1, 2))
    if any(not isinstance(m, str) or m not in METHODS for m in methods):
        raise ScopeError()
    if len(set(paths)) != len(paths) or len(set(methods)) != len(methods):
        raise ScopeError()
    return Target(host, _integer(obj["port"], 1, 65535), scheme, paths, methods)


def _cidrs(items: Any, minimum: int) -> Tuple[Network, ...]:
    return tuple(ipaddress.ip_network(_text(s, re.compile(r"[0-9a-fA-F.:]+/[0-9]{1,3}")), strict=True)
                 for s in _list(items, minimum, 32))


def _parse(value: Any, digest: str) -> Scope:
    x = _object(value, {"schema_version", "roe_id", "expires_at", "targets", "network_guard",
                        "limits", "auth_synthetic"})
    _integer(x["schema_version"], 1, 1)
    expires = datetime.strptime(_text(x["expires_at"], re.compile(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")),
        "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    now = datetime.now(UTC)
    if not now < expires <= now + timedelta(days=7):
        raise ScopeError()
    g = _object(x["network_guard"], {"allowlist_cidrs", "deny_cidrs", "timeout_seconds",
                                     "verify_tls", "allow_redirects", "max_redirects"})
    if g["verify_tls"] is not True or g["allow_redirects"] is not False:
        raise ScopeError()
    _integer(g["max_redirects"], 0, 0)
    guard = Guard(_cidrs(g["allowlist_cidrs"], 1), _cidrs(g["deny_cidrs"], 0),
                  bounded_number(g["timeout_seconds"], 0.2, 10))
    l = _object(x["limits"], {"rps", "burst", "max_requests"}, {"stop_file"})
    flag = l.get("stop_file")
    if flag is not None and (not isinstance(flag, str) or not Path(flag).is_absolute()
                             or "\0" in flag or len(flag) > 512):
        raise ScopeError()
    limits = Limits(bounded_number(l["rps"], 0.1, 5), _integer(l["burst"], 1, 3),
                    _integer(l["max_requests"], 1, 80), Path(flag) if flag is not None else None)
    targets = tuple(_target(t) for t in _list(x["targets"], 1, 4))
    if len({(t.host, t.port, t.scheme) for t in targets}) != len(targets):
        raise ScopeError()
    canary = None
    if x["auth_synthetic"] is not None:
        a = _object(x["auth_synthetic"], {"env_var", "path"})
        path = _text(a["path"], re.compile(r"/_canary(?:/[A-Za-z0-9_-]+)?"))
        canary = Canary(_text(a["env_var"], ENV), path)
    return Scope(digest, _text(x["roe_id"], ID), expires, targets, guard, limits, canary)


def load_scope(path: Path, confirm: str) -> Scope:
    """Confirma o mesmo documento que será validado e executado."""
    try:
        if path.is_symlink() or not stat.S_ISREG(path.stat().st_mode):
            raise ScopeError()
        with path.open("rb") as source:
            raw = source.read(65537)
        if len(raw) > 65536:
            raise ScopeError()
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid)
        digest = canonical_digest(value)
        if not re.fullmatch(r"[0-9a-fA-F]{64}", confirm) or not hmac.compare_digest(
                digest, confirm.lower()):
            raise ScopeError()
        return _parse(value, digest)
    except (UnicodeError, ValueError, TypeError, OverflowError, RecursionError, OSError):
        raise ScopeError() from None
