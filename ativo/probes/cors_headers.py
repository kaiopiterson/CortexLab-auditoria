"""Preflight com origem sintética fixa e verificação das flags de cookies."""
import re
from typing import Tuple

from .base import Request
from ..redact import Evidence, ORIGIN, status_class


def _cookie_flags(value: str) -> bool:
    # Só examina atributos, nunca o nome ou valor do cookie.
    attrs = value.split(";")[1:]
    normalized = {a.strip().lower() for a in attrs}
    same = [a for a in normalized if re.fullmatch(r"samesite\s*=\s*(strict|lax|none)", a)]
    return {"secure", "httponly"} <= normalized and len(same) == 1


def check(request: Request) -> Evidence:
    """Sinaliza padrões a revisar; nenhum conteúdo é retornado."""
    res = request("OPTIONS", {"Origin": ORIGIN, "Access-Control-Request-Method": "HEAD"})
    origins: Tuple[str, ...] = tuple(x.strip() for x in res.cors_origins)
    creds = any(x.strip().lower() == "true" for x in res.cors_credentials)
    signals, rules = [], []
    if ORIGIN in origins:
        signals.append("cors_refletido")
        rules.append("ACT001")
    if "*" in origins:
        signals.append("cors_amplo")
        rules.append("ACT002")
    if creds:
        signals.append("cors_credenciais")
    if any(not _cookie_flags(cookie) for cookie in res.cookies):
        signals.append("cookie_sem_flags")
        rules.append("ACT003")
    return Evidence("cors_headers", (status_class(res.status),), tuple(signals), tuple(rules))
