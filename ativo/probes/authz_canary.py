"""Contrato de autorização em rota sintética dedicada, via dois HEADs."""
from .base import Request
from ..redact import Evidence, status_class


def check(request: Request, token: str) -> Evidence:
    """Compara resposta anônima com uma credencial de teste fornecida."""
    anon = request("HEAD", {})
    authorized = request("HEAD", {"Authorization": "Bearer " + token})
    blocked = anon.status in (401, 403)
    accepted = authorized.status in (200, 204)
    signals = []
    if blocked:
        signals.append("anonimo_bloqueado")
    if accepted:
        signals.append("sintetico_aceito")
    if anon.auth_challenge != authorized.auth_challenge:
        signals.append("desafio_alterado")
    return Evidence("authz_canary", (status_class(anon.status), status_class(authorized.status)),
                    tuple(signals), () if blocked and accepted else ("ACT006",))
