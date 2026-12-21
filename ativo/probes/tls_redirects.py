"""Observa o protocolo negociado e registra redirects sem segui-los."""
from .base import Request
from ..redact import Evidence, status_class


def check(request: Request) -> Evidence:
    """O handshake HTTPS verifica cadeia e nome; nenhum certificado é exportado."""
    res = request("HEAD", {})
    signals, rules = [], []
    if res.tls_version is not None:
        signals.append("tls_validado")
        if res.verified_chain is True:
            signals.append("cadeia_disponivel")
        if res.tls_version == "TLSv1.2":
            signals.append("tls_1_2")
        elif res.tls_version == "TLSv1.3":
            signals.append("tls_1_3")
        else:
            rules.append("ACT004")
    if 300 <= res.status <= 399 and res.status != 304:
        signals.append("redirect_observado")
        rules.append("ACT005")
    return Evidence("tls_redirects", (status_class(res.status),), tuple(signals), tuple(rules))
