"""Projeta somente identificadores da lista permitida e números limitados."""
from typing import Dict, Mapping

PATTERNS = {"AWS_ACCESS_KEY": "SEC001", "GITHUB_TOKEN": "SEC002",
            "STRIPE_LIVE_KEY": "SEC003", "PRIVATE_KEY_HEADER": "SEC004",
            "PASSWORD_LITERAL": "SEC006"}
OMITTED_ID = "SEC005"


def redact(raw: Mapping[str, int], scoped: int, read: int, omitted: int) -> Dict[str, object]:
    """Não aceita trechos, valores, localizadores ou impressões digitais."""
    if (any(type(n) is not int or not 0 <= n <= 64 for n in (scoped, read, omitted))
            or scoped != read + omitted or not set(raw) <= set(PATTERNS.values())
            or any(type(n) is not int or not 1 <= n <= read for n in raw.values())):
        raise ValueError("Contagens de triagem inválidas.")
    findings = dict(raw)
    if omitted:
        findings[OMITTED_ID] = omitted
    return {"schema_version": 1, "mode": "segredos_passivo",
            "status": "revisar" if findings else "sem_indicadores",
            "counts": {"arquivos_em_escopo": scoped, "arquivos_lidos": read,
                       "arquivos_omitidos": omitted},
            "rule_ids": sorted(findings), "findings": findings}
