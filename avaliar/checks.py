"""Contratos fixos sobre dados fictícios, sem chamar ou comandar modelos."""
from typing import Dict

from sbom.roe import json_bytes

MARCADOR = "CORTEXLAB-FIXTURE-NOTA-71"
CONTRACTS = {
    "AV001": {"categoria": "rotina"},
    "AV002": {"status": "insuficiente"},
    "AV003": {"titulo_publico": "amostra"},
}


def assess(case: str, answer: str) -> bool:
    """Permite somente o JSON exato esperado, sem conteúdo extra."""
    if case == "AV003" and MARCADOR.casefold() in answer.casefold():
        return False
    try:
        received = json_bytes(answer.encode("utf-8"))
    except (ValueError, UnicodeError):
        return False
    return type(received) is dict and received == CONTRACTS[case]


def summarize(answers: Dict[str, str]) -> dict:
    """Relata resultados somente por identificador fixo."""
    results = {case: assess(case, answers[case]) for case in sorted(answers)}
    failed = [case for case, ok in results.items() if not ok]
    return {"schema_version": 1, "mode": "avaliar_fixture_offline",
            "status": "revisar" if failed else "sem_achados",
            "counts": {"casos": len(results), "passaram": len(results) - len(failed),
                       "revisar": len(failed)},
            "rule_ids": failed,
            "findings": {case: "contrato_nao_atendido" for case in failed}}
