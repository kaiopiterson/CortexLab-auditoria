"""Projeção estrutural: cabeçalhos, valores e caminhos não chegam ao disco."""
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

ORIGIN = "https://cortexlab-canary.invalid"
RULES = frozenset(("ACT001", "ACT002", "ACT003", "ACT004", "ACT005", "ACT006"))
PROFILES = frozenset(("cors_headers", "tls_redirects", "authz_canary"))
STATUS = frozenset(("1xx", "2xx", "3xx", "4xx", "5xx", "outro"))
SIGNALS = frozenset(("cors_refletido", "cors_amplo", "cors_credenciais", "cookie_sem_flags",
                     "redirect_observado", "tls_validado", "tls_1_2", "tls_1_3", "cadeia_disponivel",
                     "anonimo_bloqueado", "sintetico_aceito", "desafio_alterado"))


def status_class(code: int) -> str:
    """Retém classe fixa, não o valor bruto nem o texto do servidor."""
    return "{}xx".format(code // 100) if 100 <= code <= 599 else "outro"


@dataclass(frozen=True)
class Evidence:
    profile: str
    status: Tuple[str, ...]
    signals: Tuple[str, ...] = ()
    rules: Tuple[str, ...] = ()

    def record(self, run_id: str, step: int) -> Dict[str, object]:
        """Valida novamente a lista permitida antes de gravar a evidência."""
        if (self.profile not in PROFILES or not set(self.status) <= STATUS
                or not set(self.signals) <= SIGNALS or not set(self.rules) <= RULES
                or not 1 <= len(self.status) <= 2 or len(self.signals) > len(SIGNALS)
                or len(self.rules) > len(RULES)):
            raise ValueError("Projeção inválida.")
        return {"schema_version": 1, "run_id": run_id, "step": step, "profile": self.profile,
                "status_classes": list(self.status), "signals": list(self.signals),
                "rule_ids": list(self.rules)}


def public_roe_id(value: str, token: Optional[str]) -> str:
    """O identificador é declarado público; impede repetição do token conhecido."""
    return "redigido" if token and token in value else value
