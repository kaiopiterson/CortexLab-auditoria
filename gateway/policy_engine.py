"""Contrato fechado para uma matriz sintética de isolamento entre contas."""
from dataclasses import dataclass

# O plano fornece observações, nunca altera os resultados esperados.
ESPERADO = {
    "anonimo_le_privado": False,
    "titular_le_proprio": True,
    "visitante_altera_privado": False,
    "membro_le_outra_empresa": False,
    "sessao_encerrada_le_privado": False,
}


@dataclass(frozen=True)
class Decision:
    controle: str
    estado: str


class PolicyEngine:
    def validate(self, plano):
        if (not isinstance(plano, dict) or set(plano) != {"schema", "observado"}
                or plano["schema"] != "cortexlab.acesso.1"):
            raise ValueError("Plano incompatível")
        dados = plano["observado"]
        if (not isinstance(dados, dict) or set(dados) - set(ESPERADO)
                or any(v is not None and type(v) is not bool for v in dados.values())):
            raise ValueError("Observações inválidas")
        decisions = []
        for controle, esperado in ESPERADO.items():
            valor = dados.get(controle)
            if valor is None:
                estado = "pendentes"
            elif valor == esperado:
                estado = "conformes"
            elif valor:
                estado = "acessos_indevidos"
            else:
                estado = "bloqueios_indevidos"
            decisions.append(Decision(controle, estado))
        return decisions
