"""Contrato MCP da avaliação de autorização offline."""
from agente.orquestrador_deterministico import avaliar
from gateway.policy_engine import ESPERADO

TOOL = {
    "name": "avaliar_acesso",
    "description": "Compara resultados sintéticos de acesso com a política de isolamento entre contas.",
    "inputSchema": {
        "type": "object", "required": ["plano"], "additionalProperties": False,
        "properties": {"plano": {
            "type": "object", "required": ["schema", "observado"], "additionalProperties": False,
            "properties": {
                "schema": {"const": "cortexlab.acesso.1", "type": "string"},
                "observado": {"type": "object", "additionalProperties": False,
                              "properties": {k: {"type": ["boolean", "null"]} for k in ESPERADO}},
            },
        }},
    },
}


def call(args):
    if not isinstance(args, dict) or set(args) != {"plano"}:
        raise ValueError
    return avaliar(args["plano"])
