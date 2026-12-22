"""Avalia um plano recebido na entrada padrão sem executar ações externas."""
import json
import sys

from gateway.policy_engine import PolicyEngine


def avaliar(plano):
    grupos = {key: [] for key in ("conformes", "pendentes", "acessos_indevidos",
                                  "bloqueios_indevidos")}
    for decisao in PolicyEngine().validate(plano):
        grupos[decisao.estado].append(decisao.controle)
    return {"schema": "cortexlab.acesso.resultado.1", **grupos,
            "cobertura_incompleta": bool(grupos["pendentes"]),
            "revisao_necessaria": any(grupos[k] for k in grupos if k != "conformes")}


def main():
    try:
        raw = sys.stdin.buffer.read(8193)
        if len(raw) > 8192:
            raise ValueError
        resultado = avaliar(json.loads(raw))
    except (ValueError, RecursionError):
        print("Plano recusado", file=sys.stderr)
        return 2
    print(json.dumps(resultado))
    return int(resultado["revisao_necessaria"])

ap.add_argument("--habilitar-agente-cego", action="store_true",
                help="Ativa execução via agente cego (opt-in, modo defensivo permanece padrão)")
ap.add_argument("--use-llm", action="store_true",
                help="Usa LLM executor cego (requer --habilitar-agente-cego)")

if __name__ == "__main__":
    sys.exit(main())
