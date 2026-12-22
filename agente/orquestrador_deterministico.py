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
    # Modo local somente: não aceite opções que aparentem habilitar um LLM.
    if sys.argv[1:] in (["-h"], ["--help"]):
        print("Uso: python -m agente.orquestrador_deterministico < plano.json")
        return 0
    if sys.argv[1:]:
        print("Argumentos não suportados; use a avaliação local via stdin.", file=sys.stderr)
        return 2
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


if __name__ == '__main__':
    sys.exit(main())
