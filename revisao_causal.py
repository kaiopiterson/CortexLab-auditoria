"""Lê um resumo estático local via stdin e grava somente a trilha JSONL em stdout."""
import json
import sys

from gateway.causal_trace import CausalTrace
from revisao_mcp import revisar_estatico

LIMITE = 1024 * 1024


def objeto_unico(pares):
    objeto = dict(pares)
    if len(objeto) != len(pares):
        raise ValueError("campo repetido")
    return objeto


def processar(entrada, saida):
    trilha = CausalTrace()
    raiz = trilha.registrar("inicio")
    etapa = trilha.registrar("revisao", raiz)
    try:
        dados = entrada.read(LIMITE + 1)
        if len(dados) > LIMITE:
            raise ValueError
        resumo = json.loads(dados.decode("utf-8-sig"), object_pairs_hook=objeto_unico)
        resultado = revisar_estatico(resumo)
    except (ValueError, RecursionError, TypeError, OverflowError):
        etapa = trilha.registrar("bloqueio", etapa)
        codigo = 2
    except OSError:
        etapa = trilha.registrar("erro", etapa)
        codigo = 3
    else:
        codigo = int(resultado["revisao_necessaria"])
        if codigo:
            etapa = trilha.registrar("pendencia", etapa)
    trilha.registrar("fim", etapa)
    trilha.exportar(saida)
    return codigo


if __name__ == "__main__":
    sys.exit(processar(sys.stdin.buffer, sys.stdout))
