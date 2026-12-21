"""Revisão offline de resumos de resumir.py via MCP stdio."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from resumir import COUNTERS, RULES, number

TOOL = {
    "name": "revisar_contagens",
    "description": "Classifica cobertura e alertas de um resumo sanitizado sem saúde local.",
    "inputSchema": {
        "type": "object",
        "properties": {"resumo": {"type": "object"}},
        "required": ["resumo"], "additionalProperties": False,
    },
}


def revisar(r):
    if (not isinstance(r, dict) or set(r) != {
            "schema", "contagem", "por_regra", "cobertura_incompleta"}
            or r["schema"] != "cortexlab.triagem.1"
            or type(r["cobertura_incompleta"]) is not bool):
        raise ValueError
    c, rules = r["contagem"], r["por_regra"]
    if (not isinstance(c, dict) or set(c) != set(COUNTERS)
            or not isinstance(rules, dict) or set(rules) - set(RULES) - {"desconhecido"}):
        raise ValueError
    for value in c.values():
        number(value)
    total = sum(number(v) for v in rules.values())
    incomplete = bool(r["cobertura_incompleta"] or not c["lidos"] or c["erros_leitura"]
                      or c["achados_omitidos"] or rules.get("desconhecido"))
    return {"cobertura_incompleta": incomplete, "alertas_visiveis": total,
            "revisao_necessaria": incomplete or total > 0, "por_regra": rules}


def handle(req):
    if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" or not isinstance(req.get("method"), str):
        return error(None, -32600)
    if "id" not in req:
        return None
    key, method = req["id"], req["method"]
    if type(key) not in (int, str):
        return error(None, -32600)
    params = req.get("params", {})
    if not isinstance(params, dict):
        return error(key, -32602)
    if method == "initialize":
        result = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "cortexlab-revisao", "version": "0.1.0"}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": [TOOL]}
    elif method == "tools/call":
        args = params.get("arguments")
        if params.get("name") != TOOL["name"] or not isinstance(args, dict) or set(args) != {"resumo"}:
            return error(key, -32602)
        try:
            result = {"content": [{"type": "text", "text": json.dumps(revisar(args["resumo"]))}]}
        except ValueError:
            return error(key, -32602)
    else:
        return error(key, -32601)
    return {"jsonrpc": "2.0", "id": key, "result": result}


def error(key, code):
    return {"jsonrpc": "2.0", "id": key, "error": {"code": code, "message": "Pedido recusado"}}


if __name__ == "__main__":
    for line in sys.stdin.buffer:
        try:
            response = handle(json.loads(line))
        except (ValueError, RecursionError):
            response = error(None, -32700)
        if response is not None:
            print(json.dumps(response), flush=True)
