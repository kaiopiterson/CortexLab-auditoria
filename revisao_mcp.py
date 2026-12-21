"""Revisão offline de resumos de resumir.py via MCP stdio."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from resumir import COUNTERS, RULES, number
from mcp_servers import acesso

TOOL = {
    "name": "revisar_contagens",
    "description": "Revisa um resumo cortexlab.triagem.1 ou evidências cortexlab.web.1.",
    "inputSchema": {
        "type": "object",
        "properties": {"resumo": {"type": "object"}},
        "required": ["resumo"], "additionalProperties": False,
    },
}


CONTROLES = ("redireciona_https", "hsts", "csp", "bloqueia_frames", "nosniff",
             "referrer_policy", "versao_conferida")


def revisar_web(r):
    if set(r) != {"schema", "triagem", "controles", "testes"}:
        raise ValueError
    controls, tests = r["controles"], r["testes"]
    if (not isinstance(controls, dict) or set(controls) - set(CONTROLES)
            or any(type(v) is not bool and v is not None for v in controls.values())
            or not isinstance(tests, dict) or set(tests) != {"passaram", "falharam", "pulados"}):
        raise ValueError
    for value in tests.values():
        number(value)
    static = revisar_estatico(r["triagem"])
    missing = [k for k in CONTROLES if controls.get(k) is None]
    failed = [k for k in CONTROLES if controls.get(k) is False]
    incomplete = bool(missing or static["cobertura_incompleta"] or tests["pulados"]
                      or not (tests["passaram"] + tests["falharam"])
                      or controls.get("versao_conferida") is not True)
    return {"escopo": "web", "triagem": static, "testes": tests,
            "controles_pendentes": missing, "controles_reprovados": failed,
            "cobertura_incompleta": incomplete,
            "revisao_necessaria": bool(incomplete or failed or tests["falharam"]
                                       or static["revisao_necessaria"])}


def revisar(r):
    if isinstance(r, dict) and r.get("schema") == "cortexlab.web.1":
        return revisar_web(r)
    return revisar_estatico(r)


def revisar_estatico(r):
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
                      or c["ignorados"] or c["vistos"] != c["lidos"]
                      or c["achados_omitidos"] or rules.get("desconhecido"))
    return {"escopo": "triagem_estatica", "cobertura_incompleta": incomplete, "alertas_visiveis": total,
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
                  "serverInfo": {"name": "cortexlab-revisao", "version": "0.3.0"}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": [TOOL, acesso.TOOL]}
    elif method == "tools/call":
        args = params.get("arguments")
        try:
            if params.get("name") == acesso.TOOL["name"]:
                report = acesso.call(args)
            elif (params.get("name") == TOOL["name"] and isinstance(args, dict)
                  and set(args) == {"resumo"}):
                report = revisar(args["resumo"])
            else:
                return error(key, -32602)
            result = {"content": [{"type": "text", "text": json.dumps(report)}]}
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
