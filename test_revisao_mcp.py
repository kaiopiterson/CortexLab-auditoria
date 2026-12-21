import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

from resumir import COUNTERS, summarize


class Revisao(unittest.TestCase):
    def test_web(self):
        from revisao_mcp import revisar, CONTROLES
        counts = dict.fromkeys(COUNTERS, 0)
        counts.update(lidos=2, vistos=2)
        report = {"schema": "cortexlab.web.1",
                  "triagem": {"schema": "cortexlab.triagem.1", "por_regra": {},
                              "contagem": counts, "cobertura_incompleta": False},
                  "testes": {"passaram": 1, "falharam": 0, "pulados": 0},
                  "controles": dict.fromkeys(CONTROLES, True)}
        self.assertFalse(revisar(report)["revisao_necessaria"])
        report["testes"]["falharam"] = 1
        self.assertTrue(revisar(report)["revisao_necessaria"])
        report["testes"]["falharam"] = 0
        report["controles"]["hsts"] = False
        self.assertEqual(revisar(report)["controles_reprovados"], ["hsts"])
        report["controles"]["hsts"] = None
        self.assertTrue(revisar(report)["cobertura_incompleta"])
        self.assertEqual(revisar(report)["controles_pendentes"], ["hsts"])
        for invalid in (1, "true", {}):
            report["controles"]["hsts"] = invalid
            with self.assertRaises(ValueError):
                revisar(report)

    def test_stdio(self):
        config = os.getenv("CORTEXLAB_TEST_PLUGIN")
        if config:
            server = json.loads(Path(config).read_text(encoding="utf-8"))["mcpServers"]["revisao"]
            cmd = [server["command"], *server["args"]]
        else:
            cmd = [sys.executable, "-I", "-B", str(Path(__file__).with_name("revisao_mcp.py"))]
        r = summarize({"tipo": "triagem_estatica_offline", "achados": [{"regra": "CFG001"}],
                       "contagem": dict.fromkeys(COUNTERS, 0), "cobertura_incompleta": False})
        def call(summary):
            return {"method": "tools/call", "params": {"name": "revisar_contagens",
                    "arguments": {"resumo": summary}}}
        requests = [{"method": "initialize"}, {"method": "notifications/initialized"},
                    {"method": "tools/list"}, call(r), call(dict(r, extra="DADO_PRIVADO")),
                    call(dict(r, por_regra={"CFG001": True})),
                    call(dict(r, contagem=dict(r["contagem"], lidos=1, vistos=1),
                              cobertura_incompleta=False, por_regra={}))]
        lines = [json.dumps({"jsonrpc": "2.0", **({} if i == 1 else {"id": i}), **m})
                 for i, m in enumerate(requests)]
        out = subprocess.check_output(cmd, input="\n".join(lines)+"\n", text=True, timeout=10)
        self.assertNotIn("DADO_PRIVADO", out)
        results = list(map(json.loads, out.splitlines()))
        self.assertEqual([x["id"] for x in results], [0, 2, 3, 4, 5, 6])
        self.assertIn("tools", results[0]["result"]["capabilities"])
        self.assertEqual([t["name"] for t in results[1]["result"]["tools"]],
                         ["revisar_contagens", "avaliar_acesso"])
        review = json.loads(results[2]["result"]["content"][0]["text"])
        self.assertTrue(review["cobertura_incompleta"])
        self.assertEqual(review["alertas_visiveis"], 1)
        for response in results[3:5]:
            self.assertEqual(response["error"]["code"], -32602)
        self.assertFalse(json.loads(results[-1]["result"]["content"][0]["text"])["revisao_necessaria"])
