import json
from pathlib import Path
import subprocess
import sys
import unittest

from revisao_mcp import handle


class Acesso(unittest.TestCase):
    def setUp(self):
        self.plano = json.loads((Path(__file__).parent / "planos" / "acesso-sintetico.json")
                                .read_text(encoding="utf-8"))

    def call(self):
        return handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": "avaliar_acesso", "arguments": {"plano": self.plano}}})

    def test_cli_mcp(self):
        p = subprocess.run([sys.executable, "-B", "-m", "agente.orquestrador_deterministico"],
                           input=json.dumps(self.plano), text=True, capture_output=True,
                           cwd=Path(__file__).resolve().parent, timeout=10)
        self.assertEqual(p.returncode, 1)
        result = json.loads(self.call()["result"]["content"][0]["text"])
        self.assertEqual(json.loads(p.stdout), result)
        self.assertEqual(result["acessos_indevidos"], ["membro_le_outra_empresa"])
        self.assertEqual(result["pendentes"], ["sessao_encerrada_le_privado"])

    def test_sem_dados_e_bloqueio(self):
        self.plano["observado"] = {"titular_le_proprio": False}
        result = json.loads(self.call()["result"]["content"][0]["text"])
        self.assertEqual(result["bloqueios_indevidos"], ["titular_le_proprio"])
        self.assertEqual(len(result["pendentes"]), 4)
        self.assertTrue(result["cobertura_incompleta"])

    def test_conforme(self):
        self.plano["observado"].update(membro_le_outra_empresa=False,
                                       sessao_encerrada_le_privado=False)
        result = json.loads(self.call()["result"]["content"][0]["text"])
        self.assertFalse(result["revisao_necessaria"])

    def test_rejeicao(self):
        for dados in ({"anonimo_le_privado": 0}, [], {"extra": "NAO_REPETIR"}):
            self.plano["observado"] = dados
            response = self.call()
            self.assertEqual(response["error"]["code"], -32602)
            self.assertNotIn("NAO_REPETIR", json.dumps(response))

    def test_cli_recusa_modo_llm_sem_expor_argumentos(self):
        for flags in (["--use-llm"], ["--habilitar-agente-cego", "--use-llm"],
                      ["--NAO_REPETIR"]):
            with self.subTest(flags=flags):
                proc = subprocess.run(
                    [sys.executable, "-B", "-m", "agente.orquestrador_deterministico", *flags],
                    input=json.dumps(self.plano), text=True, capture_output=True,
                    cwd=Path(__file__).resolve().parent, timeout=10,
                )
                self.assertEqual(proc.returncode, 2)
                self.assertEqual(proc.stdout, "")
                self.assertNotIn("NAO_REPETIR", proc.stderr)

    def test_cli_recusa_campo_privado_sem_echo(self):
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "agente.orquestrador_deterministico"],
            input=json.dumps(dict(self.plano, cliente="NAO_REPETIR")), text=True,
            capture_output=True, cwd=Path(__file__).resolve().parent, timeout=10,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        self.assertEqual(proc.stderr.strip(), "Plano recusado")
