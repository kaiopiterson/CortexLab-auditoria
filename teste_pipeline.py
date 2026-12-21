import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

PROJETO = Path(__file__).resolve().parent
MARCADOR = "NAO_PUBLICAR_42"


class Pipeline(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.origin = self.base / "copia local"
        self.output = self.base / "saida local"
        self.origin.mkdir()
        self.output.mkdir(mode=0o700)
        (self.origin / (MARCADOR + ".py")).write_text(
            'allow_origins = ["*"] # segredo fictício\n'
            '@csrf_exempt\n'
            'def funcao(): pass\n'
            '@django.views.decorators.csrf.csrf_exempt\n'
            'def outra(): pass\n'
            '# @csrf_exempt\n'
            '@csrf_exempt_extra\n'
            'allow_origins = ["https://example.invalid"]\n',
            encoding="utf-8",
        )
        (self.origin / "proxy.conf").write_text(
            "add_header Access-Control-Allow-Origin *;\n"
            "Access-Control-Allow-Origin: *\n"
            "Access-Control-Allow-Origin: https://example.invalid\n",
            encoding="utf-8",
        )

    def run_pipeline(self, scripts=PROJETO, output=None):
        return subprocess.run(
            ["bash", str(scripts / "pipeline_seguro.sh"), str(self.origin),
             str(self.output if output is None else output)],
            capture_output=True, text=True, timeout=10, cwd=self.base,
        )

    def scripts_copy(self):
        scripts = self.base / "scripts"
        scripts.mkdir()
        for name in ("pipeline_seguro.sh", "resumir.py", "auditar.py"):
            shutil.copyfile(PROJETO / name, scripts / name)
        return scripts

    def test_regras_positivas_e_negativas_sem_trecho(self):
        r = subprocess.run(
            [sys.executable, str(PROJETO / "auditar.py"), str(self.origin)],
            check=True, capture_output=True, text=True, timeout=10,
        )
        rows = json.loads(r.stdout)["achados"]
        self.assertEqual([(a["regra"], a["linha"]) for a in rows],
                         [("CFG006", 1), ("CFG007", 2), ("CFG007", 4),
                          ("CFG006", 1), ("CFG006", 2)])
        self.assertIn(MARCADOR, r.stdout)  # O relatório local conserva o nome do arquivo.
        self.assertNotIn("segredo fict", r.stdout)
        self.assertNotIn("example.invalid", r.stdout)

    def test_resumo_privado_sem_bruto_e_sem_colisao(self):
        for _ in range(2):
            r = self.run_pipeline()
            self.assertEqual(r.returncode, 0, r.stderr)
            out = Path(r.stdout.strip())
            self.assertEqual(out.parent.parent, self.output)
            self.assertEqual(list(out.parent.iterdir()), [out])
            self.assertEqual(stat.S_IMODE(out.parent.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            raw = out.read_text()
            self.assertNotIn(MARCADOR, raw)
            self.assertEqual(json.loads(raw)["por_regra"], {"CFG006": 3, "CFG007": 2})
            self.assertFalse(json.loads(raw)["cobertura_incompleta"])
        self.assertEqual(len(list(self.output.iterdir())), 2)

    def test_falha_do_sanitizador_nao_publica_saida_parcial(self):
        scripts = self.scripts_copy()
        (scripts / "resumir.py").write_text("print('PARCIAL')\nraise SystemExit(3)\n")
        r = self.run_pipeline(scripts)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")
        self.assertEqual(list(self.output.iterdir()), [])

    def test_pipefail_se_auditor_falha_apos_emitir_json_valido(self):
        scripts = self.scripts_copy()
        p = scripts / "auditar.py"
        p.write_text(p.read_text().replace("    return 0\n", "    return 6\n"))
        r = self.run_pipeline(scripts)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")
        self.assertEqual(list(self.output.iterdir()), [])

    def test_rejeita_saida_dentro_da_origem(self):
        nested = self.origin / "saida"
        nested.mkdir(mode=0o700)
        self.assertNotEqual(self.run_pipeline(output=nested).returncode, 0)
        self.assertEqual(list(nested.iterdir()), [])

    def test_rejeita_saida_compartilhada_sem_alterar_modo(self):
        os.chmod(self.output, 0o755)
        self.assertNotEqual(self.run_pipeline().returncode, 0)
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o755)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_resumidor_rejeita_stdin_invalido(self):
        r = subprocess.run(
            [sys.executable, str(PROJETO / "resumir.py"), "-"],
            input="not-json", text=True, capture_output=True, timeout=10,
        )
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
