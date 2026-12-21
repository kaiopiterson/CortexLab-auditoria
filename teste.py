import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class Auditoria(unittest.TestCase):
    def call(self, path, check=True):
        return subprocess.run([sys.executable, str(Path(__file__).with_name("auditar.py")), str(path)],
                              check=check, capture_output=True, text=True)

    def test_fixture(self):
        report = json.loads(self.call(Path(__file__).with_name("fixtures")).stdout)
        self.assertEqual({r["regra"] for r in report["achados"]}, {"CFG001", "CFG003", "INV001"})
        self.assertIn("package-lock.json", report["arquivos_dependencias"])

    def test_omissoes(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / ".env").write_text("DEBUG=true\nMARCADOR_NAO_PUBLICAR=1", encoding="utf-8")
            (root / "app.py").write_text("DEBUG=True # MARCADOR_NAO_PUBLICAR", encoding="utf-8")
            (root / "chave.pem").write_text("ECDSA", encoding="utf-8")
            try:
                (root / "atalho.py").symlink_to(root / "app.py")
            except OSError:
                pass
            result = self.call(root).stdout
            report = json.loads(result)
            self.assertEqual([a["arquivo"] for a in report["achados"]], ["app.py"])
            self.assertNotIn("MARCADOR_NAO_PUBLICAR", result)

    def test_rejeita_url(self):
        self.assertNotEqual(self.call("https://example.invalid", check=False).returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
