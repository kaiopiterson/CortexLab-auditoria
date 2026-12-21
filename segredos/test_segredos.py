"""Detecção, privacidade e isolamento com dados exclusivamente fictícios."""
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .roe import canonical_digest

AWS = "AK" + "IA" + "A1" * 8
GITHUB = "gh" + "p_" + "a1" * 18
STRIPE = "sk_" + "live_" + "Z7" * 12
TEST_STRIPE = "sk_" + "test_" + "Z7" * 12
PEM = "-----BEGIN " + "PRIVATE KEY-----"


@unittest.skipUnless(os.name == "posix", "Requer POSIX")
class Secrets(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name).resolve()
        self.root = self.dir / "lab"
        self.root.mkdir()
        self.target = self.root / "nao-publicar.env"
        self.roe = self.dir / "roe.json"
        self.target.write_text("exemplo")
        self.scope = {"schema_version": 1, "root": str(self.root),
                      "expires_at": self.stamp(15), "files": [self.target.name]}

    @staticmethod
    def stamp(minutes):
        return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime(
            "%Y-%m-%dT%H:%M:%SZ")

    def safe(self, raw):
        for item in (AWS, GITHUB, STRIPE, PEM, str(self.dir), self.target.name):
            self.assertNotIn(item, raw)

    def call(self, expected, *extra, action="run", digest=None, stop=False):
        self.roe.write_text(json.dumps(self.scope))
        env = dict(os.environ)
        env.pop("CORTEXLAB_SEGREDOS_STOP", None)
        if stop:
            env["CORTEXLAB_SEGREDOS_STOP"] = "1"
        p = subprocess.run([sys.executable, "-m", "segredos.cli", action,
                            "--roe", str(self.roe), "--confirm-scope",
                            digest or canonical_digest(self.scope), *extra],
                           timeout=5, text=True, capture_output=True, env=env)
        self.assertEqual(p.returncode, expected, p.stdout)
        self.assertEqual(p.stderr, "")
        self.safe(p.stdout)
        return json.loads(p.stdout) if p.stdout else None

    def test_categorias_e_dedup_por_arquivo(self):
        self.target.write_text("\n".join([AWS, GITHUB, GITHUB, STRIPE, PEM]))
        r = self.call(2)
        self.assertEqual(r["findings"], {"SEC001": 1, "SEC002": 1, "SEC003": 1, "SEC004": 1})

    def test_prefixo_incompleto_e_stripe_teste(self):
        self.target.write_text("porta=8080\nid=AKIAcurto\n" + TEST_STRIPE)
        self.assertEqual(self.call(0)["rule_ids"], [])

    def test_binario_e_tamanho_excedido(self):
        self.target.write_bytes(b"\0DADOS")
        self.assertEqual(self.call(2)["findings"], {"SEC005": 1})
        self.target.write_bytes(b"x" * (1024 * 1024 + 1))
        self.assertEqual(self.call(2)["findings"], {"SEC005": 1})

    def test_hash_expiracao_e_stop(self):
        self.call(3, digest="0" * 64)
        self.call(3, stop=True)
        self.scope["expires_at"] = self.stamp(-4)
        self.call(3)

    def test_recusa_travessia_e_symlink(self):
        self.scope["files"] = ["../fora.txt"]
        self.call(3)
        self.scope["files"] = [self.target.name]
        outside = self.dir / "fora.txt"
        self.target.replace(outside)
        self.target.symlink_to(outside)
        self.call(3)

    def test_validate_nao_abre_entrada_e_run_exige_arquivo(self):
        self.target.unlink()
        self.assertEqual(self.call(0, action="validate")["status"], "escopo_validado")
        self.call(3)

    def test_saida_privada_e_sem_dados(self):
        self.target.write_text(GITHUB)
        output = self.dir / "segredos-resumo.json"
        self.assertIsNone(self.call(2, "--saida-resumo", str(output)))
        raw = output.read_text()
        self.safe(raw)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
        self.call(4, "--saida-resumo", str(output))
        self.assertEqual(output.read_text(), raw)

    def test_recusa_saida_dentro_do_escopo(self):
        out = self.root / "resumo.json"
        self.call(3, "--saida-resumo", str(out))
        self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
