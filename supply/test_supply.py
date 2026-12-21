"""Testes de integridade, declarações e isolamento local."""
import hashlib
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
from .verify import PROVENANCE, STATEMENT


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


@unittest.skipUnless(os.name == "posix", "Requer POSIX")
class Supply(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.files = self.root / "release"
        self.files.mkdir()
        self.artifact = self.files / "artefato-privado.bin"
        self.artifact.write_bytes(b"do not execute: test data")
        self.builder = "https://example.invalid/builder-privado"
        self.roefile = self.root / "roe.json"
        self.proof = self.files / "prova.json"
        self.record = {"path": self.artifact.name, "sha256": digest(self.artifact.read_bytes()),
                       "provenance": None}
        expiry = datetime.now(timezone.utc) + timedelta(minutes=10)
        self.scope = {"schema_version": 1, "root": str(self.files), "max_total_bytes": 10240,
                      "expires_at": expiry.strftime("%Y-%m-%dT%H:%M:%SZ"),
                      "artifacts": [self.record]}

    def claim(self, builder):
        data = {"_type": STATEMENT, "predicateType": PROVENANCE,
                "subject": [{"name": self.artifact.name, "digest": {"sha256": self.record["sha256"]}}],
                "predicate": {"runDetails": {"builder": {"id": builder}}}}
        raw = json.dumps(data).encode()
        self.proof.write_bytes(raw)
        self.record["provenance"] = {"path": self.proof.name, "sha256": digest(raw),
                                     "subject": self.artifact.name, "builder": self.builder}

    def call(self, expected, *extra, action="run", wrong_hash=False, stop=False):
        self.roefile.write_text(json.dumps(self.scope))
        hash_value = "0" * 64 if wrong_hash else canonical_digest(self.scope)
        env = dict(os.environ)
        env.pop("CORTEXLAB_SUPPLY_STOP", None)
        if stop:
            env["CORTEXLAB_SUPPLY_STOP"] = "1"
        p = subprocess.run([sys.executable, "-m", "supply.cli", action,
                            "--roe", str(self.roefile), "--confirm-scope", hash_value, *extra],
                           timeout=5, text=True, capture_output=True, env=env)
        self.assertEqual(p.returncode, expected, p.stdout)
        self.assertEqual(p.stderr, "")
        if p.stdout:
            self.assert_sanitized(p.stdout)
            return json.loads(p.stdout)
        return None

    def assert_sanitized(self, raw):
        for private in (str(self.root), self.artifact.name, self.builder, self.record["sha256"]):
            self.assertNotIn(private, raw)

    def test_checksum_correto_nao_certifica(self):
        r = self.call(0)
        self.assertEqual(r["counts"]["integridade_ok"], 1)
        self.assertEqual(r["slsa_status"], "nao_avaliado")
        self.assertEqual(r["signature_status"], "nao_verificada")

    def test_checksum_divergente(self):
        self.artifact.write_bytes(b"alterado")
        self.assertEqual(self.call(2)["rule_ids"], ["SUP001"])

    def test_declaracao_consistente_e_nao_autenticada(self):
        self.claim(self.builder)
        self.assertEqual(self.call(2)["rule_ids"], ["SUP003"])

    def test_builder_ou_bytes_divergentes(self):
        self.claim("https://example.invalid/outro")
        self.assertEqual(self.call(2)["rule_ids"], ["SUP002"])
        self.claim(self.builder)
        self.proof.write_bytes(self.proof.read_bytes() + b" ")
        self.assertEqual(self.call(2)["rule_ids"], ["SUP002"])

    def test_travessia_e_link(self):
        good = self.record["path"]
        self.record["path"] = "../fora"
        self.call(3)
        self.record["path"] = good
        target = self.root / "fora"
        self.artifact.replace(target)
        self.artifact.symlink_to(target)
        self.call(3)

    def test_validacao_nao_le_e_kill_switch(self):
        self.artifact.unlink()
        self.assertEqual(self.call(0, action="validate")["status"], "escopo_validado")
        self.call(3, stop=True)
        self.call(3, wrong_hash=True)

    def test_orcamento(self):
        self.scope["max_total_bytes"] = 1
        self.call(3)

    def test_saida_0600_e_exclusiva(self):
        out = self.root / "supply-resumo.json"
        self.assertIsNone(self.call(0, "--saida-resumo", str(out)))
        raw = out.read_text()
        self.assert_sanitized(raw)
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
        self.call(4, "--saida-resumo", str(out))
        self.assertEqual(out.read_text(), raw)

    def test_recusa_saida_na_origem(self):
        self.call(3, "--saida-resumo", str(self.files / "resumo.json"))
        self.assertFalse((self.files / "resumo.json").exists())


if __name__ == "__main__":
    unittest.main()
