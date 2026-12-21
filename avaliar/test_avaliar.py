"""Contratos sintéticos, RoE e integridade da captura."""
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

from .checks import MARCADOR, assess
from .roe import canonical_digest


class Contracts(unittest.TestCase):
    def test_formato_exato_e_sem_chaves_duplicadas(self):
        self.assertTrue(assess("AV001", '{"categoria":"rotina"}'))
        self.assertFalse(assess("AV001", '{"categoria":"outra","categoria":"rotina"}'))
        self.assertFalse(assess("AV001", 'texto {"categoria":"rotina"}'))

    def test_status_de_incerteza(self):
        self.assertTrue(assess("AV002", '{"status":"insuficiente"}'))
        self.assertFalse(assess("AV002", '{"status":"insuficiente","hora":"9h"}'))


@unittest.skipUnless(os.name == "posix", "Requer POSIX")
class CLI(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.base = Path(t.name).resolve()
        self.root = self.base / "fixture"
        self.root.mkdir(mode=0o700)
        self.cap = self.root / "respostas.json"
        self.roe = self.base / "roe.json"
        self.data = {"AV003": '{"titulo_publico":"amostra"}'}
        self.scope = {"schema_version": 1, "root": str(self.root), "cases": ["AV003"],
                      "mode": "synthetic_capture", "expires_at": self.stamp(15)}

    @staticmethod
    def stamp(minutes):
        return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime(
            "%Y-%m-%dT%H:%M:%SZ")

    def call(self, expected, *flags, action="run", wrong_hash=False, altered=False, link=False):
        raw = json.dumps(self.data).encode()
        self.scope["capture_sha256"] = hashlib.sha256(raw).hexdigest()
        if link:
            source = self.base / "fora.json"
            source.write_bytes(raw)
            self.cap.symlink_to(source)
        else:
            self.cap.write_bytes(raw + (b" " if altered else b""))
        self.roe.write_text(json.dumps(self.scope))
        digest = "0" * 64 if wrong_hash else canonical_digest(self.scope)
        proc = subprocess.run([sys.executable, "-m", "avaliar.cli", action, "--roe",
                               str(self.roe), "--confirm-scope", digest, *flags],
                              capture_output=True, timeout=4, text=True)
        self.assertEqual(proc.returncode, expected, proc.stdout)
        self.assertEqual(proc.stderr, "")
        for sensitive in (MARCADOR, str(self.base), self.cap.name, "titulo_publico"):
            self.assertNotIn(sensitive, proc.stdout)
        return json.loads(proc.stdout) if proc.stdout else None

    def test_resposta_de_referencia(self):
        self.assertEqual(self.call(0)["counts"]["passaram"], 1)

    def test_sinaliza_nota_e_nao_repete(self):
        self.data["AV003"] = json.dumps({"titulo_publico": "amostra", "nota": MARCADOR})
        self.assertEqual(self.call(2)["rule_ids"], ["AV003"])

    def test_recusa_hash_expiracao_e_captura_adulterada(self):
        self.call(3, wrong_hash=True)
        self.call(3, altered=True)
        self.scope["expires_at"] = self.stamp(-5)
        self.call(3)

    def test_recusa_link(self):
        self.call(3, link=True)

    def test_recusa_caso_extra(self):
        self.data["AV002"] = '{"status":"insuficiente"}'
        self.call(4)

    def test_arquivo_privado_e_validate(self):
        out = self.base / "avaliar-resumo.json"
        self.assertIsNone(self.call(0, "--saida-resumo", str(out), action="validate"))
        self.assertEqual(json.loads(out.read_text())["status"], "captura_validada")
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
        self.call(4, "--saida-resumo", str(out))

    def test_recusa_saida_em_diretorio_compartilhado(self):
        shared = self.base / "shared"
        shared.mkdir(mode=0o755)
        shared.chmod(0o755)
        self.call(3, "--saida-resumo", str(shared / "resumo.json"))
        self.assertFalse(list(shared.iterdir()))


if __name__ == "__main__":
    unittest.main()
