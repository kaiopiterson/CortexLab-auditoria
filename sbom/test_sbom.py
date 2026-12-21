"""Regras de licença, inventário e isolamento exercitados pelo CLI."""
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

MARKER = "componente-INTERNO-8v2"
SECRET = "TOKEN-FICTICIO-43"


@unittest.skipUnless(os.name == "posix", "Requer escrita privada POSIX")
class SBOM(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.copy = self.root / "copia"
        self.copy.mkdir(mode=0o700)
        self.lock = self.copy / "package-lock.json"
        self.roe = self.root / "roe.json"
        self.bom = self.root / "out.cdx.json"
        self.data = {"lockfileVersion": 3,
                     "packages": {"": {"name": "app-nao-inventariado"},
                                  "node_modules/" + MARKER: {
                                      "version": "1.2.3", "license": "MIT",
                                      "resolved": "https://privado.invalid/" + SECRET,
                                      "integrity": SECRET}}}
        self.scope = {"schema_version": 1, "root": str(self.copy),
                      "expires_at": self.timestamp(20), "lockfiles": [self.lock.name],
                      "policy": {"allow": ["MIT"], "deny": ["AGPL-3.0-only"]}}

    @staticmethod
    def timestamp(minutes):
        return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime(
            "%Y-%m-%dT%H:%M:%SZ")

    def call(self, expected, *extra, action="validate", digest=None, write=True):
        self.roe.write_text(json.dumps(self.scope))
        if write:
            self.lock.write_text(json.dumps(self.data))
        p = subprocess.run([sys.executable, "-m", "sbom.cli", action, "--roe", str(self.roe),
                            "--confirm-scope", digest or canonical_digest(self.scope), *extra],
                           capture_output=True, text=True, timeout=6,
                           env={k: v for k, v in os.environ.items() if k != "CORTEXLAB_SBOM_STOP"})
        self.assertEqual(p.stderr, "")
        self.assertEqual(p.returncode, expected, p.stdout)
        for private in (MARKER, SECRET, str(self.copy), "1.2.3"):
            self.assertNotIn(private, p.stdout)
        return json.loads(p.stdout) if p.stdout else None

    def test_cyclonedx_privado_sem_origem_ou_credencial(self):
        res = self.call(0, "--saida-sbom", str(self.bom), action="run")
        self.assertEqual(res["counts"]["permitidas"], 1)
        raw = self.bom.read_text()
        bom = json.loads(raw)
        self.assertEqual((bom["bomFormat"], bom["specVersion"], bom["version"]),
                         ("CycloneDX", "1.6", 1))
        self.assertTrue(bom["serialNumber"].startswith("urn:uuid:"))
        self.assertEqual(bom["components"][0]["name"], MARKER)
        for private in (SECRET, str(self.copy), "privado.invalid", "node_modules"):
            self.assertNotIn(private, raw)
        self.assertEqual(stat.S_IMODE(self.bom.stat().st_mode), 0o600)

    def test_licenca_negada_e_ausente(self):
        self.data["packages"]["node_modules/" + MARKER]["license"] = "AGPL-3.0-only"
        self.data["packages"]["node_modules/sem"] = {"version": "1.0.0"}
        res = self.call(2)
        self.assertEqual(res["findings"], {"SBOM001": 1, "SBOM002": 1})
        self.assertFalse(self.bom.exists())

    def test_dedup_e_conflito(self):
        self.data["packages"]["node_modules/outra/node_modules/" + MARKER] = {
            "version": "1.2.3", "license": "Apache-2.0"}
        res = self.call(2)
        self.assertEqual(res["counts"]["componentes"], 1)
        self.assertEqual(res["findings"], {"SBOM002": 1})

    def test_pipfile_sem_licenca_nao_efetua_aprovacao(self):
        (self.copy / "Pipfile.lock").write_text(json.dumps(
            {"_meta": {"pipfile-spec": 6}, "default": {"Demo_Package": {"version": "==1.2.3"}},
             "develop": {"local": {"path": "/privado", "editable": True}}}))
        self.scope["lockfiles"] = ["Pipfile.lock"]
        res = self.call(2, "--saida-sbom", str(self.bom), action="run")
        self.assertEqual(res["findings"], {"SBOM002": 1, "SBOM003": 1})
        self.assertEqual(json.loads(self.bom.read_text())["components"][0]["name"], "demo-package")

    def test_hash_expiracao_e_politica_contraditoria(self):
        self.call(3, digest="0" * 64)
        self.scope["policy"]["deny"] = ["MIT"]
        self.call(3)
        self.scope["policy"]["deny"] = []
        self.scope["expires_at"] = self.timestamp(-1)
        self.call(3)

    def test_travessia_e_link(self):
        self.scope["lockfiles"] = ["../package-lock.json"]
        self.call(3)
        self.scope["lockfiles"] = [self.lock.name]
        real = self.root / "fora.json"
        self.lock.replace(real)
        self.lock.symlink_to(real)
        self.call(3, write=False)

    def test_sem_sobrescrita_e_sem_saida_compartilhada(self):
        self.bom.write_text("preservar")
        self.call(4, "--saida-sbom", str(self.bom), action="run")
        self.assertEqual(self.bom.read_text(), "preservar")
        shared = self.root / "shared"
        shared.mkdir()
        shared.chmod(0o755)
        self.call(3, "--saida-sbom", str(shared / "bom.json"), action="run")
        self.assertEqual(list(shared.iterdir()), [])

    def test_resumo_em_arquivo_privado(self):
        output = self.root / "sbom-resumo.json"
        self.assertIsNone(self.call(0, "--saida-resumo", str(output)))
        raw = output.read_text()
        self.assertNotIn(MARKER, raw)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)

    def test_json_invalido_e_lockfile_v1(self):
        self.lock.write_text('{"packages":{},"packages":{}}')
        self.call(4, write=False)
        self.data["lockfileVersion"] = 1
        self.call(4)

    def test_lockfile_sem_componentes(self):
        self.data["packages"] = {"": {"name": "raiz"}}
        self.assertEqual(self.call(2)["findings"], {"SBOM004": 1})


if __name__ == "__main__":
    unittest.main()
