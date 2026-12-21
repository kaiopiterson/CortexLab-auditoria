"""Testes sintéticos das regras, do escopo e da saída privada."""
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
from .rules import analyze


class Rules(unittest.TestCase):
    def test_aws_positivos(self):
        data = {"Resources": {
            "bucket": {"Type": "AWS::S3::Bucket", "Properties": {"AccessControl": "PublicRead"}},
            "sg": {"Type": "AWS::EC2::SecurityGroupIngress", "Properties": {"CidrIpv6": "::/0"}},
            "db": {"Type": "AWS::RDS::DBInstance", "Properties": {"StorageEncrypted": False}},
        }}
        self.assertEqual(analyze("cloudformation", data),
                         {"recursos": 3, "IAC001": 1, "IAC002": 1, "IAC004": 1})

    def test_privilegio_em_cronjob(self):
        template = {"spec": {"containers": [{"securityContext": {"privileged": False}}],
                             "initContainers": [{"securityContext": {"privileged": True}}]}}
        item = {"apiVersion": "batch/v1", "kind": "CronJob",
                "spec": {"jobTemplate": {"spec": {"template": template}}}}
        self.assertEqual(analyze("kubernetes", item), {"recursos": 1, "IAC003": 1})

    def test_terraform_restrito_e_exclusao(self):
        data = {"format_version": "1.2", "resource_changes": [
            {"type": "aws_security_group_rule", "mode": "managed",
             "change": {"actions": ["update"], "after": {"type": "ingress",
                                                         "cidr_blocks": ["10.0.0.0/8"]}}},
            {"type": "aws_db_instance", "mode": "managed",
             "change": {"actions": ["delete"], "after": None}},
            {"type": "aws_db_instance", "mode": "managed",
             "change": {"actions": ["create"], "after": {"storage_encrypted": True}}},
        ]}
        self.assertEqual(analyze("terraform-plan", data), {"recursos": 2})

    def test_criptografia_desconhecida_nao_vira_falha_confirmada(self):
        value = {"Resources": {"db": {"Type": "AWS::RDS::DBInstance",
                                     "Properties": {"StorageEncrypted": {"Ref": "FLAG"}}}}}
        self.assertEqual(analyze("cloudformation", value), {"recursos": 1, "inconclusivos": 1})


@unittest.skipUnless(os.name == "posix", "Escrita privada requer POSIX")
class CLI(unittest.TestCase):
    def setUp(self):
        base = tempfile.TemporaryDirectory()
        self.addCleanup(base.cleanup)
        self.base = Path(base.name).resolve()
        self.audit = self.base / "copia"
        self.audit.mkdir(mode=0o700)
        self.source = self.audit / "nao-publicar.json"
        self.source.write_text(json.dumps(
            {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "MARCADOR_PRIVADO"},
             "spec": {"containers": [{"securityContext": {"privileged": True}}]}}))
        self.roe = self.base / "roe.json"
        self.scope = {"schema_version": 1, "root": str(self.audit),
                      "expires_at": self.timestamp(10),
                      "inputs": [{"path": self.source.name, "format": "kubernetes"}]}

    @staticmethod
    def timestamp(minutes):
        return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime(
            "%Y-%m-%dT%H:%M:%SZ")

    def run_cli(self, *extra, command="run", digest=None):
        self.roe.write_text(json.dumps(self.scope))
        p = subprocess.run([sys.executable, "-m", "iac.cli", command, "--roe", str(self.roe),
                            "--confirm-scope", digest or canonical_digest(self.scope), *extra],
                           capture_output=True, text=True, timeout=5)
        self.assertEqual(p.stderr, "")
        for item in (str(self.base), self.source.name, "MARCADOR_PRIVADO"):
            self.assertNotIn(item, p.stdout)
        return p

    def test_relatorio_exclusivo_privado(self):
        output = self.base / "resumo.json"
        p = self.run_cli("--saida-resumo", str(output))
        self.assertEqual(p.returncode, 2)
        self.assertEqual(p.stdout, "")
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
        raw = output.read_text()
        self.assertEqual(json.loads(raw)["findings"], {"IAC003": 1})
        for item in (str(self.base), self.source.name, "MARCADOR_PRIVADO"):
            self.assertNotIn(item, raw)
        self.assertEqual(self.run_cli("--saida-resumo", str(output)).returncode, 4)
        self.assertEqual(output.read_text(), raw)

    def test_hash_errado_e_expiracao(self):
        self.assertEqual(self.run_cli(digest="0" * 64).returncode, 3)
        self.scope["expires_at"] = self.timestamp(-10)
        self.assertEqual(self.run_cli().returncode, 3)

    def test_validate_nao_abre_arquivo_de_entrada(self):
        self.source.unlink()
        self.assertEqual(self.run_cli(command="validate").returncode, 0)
        self.assertEqual(self.run_cli().returncode, 3)

    def test_travessia_e_link(self):
        self.scope["inputs"][0]["path"] = "../segredo.json"
        self.assertEqual(self.run_cli().returncode, 3)
        outside = self.base / "segredo.json"
        self.source.replace(outside)
        self.source.symlink_to(outside)
        self.scope["inputs"][0]["path"] = self.source.name
        self.assertEqual(self.run_cli().returncode, 3)

    def test_saida_inadequada(self):
        shared = self.base / "shared"
        shared.mkdir()
        shared.chmod(0o755)
        output = shared / "r.json"
        self.assertEqual(self.run_cli("--saida-resumo", str(output)).returncode, 3)
        self.assertFalse(output.exists())
        self.assertEqual(self.run_cli("--saida-resumo", str(self.audit / "r.json")).returncode, 3)

    def test_json_duplicado(self):
        self.source.write_text('{"kind":"Pod","kind":"Deployment"}')
        self.assertEqual(self.run_cli().returncode, 4)

    def test_recurso_limpo_explicito(self):
        self.source.write_text('{"apiVersion":"v1","kind":"Pod","spec":{"containers":[{}]}}')
        p = self.run_cli()
        self.assertEqual(p.returncode, 0)
        self.assertEqual(json.loads(p.stdout)["counts"]["recursos"], 1)

    def test_zero_sem_recurso_nao_conta_como_limpo(self):
        self.source.write_text('{"apiVersion":"v1","kind":"ConfigMap"}')
        self.assertEqual(self.run_cli().returncode, 2)


if __name__ == "__main__":
    unittest.main()
