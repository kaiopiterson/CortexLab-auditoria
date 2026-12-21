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
from typing import Optional

from .roe import canonical_digest
from .redact import redact

AWS = "AK" + "IA" + "A1" * 8
GITHUB = "gh" + "p_" + "a1" * 18
STRIPE = "sk_" + "live_" + "Z7" * 12
TEST_STRIPE = "sk_" + "test_" + "Z7" * 12
PEM = "-----BEGIN " + "PRIVATE KEY-----"


@unittest.skipUnless(os.name == "posix", "Requer POSIX")
class Secrets(unittest.TestCase):
    def setUp(self) -> None:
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

    def call(self, expected: int, *extra: str, action: str = "run",
             digest: Optional[str] = None, stop: bool = False) -> object:
        self.roe.write_text(json.dumps(self.scope))
        env = dict(os.environ)
        env.pop("CORTEXLAB_SEGREDOS_STOP", None)
        if stop:
            env["CORTEXLAB_SEGREDOS_STOP"] = "1"
        args = [action] if action else []
        p = subprocess.run([sys.executable, "-m", "segredos.cli", *args,
                            "--roe", str(self.roe), "--confirm-scope",
                            digest or canonical_digest(self.scope), *extra],
                           timeout=5, text=True, capture_output=True, env=env)
        self.assertEqual(p.returncode, expected, p.stdout)
        self.assertEqual(p.stderr, "")
        self.safe(p.stdout)
        return json.loads(p.stdout) if p.stdout else None

    def test_categorias_e_dedup_por_arquivo(self) -> None:
        self.target.write_text("\n".join([AWS, GITHUB, GITHUB, STRIPE, PEM]))
        r = self.call(2)
        self.assertEqual(r["findings"], {"SEC001": 1, "SEC002": 1, "SEC003": 1, "SEC004": 1})

    def test_prefixo_incompleto_e_stripe_teste(self) -> None:
        self.target.write_text("porta=8080\nid=AKIAcurto\n" + TEST_STRIPE)
        self.assertEqual(self.call(0)["rule_ids"], [])

    def test_binario_e_tamanho_excedido(self) -> None:
        self.target.write_bytes(b"\0DADOS")
        self.assertEqual(self.call(2)["findings"], {"SEC005": 1})
        self.target.write_bytes(b"x" * (1024 * 1024 + 1))
        self.assertEqual(self.call(2)["findings"], {"SEC005": 1})

    def test_hash_expiracao_e_stop(self) -> None:
        self.call(3, digest="0" * 64)
        self.call(3, stop=True)
        self.scope["expires_at"] = self.stamp(-4)
        self.call(3)

    def test_recusa_travessia_e_symlink(self) -> None:
        self.scope["files"] = ["../fora.txt"]
        self.call(3)
        self.scope["files"] = [self.target.name]
        outside = self.dir / "fora.txt"
        self.target.replace(outside)
        self.target.symlink_to(outside)
        self.call(3)

    def test_validate_nao_abre_entrada_e_run_exige_arquivo(self) -> None:
        self.target.unlink()
        self.assertEqual(self.call(0, action="validate")["status"], "escopo_validado")
        self.call(3)

    def test_saida_privada_e_sem_dados(self) -> None:
        self.target.write_text(GITHUB)
        output = self.dir / "segredos-resumo.json"
        self.assertIsNone(self.call(2, "--saida-resumo", str(output)))
        raw = output.read_text()
        self.safe(raw)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
        self.call(4, "--saida-resumo", str(output))
        self.assertEqual(output.read_text(), raw)

    def test_recusa_saida_dentro_do_escopo(self) -> None:
        out = self.root / "resumo.json"
        self.call(3, "--saida-resumo", str(out))
        self.assertFalse(out.exists())

    def test_padrao_permitido_e_cli_compativel(self) -> None:
        self.scope["padroes_permitidos"] = ["GITHUB_TOKEN"]
        self.target.write_text("\n".join([AWS, STRIPE, GITHUB]))
        self.assertEqual(self.call(2, action="")["findings"], {"SEC002": 1})

    def test_aliases_portugues_e_saida(self) -> None:
        self.scope["alvo"] = self.scope.pop("root")
        self.scope["arquivos"] = self.scope.pop("files")
        self.scope["roe_id"] = "fixture-portugues"
        self.scope["validacao_ativa"] = False
        output = self.dir / "saida.json"
        self.call(0, "--saida", str(output), action="")
        self.assertNotIn("fixture-portugues", output.read_text())

    def test_bloqueia_validacao_ativa_e_padrao_desconhecido(self) -> None:
        self.scope["validacao_ativa"] = True
        self.call(3)
        self.scope["validacao_ativa"] = False
        self.scope["padroes_permitidos"] = ["OUTRO"]
        self.call(3)

    def test_redacao_rejeita_campos_livres(self) -> None:
        with self.assertRaises(ValueError):
            redact({"valor": 1}, 1, 1, 0)
        with self.assertRaises(ValueError):
            redact({"SEC002": 2}, 1, 1, 0)

    def test_senha_literal_nao_interpolacao(self) -> None:
        self.scope["padroes_permitidos"] = ["PASSWORD_LITERAL"]
        literal = "amostra-" + "173"
        self.target.write_text('password = "' + literal + '"\nsenha = "$CREDENCIAL"')
        result = self.call(2)
        self.assertEqual(result["findings"], {"SEC006": 1})
        self.assertNotIn(literal, json.dumps(result))
        self.target.write_text('senha = "$CREDENCIAL"')
        self.call(0)

    def pipeline_call(self, dest: Path, target: Path, digest: str) -> subprocess.CompletedProcess:
        """Exercita o caminho de integração, sem imprimir o conteúdo da fixture."""
        self.roe.write_text(json.dumps(self.scope))
        path = Path(__file__).resolve().parent.parent / "pipeline_seguro.sh"
        return subprocess.run(
            ["bash", str(path), str(target), str(dest), "--segredos-roe", str(self.roe),
             "--confirm-scope", digest], capture_output=True, text=True, timeout=10,
        )

    def test_pipeline_projeta_somente_contagens(self) -> None:
        dst = self.dir / "relatorios"
        dst.mkdir(mode=0o700)
        self.target.write_text(GITHUB)
        (self.root / "app.py").write_text("DEBUG=True # MARCADOR-PRIVADO")
        self.scope["padroes_permitidos"] = ["GITHUB_TOKEN"]
        p = self.pipeline_call(dst, self.root, canonical_digest(self.scope))
        self.assertEqual(p.returncode, 0, p.stderr)
        output = Path(p.stdout.strip())
        self.assertEqual(list(output.parent.iterdir()), [output])
        raw = output.read_text()
        self.safe(raw)
        self.assertNotIn("MARCADOR-PRIVADO", raw)
        self.assertNotIn("app.py", raw)
        payload = json.loads(raw)
        self.assertEqual(payload["segredos"]["findings"], {"SEC002": 1})
        self.assertEqual(payload["por_regra"], {"CFG005": 1})

    def test_pipeline_bloqueia_raiz_distinta_e_hash_errado(self) -> None:
        dst = self.dir / "relatorios"
        dst.mkdir(mode=0o700)
        other = self.dir / "outra"
        other.mkdir()
        self.assertNotEqual(self.pipeline_call(dst, other, canonical_digest(self.scope)).returncode, 0)
        self.assertNotEqual(self.pipeline_call(dst, self.root, "0" * 64).returncode, 0)
        self.assertEqual(list(dst.iterdir()), [])

    def test_pipeline_sem_resultado_quando_leitura_falha(self) -> None:
        dst = self.dir / "relatorios"
        dst.mkdir(mode=0o700)
        self.target.unlink()
        p = self.pipeline_call(dst, self.root, canonical_digest(self.scope))
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(p.stdout, "")
        self.assertEqual(list(dst.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
