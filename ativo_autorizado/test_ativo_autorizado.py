"""Testes offline: scanner falso, aprovador injetado, sem rede nem TTY real."""
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ativo.roe import ScopeError, canonical_digest

from ativo_autorizado import catalogo, guard, roe, runner

FAKE = "#!/usr/bin/env python3\nimport sys\nsys.stdout.write(\n" \
       "  '<nmaprun><host><ports>'\n" \
       "  '<port><state state=\"open\"/><service name=\"http\"/></port>'\n" \
       "  '<port><state state=\"open\"/><service name=\"ssh\"/></port>'\n" \
       "  '</ports></host></nmaprun>')\n"


def _future() -> str:
    return (datetime.now(timezone.utc) + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _roe(tmp: Path, **over) -> tuple:
    data = {"schema_version": 1, "roe_id": "lab-01", "expires_at": _future(),
            "allow_targets": ["127.0.0.0/8", "8.8.8.0/24"], "deny_targets": ["8.8.8.8/32"],
            "profiles": ["nmap_servicos"], "limits": {"timeout_seconds": 30, "max_actions": 10}}
    data.update(over)
    path = tmp / "roe.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path, canonical_digest(data)


class RoE(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.tmp = Path(d.name)

    def test_carrega_ok(self):
        path, digest = _roe(self.tmp)
        scope = roe.load(path, digest)
        self.assertEqual(scope.roe_id, "lab-01")
        self.assertIn("nmap_servicos", scope.profiles)

    def test_hash_errado_bloqueia(self):
        path, _ = _roe(self.tmp)
        with self.assertRaises(ScopeError):
            roe.load(path, "0" * 64)

    def test_allow_amplo_demais_bloqueia(self):
        path, digest = _roe(self.tmp, allow_targets=["0.0.0.0/0"])
        with self.assertRaises(ScopeError):
            roe.load(path, digest)

    def test_perfil_desconhecido_bloqueia(self):
        path, digest = _roe(self.tmp, profiles=["nmap_servicos", "inexistente"])
        with self.assertRaises(ScopeError):
            roe.load(path, digest)


class Catalogo(unittest.TestCase):
    def test_todos_os_perfis_sao_seguros(self):
        for nome in catalogo.PROFILES:
            argv = catalogo.build(nome, "127.0.0.1", 30)
            catalogo.assert_safe(argv)  # não levanta

    def test_token_proibido_recusado(self):
        with self.assertRaises(catalogo.CatalogoError):
            catalogo.assert_safe(["nmap", "--script", "vuln", "127.0.0.1"])


class Guard(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        path, digest = _roe(Path(d.name))
        self.scope = roe.load(path, digest)

    def test_alvo_na_allow(self):
        guard.check_target("127.0.0.1", self.scope)  # não levanta

    def test_alvo_fora_da_allow(self):
        with self.assertRaises(ScopeError):
            guard.check_target("10.0.0.1", self.scope)

    def test_alvo_na_deny(self):
        with self.assertRaises(ScopeError):
            guard.check_target("8.8.8.8", self.scope)


class Runner(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.tmp = Path(d.name)
        path, digest = _roe(self.tmp)
        self.scope = roe.load(path, digest)
        self.raw = self.tmp / "bruto"
        self.raw.mkdir(mode=0o700)
        fake = self.tmp / "fakescan"
        fake.write_text(FAKE, encoding="utf-8")
        fake.chmod(0o755)
        self.fake = str(fake)

    def _exec(self, plano, aprova=True, which=None):
        return runner.execute(self.scope, plano, self.raw,
                              approver=lambda _desc: aprova,
                              which=(which if which is not None else (lambda _t: self.fake)))

    def test_autorizado_executa_e_conta_sinais(self):
        r = self._exec([{"perfil": "nmap_servicos", "alvo": "127.0.0.1"}])
        self.assertEqual(r["counts"]["executadas"], 1)
        self.assertEqual(r["counts"]["autorizadas"], 1)
        self.assertEqual(r["por_perfil"]["nmap_servicos"]["portas_abertas"], 2)
        self.assertEqual(r["status"], "revisar")
        self.assertEqual(len(list(self.raw.iterdir())), 1)
        # Modo privado 0600 do bruto.
        self.assertEqual(stat.S_IMODE(next(self.raw.iterdir()).stat().st_mode), 0o600)
        # O resumo não vaza o alvo nem a saída bruta.
        self.assertNotIn("127.0.0.1", json.dumps(r))

    def test_negado_nao_executa(self):
        r = self._exec([{"perfil": "nmap_servicos", "alvo": "127.0.0.1"}], aprova=False)
        self.assertEqual(r["counts"]["negadas"], 1)
        self.assertEqual(r["counts"]["executadas"], 0)
        self.assertEqual(list(self.raw.iterdir()), [])

    def test_fora_de_escopo_nao_executa(self):
        r = self._exec([{"perfil": "nmap_servicos", "alvo": "10.0.0.1"}])
        self.assertEqual(r["counts"]["fora_de_escopo"], 1)
        self.assertEqual(r["counts"]["executadas"], 0)

    def test_ferramenta_ausente(self):
        r = self._exec([{"perfil": "nmap_servicos", "alvo": "127.0.0.1"}],
                       which=lambda _t: None)
        self.assertEqual(r["counts"]["ferramenta_ausente"], 1)
        self.assertEqual(r["counts"]["executadas"], 0)

    def test_plano_invalido_bloqueia(self):
        with self.assertRaises(ScopeError):
            self._exec([{"perfil": "nmap_servicos"}])  # falta 'alvo'
        with self.assertRaises(ScopeError):
            self._exec([{"perfil": "proibido", "alvo": "127.0.0.1"}])

    def test_kill_switch_bloqueia(self):
        os.environ[roe.STOP_ENV] = "1"
        self.addCleanup(os.environ.pop, roe.STOP_ENV, None)
        with self.assertRaises(ScopeError):
            self._exec([{"perfil": "nmap_servicos", "alvo": "127.0.0.1"}])


class CLI(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.tmp = Path(d.name)
        self.path, self.digest = _roe(self.tmp)

    def _run(self, args, env=None):
        base = dict(os.environ)
        base.update(env or {})
        return subprocess.run([sys.executable, "-m", "ativo_autorizado.cli", *args],
                              capture_output=True, text=True, timeout=20,
                              cwd=str(Path(__file__).resolve().parents[1]), env=base)

    def test_validate_ok(self):
        r = self._run(["validate", "--roe", str(self.path), "--confirm-scope", self.digest])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["status"], "escopo_validado")

    def test_run_com_kill_switch_bloqueia(self):
        plano = self.tmp / "plano.json"
        plano.write_text(json.dumps([{"perfil": "nmap_servicos", "alvo": "127.0.0.1"}]),
                         encoding="utf-8")
        r = self._run(["run", "--roe", str(self.path), "--confirm-scope", self.digest,
                       "--plano", str(plano), "--saida-bruta", str(self.tmp)],
                      env={roe.STOP_ENV: "1"})
        self.assertEqual(r.returncode, 3)
        self.assertEqual(json.loads(r.stdout)["status"], "escopo_bloqueado")

    def test_version(self):
        r = self._run(["--version"])
        self.assertEqual(r.returncode, 0)
        self.assertIn("cortexlab-auditoria", r.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
