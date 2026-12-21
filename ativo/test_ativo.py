"""Regressões ponta a ponta do CLI usando apenas um servidor de fixture."""
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

from .net_guard import pin
from .roe import Guard, ScopeError, Target, canonical_digest
import ipaddress

TOKEN = "cortexlab-test-AMOSTRA-nao-publicar"
COOKIE = "session-cookie=MARCADOR_COOKIE_PRIVADO"
LOCATION = "http://127.0.0.1:1/LOCAL_PRIVADO"
ROOT = Path(__file__).resolve().parent.parent


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_OPTIONS(self):
        self.server.requests.append((self.command, self.path))
        self.send_response(204)
        if self.server.variant == "review":
            self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Set-Cookie", COOKIE)
        elif self.server.variant == "flags":
            self.send_header("Set-Cookie", COOKIE + "; Secure; HttpOnly; SameSite=Lax")
        self.end_headers()

    def do_HEAD(self):
        self.server.requests.append((self.command, self.path))
        if self.server.variant == "redirect":
            self.send_response(302)
            self.send_header("Location", LOCATION)
        elif self.path == "/_canary/check":
            if self.headers.get("Authorization") == "Bearer " + TOKEN:
                self.send_response(204)
                self.send_header("Set-Cookie", TOKEN)
            else:
                self.send_response(401)
                self.send_header("WWW-Authenticate", "Bearer realm=" + TOKEN)
        else:
            self.send_response(200)
        self.end_headers()


@unittest.skipUnless(os.name == "posix", "Escrita privada requer POSIX")
class ActiveCLI(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.scope_path = self.root / "escopo.json"
        self.evidence = self.root / "evidencias.jsonl"
        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.server.variant = "clean"
        self.server.requests = []
        thread = threading.Thread(target=self.server.serve_forever,
                                  kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(self.server.shutdown)
        self.scope = {
            "schema_version": 1, "roe_id": "lab-canario",
            "expires_at": self.timestamp(minutes=20),
            "targets": [{"host": "127.0.0.1", "port": self.server.server_port,
                         "scheme": "http", "allowed_paths": ["/health"],
                         "methods": ["OPTIONS", "HEAD"]}],
            "network_guard": {"allowlist_cidrs": ["127.0.0.1/32"], "deny_cidrs": [],
                              "timeout_seconds": 1, "verify_tls": True,
                              "allow_redirects": False, "max_redirects": 0},
            "limits": {"rps": 5, "burst": 3, "max_requests": 4},
            "auth_synthetic": None,
        }

    @staticmethod
    def timestamp(minutes):
        return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime(
            "%Y-%m-%dT%H:%M:%SZ")

    def call(self, *args, digest=None, expected=0, use_summary=None):
        self.scope_path.write_text(json.dumps(self.scope, indent=1), encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, "-m", "ativo.cli", "run", "--roe", str(self.scope_path),
             "--confirm-scope", digest if digest is not None else canonical_digest(self.scope),
             "--saida-evidencias", str(self.evidence), *args],
            check=False, capture_output=True, text=True, timeout=5, cwd=ROOT,
            env={**{k: v for k, v in os.environ.items() if k != "CORTEXLAB_ACTIVE_STOP"},
                 "CORTEXLAB_CANARY_FIXTURE": TOKEN},
        )
        self.assertEqual(proc.returncode, expected, (proc.stdout, proc.stderr))
        self.assertEqual(proc.stderr, "")
        if use_summary is not None:
            self.assertEqual(proc.stdout, "")
            raw = use_summary.read_text()
        else:
            raw = proc.stdout
        if self.evidence.exists():
            raw += "\n" + self.evidence.read_text()
        for sensitive in (COOKIE, "session-cookie", TOKEN, str(self.root), LOCATION,
                          "Set-Cookie", "Authorization", "WWW-Authenticate", "/_canary/check"):
            self.assertNotIn(sensitive, raw)
        data = json.loads(raw.splitlines()[0])
        self.assertEqual(set(data), {"schema_version", "run_id", "roe_id", "mode", "status",
                                     "counts", "rule_ids", "findings"})
        return data

    def test_hash(self):
        self.call(digest="0" * 64, expected=3)
        self.assertFalse(self.evidence.exists())
        self.assertFalse(self.server.requests)

    def test_expirado(self):
        self.scope["expires_at"] = self.timestamp(minutes=-2)
        self.call(expected=3)
        self.assertFalse(self.server.requests)

    def test_fora_da_allowlist(self):
        self.scope["network_guard"]["allowlist_cidrs"] = ["127.0.0.2/32"]
        self.call(expected=3)
        self.assertFalse(self.server.requests)

    def test_deny_sobrepoe_allow(self):
        self.scope["network_guard"]["deny_cidrs"] = ["127.0.0.1/32"]
        self.call(expected=3)
        self.assertFalse(self.server.requests)

    def test_reflexao_e_flags(self):
        self.server.variant = "review"
        result = self.call(expected=2)
        self.assertEqual(result["rule_ids"], ["ACT001", "ACT003"])
        self.assertEqual(stat.S_IMODE(self.evidence.stat().st_mode), 0o600)

    def test_limpo_com_flags_corretas(self):
        self.server.variant = "flags"
        output = self.root / "resumo.json"
        result = self.call("--saida-resumo", str(output), use_summary=output)
        self.assertEqual(result["status"], "limpo")
        self.assertEqual(result["counts"]["requests"], 2)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)

    def test_token_sintetico_e_redacao(self):
        self.scope["targets"][0]["allowed_paths"] = ["/_canary/check"]
        self.scope["auth_synthetic"] = {"path": "/_canary/check",
                                        "env_var": "CORTEXLAB_CANARY_FIXTURE"}
        self.scope["roe_id"] = TOKEN
        result = self.call("--perfis", "authz_canary")
        self.assertEqual(result["roe_id"], "redigido")
        self.assertEqual(self.server.requests, [("HEAD", "/_canary/check")] * 2)
        self.assertEqual(json.loads(self.evidence.read_text())["status_classes"], ["4xx", "2xx"])

    def test_nao_segue_redirect(self):
        self.server.variant = "redirect"
        result = self.call("--perfis", "tls_redirects", expected=2)
        self.assertEqual(result["rule_ids"], ["ACT005"])
        self.assertEqual(self.server.requests, [("HEAD", "/health")])

    def test_recusa_orcamento_antes_de_requisicao(self):
        self.scope["limits"]["max_requests"] = 1
        self.call(expected=3)
        self.assertFalse(self.server.requests)

    def test_kill_switch(self):
        stop = self.root / "stop"
        stop.touch()
        self.scope["limits"]["stop_file"] = str(stop)
        self.call(expected=3)
        self.assertFalse(self.server.requests)

    def test_recusa_aumentar_taxa(self):
        self.call("--rps", "9", expected=3)
        self.assertFalse(self.server.requests)

    def test_falha_operacional_tls_sem_fallback(self):
        self.scope["targets"][0]["scheme"] = "https"
        result = self.call("--perfis", "tls_redirects", expected=4)
        self.assertEqual(result["status"], "falha_operacional")
        self.assertFalse(self.server.requests)

    def test_nao_sobrescreve_arquivo(self):
        self.evidence.write_text("MARCADOR\n")
        self.call(expected=4)
        self.assertEqual(self.evidence.read_text(), "MARCADOR\n")
        self.assertFalse(self.server.requests)

    def test_dns_misto_e_bloqueado(self):
        target = Target("localhost", 12345, "http", ("/health",), ("HEAD",))
        guard = Guard((ipaddress.ip_network("127.0.0.1/32"),), (), 1)
        fake = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 12345)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 12345))]
        with patch("ativo.net_guard.socket.getaddrinfo", return_value=fake):
            with self.assertRaises(ScopeError):
                pin(target, guard)


if __name__ == "__main__":
    unittest.main()
