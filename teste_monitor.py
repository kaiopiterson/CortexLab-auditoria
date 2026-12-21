from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import subprocess
import sys
from threading import Thread
import unittest

SECRET = "marcador-que-nao-deve-sair"
PROGRAM = Path(__file__).with_name("monitor_local.py")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.server.paths.append(self.path)
        self.send_response(self.server.status)
        if self.server.cookie:
            self.send_header("Set-Cookie", "session=" + SECRET)
        if self.server.status == 302:
            self.send_header("Location", "/fora-do-escopo")
        self.end_headers()
        try:
            self.wfile.write(SECRET.encode())
        except (ConnectionResetError, BrokenPipeError):
            pass


class Monitor(unittest.TestCase):
    def run_case(self, status, cookie=False):
        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            server.status, server.cookie, server.paths = status, cookie, []
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval":.01}, daemon=True)
            thread.start()
            try:
                response = subprocess.run([sys.executable, str(PROGRAM), "--porta", str(server.server_port)],
                                          check=False, capture_output=True, text=True, timeout=5)
            finally:
                server.shutdown()
                thread.join(timeout=1)
            self.assertEqual(server.paths, ["/health"])
            self.assertNotIn(SECRET, response.stdout)
            return response.returncode, json.loads(response.stdout)

    def test_200(self):
        self.assertEqual(self.run_case(200)[0], 0)

    def test_cookie(self):
        code, output = self.run_case(200, True)
        self.assertEqual(code, 2)
        self.assertTrue(output["emitiu_cookie"])

    def test_nao_segue_redirect(self):
        code, output = self.run_case(302)
        self.assertEqual(code, 2)
        self.assertEqual(output["http_status"], 302)

    def test_recusa_rota_arbitraria(self):
        response = subprocess.run([sys.executable, str(PROGRAM), "--porta", "8000", "--rota", "/externa"],
                                  check=False, capture_output=True, timeout=5)
        self.assertNotEqual(response.returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
