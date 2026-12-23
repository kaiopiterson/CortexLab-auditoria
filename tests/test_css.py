from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from auditar import inspect
from resumir import summarize
from revisao_mcp import revisar_estatico


class TriagemCSS(unittest.TestCase):
    def test_cobertura_da_pagina_com_css(self):
        with TemporaryDirectory() as tmp:
            pasta = Path(tmp)
            for nome in ("index.html", "app.js", "site.css", "tema.min.CSS"):
                (pasta / nome).write_text("/* página */", encoding="utf-8")
            resultado = inspect(pasta)
            self.assertEqual(resultado["contagem"]["lidos"], 4)
            self.assertFalse(revisar_estatico(summarize(resultado))["cobertura_incompleta"])

    def test_aplica_regras_ao_conteudo_css(self):
        with TemporaryDirectory() as tmp:
            css = Path(tmp) / "tema.css"
            css.write_text('body { font-family: "RSA"; }', encoding="utf-8")
            resultado = inspect(css.parent)
            self.assertEqual(summarize(resultado)["por_regra"], {"INV001": 1})

    def test_css_binario_nao_conta_como_lido(self):
        with TemporaryDirectory() as tmp:
            css = Path(tmp) / "invalido.css"
            css.write_bytes(b"\x00")
            resultado = inspect(css.parent)
            self.assertEqual(resultado["contagem"]["ignorados"], 1)
            self.assertEqual(resultado["contagem"]["lidos"], 0)
            self.assertTrue(revisar_estatico(summarize(resultado))["cobertura_incompleta"])
