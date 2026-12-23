import os
from pathlib import Path
from tempfile import TemporaryDirectory
import io
import json
import unittest
from datetime import datetime, timedelta
from unittest.mock import Mock

from gateway.causal_trace import CausalTrace
from resumir import COUNTERS
from revisao_causal import LIMITE, processar


class AuditoriaLocal(unittest.TestCase):
    def test_vinculo_e_isolamento(self):
        t = CausalTrace()
        raiz = t.registrar("inicio")
        self.assertEqual(raiz, "e0001")
        t.registrar("fim", raiz)
        self.assertEqual(t.eventos()[1]["pai"], raiz)
        t.eventos()[0]["cat"] = "texto externo"
        self.assertEqual(t.eventos()[0]["cat"], "inicio")
        self.assertEqual(CausalTrace().eventos(), [])

    def test_categoria_invalida(self):
        for valor in ["livre", None, {}, 1]:
            with self.assertRaises(ValueError):
                CausalTrace().registrar(valor)

    def test_pai_inexistente(self):
        with self.assertRaises(ValueError):
            CausalTrace().registrar("fim", "e9999")

    def conferir(self, entrada, codigo, categorias):
        saida = io.StringIO()
        self.assertEqual(processar(entrada, saida), codigo)
        self.assertNotIn("PRIVADO", saida.getvalue())
        eventos = [json.loads(l) for l in saida.getvalue().splitlines()]
        self.assertEqual([e["cat"] for e in eventos], categorias)
        pai = None
        for e in eventos:
            self.assertEqual(set(e), {"id", "cat", "pai", "ts"})
            self.assertEqual(datetime.fromisoformat(e["ts"]).utcoffset(), timedelta(0))
            self.assertEqual(e["pai"], pai)
            pai = e["id"]

    def test_revisao(self):
        resumo = {"schema": "cortexlab.triagem.1", "contagem": dict.fromkeys(COUNTERS, 0),
                  "por_regra": {}, "cobertura_incompleta": False}
        resumo["contagem"].update(lidos=2, vistos=2)
        self.conferir(io.BytesIO(json.dumps(resumo).encode()), 0, ["inicio", "revisao", "fim"])
        resumo["cobertura_incompleta"] = True
        self.conferir(io.BytesIO(json.dumps(resumo).encode()), 1,
                      ["inicio", "revisao", "pendencia", "fim"])

    def test_bloqueio_sem_conteudo(self):
        for dados in [b'{"PRIVADO":"PRIVADO"}', b'PRIVADO', b'x' * (LIMITE + 1), b'\xff']:
            self.conferir(io.BytesIO(dados), 2, ["inicio", "revisao", "bloqueio", "fim"])

    def test_contador_duplicado(self):
        dados = (b'{"schema":"cortexlab.triagem.1","contagem":{"lidos":0,"lidos":2,'
                 b'"vistos":2,"erros_leitura":0,"ignorados":0,"achados_omitidos":0},'
                 b'"por_regra":{},"cobertura_incompleta":false}')
        self.conferir(io.BytesIO(dados), 2, ["inicio", "revisao", "bloqueio", "fim"])

    def test_falha_leitura(self):
        entrada = Mock()
        entrada.read.side_effect = OSError("PRIVADO")
        self.conferir(entrada, 3, ["inicio", "revisao", "erro", "fim"])

    def test_deduplicacao_por_pai(self):
        t = CausalTrace()
        a = t.evento("inicio")
        b = t.evento("revisao", pai=a)
        self.assertEqual(b, t.evento("revisao", pai=a))
        self.assertNotEqual(b, t.evento("revisao", pai=b))
        self.assertEqual(t.resumo(), {"total": 3, "por_tipo": {"inicio": 1, "revisao": 2}})

    def test_consultas(self):
        t = CausalTrace()
        a = t.evento("inicio")
        b = t.evento("revisao", pai=a)
        c = t.evento("erro", pai=a)
        d = t.evento("fim", pai=b)
        self.assertEqual([x["id"] for x in t.filhos(a)], [b, c])
        self.assertEqual([x["id"] for x in t.descendentes(a)], [b, c, d])
        self.assertEqual([x["id"] for x in t.cadeia(d)], [a, b, d])

    def test_dados_sensiveis(self):
        t = CausalTrace()
        evento = t.evento("inicio", {"senha": "PRIVADO", "token": "sk-PRIVADO",
                                      "url": "https://user:PRIVADO@example.invalid",
                                      "lidos": "Bearer PRIVADO", "vistos": 2,
                                      "PRIVADO": {"segredo": True}})
        t.obter(evento)["dados"]["vistos"] = 8
        self.assertEqual(t.obter(evento)["dados"], {"vistos": 2})
        self.assertNotIn("PRIVADO", t.para_jsonl())

    def test_limite(self):
        t = CausalTrace(max_eventos=1)
        i = t.evento("inicio")
        self.assertEqual(i, t.evento("inicio"))
        with self.assertRaises(ValueError):
            t.evento("fim", pai=i)
        for invalido in (0, False, -1):
            with self.assertRaises(ValueError):
                CausalTrace(max_eventos=invalido)

    def test_exportacao_e_leitura(self):
        with TemporaryDirectory() as pasta:
            arquivo = Path(pasta) / "trilha.jsonl"
            t = CausalTrace()
            i = t.evento("inicio", {"lidos": 3})
            t.evento("fim", pai=i)
            t.exportar_jsonl(arquivo)
            self.assertEqual(t.para_jsonl(), CausalTrace.carregar_jsonl(arquivo).para_jsonl())
            with self.assertRaises(ValueError):
                CausalTrace.carregar_jsonl(arquivo, max_eventos=1)
            with self.assertRaises(FileExistsError):
                t.exportar_jsonl(arquivo)

    def test_arquivo_novo_e_permissoes(self):
        with TemporaryDirectory() as pasta:
            arquivo = Path(pasta) / "saida.jsonl"
            with CausalTrace(arquivo) as t:
                t.evento("inicio")
                t.evento("inicio")
                self.assertEqual(arquivo.read_text(encoding="utf-8"), t.para_jsonl())
            if os.name == "posix":
                self.assertEqual(arquivo.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                CausalTrace(arquivo)

    def test_leitura_recusa_registros_invalidos(self):
        with TemporaryDirectory() as pasta:
            arquivo = Path(pasta) / "entrada.jsonl"
            t = CausalTrace()
            t.evento("inicio")
            linha = t.para_jsonl()
            for texto in (linha * 2, linha.replace("e0001", "e0100"),
                          linha.replace("null", '"e0001"'), "x" * 4097, "{}",
                          linha.replace("{", '{"texto":"PRIVADO",'), linha.replace("inicio", "livre")):
                arquivo.write_text(texto, encoding="utf-8")
                with self.assertRaises(ValueError):
                    CausalTrace.carregar_jsonl(arquivo)
