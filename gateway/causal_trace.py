"""Trilha causal de revisões locais. Nenhum texto livre é persistido."""
import json
import os
import stat
from collections import Counter, deque
from copy import deepcopy
from datetime import datetime, timezone

CATEGORIAS = frozenset({"inicio", "fim", "revisao", "bloqueio", "erro", "pendencia"})


def _dados(dados):
    if dados is None:
        return {}
    if type(dados) is not dict:
        raise ValueError("dados inválidos")
    # Só contagens e indicadores conhecidos. Não copiar nomes ou valores livres.
    limpos = {}
    for chave in ("lidos", "vistos", "alertas_visiveis", "erros_leitura"):
        valor = dados.get(chave)
        if type(valor) is int and 0 <= valor <= 10_000_000:
            limpos[chave] = valor
    for chave in ("cobertura_incompleta", "revisao_necessaria"):
        if type(dados.get(chave)) is bool:
            limpos[chave] = dados[chave]
    return limpos


def _abrir(arquivo, escrita):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL if escrita else os.O_RDONLY
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    if os.path.islink(arquivo):
        raise ValueError("link não permitido")
    fd = os.open(arquivo, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("arquivo inválido")
        return os.fdopen(fd, "w" if escrita else "r", encoding="utf-8", newline="\n")
    except BaseException:
        os.close(fd)
        raise


def _unico(pares):
    obj = dict(pares)
    if len(obj) != len(pares):
        raise ValueError("chave repetida")
    return obj


class CausalTrace:
    """IDs locais por ordem de inclusão. Um arquivo de saída novo por instância."""

    def __init__(self, arquivo=None, max_eventos=10000):
        if type(max_eventos) is not int or max_eventos < 1:
            raise ValueError("limite inválido")
        self.max_eventos = max_eventos
        self._eventos = {}
        self._indice = {}
        self._filhos = {}
        self._saida = _abrir(arquivo, True) if arquivo is not None else None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.fechar()

    def fechar(self):
        if self._saida is not None:
            self._saida.close()

    def evento(self, tipo, dados=None, pai=None):
        if type(tipo) is not str or tipo not in CATEGORIAS:
            raise ValueError("categoria inválida")
        if pai is not None and (type(pai) is not str or pai not in self._eventos):
            raise ValueError("pai inexistente")
        limpos = _dados(dados)
        chave = (tipo, pai, tuple(sorted(limpos.items())))
        if chave in self._indice:
            return self._indice[chave]
        if len(self._eventos) >= self.max_eventos:
            raise ValueError("limite de eventos atingido")
        eid = f"e{len(self._eventos) + 1:04d}"
        item = {"id": eid, "cat": tipo, "pai": pai, "ts": datetime.now(timezone.utc).isoformat()}
        if limpos:
            item["dados"] = limpos
        if self._saida is not None:
            self._saida.write(json.dumps(item) + "\n")
            self._saida.flush()
        self._eventos[eid] = item
        self._indice[chave] = eid
        self._filhos.setdefault(pai, []).append(eid)
        return eid

    def registrar(self, cat, pai=None):
        return self.evento(cat, pai=pai)

    def eventos(self):
        return deepcopy(list(self._eventos.values()))

    def obter(self, eid):
        return deepcopy(self._eventos[eid])

    def filhos(self, eid):
        return [self.obter(i) for i in self._filhos.get(eid, ())]

    def descendentes(self, eid):
        fila = deque(self._filhos.get(eid, ()))
        resultado = []
        while fila:
            atual = fila.popleft()
            resultado.append(self.obter(atual))
            fila.extend(self._filhos.get(atual, ()))
        return resultado

    def cadeia(self, eid):
        resultado = []
        while eid is not None:
            resultado.append(self.obter(eid))
            eid = resultado[-1]["pai"]
        return resultado[::-1]

    def resumo(self):
        return {"total": len(self._eventos),
                "por_tipo": dict(Counter(e["cat"] for e in self._eventos.values()))}

    def para_jsonl(self):
        return "".join(json.dumps(e) + "\n" for e in self._eventos.values())

    def exportar(self, destino):
        for evento in self._eventos.values():
            destino.write(json.dumps(evento) + "\n")

    def exportar_jsonl(self, arquivo):
        with _abrir(arquivo, True) as saida:
            self.exportar(saida)

    @classmethod
    def carregar_jsonl(cls, arquivo, max_eventos=10000):
        trilha = cls(max_eventos=max_eventos)
        with _abrir(arquivo, False) as entrada:
            while True:
                linha = entrada.readline(4097)
                if not linha:
                    break
                try:
                    if len(linha) > 4096:
                        raise ValueError
                    item = json.loads(linha, object_pairs_hook=_unico)
                    if type(item) is not dict:
                        raise ValueError
                    ts = datetime.fromisoformat(item["ts"])
                    if ts.tzinfo != timezone.utc or ts.isoformat() != item["ts"]:
                        raise ValueError
                    n = len(trilha._eventos)
                    eid = trilha.evento(item["cat"], item.get("dados"), item["pai"])
                    salvo = trilha._eventos[eid]
                    salvo["ts"] = item["ts"]
                    if len(trilha._eventos) == n or salvo != item:
                        raise ValueError
                except (KeyError, TypeError, ValueError, RecursionError):
                    raise ValueError("evento JSONL inválido") from None
        return trilha
