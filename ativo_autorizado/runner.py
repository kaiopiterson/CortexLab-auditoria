"""Executa o plano aprovado: allowlist -> aprovação humana -> scanner fixo.

O plano (lista de {perfil, alvo}) é DADO NÃO-CONFIÁVEL (p.ex. de uma LLM).
Para cada ação: valida escopo/alvo, monta o argv FIXO do catálogo, pede a
aprovação humana e só então executa. A saída bruta vai para um arquivo privado
0600; o resumo publicado contém apenas contagens e IDs de perfil — nunca alvos,
comandos ou trechos de saída.
"""
import shutil
import subprocess
from collections import Counter
from pathlib import Path
from typing import Callable, List, Optional

from ativo.report import private_file
from ativo.roe import ScopeError

from . import catalogo, guard
from .roe import Scope


def _validar_plano(plano, scope: Scope) -> List[dict]:
    if not isinstance(plano, list) or not 1 <= len(plano) <= scope.max_actions:
        raise ScopeError()
    acoes = []
    for item in plano:
        if (not isinstance(item, dict) or set(item) != {"perfil", "alvo"}
                or item["perfil"] not in scope.profiles
                or not isinstance(item["alvo"], str)):
            raise ScopeError()
        acoes.append(item)
    return acoes


def _executar(argv: List[str], caminho: str, timeout: int) -> Optional[dict]:
    """Roda o scanner com argv fixo, sem shell. Retorna None em falha/timeout."""
    try:
        proc = subprocess.run([caminho, *argv[1:]], capture_output=True,
                              timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return {"stdout": proc.stdout, "returncode": proc.returncode}


def execute(scope: Scope, plano, raw_dir: Path,
            approver: Callable[[str], bool] = guard.tty_approver,
            which: Callable[[str], Optional[str]] = shutil.which) -> dict:
    """Orquestra as ações e devolve o resumo sanitizado."""
    acoes = _validar_plano(plano, scope)
    contagem: Counter = Counter()
    por_perfil = {}
    for indice, acao in enumerate(acoes, start=1):
        scope.check()  # expiração / kill-switch entre ações
        contagem["propostas"] += 1
        perfil = acao["perfil"]
        try:
            guard.check_target(acao["alvo"], scope)
        except ScopeError:
            contagem["fora_de_escopo"] += 1
            continue
        argv = catalogo.build(perfil, acao["alvo"], scope.timeout_seconds)
        ferramenta = which(catalogo.PROFILES[perfil].ferramenta)
        descricao = (f"[{indice}/{len(acoes)}] perfil={perfil} alvo={acao['alvo']}\n"
                     f"comando: {' '.join(argv)}"
                     + ("" if ferramenta else "\n(ferramenta NAO encontrada no PATH)"))
        if not approver(descricao):
            contagem["negadas"] += 1
            continue
        contagem["autorizadas"] += 1
        if ferramenta is None:
            contagem["ferramenta_ausente"] += 1
            continue
        resultado = _executar(argv, ferramenta, scope.timeout_seconds)
        if resultado is None:
            contagem["erros"] += 1
            continue
        contagem["executadas"] += 1
        # Saída bruta (contém alvos) só em arquivo privado do operador.
        with private_file(raw_dir / f"{scope.roe_id}-{indice:02d}-{perfil}.out") as bruto:
            bruto.write(resultado["stdout"].decode("utf-8", "replace"))
        sinais = catalogo.PROFILES[perfil].parse(resultado["stdout"])
        acumulado = por_perfil.setdefault(perfil, Counter())
        for chave, valor in sinais.items():
            if isinstance(valor, int) and valor >= 0:
                acumulado[chave] += valor
        contagem["sinais"] += sum(v for v in sinais.values() if isinstance(v, int) and v > 0)
    revisar = bool(contagem["sinais"] or contagem["erros"] or contagem["fora_de_escopo"])
    return {
        "schema_version": 1, "mode": "ativo_autorizado", "roe_id": scope.roe_id,
        "status": "revisar" if revisar else "sem_achados",
        "counts": {k: contagem[k] for k in (
            "propostas", "autorizadas", "executadas", "negadas",
            "fora_de_escopo", "ferramenta_ausente", "erros", "sinais")},
        "por_perfil": {p: dict(c) for p, c in sorted(por_perfil.items())},
    }
