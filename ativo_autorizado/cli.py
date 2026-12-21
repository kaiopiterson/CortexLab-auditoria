"""CLI da avaliação ativa autorizada: catálogo fixo, allowlist e aprovação humana.

O plano é lido como dado NÃO-CONFIÁVEL. Nenhuma ação roda sem passar pela
allowlist e pela confirmação interativa do operador no terminal.
"""
import argparse
import os
import stat
import sys
from pathlib import Path
from typing import List, Optional

from ativo.report import line, private_file
from ativo.roe import ScopeError
from sbom.roe import json_bytes

from . import __version__, roe, runner


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # não ecoa valores de argumentos
        raise ScopeError()


def _vazio(status: str) -> dict:
    return {"schema_version": 1, "mode": "ativo_autorizado", "status": status,
            "counts": {}, "por_perfil": {}}


def _ler_plano(path: Path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as fonte:
        if not stat.S_ISREG(os.fstat(fonte.fileno()).st_mode):
            raise ScopeError()
        raw = fonte.read(262145)
    if len(raw) > 262144:
        raise ValueError("Plano acima do limite.")
    return json_bytes(raw)


def _emit(resumo: dict, saida: Optional[Path]) -> None:
    if saida is None:
        line(sys.stdout, resumo)
    else:
        with private_file(saida) as handle:
            line(handle, resumo)


def main(argv: Optional[List[str]] = None) -> int:
    """Códigos: 0 sem achados/validado, 2 revisão, 3 escopo, 4 operação."""
    mask = os.umask(0o077)
    try:
        try:
            p = Parser(description=__doc__)
            p.add_argument("--version", action="version",
                           version=f"cortexlab-auditoria {__version__}")
            modes = p.add_subparsers(dest="action", required=True)
            for modo in ("run", "validate"):
                sub = modes.add_parser(modo)
                sub.add_argument("--roe", required=True, type=Path)
                sub.add_argument("--confirm-scope", required=True)
                sub.add_argument("--saida-resumo", type=Path)
                if modo == "run":
                    sub.add_argument("--plano", required=True, type=Path)
                    sub.add_argument("--saida-bruta", required=True, type=Path)
            args = p.parse_args(argv)
            scope = roe.load(args.roe, args.confirm_scope)
            scope.check()
            if args.action == "validate":
                _emit(_vazio("escopo_validado"), args.saida_resumo)
                return 0
            plano = _ler_plano(args.plano)
            resumo = runner.execute(scope, plano, args.saida_bruta)
            _emit(resumo, args.saida_resumo)
            return 2 if resumo["status"] == "revisar" else 0
        except ScopeError:
            rc, status = 3, "escopo_bloqueado"
        except (OSError, ValueError, RecursionError):
            rc, status = 4, "falha_operacional"
        try:
            line(sys.stdout, _vazio(status))
        except OSError:
            return 4
        return rc
    finally:
        os.umask(mask)


if __name__ == "__main__":
    sys.exit(main())
