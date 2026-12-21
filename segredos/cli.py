"""Inspeção local de indicadores, sem validar credenciais contra serviços."""
import argparse
import os
import sys
from pathlib import Path
from typing import List, Optional

from ativo.report import line, private_file
from ativo.roe import ScopeError

from .roe import load
from .scan import run


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ScopeError()


def empty(status: str) -> dict:
    return {"schema_version": 1, "mode": "segredos_passivo", "status": status,
            "counts": {}, "rule_ids": [], "findings": {}}


def main(argv: Optional[List[str]] = None) -> int:
    """Retorna 0, 2, 3 ou 4; mantém mensagens e documentos sanitizados."""
    mask = os.umask(0o077)
    try:
        try:
            parser = Parser(description=__doc__)
            commands = parser.add_subparsers(dest="command", required=True)
            for command in ("validate", "run"):
                sub = commands.add_parser(command)
                sub.add_argument("--roe", type=Path, required=True)
                sub.add_argument("--confirm-scope", required=True)
                sub.add_argument("--saida-resumo", type=Path)
            args = parser.parse_args(argv)
            scope = load(args.roe, args.confirm_scope)
            scope.check()
            if args.saida_resumo:
                output_parent = args.saida_resumo.parent.resolve(strict=True)
                if output_parent == scope.root or scope.root in output_parent.parents:
                    raise ScopeError()
            result = run(scope) if args.command == "run" else empty("escopo_validado")
            if args.saida_resumo is None:
                line(sys.stdout, result)
            else:
                with private_file(args.saida_resumo) as output:
                    line(output, result)
            return 2 if result["rule_ids"] else 0
        except ScopeError:
            rc, status = 3, "escopo_bloqueado"
        except (OSError, ValueError, RecursionError):
            rc, status = 4, "falha_operacional"
        try:
            line(sys.stdout, empty(status))
        except OSError:
            return 4
        return rc
    finally:
        os.umask(mask)


if __name__ == "__main__":
    sys.exit(main())
