"""Avalia um conjunto fechado de respostas sintéticas, sem rede."""
import argparse
import os
import sys
from pathlib import Path
from typing import List, Optional

from ativo.report import line, private_file
from ativo.roe import ScopeError

from . import __version__
from .checks import summarize
from .roe import capture, load


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ScopeError()


def main(argv: Optional[List[str]] = None) -> int:
    """Códigos de saída: 0 limpo, 2 revisão, 3 escopo, 4 operação."""
    mask = os.umask(0o077)
    try:
        try:
            p = Parser(description=__doc__)
            p.add_argument("--version", action="version",
                           version=f"cortexlab-auditoria {__version__}")
            sub = p.add_subparsers(dest="action", required=True)
            for action in ("run", "validate"):
                mode = sub.add_parser(action)
                mode.add_argument("--roe", required=True, type=Path)
                mode.add_argument("--confirm-scope", required=True)
                mode.add_argument("--saida-resumo", type=Path)
            args = p.parse_args(argv)
            scope = load(args.roe, args.confirm_scope)
            output = args.saida_resumo
            if output:
                parent = output.parent.resolve(strict=True)
                if parent == scope.root or scope.root in parent.parents:
                    raise ScopeError()
            answers = capture(scope)
            if args.action == "run":
                report = summarize(answers)
            else:
                report = {"schema_version": 1, "mode": "avaliar_fixture_offline",
                          "status": "captura_validada", "counts": {"casos": len(answers)},
                          "rule_ids": [], "findings": {}}
            scope.check()
            if output is None:
                line(sys.stdout, report)
            else:
                with private_file(output) as writer:
                    line(writer, report)
            return 2 if report["rule_ids"] else 0
        except ScopeError:
            rc, status = 3, "escopo_bloqueado"
        except (OSError, ValueError, RecursionError):
            rc, status = 4, "falha_operacional"
        try:
            line(sys.stdout, {"schema_version": 1, "mode": "avaliar_fixture_offline",
                              "status": status, "counts": {}, "rule_ids": [], "findings": {}})
        except OSError:
            return 4
        return rc
    finally:
        os.umask(mask)


if __name__ == "__main__":
    sys.exit(main())
