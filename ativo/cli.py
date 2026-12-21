"""Interface explícita para verificações defensivas ativas em loopback."""
import argparse
import os
import sys
from contextlib import ExitStack
from pathlib import Path
from typing import List, Optional

from . import __version__, report
from .roe import ScopeError, load_scope
from .runner import OP_ERRORS, Runner


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # Não inclui argumentos ou caminhos potencialmente sensíveis no log.
        raise ScopeError()


def parser() -> Parser:
    """Define os únicos parâmetros públicos."""
    p = Parser(description=__doc__)
    p.add_argument("--version", action="version",
                   version=f"cortexlab-auditoria {__version__}")
    run = p.add_subparsers(dest="command", required=True).add_parser("run")
    run.add_argument("--roe", required=True, type=Path)
    run.add_argument("--confirm-scope", required=True)
    run.add_argument("--perfis", default="cors_headers,tls_redirects")
    run.add_argument("--saida-resumo", type=Path)
    run.add_argument("--saida-evidencias", type=Path, required=True)
    run.add_argument("--timeout-seg", type=float)
    run.add_argument("--rps", type=float)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    """Retorna 0 limpo, 2 revisão, 3 bloqueio ou 4 falha operacional."""
    old_mask = os.umask(0o077)
    runner = None
    try:
        try:
            args = parser().parse_args(argv)
            scope = load_scope(args.roe, args.confirm_scope)
            runner = Runner(scope)
            profiles = tuple(s.strip() for s in args.perfis.split(","))
            with ExitStack() as stack:
                out = (stack.enter_context(report.private_file(args.saida_resumo))
                       if args.saida_resumo else sys.stdout)
                try:
                    evidence = stack.enter_context(report.private_file(args.saida_evidencias))
                    runner.execute(profiles, evidence, args.timeout_seg, args.rps)
                    review = any(item.rules for item in runner.items)
                    state, rc = ("revisar", 2) if review else ("limpo", 0)
                except ScopeError:
                    state, rc = "bloqueado", 3
                except OP_ERRORS:
                    state, rc = "falha_operacional", 4
                report.line(out, runner.summary(state))
                return rc
        except ScopeError:
            state, rc = "bloqueado", 3
        except OP_ERRORS:
            state, rc = "falha_operacional", 4
        try:
            report.line(sys.stdout, runner.summary(state) if runner else
                        report.summary("redigido", "", state, 0, []))
        except OSError:
            return 4
        return rc
    finally:
        os.umask(old_mask)


if __name__ == "__main__":
    sys.exit(main())
