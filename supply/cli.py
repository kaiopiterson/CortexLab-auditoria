"""Conferência defensiva de artefatos locais, sem rede ou execução."""
import argparse
import os
import sys
from pathlib import Path
from typing import List, Optional

from ativo.report import line, private_file
from ativo.roe import ScopeError

from . import __version__
from .roe import load
from .verify import run


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ScopeError()


def _report(status: str) -> dict:
    return {"schema_version": 1, "mode": "supply_offline", "status": status,
            "signature_status": "nao_verificada", "slsa_status": "nao_avaliado",
            "counts": {}, "rule_ids": [], "findings": {}}


def main(argv: Optional[List[str]] = None) -> int:
    """Retorna 0, 2, 3 ou 4, sem reproduzir campos de entrada."""
    mask = os.umask(0o077)
    try:
        try:
            p = Parser(description=__doc__)
            p.add_argument("--version", action="version",
                           version=f"cortexlab-auditoria {__version__}")
            modes = p.add_subparsers(dest="action", required=True)
            for mode in ("run", "validate"):
                arg = modes.add_parser(mode)
                arg.add_argument("--roe", required=True, type=Path)
                arg.add_argument("--confirm-scope", required=True)
                arg.add_argument("--saida-resumo", type=Path)
            args = p.parse_args(argv)
            scope = load(args.roe, args.confirm_scope)
            scope.check()
            output = args.saida_resumo
            if output:
                parent = output.parent.resolve(strict=True)
                if parent == scope.root or scope.root in parent.parents:
                    raise ScopeError()
            report = run(scope) if args.action == "run" else _report("escopo_validado")
            if output is not None:
                with private_file(output) as handle:
                    line(handle, report)
            else:
                line(sys.stdout, report)
            return 2 if report["rule_ids"] else 0
        except ScopeError:
            rc, status = 3, "escopo_bloqueado"
        except (OSError, ValueError, RecursionError):
            rc, status = 4, "falha_operacional"
        try:
            line(sys.stdout, _report(status))
        except OSError:
            return 4
        return rc
    finally:
        os.umask(mask)


if __name__ == "__main__":
    sys.exit(main())
