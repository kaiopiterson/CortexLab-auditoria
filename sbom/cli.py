"""Gera SBOM CycloneDX privado e valida licenças sem rede."""
import argparse
import os
import sys
from contextlib import ExitStack
from pathlib import Path
from typing import List, Optional

from ativo.report import line, private_file
from ativo.roe import ScopeError

from . import __version__
from .inventory import collect
from .policy import project
from .roe import load, read_lock


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ScopeError()  # Não repete valores dos argumentos.


def main(argv: Optional[List[str]] = None) -> int:
    """Códigos: 0 sem alertas, 2 revisão, 3 escopo, 4 operação."""
    old = os.umask(0o077)
    try:
        try:
            p = Parser(description=__doc__)
            p.add_argument("--version", action="version",
                           version=f"cortexlab-auditoria {__version__}")
            modes = p.add_subparsers(dest="action", required=True)
            for mode in ("run", "validate"):
                sub = modes.add_parser(mode)
                sub.add_argument("--roe", required=True, type=Path)
                sub.add_argument("--confirm-scope", required=True)
                sub.add_argument("--saida-resumo", type=Path)
                if mode == "run":
                    sub.add_argument("--saida-sbom", required=True, type=Path)
            args = p.parse_args(argv)
            scope = load(args.roe, args.confirm_scope)
            bom_file = getattr(args, "saida_sbom", None)
            outputs = [x for x in (bom_file, args.saida_resumo) if x is not None]
            for output in outputs:
                folder = output.parent.resolve(strict=True)
                if folder == scope.root or scope.root in folder.parents:
                    raise ScopeError()
            if len(set(x.resolve(strict=False) for x in outputs)) != len(outputs):
                raise ScopeError()
            rows = []
            omitted = 0
            for name in scope.lockfiles:
                selected, skipped = collect(name, read_lock(scope, name))
                rows.extend(selected)
                omitted += skipped
                if len(rows) + omitted > 24000:
                    raise ValueError("Inventário acima do limite global.")
            scope.check()
            sbom, summary = project(scope, rows, omitted)
            scope.check()
            with ExitStack() as stack:
                summary_fd = (stack.enter_context(private_file(args.saida_resumo))
                              if args.saida_resumo else sys.stdout)
                if bom_file is not None:
                    bom_fd = stack.enter_context(private_file(bom_file))
                    line(bom_fd, sbom)
                line(summary_fd, summary)
            return 2 if summary["findings"] else 0
        except ScopeError:
            rc, status = 3, "escopo_bloqueado"
        except (OSError, ValueError, RecursionError):
            rc, status = 4, "falha_operacional"
        try:
            line(sys.stdout, {"schema_version": 1, "mode": "sbom_offline",
                              "status": status, "counts": {}, "rule_ids": [], "findings": {}})
        except OSError:
            return 4
        return rc
    finally:
        os.umask(old)


if __name__ == "__main__":
    sys.exit(main())
