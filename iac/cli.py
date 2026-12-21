"""CLI de auditoria IaC local, somente leitura e saída sanitizada."""
import argparse
import os
import sys
from collections import Counter
from pathlib import Path
from typing import List, Optional

from ativo.report import line, private_file
from ativo.roe import ScopeError

from . import __version__, roe, rules


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # argparse pode incluir o valor original do argumento no erro.
        raise ScopeError()


def main(argv: Optional[List[str]] = None) -> int:
    """Retorna 0 sem achados, 2 revisão, 3 bloqueio, 4 entrada/saída inválida."""
    mask = os.umask(0o077)
    counts: Counter = Counter()
    try:
        try:
            parser = Parser(description=__doc__)
            parser.add_argument("--version", action="version",
                                version=f"cortexlab-auditoria {__version__}")
            subs = parser.add_subparsers(dest="action", required=True)
            for command in ("validate", "run"):
                sub = subs.add_parser(command)
                sub.add_argument("--roe", type=Path, required=True)
                sub.add_argument("--confirm-scope", required=True)
                if command == "run":
                    sub.add_argument("--saida-resumo", type=Path)
            args = parser.parse_args(argv)
            scope = roe.load(args.roe, args.confirm_scope)
            scope.check()
            output = getattr(args, "saida_resumo", None)
            if output is not None:
                parent = output.parent.resolve(strict=True)
                if parent == scope.root or scope.root in parent.parents:
                    raise ScopeError()
            if args.action == "run":
                for name, kind in scope.inputs:
                    counts.update(rules.analyze(kind, roe.read_input(scope, name)))
                    counts["documentos"] += 1
                scope.check()
            totals = {key: counts[key] for key in rules.RULE_IDS if counts[key]}
            report = {"schema_version": 1, "mode": "iac_offline",
                      "status": "escopo_validado" if args.action == "validate" else
                      "revisar" if totals or counts["inconclusivos"] else
                      "cobertura_vazia" if not counts["recursos"] else "sem_achados",
                      "counts": {key: counts[key] for key in
                                 ("documentos", "recursos", "inconclusivos")},
                      "rule_ids": sorted(totals), "findings": totals}
            if output is None:
                line(sys.stdout, report)
            else:
                with private_file(output) as handle:
                    line(handle, report)
            if args.action == "run" and (totals or counts["inconclusivos"]
                                         or not counts["recursos"]):
                return 2
            return 0
        except ScopeError:
            rc, status = 3, "escopo_bloqueado"
        except (OSError, ValueError, RecursionError):
            rc, status = 4, "falha_operacional"
        try:
            line(sys.stdout, {"schema_version": 1, "mode": "iac_offline", "status": status,
                              "counts": {}, "rule_ids": [], "findings": {}})
        except OSError:
            return 4
        return rc
    finally:
        os.umask(mask)


if __name__ == "__main__":
    sys.exit(main())
