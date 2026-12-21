"""Encaixa o inventário SBOM após o sanitizador, emitindo só o resumo.

Contrato de merge in-core (igual ao de segredos/report.py), para integração ao
pipeline_seguro.sh: valida o RoE ANTES de qualquer leitura, recebe o relatório
estático por stdin, devolve APENAS o resumo final e NÃO grava nenhum arquivo
bruto intermediário. O objeto agregado em 'sbom' contém só contagens e IDs
fixos; os componentes do SBOM (nomes/versões) nunca entram nesta saída.
"""
import sys
from pathlib import Path
from typing import List

from ativo.report import line
from ativo.roe import ScopeError

from .inventory import collect
from .policy import project
from .roe import Scope, load, read_lock


def validar(roe: Path, confirm: str, target: Path) -> Scope:
    """Bloqueia escopo expirado e raiz divergente, sem abrir lockfiles."""
    scope = load(roe, confirm)
    scope.check()
    if scope.root != target:
        raise ScopeError()
    return scope


def _agregado(scope: Scope) -> dict:
    """Projeta somente o resumo sanitizado; descarta o SBOM com componentes."""
    rows = []
    omitted = 0
    for name in scope.lockfiles:
        selected, skipped = collect(name, read_lock(scope, name))
        rows.extend(selected)
        omitted += skipped
        if len(rows) + omitted > 24000:
            raise ValueError("Inventário acima do limite global.")
    scope.check()
    # project devolve (bom_privado, resumo); o bom é descartado aqui de propósito.
    _, summary = project(scope, rows, omitted)
    scope.check()
    return summary


def pipeline(argv: List[str]) -> int:
    """Encaixa o inventário após o sanitizador existente, sem escrever bruto."""
    import resumir

    try:
        mode, root, roe, digest = argv
        scope = validar(Path(roe), digest, Path(root))
        if mode == "validate":
            return 0
        if mode != "merge":
            raise ScopeError()
        static = resumir.summarize(resumir.read_json(Path("-")))
        static["sbom"] = _agregado(scope)
        line(sys.stdout, static)
        return 0
    except ScopeError:
        return 3
    except (OSError, ValueError, RecursionError):
        return 4
