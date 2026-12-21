"""Valida somente consentimento local; nunca valida uma credencial."""
from pathlib import Path
from typing import Optional

from ativo.roe import ScopeError

from .roe import Scope, load


def validar(roe: Path, confirm: str, target: Optional[Path] = None) -> Scope:
    """Bloqueia escopo expirado e raízes divergentes, sem acessar serviços."""
    scope = load(roe, confirm)
    scope.check()
    if target is not None and scope.root != target:
        raise ScopeError()
    return scope
