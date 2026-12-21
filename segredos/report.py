"""Entrega JSON sanitizado; não grava dados do auditor antes da projeção."""
import sys
from pathlib import Path
from typing import Dict, List, Optional

from ativo.report import line, private_file
from ativo.roe import ScopeError

from .detector import run
from .validador import validar


def emit(data: Dict[str, object], path: Optional[Path]) -> None:
    """Emite somente o resumo projetado, de modo exclusivo quando em arquivo."""
    if path is None:
        line(sys.stdout, data)
    else:
        with private_file(path) as handle:
            line(handle, data)


def pipeline(argv: List[str]) -> int:
    """Encaixa o detector após o sanitizador existente, sem escrever bruto."""
    import resumir

    try:
        mode, root, roe, digest = argv
        scope = validar(Path(roe), digest, Path(root))
        if mode == "validate":
            return 0
        if mode != "merge":
            raise ScopeError()
        static = resumir.summarize(resumir.read_json(Path("-")))
        static["segredos"] = run(scope)
        emit(static, None)
        return 0
    except ScopeError:
        return 3
    except (OSError, ValueError, RecursionError):
        return 4
