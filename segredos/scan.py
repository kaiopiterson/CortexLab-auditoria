"""Compatibilidade com a importação antiga; não acrescenta funções de rede."""
from .detector import MAX_FILE, RULES, run

__all__ = ["MAX_FILE", "RULES", "run"]
