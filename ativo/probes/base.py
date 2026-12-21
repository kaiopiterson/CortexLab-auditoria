"""Contrato único para perfis fixos de verificação."""
from typing import Dict, Protocol

from ..net_guard import Observation


class Request(Protocol):
    def __call__(self, method: str, headers: Dict[str, str]) -> Observation:
        """Envia uma requisição já limitada à rota em escopo."""
        ...
