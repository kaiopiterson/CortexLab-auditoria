"""Allowlist de alvos (deny por padrão) e gate de aprovação humana no TTY."""
import ipaddress
import re
import socket
from typing import Set

from ativo.roe import ScopeError

from .roe import Scope

HOST = re.compile(r"(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?:\.(?!-)[A-Za-z0-9-]{1,63})*$")


def _ips(destino: str) -> Set:
    """IP literal, ou resolve o nome e exige TODOS os IPs no escopo."""
    try:
        return {ipaddress.ip_address(destino)}
    except ValueError:
        pass
    if not HOST.fullmatch(destino):
        raise ScopeError()
    try:
        registros = socket.getaddrinfo(destino, None, type=socket.SOCK_STREAM)
    except OSError:
        raise ScopeError() from None
    ips = {ipaddress.ip_address(row[4][0]) for row in registros}
    if not ips:
        raise ScopeError()
    return ips


def check_target(destino: str, scope: Scope) -> None:
    """Deny por padrão: cada IP resolvido tem de estar na allow e fora da deny."""
    if not isinstance(destino, str) or not 1 <= len(destino) <= 253:
        raise ScopeError()
    for ip in _ips(destino):
        if any(ip in rede for rede in scope.deny):
            raise ScopeError()
        if not any(ip in rede for rede in scope.allow):
            raise ScopeError()


def tty_approver(descricao: str) -> bool:
    """Pergunta no /dev/tty; deny por padrão (só 'sim'/'s'/'y'/'yes' autoriza)."""
    try:
        with open("/dev/tty", "r+", encoding="utf-8") as tty:
            tty.write("\n" + descricao + "\nAutorizar esta acao? [sim/N]: ")
            tty.flush()
            resposta = tty.readline().strip().lower()
    except OSError:
        return False
    return resposta in ("sim", "s", "y", "yes")
