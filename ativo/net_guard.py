"""Conexão direta ao endereço de loopback validado; sem proxy ou redirects."""
import http.client
import ipaddress
import socket
import ssl
from dataclasses import dataclass
from typing import Dict, Optional, Tuple, Union

from .roe import Guard, ScopeError, Target

IP = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


@dataclass(frozen=True, repr=False)
class Observation:
    status: int
    cors_origins: Tuple[str, ...]
    cors_credentials: Tuple[str, ...]
    cookies: Tuple[str, ...]
    redirects: Tuple[str, ...]
    tls_version: Optional[str]
    verified_chain: Optional[bool]
    auth_challenge: bool


def pin(target: Target, guard: Guard) -> IP:
    """Valida todas as respostas do resolvedor antes de pinçar um IP."""
    if target.host == "localhost":
        records = socket.getaddrinfo("localhost", target.port, type=socket.SOCK_STREAM)
        ips = {ipaddress.ip_address(row[4][0]) for row in records}
    else:
        ips = {ipaddress.ip_address(target.host)}
    if not ips or any(not a.is_loopback or not any(a in n for n in guard.allow)
                      or any(a in n for n in guard.deny) for a in ips):
        raise ScopeError()
    return min(ips, key=lambda a: (a.version, int(a)))


class PinnedConnection(http.client.HTTPConnection):
    """Escreve Host com o nome original e conecta ao endereço numérico."""
    def __init__(self, target: Target, address: IP, timeout: float) -> None:
        super().__init__(target.host, target.port, timeout=timeout)
        self.target = target
        self.address = address
        self.tls_version: Optional[str] = None
        self.verified_chain: Optional[bool] = None

    def connect(self) -> None:
        family = socket.AF_INET6 if self.address.version == 6 else socket.AF_INET
        channel = socket.socket(family, socket.SOCK_STREAM)
        try:
            channel.settimeout(self.timeout)
            channel.connect((str(self.address), self.port))
            if self.target.scheme == "https":
                context = ssl.create_default_context()
                secure = context.wrap_socket(channel, server_hostname=self.target.host)
                channel = secure
                self.tls_version = secure.version()
                # Em Python 3.9–3.12, o handshake ainda valida a cadeia e o nome.
                # Só marcamos exposição da cadeia completa se a API pública existir.
                chain = getattr(secure, "get_verified_chain", None)
                self.verified_chain = bool(chain()) if chain is not None else None
            self.sock = channel
        except BaseException:
            channel.close()
            raise


def observe(target: Target, address: IP, timeout: float, method: str, path: str,
            headers: Dict[str, str]) -> Observation:
    """Observa somente status e cabeçalhos fixos; não lê o corpo da resposta."""
    if method not in target.methods or path not in target.paths:
        raise ScopeError()
    conn = PinnedConnection(target, address, timeout)
    try:
        conn.request(method, path, headers={"Connection": "close", **headers})
        response = conn.getresponse()
        try:
            def selected(name: str) -> Tuple[str, ...]:
                return tuple(response.headers.get_all(name, []))

            return Observation(response.status, selected("Access-Control-Allow-Origin"),
                               selected("Access-Control-Allow-Credentials"),
                               selected("Set-Cookie"), selected("Location"),
                               conn.tls_version, conn.verified_chain,
                               bool(selected("WWW-Authenticate")))
        finally:
            response.close()
    finally:
        conn.close()
