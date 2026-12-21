"""Catálogo FIXO de perfis de avaliação não-destrutiva.

Cada perfil mapeia para uma ferramenta externa e um argv FIXO; o ÚNICO valor
variável é o alvo, já validado pela allowlist. Não há flags livres vindas do
plano/LLM nem do RoE. Nenhum perfil roda scripts de exploração/força-bruta.
A função ``assert_safe`` recusa, por asserção, qualquer argv com token proibido
(defesa em profundidade; os builders são fixos, mas a checagem é garantida).
"""
import json
import re
from collections import Counter
from dataclasses import dataclass
from typing import Callable, Dict, List

# Tokens que NUNCA podem aparecer num argv de perfil.
FORBIDDEN = (
    "--script", "vuln", "exploit", "brute", "dos", "--privileged", "-sS", "-O",
    "--fuzz", "fuzz", "intrusive", "--interactive", "|", ";", "&", "`", "$(", ">", "<",
)


class CatalogoError(ValueError):
    """Perfil desconhecido ou argv inseguro."""


@dataclass(frozen=True)
class Profile:
    nome: str
    ferramenta: str
    descricao: str
    build: Callable[[str, int], List[str]]
    parse: Callable[[bytes], Dict[str, int]]


def _nmap_argv(destino: str, timeout: int) -> List[str]:
    # -sV detecção de versão; -Pn sem ping; SEM --script; saída XML em stdout.
    return ["nmap", "-sV", "-Pn", "-T3", "--host-timeout", f"{timeout}s", "-oX", "-", destino]


def _nmap_parse(stdout: bytes) -> Dict[str, int]:
    portas = len(re.findall(rb'<state\s+state="open"', stdout))
    servicos = len(re.findall(rb"<service\b", stdout))
    return {"portas_abertas": portas, "servicos_identificados": servicos}


def _testssl_argv(destino: str, timeout: int) -> List[str]:
    return ["testssl.sh", "--quiet", "--color", "0", "--jsonfile", "/dev/stdout", destino]


def _testssl_parse(stdout: bytes) -> Dict[str, int]:
    try:
        data = json.loads(stdout.decode("utf-8", "replace") or "[]")
    except ValueError:
        return {}
    itens = data if isinstance(data, list) else (
        data.get("scanResult", []) if isinstance(data, dict) else [])
    if not isinstance(itens, list):
        itens = []
    alertas = sum(1 for it in itens if isinstance(it, dict)
                  and str(it.get("severity", "")).upper() in ("HIGH", "CRITICAL"))
    return {"itens_tls": len(itens), "alertas_tls": alertas}


def _nuclei_argv(destino: str, timeout: int) -> List[str]:
    return ["nuclei", "-silent", "-jsonl", "-timeout", str(max(1, timeout // 10)),
            "-severity", "low,medium,high,critical", "-u", destino]


def _nuclei_parse(stdout: bytes) -> Dict[str, int]:
    sev: Counter = Counter()
    total = 0
    for linha in stdout.splitlines():
        linha = linha.strip()
        if not linha:
            continue
        try:
            obj = json.loads(linha)
        except ValueError:
            continue
        if isinstance(obj, dict):
            total += 1
            nivel = str((obj.get("info") or {}).get("severity", "")).lower()
            if nivel:
                sev[nivel] += 1
    resultado = {"deteccoes": total}
    for nivel in ("critical", "high", "medium", "low"):
        if sev[nivel]:
            resultado[nivel] = sev[nivel]
    return resultado


PROFILES: Dict[str, Profile] = {
    "nmap_servicos": Profile(
        "nmap_servicos", "nmap",
        "Descoberta de serviços/versões (nmap -sV -Pn, sem scripts).",
        _nmap_argv, _nmap_parse),
    "testssl": Profile(
        "testssl", "testssl.sh",
        "Avaliação de configuração TLS (testssl.sh, somente leitura).",
        _testssl_argv, _testssl_parse),
    "nuclei": Profile(
        "nuclei", "nuclei",
        "Detecção baseada em templates (nuclei, sem exploração).",
        _nuclei_argv, _nuclei_parse),
}


def assert_safe(argv: List[str]) -> None:
    """Recusa qualquer argv com token proibido; chamada antes de executar."""
    if not argv or not all(isinstance(a, str) for a in argv):
        raise CatalogoError("argv inválido.")
    baixo = " ".join(argv).lower()
    for token in FORBIDDEN:
        if token in baixo:
            raise CatalogoError(f"token proibido no argv: {token!r}")


def build(nome: str, destino: str, timeout: int) -> List[str]:
    """Monta o argv fixo do perfil e confirma que é seguro."""
    perfil = PROFILES.get(nome)
    if perfil is None:
        raise CatalogoError(f"perfil desconhecido: {nome!r}")
    argv = perfil.build(destino, timeout)
    assert_safe(argv)
    return argv
