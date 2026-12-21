"""Reconhece formatos frequentes sem persistir as correspondências."""
import re
from collections import Counter
from typing import Dict

from .redact import redact

from supply.local_files import local_file

from .roe import Scope

MAX_FILE = 1024 * 1024
RULES = {
    # Access key IDs são indicadores; não equivalem à chave secreta AWS.
    "SEC001": re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"),
    "SEC002": re.compile(
        r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36}|"
        r"github_pat_[A-Za-z0-9_]{50,255})(?![A-Za-z0-9_])"
    ),
    "SEC003": re.compile(r"(?<![A-Za-z0-9_])(?:sk|rk)_live_[A-Za-z0-9]{16,128}(?![A-Za-z0-9_])"),
    "SEC004": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    # Literal simples: não tenta avaliar interpolações, código nem referências.
    "SEC006": re.compile(
        r"""^[ \t]*(?:export[ \t]+)?(?:password|passwd|senha)[ \t]*[:=][ \t]*"""
        r"""(['"])(?=[A-Za-z0-9!@#%&*+_.-]{0,63}[0-9!@#%&*+_.-])"""
        r"""[A-Za-z0-9!@#%&*+_.-]{8,64}\1[ \t]*,?[ \t]*(?:#.*)?$""",
        re.IGNORECASE | re.MULTILINE,
    ),
}


def run(scope: Scope) -> Dict[str, object]:
    """Conta arquivos por regra; nunca devolve correspondências ou localizadores."""
    counts: Counter = Counter()
    read, skipped = 0, 0
    for name in scope.files:
        scope.check()
        with local_file(scope.root, name) as stream:
            raw = stream.read(MAX_FILE + 1)
        if len(raw) > MAX_FILE or b"\x00" in raw:
            skipped += 1
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeError:
            skipped += 1
            continue
        read += 1
        for key in scope.patterns:
            if RULES[key].search(text):
                counts[key] += 1  # Não guarda match.group(), trecho, nome, linha ou digest.
    scope.check()
    return redact(counts, len(scope.files), read, skipped)
