"""Triagem defensiva offline de cópia local de código. Python >=3.9."""
import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path

__version__ = "1.0.0"

SKIP = {".git", ".venv", "venv", "node_modules", "dist", "build", ".next", "__pycache__", "vendor", "coverage", ".idea"}
EXT = {".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf", ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs", ".java", ".kt", ".cs", ".tf", ".sh", ".ps1", ".properties"}
EXT.update({".mjs", ".cjs", ".html", ".css"})
LOCKS = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock", "uv.lock", "requirements.txt", "go.sum", "cargo.lock", "composer.lock", "gradle.lockfile"}
MAX_BYTES = 512 * 1024
MAX_SEEN = 50_000
MAX_ROWS = 5_000
RULES = [
    ("CFG001", "alta", r"^\s*privileged\s*:\s*['\"]?(?:true|yes|on)\b", "Revisar execução privilegiada e remover privilégios não necessários."),
    ("CFG002", "alta", r"/var/run/docker\.sock\b", "Revisar acesso ao socket Docker e remover a montagem se dispensável."),
    ("CFG003", "alta", r"^\s*permissions\s*:\s*['\"]?write-all\b", "Substituir permissões amplas pelo mínimo necessário no workflow."),
    ("CFG004", "média", r"\b(?:verify\s*=\s*False\b|rejectUnauthorized\s*:\s*false\b|strict-ssl\s*=\s*false\b|insecure_skip_verify\s*=\s*true\b)", "Confirmar contexto e manter validação TLS ativa; usar a cadeia de confiança aprovada."),
    ("CFG005", "média", r"^\s*(?:DEBUG|DJANGO_DEBUG)\s*[:=]\s*['\"]?(?:true|1|yes)\b", "Verificar se depuração está desativada no ambiente de produção."),
    ("CFG006", "média", r"""(?:\ballow_origins\s*=\s*\[\s*['"]\*['"]\s*,?\s*\]|^\s*(?:add_header\s+)?['"]?Access-Control-Allow-Origin['"]?(?:\s*:\s*|\s+)['"]?\*['"]?\s*(?:;\s*|always\s*;\s*)?(?:#.*)?$)""", "Confirmar se o recurso deve ser público; restrinja origens quando necessário."),
    ("CFG007", "média", r"""^\s*@(?:django\.views\.decorators\.csrf\.)?csrf_exempt\b(?=\s*(?:\(|#|$))""", "Confirmar a justificativa da isenção de CSRF e manter a proteção quando aplicável."),
    ("INV001", "inventário", r"\b(?:RSA|ECDSA|ECDH|X25519|Ed25519|ML[-_ ]?KEM|ML[-_ ]?DSA|SLH[-_ ]?DSA|JWKS)\b", "Confirmar uso real, biblioteca, finalidade, responsável e plano de migração conforme NIST."),
]
RULES = [(i, severity, re.compile(rx, re.I), advice) for i, severity, rx, advice in RULES]


def inspect(root):
    entries, dependencies = [], []
    counters = {"lidos": 0, "ignorados": 0, "vistos": 0, "erros_leitura": 0, "achados_omitidos": 0}
    truncated = False

    def walk_error(_exc):
        counters["erros_leitura"] += 1

    for folder, dirs, names in os.walk(root, followlinks=False, onerror=walk_error):
        parent = Path(folder)
        dirs[:] = sorted(d for d in dirs if d not in SKIP and not (parent / d).is_symlink())
        for name in sorted(names):
            if counters["vistos"] >= MAX_SEEN:
                truncated = True
                break
            counters["vistos"] += 1
            path = parent / name
            low = name.lower()
            if low.startswith(".env") or path.suffix.lower() in {".pem", ".p12", ".pfx", ".key", ".jks", ".log"}:
                counters["ignorados"] += 1
                continue
            if low not in LOCKS and path.suffix.lower() not in EXT and not low.startswith("dockerfile"):
                continue
            try:
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode):
                    counters["ignorados"] += 1
                    continue
                rel = path.relative_to(root).as_posix()
                if low in LOCKS:
                    dependencies.append(rel)
                    continue  # Inventário de manifests/lockfiles; não é consulta de CVEs.
                if info.st_size > MAX_BYTES:
                    counters["ignorados"] += 1
                    continue
                with path.open("rb") as handle:
                    data = handle.read(MAX_BYTES + 1)
                if len(data) > MAX_BYTES or b"\x00" in data:
                    counters["ignorados"] += 1
                    continue
                body = data.decode("utf-8")
            except (OSError, UnicodeError):
                counters["erros_leitura"] += 1
                continue
            counters["lidos"] += 1
            for line_no, line in enumerate(body.splitlines(), start=1):
                if line.lstrip().startswith(("#", "//", ";")):
                    continue
                for rule, severity, rx, advice in RULES:
                    if rx.search(line):
                        if len(entries) >= MAX_ROWS:
                            counters["achados_omitidos"] += 1
                            continue
                        entries.append({"regra": rule, "prioridade_de_triagem": severity, "arquivo": rel,
                                        "linha": line_no, "orientacao": advice, "estado": "revisao_humana"})
        if truncated:
            break
    return {"versao": "0.3", "tipo": "triagem_estatica_offline", "contagem": counters,
            "cobertura_incompleta": bool(truncated or counters["erros_leitura"] or counters["achados_omitidos"]),
            "arquivos_dependencias": dependencies, "achados": entries}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--version", action="version", version=f"cortexlab-auditoria {__version__}")
    p.add_argument("pasta", help="Cópia local estável do código, sem dados reais.")
    a = p.parse_args()
    raw = Path(a.pasta).expanduser()
    if raw.is_symlink() or not raw.is_dir():
        p.error("Informe uma pasta local existente, não um link ou URL.")
    root = raw.resolve()
    if root in (Path(root.anchor), Path.home().resolve()):
        p.error("Use a pasta de um projeto, não a raiz do sistema ou da conta.")
    print(json.dumps(inspect(root), ensure_ascii=True, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
