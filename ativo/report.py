"""Saída estruturada e escrita exclusiva em pasta privada fora do checkout."""
import json
import os
import stat
from contextlib import contextmanager
from pathlib import Path
from typing import Dict, Iterator, List, TextIO

from .redact import Evidence
from .roe import ScopeError

REPO = Path(__file__).resolve().parent.parent


@contextmanager
def private_file(path: Path) -> Iterator[TextIO]:
    """Abre arquivo novo, 0600, num diretório já privado do operador (POSIX)."""
    parent = path.parent.resolve(strict=True)
    if parent == REPO or REPO in parent.parents or path.name in ("", ".", ".."):
        raise ScopeError()
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        raise ScopeError()
    folder = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(folder)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise ScopeError()
        fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=folder)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            yield handle
    finally:
        os.close(folder)


def line(handle: TextIO, value: Dict[str, object]) -> None:
    """Grava somente uma projeção já validada."""
    handle.write(json.dumps(value, ensure_ascii=True, separators=(",", ":")) + "\n")
    handle.flush()


def summary(roe_id: str, run_id: str, status: str, requests: int,
            items: List[Evidence]) -> Dict[str, object]:
    """Lista somente IDs conhecidos e etapas numéricas, sem caminhos."""
    findings = []
    for step, item in enumerate(items, 1):
        item.record(run_id, step)
        for rule in item.rules:
            findings.append({"rule_id": rule, "step": step, "profile": item.profile})
    return {"schema_version": 1, "run_id": run_id, "roe_id": roe_id, "mode": "ativo_loopback",
            "status": status, "counts": {"requests": requests, "checks": len(items),
                                         "findings": len(findings)},
            "rule_ids": sorted({f["rule_id"] for f in findings}), "findings": findings}
