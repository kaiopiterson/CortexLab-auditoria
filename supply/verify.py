"""Checksums e consistência de campos, sem inferir autenticidade."""
import hashlib
import hmac
import os
from collections import Counter

from ativo.roe import ScopeError
from sbom.roe import json_bytes

from .local_files import local_file
from .roe import Claim, Scope

STATEMENT = "https://in-toto.io/Statement/v1"
PROVENANCE = "https://slsa.dev/provenance/v1"
CHUNK = 256 * 1024


def _digest(scope: Scope, path: str, budget: int) -> tuple:
    total = 0
    digest = hashlib.sha256()
    with local_file(scope.root, path) as source:
        if os.fstat(source.fileno()).st_size > budget:
            raise ScopeError()
        while True:
            scope.check()
            block = source.read(min(CHUNK, budget - total + 1))
            if not block:
                break
            total += len(block)
            if total > budget:
                raise ScopeError()
            digest.update(block)
    return digest.hexdigest(), total


def _consistent(claim: Claim, expected: str, raw: bytes) -> bool:
    if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), claim.sha256):
        return False
    try:
        data = json_bytes(raw)
    except ValueError:
        return False
    if (not isinstance(data, dict) or data.get("_type") != STATEMENT
            or data.get("predicateType") != PROVENANCE):
        return False
    try:
        builder = data["predicate"]["runDetails"]["builder"]["id"]
        subjects = data["subject"]
        if not isinstance(subjects, list) or not 1 <= len(subjects) <= 1024:
            return False
        matches = [s for s in subjects if isinstance(s, dict) and s.get("name") == claim.subject]
        if len(matches) != 1:
            return False
        actual = matches[0]["digest"]["sha256"]
        return (builder == claim.builder and isinstance(actual, str) and actual.isascii()
                and hmac.compare_digest(actual.lower(), expected))
    except (KeyError, TypeError):
        return False


def run(scope: Scope) -> dict:
    """Projeta apenas sinais agregados; uma declaração consistente segue não autenticada."""
    count: Counter = Counter()
    budget = scope.max_total_bytes
    for item in scope.artifacts:
        scope.check()
        actual, used = _digest(scope, item.path, budget)
        budget -= used
        count["artefatos"] += 1
        if not hmac.compare_digest(actual, item.sha256):
            count["divergencias"] += 1
            continue
        count["integridade_ok"] += 1
        if item.provenance is None:
            count["sem_declaracao"] += 1
            continue
        scope.check()
        with local_file(scope.root, item.provenance.path) as source:
            raw = source.read(min(262144, budget) + 1)
        if len(raw) > 262144 or len(raw) > budget:
            raise ScopeError()
        budget -= len(raw)
        if _consistent(item.provenance, actual, raw):
            count["declaracao_nao_autenticada"] += 1
        else:
            count["declaracao_inconsistente"] += 1
    scope.check()
    findings = {rule: count[key] for rule, key in (
        ("SUP001", "divergencias"), ("SUP002", "declaracao_inconsistente"),
        ("SUP003", "declaracao_nao_autenticada"),
    ) if count[key]}
    return {"schema_version": 1, "mode": "supply_offline",
            "status": "revisar" if findings else "integridade_local_ok",
            "signature_status": "nao_verificada", "slsa_status": "nao_avaliado",
            "counts": {name: count[name] for name in (
                "artefatos", "integridade_ok", "divergencias", "sem_declaracao",
                "declaracao_inconsistente", "declaracao_nao_autenticada")},
            "rule_ids": sorted(findings), "findings": findings}
