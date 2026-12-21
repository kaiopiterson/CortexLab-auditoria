"""Projeções separadas para inventário privado e auditoria sanitizada."""
import uuid
from collections import Counter, defaultdict
from typing import Dict, Iterable, Set, Tuple

from .inventory import Component
from .roe import Scope


def project(scope: Scope, rows: Iterable[Component], omitted: int) -> Tuple[dict, dict]:
    """Deduplica por ecossistema/nome/versão e nunca aprova falta de evidência."""
    by_key: Dict[tuple, Set] = defaultdict(set)
    for row in rows:
        by_key[row.key].add(row.license)
    counts: Counter = Counter()
    components = []
    for index, (key, license_values) in enumerate(sorted(by_key.items()), start=1):
        scope.check()
        ecosystem, name, version = key
        recorded = sorted({v for v in license_values if v is not None})
        if any(v in scope.deny for v in recorded):
            counts["bloqueadas"] += 1
        elif len(license_values) != 1 or not recorded or recorded[0] not in scope.allow:
            counts["inconclusivas"] += 1
        else:
            counts["permitidas"] += 1
        group, split, short = name.rpartition("/")
        # Este é o inventário privado: o resumo abaixo jamais recebe estes dados.
        element = {"type": "library", "bom-ref": "componente-{}".format(index),
                   "name": short if split else name, "version": version,
                   "properties": [{"name": "cortexlab:ecosystem", "value": ecosystem}]}
        if split:
            element["group"] = group
        if len(license_values) == 1 and recorded and recorded[0] in scope.allow | scope.deny:
            # Exporta somente o rótulo já autorizado na política. Não interpreta SPDX.
            element["licenses"] = [{"license": {"name": recorded[0]}}]
        components.append(element)
    counts.update({"componentes": len(components), "lockfiles": len(scope.lockfiles),
                   "entradas_omitidas": omitted})
    findings = {key: value for key, value in (
        ("SBOM001", counts["bloqueadas"]), ("SBOM002", counts["inconclusivas"]),
        ("SBOM003", omitted), ("SBOM004", int(not components)),
    ) if value}
    result = {"schema_version": 1, "mode": "sbom_offline",
              "status": "revisar" if findings else "sem_achados",
              "counts": {key: counts[key] for key in
                         ("lockfiles", "componentes", "permitidas", "bloqueadas",
                          "inconclusivas", "entradas_omitidas")},
              "rule_ids": sorted(findings), "findings": findings}
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "serialNumber": "urn:uuid:" + str(uuid.uuid4()), "components": components}
    return bom, result
