"""Extrai um subconjunto explícito de metadados de lockfiles JSON."""
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .roe import LICENSE

ATOM = r"[A-Za-z0-9][A-Za-z0-9._-]{0,149}"
NPM = re.compile(r"(?:@" + ATOM + r"/)?" + ATOM)
PYPI = re.compile(ATOM)
SEMVER = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")
PIN = re.compile(r"[0-9][A-Za-z0-9.!+_-]{0,95}")


@dataclass(frozen=True)
class Component:
    ecosystem: str
    name: str
    version: str
    license: Optional[str]

    @property
    def key(self) -> Tuple[str, str, str]:
        return self.ecosystem, self.name, self.version


def obj(value: Any) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("Objeto JSON esperado.")
    return value


def _license(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and LICENSE.fullmatch(value) else None


def _npm(data: dict) -> Iterable[Optional[Component]]:
    version = data.get("lockfileVersion")
    if type(version) is not int or version not in (2, 3):
        raise ValueError("Formato npm não suportado.")
    for path, raw in obj(data.get("packages")).items():
        if path == "":
            continue  # A raiz é descrita pelo projeto, não é uma dependência do inventário.
        meta = obj(raw)
        parts = path.split("node_modules/")
        if len(parts) == 1 or meta.get("link") is True:
            yield None
            continue
        resolved = meta.get("resolved")
        if resolved is not None and (not isinstance(resolved, str)
                                     or not resolved.startswith("https://")):
            yield None
            continue
        inferred = parts[-1]
        name, number = meta.get("name", inferred), meta.get("version")
        if (not NPM.fullmatch(inferred) or not isinstance(name, str) or not NPM.fullmatch(name)
                or not isinstance(number, str) or len(number) > 96 or not SEMVER.fullmatch(number)):
            yield None
            continue
        yield Component("npm", name, number, _license(meta.get("license")))


def _pipfile(data: dict) -> Iterable[Optional[Component]]:
    if obj(data.get("_meta")).get("pipfile-spec") != 6:
        raise ValueError("Formato Pipfile.lock não suportado.")
    # Seções de grupos são tratadas igualmente: nenhuma filtragem por ambiente.
    for section, records in data.items():
        if section == "_meta":
            continue
        for name, item in obj(records).items():
            meta = obj(item)
            number = meta.get("version")
            if (not PYPI.fullmatch(name) or not isinstance(number, str) or not number.startswith("==")
                    or not PIN.fullmatch(number[2:]) or any(k in meta for k in
                                                            ("path", "git", "file", "editable"))):
                yield None
                continue
            normalized = re.sub(r"[-_.]+", "-", name).lower()
            # Pipfile.lock não estabelece a licença do pacote.
            yield Component("pypi", normalized, number[2:], None)


def collect(path: str, data: Any) -> Tuple[List[Component], int]:
    """Retorna componentes e entradas não inventariadas, sem caminhos brutos."""
    parse = _pipfile if Path(path).name == "Pipfile.lock" else _npm
    components = []
    omitted = 0
    for record in parse(obj(data)):
        if record is None:
            omitted += 1
        else:
            components.append(record)
        if len(components) + omitted > 12000:
            raise ValueError("Inventário acima do limite.")
    return components, omitted
