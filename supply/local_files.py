"""Leitura binária limitada, sem links, sem extrair e sem executar."""
import os
import stat
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import BinaryIO, Iterator, Optional

from ativo.roe import ScopeError


@contextmanager
def open_regular(path: Path, directory: Optional[int] = None) -> Iterator[BinaryIO]:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ScopeError()
        yield source


def stamp(info) -> tuple:
    """Identifica alterações detectáveis durante a leitura."""
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


@contextmanager
def local_file(root: Path, path: str) -> Iterator[BinaryIO]:
    """Abre todos os diretórios com O_NOFOLLOW; verifica troca ou alteração."""
    parts = path.split("/")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        with ExitStack() as stack:
            current = os.open(root.anchor, flags)
            stack.callback(os.close, current)
            for part in (*root.parts[1:], *parts[:-1]):
                current = os.open(part, flags, dir_fd=current)
                stack.callback(os.close, current)
            leaf = Path(parts[-1])
            with open_regular(leaf, current) as source:
                before = stamp(os.fstat(source.fileno()))
                yield source
                after = stamp(os.fstat(source.fileno()))
                linked = stamp(os.stat(leaf, dir_fd=current, follow_symlinks=False))
                if before != after or before != linked:
                    raise ScopeError()
    except OSError:
        raise ScopeError() from None
