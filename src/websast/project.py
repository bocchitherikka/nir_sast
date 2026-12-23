"""Discover and read local Python inputs without importing them."""

from fnmatch import fnmatch
from pathlib import Path

EXCLUDED = {".git", ".venv", "venv", "__pycache__", "build", "dist"}


def discover(path: Path, excludes: tuple[str, ...]):
    if path.is_symlink():
        raise ValueError("Symbolic link inputs are excluded.")
    if path.is_file():
        if path.suffix != ".py":
            raise ValueError("Expected a .py file.")
        if not any(fnmatch(path.name, pattern) for pattern in excludes):
            yield path, path.name
        return
    if not path.is_dir():
        raise ValueError("Input path does not exist.")

    def visit(directory: Path):
        for entry in sorted(directory.iterdir(), key=lambda item: item.name):
            name = entry.relative_to(path).as_posix()
            if entry.is_symlink() or entry.name in EXCLUDED:
                continue
            if any(fnmatch(name, pattern) for pattern in excludes):
                continue
            if entry.is_dir():
                yield from visit(entry)
            elif entry.suffix == ".py" and entry.is_file():
                yield entry, name

    yield from visit(path)


def read(path: Path, limit: int) -> bytes:
    with path.open("rb") as stream:
        return stream.read(limit + 1)
