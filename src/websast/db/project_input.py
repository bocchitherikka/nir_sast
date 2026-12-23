"""Encode temporary folder inputs in the existing queued binary payload.

Relative paths are checked at submission and again before worker writes.
"""

import base64
import json
from pathlib import Path, PurePosixPath

from ..project import EXCLUDED

PROJECT_PREFIX = b"\0websast-project-v1\0"
MAX_FILE_BYTES = 1_048_576
MAX_PROJECT_BYTES = 20 * MAX_FILE_BYTES
MAX_PROJECT_FILES = 500


def project_path(raw: str) -> PurePosixPath:
    parts = raw.split("/")
    if (
        len(raw) > 1024
        or len(parts) > 32
        or "\\" in raw
        or any(
            part in {"", ".", ".."}
            or len(part.encode("utf-8")) > 255
            or any(ord(char) < 32 for char in part)
            for part in parts
        )
    ):
        raise ValueError("Invalid relative file path.")
    return PurePosixPath(raw)


def included(path: PurePosixPath) -> bool:
    return path.suffix == ".py" and not EXCLUDED.intersection(path.parts)


def pack_project(files: dict[str, bytes]) -> bytes:
    paths = set(files)
    for name in paths:
        if any(parent.as_posix() in paths for parent in project_path(name).parents):
            raise ValueError("A path is both a file and a folder.")
    encoded = {
        name: base64.b64encode(data).decode("ascii") for name, data in files.items()
    }
    return PROJECT_PREFIX + json.dumps(encoded, ensure_ascii=False).encode("utf-8")


def restore_project(data: bytes, root: Path) -> None:
    encoded = json.loads(data.removeprefix(PROJECT_PREFIX))
    if not isinstance(encoded, dict) or not 1 <= len(encoded) <= MAX_PROJECT_FILES:
        raise ValueError("Invalid project payload.")
    total = 0
    for name, content in encoded.items():
        relative = project_path(name)
        if not included(relative):
            raise ValueError("Unexpected project file.")
        body = base64.b64decode(content, validate=True)
        total += len(body)
        if len(body) > MAX_FILE_BYTES or total > MAX_PROJECT_BYTES:
            raise ValueError("Project payload exceeds the upload limit.")
        path = root.joinpath(*relative.parts)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as file:
            file.write(body)
