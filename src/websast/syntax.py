"""Parse Python and normalize AST byte offsets to Unicode positions."""

import ast
import io
import tokenize

from .models import Location


def parse(data: bytes) -> tuple[ast.Module, list[str]]:
    encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
    text = data.decode(encoding).replace("\r\n", "\n").replace("\r", "\n")
    return ast.parse(text, feature_version=(3, 12)), text.split("\n")


def location(node: ast.expr, path: str, lines: list[str]) -> Location:
    def column(line: int, offset: int) -> int:
        return len(lines[line - 1].encode()[:offset].decode()) + 1

    last = node.end_lineno or node.lineno
    end = node.end_col_offset if node.end_col_offset is not None else node.col_offset
    return Location(
        path, node.lineno, column(node.lineno, node.col_offset), last, column(last, end)
    )
