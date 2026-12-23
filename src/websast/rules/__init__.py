"""Built-in defensive checks and recognized Python API names."""

import ast
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import PurePosixPath

from ..models import Severity


@dataclass(frozen=True)
class Rule:
    id: str
    cwe: str
    severity: Severity
    title: str
    recommendation: str


SQL = Rule(
    "PYW001",
    "CWE-89",
    "high",
    "Dynamic SQL text",
    "Keep SQL text fixed and bind values through driver parameters.",
)
EVAL = Rule(
    "PYW002",
    "CWE-95",
    "high",
    "Dynamic code evaluation",
    "Use an explicit operation map or a restricted data parser.",
)
PICKLE = Rule(
    "PYW003",
    "CWE-502",
    "high",
    "Unsafe deserialization",
    "Use a data-only format and validate its schema.",
)
PATH = Rule(
    "PYW004",
    "CWE-22",
    "medium",
    "Externally controlled file path",
    "Resolve an approved server-side file identifier.",
)
SHELL = Rule(
    "PYW005",
    "CWE-78",
    "high",
    "External data may reach a shell command",
    "Use a fixed executable and separate arguments with the shell disabled.",
)
HTTP_DESTINATION = Rule(
    "PYW006",
    "CWE-918",
    "high",
    "External data may select an HTTP destination",
    "Use a fixed destination or restrict destinations to approved hosts.",
)
DEBUG = Rule(
    "PYW007",
    "CWE-489",
    "medium",
    "Debug enabled in a settings module",
    "Keep Django DEBUG disabled in deployed environments.",
)
TLS = Rule(
    "PYW008",
    "CWE-295",
    "high",
    "TLS certificate verification disabled",
    "Keep certificate verification enabled and configure the trusted CA.",
)
RULES = {
    rule.id: rule
    for rule in (SQL, EVAL, PICKLE, PATH, SHELL, HTTP_DESTINATION, DEBUG, TLS)
}

HTTP_METHODS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "request"}
)
SHELL_APIS = frozenset(
    {
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
    }
)


def keyword(call: ast.Call, key: str) -> ast.expr | None:
    return next((item.value for item in call.keywords if item.arg == key), None)


def http_destination(name: str, call: ast.Call) -> ast.expr | None:
    package, _, method = name.rpartition(".")
    if name == "urllib.request.urlopen":
        return call.args[0] if call.args else keyword(call, "url")
    if package not in {"requests", "httpx"} or method not in HTTP_METHODS:
        return None
    explicit = keyword(call, "url")
    position = int(method == "request")
    if explicit is not None:
        return explicit
    if len(call.args) > position and not any(
        isinstance(arg, ast.Starred) for arg in call.args[: position + 1]
    ):
        return call.args[position]
    return None


def tls_disabled(name: str, call: ast.Call) -> ast.expr | None:
    if name.rpartition(".")[0] not in {"requests", "httpx"}:
        return None
    url = http_destination(name, call)
    if url is None or (
        isinstance(url, ast.Constant)
        and isinstance(url.value, str)
        and url.value.lower().startswith("http://")
    ):
        return None
    verify = keyword(call, "verify")
    return (
        verify if isinstance(verify, ast.Constant) and verify.value is False else None
    )


def debug_settings(tree: ast.Module, filename: str) -> Iterator[ast.expr]:
    path = PurePosixPath(filename)
    if path.name != "settings.py" and path.parent.name != "settings":
        return
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            targets = stmt.targets
        elif isinstance(stmt, ast.AnnAssign):
            targets = [stmt.target]
        else:
            continue
        if (
            isinstance(stmt.value, ast.Constant)
            and stmt.value.value is True
            and any(
                isinstance(item, ast.Name) and item.id == "DEBUG" for item in targets
            )
        ):
            yield stmt.value


def target(name: str, call: ast.Call) -> tuple[Rule, ast.expr] | None:
    if name in {"builtins.eval", "builtins.exec"}:
        rule, keywords = EVAL, {"source"}
    elif name in {"pickle.loads", "pickle.load", "_pickle.loads", "_pickle.load"}:
        rule, keywords = PICKLE, {"data", "file"}
    elif name in {"builtins.open", "io.open", "flask.send_file", "pathlib.Path"}:
        rule, keywords = PATH, {"file", "path_or_file"}
    elif name in {
        "django.db.connection.cursor.execute",
        "sqlite3.cursor.execute",
        "sqlite3.connection.execute",
        "sqlalchemy.text",
    }:
        rule, keywords = SQL, {"sql", "query", "statement", "text"}
    elif name == "os.system":
        rule, keywords = SHELL, {"command"}
    elif name in SHELL_APIS:
        shell = keyword(call, "shell")
        if not isinstance(shell, ast.Constant) or shell.value is not True:
            return None
        rule, keywords = SHELL, {"args"}
    else:
        destination = http_destination(name, call)
        if destination is None or isinstance(destination, ast.Starred):
            return None
        return HTTP_DESTINATION, destination
    argument = (
        call.args[0]
        if call.args
        else next((item.value for item in call.keywords if item.arg in keywords), None)
    )
    if argument is None or isinstance(argument, ast.Starred):
        return None
    return rule, argument


def structural(rule: Rule, node: ast.expr) -> bool:
    if rule in {SQL, PATH}:
        return isinstance(node, (ast.JoinedStr, ast.BinOp)) or (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "format"
        )
    return not isinstance(node, ast.Constant)
