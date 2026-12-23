"""Track local bindings and external data through structured control flow.
Used by engine.py for both AST checks and intraprocedural flow checks.
"""

import ast
from collections.abc import Callable
from dataclasses import dataclass

from .models import Location, Mode
from .rules import TLS, Rule, structural, target, tls_disabled


@dataclass(frozen=True)
class Value:
    name: str = ""
    traces: tuple[Location, ...] = ()
    approximate: bool = False


UNKNOWN = Value()
BUILTINS = {"eval", "exec", "open"}
REQUEST = {"flask.request", "django.request"}
SOURCE = {
    "flask.request.args",
    "flask.request.form",
    "django.request.GET",
    "django.request.POST",
    "django.request.body",
}
State = dict[str, Value]
Reporter = Callable[[Rule, ast.Call, Value], None]


def combined(*values: Value) -> Value:
    candidates = [value.traces for value in values if value.traces]
    trace = min(candidates, key=lambda chain: (len(chain), chain)) if candidates else ()
    return Value(traces=trace, approximate=any(value.approximate for value in values))


def merge(*states: State) -> State:
    result = {}
    for key in set().union(*states):
        values = [state.get(key, UNKNOWN) for state in states]
        name = (
            values[0].name
            if all(item.name == values[0].name for item in values)
            else ""
        )
        mixed = combined(*values)
        result[key] = Value(name, mixed.traces, mixed.approximate)
    return result


@dataclass
class Paths:
    normal: State | None
    breaks: State | None = None
    continues: State | None = None


def join(a: State | None, b: State | None) -> State | None:
    if a is None:
        return b
    if b is None:
        return a
    return merge(a, b)


class LocalNames(ast.NodeVisitor):
    """Collect Python local bindings without descending into nested scopes."""

    def __init__(self) -> None:
        self.names: set[str] = set()
        self.external: set[str] = set()

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.names.add(node.id)

    def visit_Import(self, node: ast.Import) -> None:
        self.names.update(
            alias.asname or alias.name.split(".")[0] for alias in node.names
        )

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        self.names.update(alias.asname or alias.name for alias in node.names)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.names.add(node.name)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.names.add(node.name)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.names.add(node.name)

    def visit_Global(self, node: ast.Global) -> None:
        self.external.update(node.names)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        self.external.update(node.names)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        pass

    def visit_ListComp(self, node: ast.ListComp) -> None:
        pass

    def visit_SetComp(self, node: ast.SetComp) -> None:
        pass

    def visit_DictComp(self, node: ast.DictComp) -> None:
        pass

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        pass


class Walker:
    def __init__(
        self,
        mode: Mode,
        locate: Callable[[ast.expr], Location],
        report: Reporter,
        limit: int,
    ):
        self.mode = mode
        self.locate = locate
        self.report = report
        self.remaining = limit
        self.unsupported = False

    def tick(self) -> None:
        self.remaining -= 1
        if self.remaining < 0:
            raise OverflowError("Control-flow step limit exceeded.")

    def eval(self, expr: ast.expr, state: State, emit: bool) -> Value:
        self.tick()
        if isinstance(expr, ast.Name):
            return state.get(
                expr.id,
                Value(f"builtins.{expr.id}") if expr.id in BUILTINS else UNKNOWN,
            )
        if isinstance(expr, ast.Attribute):
            base = self.eval(expr.value, state, emit)
            name = f"{base.name}.{expr.attr}" if base.name else ""
            if name in SOURCE:
                return Value(name, (self.locate(expr),))
            return Value(name, base.traces, base.approximate)
        if isinstance(expr, ast.Call):
            name = self.eval(expr.func, state, emit).name
            args = {arg: self.eval(arg, state, emit) for arg in expr.args}
            args.update(
                {kw.value: self.eval(kw.value, state, emit) for kw in expr.keywords}
            )
            if emit and tls_disabled(name, expr) is not None:
                self.report(TLS, expr, UNKNOWN)
            check = target(name, expr)
            if emit and check is not None:
                rule, arg = check
                value = args[arg]
                if (self.mode == "flow" and value.traces) or (
                    self.mode == "ast" and structural(rule, arg)
                ):
                    self.report(rule, expr, value)
            if name == "flask.request.get_json":
                return Value(traces=(self.locate(expr),))
            if name in {
                "django.db.connection.cursor",
                "sqlite3.connect",
                "sqlite3.connection.cursor",
            }:
                return Value(
                    {
                        "sqlite3.connect": "sqlite3.connection",
                        "sqlite3.connection.cursor": "sqlite3.cursor",
                    }.get(name, name)
                )
            base = (
                self.eval(expr.func.value, state, False)
                if isinstance(expr.func, ast.Attribute)
                else UNKNOWN
            )
            mixed = combined(base, *args.values())
            known = name.endswith((".get", ".format")) or (
                isinstance(expr.func, ast.Attribute)
                and expr.func.attr in {"get", "format"}
            )
            return Value(
                traces=mixed.traces,
                approximate=mixed.approximate or bool(mixed.traces and not known),
            )
        if isinstance(
            expr,
            (
                ast.Lambda,
                ast.ListComp,
                ast.SetComp,
                ast.DictComp,
                ast.GeneratorExp,
                ast.NamedExpr,
            ),
        ):
            self.unsupported = True
        values = [
            self.eval(child, state, emit)
            for child in ast.iter_child_nodes(expr)
            if isinstance(child, ast.expr)
        ]
        return combined(*values)

    def bind(self, node: ast.expr, value: Value, state: State) -> None:
        if isinstance(node, ast.Name):
            if value.traces:
                span = self.locate(node)
                if span not in value.traces and len(value.traces) < 16:
                    value = Value(value.name, (*value.traces, span), value.approximate)
            state[node.id] = value
        elif isinstance(node, (ast.Tuple, ast.List)):
            for child in node.elts:
                self.bind(child, value, state)

    def block(self, body: list[ast.stmt], state: State, emit: bool = True) -> Paths:
        paths = Paths(state.copy())
        for stmt in body:
            if paths.normal is None:
                break
            step = self.statement(stmt, paths.normal, emit)
            paths = Paths(
                step.normal,
                join(paths.breaks, step.breaks),
                join(paths.continues, step.continues),
            )
        return paths

    def loop(
        self, stmt: ast.For | ast.AsyncFor | ast.While, state: State, emit: bool
    ) -> Paths:
        head = state
        while True:
            self.tick()
            inner = head.copy()
            if isinstance(stmt, ast.While):
                self.eval(stmt.test, head, False)
            else:
                self.bind(stmt.target, self.eval(stmt.iter, state, False), inner)
            paths = self.block(stmt.body, inner, False)
            back = join(paths.normal, paths.continues)
            updated = state if back is None else merge(state, back)
            if updated == head:
                break
            head = updated
        if isinstance(stmt, ast.While):
            self.eval(stmt.test, head, emit)
        else:
            self.eval(stmt.iter, state, emit)
        body = self.block(stmt.body, inner, emit)
        other = self.block(stmt.orelse, head, emit)
        return Paths(join(other.normal, body.breaks), other.breaks, other.continues)

    def statement(self, stmt: ast.stmt, state: State, emit: bool) -> Paths:
        self.tick()
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                local = alias.asname or alias.name.split(".")[0]
                state[local] = Value(alias.name if alias.asname else local)
        elif isinstance(stmt, ast.ImportFrom):
            for alias in stmt.names:
                name = (
                    f"{stmt.module}.{alias.name}"
                    if not stmt.level and stmt.module
                    else ""
                )
                state[alias.asname or alias.name] = Value(name)
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            value = (
                self.eval(stmt.value, state, emit)
                if stmt.value is not None
                else UNKNOWN
            )
            if isinstance(stmt, ast.AugAssign):
                value = combined(self.eval(stmt.target, state, emit), value)
            for item in stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]:
                self.bind(item, value, state)
        elif isinstance(stmt, ast.If):
            self.eval(stmt.test, state, emit)
            left = self.block(stmt.body, state, emit)
            right = self.block(stmt.orelse, state, emit)
            return Paths(
                join(left.normal, right.normal),
                join(left.breaks, right.breaks),
                join(left.continues, right.continues),
            )
        elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            return self.loop(stmt, state, emit)
        elif isinstance(stmt, ast.Break):
            return Paths(None, breaks=state)
        elif isinstance(stmt, ast.Continue):
            return Paths(None, continues=state)
        elif isinstance(stmt, (ast.Return, ast.Raise)):
            for child in ast.iter_child_nodes(stmt):
                if isinstance(child, ast.expr):
                    self.eval(child, state, emit)
            return Paths(None)
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            state[stmt.name] = UNKNOWN
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for resource in stmt.items:
                value = self.eval(resource.context_expr, state, emit)
                if resource.optional_vars is not None:
                    self.bind(resource.optional_vars, value, state)
            return self.block(stmt.body, state, emit)
        elif isinstance(
            stmt, (ast.Try, ast.TryStar, ast.Match, ast.Global, ast.Nonlocal)
        ):
            self.unsupported = True
        else:
            for child in ast.iter_child_nodes(stmt):
                if isinstance(child, ast.expr):
                    self.eval(child, state, emit)
        return Paths(state)

    def run(self, tree: ast.Module) -> None:
        module = self.block(tree.body, {}).normal or {}
        django = any(value.name.startswith("django.") for value in module.values())
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            args = node.args
            parameters = [*args.posonlyargs, *args.args, *args.kwonlyargs]
            parameters.extend(
                arg for arg in (args.vararg, args.kwarg) if arg is not None
            )
            locals_ = LocalNames()
            for statement in node.body:
                locals_.visit(statement)
            local_names = locals_.names - locals_.external
            state = module | dict.fromkeys(local_names, UNKNOWN)
            state.update({arg.arg: UNKNOWN for arg in parameters})
            if django and parameters:
                first = (
                    parameters[1]
                    if parameters[0].arg in {"self", "cls"} and len(parameters) > 1
                    else parameters[0]
                )
                if first.arg == "request" or (
                    first.annotation is not None
                    and self.eval(first.annotation, module, False).name
                    == "django.http.HttpRequest"
                ):
                    state[first.arg] = Value("django.request")
            self.block(node.body, state)
