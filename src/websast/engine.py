"""Run static analysis over local inputs and produce a stable report."""

import ast

from . import project, syntax
from .flow import UNKNOWN, Value, Walker
from .models import Finding, ScanOptions, ScanResult
from .rules import DEBUG, Rule, debug_settings


def analyze_bytes(data: bytes, path: str, options: ScanOptions) -> ScanResult:
    result = ScanResult(options.mode, selected=1)
    if len(data) > options.max_bytes:
        result.issue("file_limit", "input", "Input exceeds the byte limit.", path)
        return result
    try:
        tree, lines = syntax.parse(data)
    except (SyntaxError, UnicodeError, LookupError, RecursionError, ValueError):
        result.issue("parse_error", "parse", "Cannot parse Python 3.12 source.", path)
        return result
    if sum(1 for _ in ast.walk(tree)) > options.max_nodes:
        result.issue("node_limit", "parse", "AST exceeds the node limit.", path)
        return result

    def locate(node: ast.expr):
        return syntax.location(node, path, lines)

    def report(rule: Rule, call: ast.expr, value: Value) -> None:
        if options.rules and rule.id not in options.rules:
            return
        result.findings.append(
            Finding(
                rule.id,
                rule.cwe,
                rule.severity,
                "high"
                if options.mode == "flow" and not value.approximate
                else "medium",
                rule.title,
                rule.recommendation,
                locate(call),
                value.traces if options.mode == "flow" else (),
            )
        )

    for setting in debug_settings(tree, path):
        report(DEBUG, setting, UNKNOWN)

    walker = Walker(options.mode, locate, report, options.max_steps)
    try:
        walker.run(tree)
    except (OverflowError, RecursionError):
        result.issue(
            "step_limit", "analysis", "Analysis reached a resource limit.", path
        )
    if walker.unsupported:
        result.issue(
            "coverage",
            "analysis",
            "Some syntax is outside the intraprocedural model.",
            path,
        )
    result.processed = int(result.status == "complete")
    by_site = {}
    for finding in result.findings:
        key = (finding.location, finding.rule_id)
        if key not in by_site or finding.confidence == "high":
            by_site[key] = finding
    result.findings = [by_site[key] for key in sorted(by_site)]
    return result


def analyze(options: ScanOptions) -> ScanResult:
    result = ScanResult(options.mode)
    try:
        for index, (path, name) in enumerate(
            project.discover(options.path, options.excludes)
        ):
            if index >= options.max_files:
                result.issue("file_count", "input", "File count limit reached.")
                break
            result.selected += 1
            try:
                data = project.read(path, options.max_bytes)
            except OSError:
                result.issue("read_error", "input", "Cannot read source file.", name)
                continue
            item = analyze_bytes(data, name, options)
            result.findings.extend(item.findings)
            result.diagnostics.extend(item.diagnostics)
            result.processed += item.processed
            if item.status == "partial":
                result.status = "partial"
    except (OSError, ValueError, RecursionError):
        result.issue("input_error", "input", "Cannot discover Python input.")
    result.findings.sort(key=lambda item: (item.location, item.rule_id))
    return result
