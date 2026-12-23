"""Compare AST and flow on deterministic, inert source strings."""

import json
import resource
import sys
from pathlib import Path
from statistics import median
from time import perf_counter

from websast.engine import analyze_bytes
from websast.models import Mode, ScanOptions

PREAMBLE = {
    "PYW001": (
        "import sqlite3\ndb = sqlite3.connect(':memory:')",
        "db.execute({value})",
        "db.execute('SELECT ?', ({value},))",
    ),
    "PYW002": ("", "eval({value})", "str({value})"),
    "PYW003": ("import pickle", "pickle.loads({value})", "str({value})"),
    "PYW004": ("", "open({value})", "str({value})"),
}


def cases():
    for rule_id, (imports, sink, harmless) in PREAMBLE.items():
        for variant in range(10):
            # Keep source families together across development and control sets.
            partition = "development" if variant < 5 else "control"
            if partition == "development":
                prefix = "from flask import request\n"
                source = f"request.args['field{variant}']"
                indentation = ""
            else:
                prefix = "from django.http import HttpRequest\n"
                source = f"request.GET['field{variant}']"
                indentation = "    "
            prefix += imports + "\n"
            if indentation:
                prefix += "def view(request: HttpRequest):\n"
            for positive in (True, False):
                expression = (
                    source,
                    "value",
                    "f'{value}'",
                    "'prefix' + value",
                    "'{}'.format(value)",
                )[variant % 5]
                statement = (sink if positive else harmless).format(value=expression)
                code = (
                    prefix
                    + indentation
                    + f"value = {source}\n"
                    + indentation
                    + statement
                )
                yield partition, rule_id, positive, code.encode()


def measure(mode: Mode):
    report = {}
    for partition in ("development", "control"):
        rules = {}
        for rule_id in PREAMBLE:
            options = ScanOptions(Path("case.py"), mode, rules=(rule_id,))
            counts = dict.fromkeys(("tp", "fp", "fn", "unprocessed"), 0)
            for split, expected_rule, positive, code in cases():
                if split != partition or rule_id != expected_rule:
                    continue
                scan = analyze_bytes(code, "case.py", options)
                if scan.status != "complete":
                    counts["unprocessed"] += 1
                found = bool(scan.findings)
                counts["tp"] += int(positive and found)
                counts["fp"] += int(not positive and found)
                counts["fn"] += int(positive and not found)
            rules[rule_id] = metrics(counts)
        totals = {
            key: sum(item[key] for item in rules.values())
            for key in ("tp", "fp", "fn", "unprocessed")
        }
        report[partition] = {"rules": rules, "overall": metrics(totals)}
    return report


def metrics(counts):
    tp, fp, fn = (counts[key] for key in ("tp", "fp", "fn"))
    return {
        **counts,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
    }


def timings(mode: Mode):
    options = ScanOptions(Path("scale.py"), mode)
    result = {}
    for count in (1_000, 10_000, 100_000):
        module = b"def view():\n    value = 0\n    return value\n"
        data = (module * 333 + b"\n") * (count // 1_000)
        blocks = data.splitlines(keepends=True)
        samples = []
        for iteration in range(11):
            start = perf_counter()
            for index in range(0, len(blocks), 1_000):
                scan = analyze_bytes(
                    b"".join(blocks[index : index + 1_000]), "scale.py", options
                )
                if scan.status != "complete":
                    raise RuntimeError("Unexpected partial benchmark run.")
            elapsed = perf_counter() - start
            if iteration:
                samples.append(elapsed)
        result[str(count)] = {
            "median_seconds": median(samples),
            "files": count // 1_000,
        }
    return result


if __name__ == "__main__":
    print(
        json.dumps(
            {
                "ast": measure("ast"),
                "flow": measure("flow"),
                "timings": {mode: timings(mode) for mode in ("ast", "flow")},
                "process_peak_memory_bytes": resource.getrusage(
                    resource.RUSAGE_SELF
                ).ru_maxrss
                * (1 if sys.platform == "darwin" else 1024),
            },
            indent=2,
        )
    )
