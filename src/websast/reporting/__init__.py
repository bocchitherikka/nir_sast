"""Serialize the shared result contract into text, JSON and SARIF."""

import json
from dataclasses import asdict
from typing import Any
from urllib.parse import quote

from .. import __version__
from ..models import ScanResult
from ..rules import RULES


def payload(result: ScanResult) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "scanner_version": __version__,
        "mode": result.mode,
        "status": result.status,
        "statistics": {
            "selected": result.selected,
            "processed": result.processed,
            "skipped": result.selected - result.processed,
        },
        "findings": [asdict(item) for item in result.findings],
        "diagnostics": [asdict(item) for item in result.diagnostics],
    }


def physical(span: dict[str, Any]) -> dict[str, Any]:
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": quote(span["path"], safe="/")},
            "region": {
                "startLine": span["line"],
                "startColumn": span["column"],
                "endLine": span["end_line"],
                "endColumn": span["end_column"],
            },
        },
    }


def sarif(report: dict[str, Any]) -> dict[str, Any]:
    results = []
    levels = {"high": "error", "medium": "warning", "low": "note"}
    for item in report["findings"]:
        finding = {
            "ruleId": item["rule_id"],
            "level": levels[item["severity"]],
            "message": {"text": f"{item['message']}. {item['recommendation']}"},
            "locations": [physical(item["location"])],
            "properties": {"confidence": item["confidence"], "cwe": item["cwe"]},
        }
        if item["evidence"]:
            finding["codeFlows"] = [
                {
                    "threadFlows": [
                        {
                            "locations": [
                                {"location": physical(span)}
                                for span in [*item["evidence"], item["location"]]
                            ]
                        }
                    ]
                }
            ]
        results.append(finding)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "columnKind": "unicodeCodePoints",
                "tool": {
                    "driver": {
                        "name": "websast",
                        "version": __version__,
                        "rules": [
                            {
                                "id": rule.id,
                                "shortDescription": {"text": rule.title},
                                "properties": {"cwe": rule.cwe},
                            }
                            for rule in RULES.values()
                        ],
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": report["status"] == "complete",
                        "toolExecutionNotifications": [
                            {
                                "descriptor": {"id": item["code"]},
                                "level": "warning",
                                "message": {"text": item["message"]},
                            }
                            for item in report["diagnostics"]
                        ],
                    }
                ],
            }
        ],
    }


def render(report: dict[str, Any], format_name: str) -> str:
    if format_name != "text":
        return (
            json.dumps(
                sarif(report) if format_name == "sarif" else report,
                ensure_ascii=False,
                indent=2,
            )
            + "\n"
        )
    lines = []
    for item in report["findings"]:
        location = item["location"]
        lines.append(
            f"{location['path']}:{location['line']}:{location['column']} "
            f"{item['rule_id']} [{item['severity']}] {item['message']}. "
            f"{item['recommendation']}"
        )
    for item in report["diagnostics"]:
        lines.append(f"{item['path'] or 'scan'}: {item['code']} — {item['message']}")
    return (
        "\n".join(
            [*lines, f"{len(report['findings'])} finding(s). Scan {report['status']}."]
        )
        + "\n"
    )
