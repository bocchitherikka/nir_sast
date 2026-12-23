"""Regression cases for defensive static analysis and report contracts."""

import json
from pathlib import Path

import pytest

from websast.cli import main
from websast.engine import analyze_bytes
from websast.models import ScanOptions
from websast.reporting import payload, sarif


def scan(source: str, mode="flow"):
    return analyze_bytes(
        source.encode(), "пример.py", ScanOptions(Path("пример.py"), mode)
    )


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("from flask import request\nopen(request.args['name'])", "PYW004"),
        (
            "from flask import request as req\nimport pickle as storage\nstorage.loads(req.get_json())",
            "PYW003",
        ),
        (
            "from django.http import HttpRequest\ndef view(request: HttpRequest):\n    eval(request.GET['operation'])",
            "PYW002",
        ),
        (
            "from django.db import connection\nfrom django.http import HttpRequest\ndef view(request):\n    cursor = connection.cursor()\n    cursor.execute(f'SELECT {request.GET[\"item\"]}')",
            "PYW001",
        ),
    ],
)
def test_detects_rule(source, expected):
    result = scan(source)
    assert result.status == "complete"
    assert [item.rule_id for item in result.findings] == [expected]
    assert result.findings[0].evidence


def test_overwrite_shadow_and_branch():
    source = """from flask import request
value = request.form['name']
if flag:
    value = 'safe'
open(value)
value = 'safe'
open(value)
def view(eval):
    eval(request.args['name'])
"""
    assert [item.location.line for item in scan(source).findings] == [5]


def test_unicode_and_sarif():
    result = scan("from flask import request\nимя = 1; open(request.args['name'])")
    assert result.findings[0].location.column == 10
    output = sarif(payload(result))
    first = output["runs"][0]
    assert first["columnKind"] == "unicodeCodePoints"
    assert first["results"][0]["codeFlows"]
    assert "%D0" in str(first["results"][0]["locations"])


def test_cli_partial_and_exit_codes(tmp_path, capsys):
    file = tmp_path / "ok.py"
    file.write_text("eval(operation)\n")
    assert main(["scan", str(file), "--mode", "ast", "--format", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["rule_id"] == "PYW002"
    assert main(["scan", str(file)]) == 0
    capsys.readouterr()
    (tmp_path / "bad.py").write_text("if\n")
    assert main(["scan", str(tmp_path), "--mode", "ast", "--format", "json"]) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["statistics"] == {"selected": 2, "processed": 1, "skipped": 1}


def test_cycles_and_parameterized_query():
    source = """import sqlite3
from flask import request
db = sqlite3.connect(':memory:')
value = 'safe'
while running:
    open(value)
    value = request.args['name']
db.execute('SELECT ?', (value,))
"""
    assert [item.rule_id for item in scan(source).findings] == ["PYW004"]


def test_local_bindings_mask_module_imports_before_assignment():
    result = scan(
        "from builtins import eval as operation\n"
        "def view():\n"
        "    operation(value)\n"
        "    operation = str\n",
        "ast",
    )
    assert not result.findings


def test_report_schema():
    from jsonschema import validate

    report = payload(scan("from flask import request\nopen(request.args['name'])"))
    validate(
        report,
        {
            "type": "object",
            "required": [
                "schema_version",
                "scanner_version",
                "status",
                "mode",
                "statistics",
                "findings",
                "diagnostics",
            ],
            "properties": {
                "schema_version": {"const": 1},
                "scanner_version": {"type": "string"},
                "status": {"enum": ["complete", "partial"]},
                "mode": {"enum": ["ast", "flow"]},
                "statistics": {
                    "type": "object",
                    "required": ["selected", "processed", "skipped"],
                    "additionalProperties": {"type": "integer", "minimum": 0},
                },
                "findings": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": [
                            "rule_id",
                            "cwe",
                            "severity",
                            "confidence",
                            "message",
                            "recommendation",
                            "location",
                            "evidence",
                        ],
                        "properties": {
                            "rule_id": {"pattern": "^PYW[0-9]{3}$"},
                            "severity": {"enum": ["low", "medium", "high"]},
                            "location": {
                                "type": "object",
                                "required": [
                                    "path",
                                    "line",
                                    "column",
                                    "end_line",
                                    "end_column",
                                ],
                            },
                        },
                    },
                },
                "diagnostics": {"type": "array"},
            },
        },
    )


def test_flow_trace_contains_assignment():
    result = scan(
        "from flask import request\n"
        "name = request.args['name']\n"
        "selected = name\n"
        "open(selected)\n"
    )
    assert [span.line for span in result.findings[0].evidence] == [2, 2, 3]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            (
                "from flask import request\nfrom subprocess import run as invoke\n"
                "invoke(request.args['operation'], shell=True)"
            ),
            ["PYW005"],
        ),
        (
            (
                "from flask import request\nfrom subprocess import run\n"
                "run(['demo', request.args['label']], shell=False)"
            ),
            [],
        ),
        (
            "from flask import request\nimport os\nos.system(request.args['operation'])",
            ["PYW005"],
        ),
        ("import os\nos.system('demo')", []),
        (
            (
                "from flask import request\nimport httpx as client\n"
                "client.request('GET', request.args['location'])"
            ),
            ["PYW006"],
        ),
        (
            (
                "from flask import request\nimport requests\n"
                "requests.get('https://example.test', params={'q': request.args['q']})"
            ),
            [],
        ),
        (
            (
                "from flask import request\nfrom urllib.request import urlopen\n"
                "urlopen(url=request.args['location'])"
            ),
            ["PYW006"],
        ),
        (
            (
                "from flask import request\nimport httpx\n"
                "httpx.get(url=request.args['location'], verify=False)"
            ),
            ["PYW006", "PYW008"],
        ),
    ],
)
@pytest.mark.parametrize("mode", ["ast", "flow"])
def test_shell_and_outbound_destination(source, expected, mode):
    result = scan(source, mode)
    assert result.status == "complete"
    assert [item.rule_id for item in result.findings] == expected


@pytest.mark.parametrize("mode", ["ast", "flow"])
@pytest.mark.parametrize(
    ("source", "path", "expected"),
    [
        ("DEBUG = True", "demo/settings.py", ["PYW007"]),
        ("DEBUG: bool = True", "demo/settings/local.py", ["PYW007"]),
        ("DEBUG = False", "demo/settings.py", []),
        ("DEBUG = True", "demo/other.py", []),
        ("def f():\n    DEBUG = True", "demo/settings.py", []),
        (
            "from requests import get\nget('https://example.test', verify=False)",
            "demo/views.py",
            ["PYW008"],
        ),
        (
            "import httpx\nhttpx.get('https://example.test', verify=True)",
            "demo/views.py",
            [],
        ),
        (
            "import requests\nrequests.get('http://example.test', verify=False)",
            "demo/views.py",
            [],
        ),
    ],
)
def test_settings_and_tls(mode, source, path, expected):
    options = ScanOptions(Path(path), mode)
    result = analyze_bytes(source.encode(), path, options)
    assert [item.rule_id for item in result.findings] == expected
