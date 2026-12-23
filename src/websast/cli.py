"""Read CLI configuration, invoke the analyzer and write the report."""

import argparse
import sys
import tomllib
from pathlib import Path
from typing import cast

from .engine import analyze
from .models import Mode, ScanOptions
from .reporting import payload, render
from .rules import RULES

LEVELS = {"low": 1, "medium": 2, "high": 3}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="websast")
    command = parser.add_subparsers(dest="command", required=True).add_parser("scan")
    command.add_argument("path", type=Path)
    command.add_argument("--mode", choices=["ast", "flow"])
    command.add_argument("--format", choices=["text", "json", "sarif"])
    command.add_argument("--output", type=Path)
    command.add_argument("--exclude", action="append")
    command.add_argument("--rule", choices=sorted(RULES), action="append")
    command.add_argument("--fail-on", choices=LEVELS)
    args = parser.parse_args(argv)
    try:
        root = args.path if args.path.is_dir() else args.path.parent
        config = root / "pyproject.toml"
        settings = {}
        if config.is_file() and not config.is_symlink():
            with config.open("rb") as stream:
                settings = tomllib.load(stream).get("tool", {}).get("websast", {})
        if not isinstance(settings, dict):
            raise TypeError("Invalid [tool.websast] configuration.")
        mode = args.mode or settings.get("mode", "flow")
        style = args.format or settings.get("format", "text")
        threshold = args.fail_on or settings.get("fail-on", "high")
        rules = args.rule or settings.get("rules", [])
        excludes = args.exclude or settings.get("exclude", [])
        if (
            mode not in ("ast", "flow")
            or style not in ("text", "json", "sarif")
            or threshold not in ("low", "medium", "high")
            or not isinstance(rules, list)
            or not all(isinstance(rule, str) and rule in RULES for rule in rules)
            or not isinstance(excludes, list)
            or not all(isinstance(item, str) for item in excludes)
        ):
            raise ValueError("Invalid scan configuration.")
        result = analyze(
            ScanOptions(args.path, cast(Mode, mode), tuple(rules), tuple(excludes))
        )
        report = render(payload(result), style)
        if args.output:
            args.output.write_text(report, encoding="utf-8")
        else:
            sys.stdout.write(report)
    except (OSError, ValueError, TypeError, AttributeError) as error:
        print(f"websast: {error}", file=sys.stderr)
        return 2
    if result.status == "partial":
        return 2
    return int(
        any(LEVELS[item.severity] >= LEVELS[threshold] for item in result.findings)
    )


if __name__ == "__main__":
    raise SystemExit(main())
