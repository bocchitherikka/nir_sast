"""Shared scan contracts used by the analyzer, CLI and web worker."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

Mode = Literal["ast", "flow"]
Severity = Literal["low", "medium", "high"]
Status = Literal["complete", "partial"]


@dataclass(frozen=True, order=True)
class Location:
    path: str
    line: int
    column: int
    end_line: int
    end_column: int


@dataclass(frozen=True)
class Finding:
    rule_id: str
    cwe: str
    severity: Severity
    confidence: str
    message: str
    recommendation: str
    location: Location
    evidence: tuple[Location, ...] = ()


@dataclass(frozen=True)
class Diagnostic:
    code: str
    stage: str
    message: str
    path: str | None = None


@dataclass(frozen=True)
class ScanOptions:
    path: Path
    mode: Mode = "flow"
    rules: tuple[str, ...] = ()
    excludes: tuple[str, ...] = ()
    max_files: int = 10_000
    max_bytes: int = 1_048_576
    max_nodes: int = 100_000
    max_steps: int = 50_000


@dataclass
class ScanResult:
    mode: Mode
    status: Status = "complete"
    selected: int = 0
    processed: int = 0
    findings: list[Finding] = field(default_factory=list)
    diagnostics: list[Diagnostic] = field(default_factory=list)

    def issue(
        self, code: str, stage: str, message: str, path: str | None = None
    ) -> None:
        self.status = "partial"
        self.diagnostics.append(Diagnostic(code, stage, message, path))
