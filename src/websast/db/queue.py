"""Claim and finish scan jobs with fenced, short PostgreSQL transactions."""

from dataclasses import dataclass
from datetime import timedelta
from typing import Any, cast
from uuid import UUID, uuid4

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from ..models import Mode
from .models import Scan, ScanInput, StoredFinding

LEASE = timedelta(minutes=2)


@dataclass(frozen=True)
class Job:
    id: UUID
    token: UUID
    name: str
    mode: Mode
    data: bytes


def enqueue(session: Session, name: str, mode: Mode, data: bytes) -> Scan:
    scan = Scan(name=name, mode=mode)
    session.add(scan)
    session.flush()
    session.add(ScanInput(scan_id=scan.id, data=data))
    return scan


def claim(session: Session) -> Job | None:
    now = session.execute(select(func.clock_timestamp())).scalar_one()
    candidates = (
        select(Scan)
        .where(
            (Scan.status == "queued")
            | ((Scan.status == "running") & (Scan.lease_until <= now))
        )
        .order_by(Scan.created_at, Scan.id)
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    scan = session.scalar(candidates)
    if scan is None:
        return None
    source = session.get(ScanInput, scan.id)
    if scan.attempts >= 2 or source is None:
        failure(session, scan, "The scan could not be completed.")
        return None
    scan.status = "running"
    scan.attempts += 1
    scan.started_at = now
    scan.lease_until = now + LEASE
    scan.lease_token = uuid4()
    return Job(scan.id, scan.lease_token, scan.name, cast(Mode, scan.mode), source.data)


def failure(session: Session, scan: Scan, message: str) -> None:
    scan.status = "failed"
    scan.summary = {
        "diagnostics": [{"code": "worker_error", "stage": "worker", "message": message}]
    }
    terminal(session, scan)


def terminal(session: Session, scan: Scan) -> None:
    scan.finished_at = session.execute(select(func.clock_timestamp())).scalar_one()
    scan.lease_until = None
    scan.lease_token = None
    session.execute(delete(ScanInput).where(ScanInput.scan_id == scan.id))


def finish(session: Session, job: Job, report: dict[str, Any] | None) -> bool:
    scan = session.scalar(
        select(Scan)
        .where(
            Scan.id == job.id,
            Scan.status == "running",
            Scan.lease_token == job.token,
            Scan.lease_until > func.clock_timestamp(),
        )
        .with_for_update()
    )
    if scan is None:
        return False
    if report is None:
        failure(session, scan, "The worker could not analyze this input.")
        return True
    scan.summary = {key: value for key, value in report.items() if key != "findings"}
    scan.status = report["status"]
    for item in report["findings"]:
        pos = item["location"]
        session.add(
            StoredFinding(
                scan_id=scan.id,
                path=pos["path"],
                line=pos["line"],
                column=pos["column"],
                rule_id=item["rule_id"],
                severity=item["severity"],
                detail=item,
            )
        )
    terminal(session, scan)
    return True


def findings(
    session: Session,
    scan_id: UUID,
    rule: str | None = None,
    severity: str | None = None,
    limit: int | None = None,
    offset: int = 0,
):
    query = select(StoredFinding.detail).where(StoredFinding.scan_id == scan_id)
    if rule:
        query = query.where(StoredFinding.rule_id == rule)
    if severity:
        query = query.where(StoredFinding.severity == severity)
    query = query.order_by(
        StoredFinding.path,
        StoredFinding.line,
        StoredFinding.column,
        StoredFinding.rule_id,
        StoredFinding.id,
    )
    return list(session.scalars(query.offset(offset).limit(limit)))
