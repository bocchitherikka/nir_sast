"""Persistent scans, temporary uploads and normalized findings."""

from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import DateTime, ForeignKey, Index, String, Uuid, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (
        Index("ix_scans_queue", "status", "created_at", "id"),
        Index("ix_scans_history", "created_at", "id"),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(255))
    mode: Mapped[str] = mapped_column(String(4))
    status: Mapped[str] = mapped_column(String(8), default="queued")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lease_token: Mapped[UUID | None] = mapped_column(Uuid)
    attempts: Mapped[int] = mapped_column(default=0)
    summary: Mapped[dict[str, Any] | None] = mapped_column(JSONB)


class ScanInput(Base):
    __tablename__ = "scan_inputs"
    scan_id: Mapped[UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True
    )
    data: Mapped[bytes]


class StoredFinding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        Index(
            "ix_findings_scan_position", "scan_id", "path", "line", "column", "rule_id"
        ),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    path: Mapped[str]
    line: Mapped[int]
    column: Mapped[int]
    rule_id: Mapped[str] = mapped_column(String(6))
    severity: Mapped[str] = mapped_column(String(6))
    detail: Mapped[dict[str, Any]] = mapped_column(JSONB)
