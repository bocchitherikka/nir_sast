"""Local web application for uploading, viewing and exporting scans."""

from pathlib import Path
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import (
    Depends,
    FastAPI,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    UploadFile,
)
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import sessions
from ..db.models import Scan
from ..db.project_input import (
    MAX_FILE_BYTES,
    MAX_PROJECT_BYTES,
    MAX_PROJECT_FILES,
    PROJECT_PREFIX,
    included,
    pack_project,
    project_path,
)
from ..db.queue import enqueue, findings
from ..models import Mode, Severity
from ..reporting import render
from ..rules import RULES

PACKAGE = Path(__file__).resolve().parents[1]
app = FastAPI(
    title="websast",
    max_body_size=MAX_FILE_BYTES + 65_536,
    form_limits={"max_files": 1, "max_fields": 1},
)
app.mount("/static", StaticFiles(directory=PACKAGE / "static"), name="static")
templates = Jinja2Templates(directory=PACKAGE / "templates")


class Accepted(BaseModel):
    id: UUID
    status: Literal["queued"] = "queued"


def session_dependency():
    with sessions()() as session:
        yield session


DB = Annotated[Session, Depends(session_dependency)]
PageSize = Annotated[int, Query(ge=1, le=100)]
Offset = Annotated[int, Query(ge=0)]
PageSeverity = Literal["", "low", "medium", "high"]
ModeForm = Annotated[Mode, Form()]
InputFile = Annotated[UploadFile, File()]


def submit(file: UploadFile, mode: Mode, session: Session) -> Accepted:
    name = (file.filename or "").replace("\\", "/").rsplit("/", 1)[-1]
    if (
        not name.endswith(".py")
        or len(name) > 255
        or any(ord(char) < 32 for char in name)
    ):
        raise HTTPException(422, "Expected a Python .py file.")
    data = file.file.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise HTTPException(413, "File size exceeds 1 MiB.")
    if data.startswith(PROJECT_PREFIX):
        raise HTTPException(422, "Expected Python source.")
    scan = enqueue(session, name, mode, data)
    session.commit()
    return Accepted(id=scan.id)


def get_scan(session: Session, scan_id: UUID) -> Scan:
    scan = session.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(404, "Scan not found.")
    return scan


def describe(scan: Scan) -> dict[str, Any]:
    return {
        "id": scan.id,
        "name": scan.name,
        "mode": scan.mode,
        "status": scan.status,
        "created_at": scan.created_at,
        "started_at": scan.started_at,
        "finished_at": scan.finished_at,
        **(scan.summary or {}),
    }


def history(session: Session, limit: int, offset: int) -> list[Scan]:
    return list(
        session.scalars(
            select(Scan)
            .order_by(
                Scan.created_at.desc(),
                Scan.id.desc(),
            )
            .offset(offset)
            .limit(limit)
        )
    )


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/api/scans", status_code=202)
def create_api_scan(file: InputFile, session: DB, mode: ModeForm = "flow") -> Accepted:
    return submit(file, mode, session)


@app.post(
    "/api/projects",
    status_code=202,
    max_body_size=MAX_PROJECT_BYTES + MAX_PROJECT_FILES * 2048,
    form_limits={"max_files": MAX_PROJECT_FILES, "max_fields": 1},
)
def create_project(
    files: Annotated[list[UploadFile], File()], session: DB, mode: ModeForm = "flow"
) -> Accepted:
    sources: dict[str, bytes] = {}
    root = None
    size = 0
    try:
        for file in files:
            path = project_path(file.filename or "")
            if len(path.parts) < 2:
                raise ValueError("Expected paths inside one project folder.")
            if root is None:
                root = path.parts[0]
            if path.parts[0] != root:
                raise ValueError("Upload one project folder at a time.")
            relative = path.relative_to(root)
            if not included(relative):
                continue
            name = relative.as_posix()
            if name in sources:
                raise ValueError("Duplicate project path.")
            data = file.file.read(MAX_FILE_BYTES + 1)
            size += len(data)
            if len(data) > MAX_FILE_BYTES or size > MAX_PROJECT_BYTES:
                raise HTTPException(
                    413, "Use up to 1 MiB per file and 20 MiB per folder."
                )
            sources[name] = data
        if root is None or not sources:
            raise ValueError("The folder contains no Python files to scan.")
        payload = pack_project(sources)
    except ValueError as error:
        raise HTTPException(422, str(error)) from error
    scan = enqueue(session, root, mode, payload)
    session.commit()
    return Accepted(id=scan.id)


@app.get("/api/scans")
def list_scans(
    session: DB, limit: PageSize = 25, offset: Offset = 0
) -> list[dict[str, Any]]:
    return [describe(item) for item in history(session, limit, offset)]


@app.get("/api/scans/{scan_id}")
def scan_status(scan_id: UUID, session: DB) -> dict[str, Any]:
    return describe(get_scan(session, scan_id))


@app.get("/api/scans/{scan_id}/findings")
def scan_findings(
    scan_id: UUID,
    session: DB,
    rule_id: str | None = None,
    severity: Severity | None = None,
    limit: PageSize = 25,
    offset: Offset = 0,
):
    get_scan(session, scan_id)
    return findings(session, scan_id, rule_id, severity, limit, offset)


@app.get("/api/scans/{scan_id}/report")
def scan_report(
    scan_id: UUID, session: DB, format: Literal["json", "sarif"] = "json"
) -> Response:
    scan = get_scan(session, scan_id)
    if scan.status not in {"complete", "partial"} or scan.summary is None:
        raise HTTPException(409, "The scan has no report.")
    report = {**scan.summary, "findings": findings(session, scan.id)}
    return Response(
        render(report, format),
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="websast-{scan_id}.{format}"'
        },
    )


@app.get("/rules", response_class=HTMLResponse)
def rules_reference(request: Request) -> Response:
    return templates.TemplateResponse(request, "rules.html", {"rules": RULES})


@app.get("/", response_class=HTMLResponse)
def home(request: Request, session: DB, offset: Offset = 0) -> Response:
    items = history(session, 26, offset)
    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "scans": items[:25],
            "offset": offset,
            "more": len(items) > 25,
        },
    )


@app.post("/scans")
def create_page_scan(
    file: InputFile, session: DB, mode: ModeForm = "flow"
) -> RedirectResponse:
    result = submit(file, mode, session)
    return RedirectResponse(f"/scans/{result.id}", status_code=303)


def page_data(
    scan_id: UUID,
    session: Session,
    rule: str | None,
    severity: PageSeverity | None,
    offset: int,
) -> dict[str, Any]:
    scan = get_scan(session, scan_id)
    items = findings(session, scan_id, rule, severity, 26, offset)
    return {
        "scan": describe(scan),
        "findings": items[:25],
        "rule_id": rule or "",
        "severity": severity or "",
        "offset": offset,
        "more": len(items) > 25,
    }


@app.get("/scans/{scan_id}", response_class=HTMLResponse)
def scan_page(
    request: Request,
    scan_id: UUID,
    session: DB,
    rule_id: str | None = None,
    severity: PageSeverity | None = None,
    offset: Offset = 0,
) -> Response:
    return templates.TemplateResponse(
        request, "scan.html", page_data(scan_id, session, rule_id, severity, offset)
    )


@app.get("/scans/{scan_id}/fragment", response_class=HTMLResponse)
def scan_fragment(
    request: Request,
    scan_id: UUID,
    session: DB,
    rule_id: str | None = None,
    severity: PageSeverity | None = None,
    offset: Offset = 0,
) -> Response:
    return templates.TemplateResponse(
        request, "_result.html", page_data(scan_id, session, rule_id, severity, offset)
    )
