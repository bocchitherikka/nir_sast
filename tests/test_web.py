"""HTTP contract checks and optional PostgreSQL integration checks."""

import os
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from websast.db import sessions
from websast.db.models import Scan, ScanInput
from websast.db.queue import claim, enqueue, finish
from websast.web import app, session_dependency
from websast.worker import run_once


def test_http_validation():
    app.dependency_overrides[session_dependency] = lambda: None
    try:
        with TestClient(app) as client:
            assert client.get("/health").json() == {"status": "ok"}
            assert (
                client.post(
                    "/api/scans", files={"file": ("sample.txt", b"pass")}
                ).status_code
                == 422
            )
            oversized = b"x" * (1_048_576 + 1)
            assert (
                client.post(
                    "/api/scans", files={"file": ("sample.py", oversized)}
                ).status_code
                == 413
            )
    finally:
        app.dependency_overrides.clear()


@pytest.mark.skipif(
    not os.getenv("WEBSAST_TEST_POSTGRES"), reason="requires migrated PostgreSQL"
)
def test_worker_and_history():
    with TestClient(app) as client:
        response = client.post(
            "/api/scans",
            files={"file": ("integration.py", b"eval(operation)")},
            data={"mode": "ast"},
        )
        assert response.status_code == 202
        scan_id = response.json()["id"]
        assert client.get(f"/api/scans/{scan_id}/report").status_code == 409
        for _ in range(20):
            run_once()
            if client.get(f"/api/scans/{scan_id}").json()["status"] == "complete":
                break
        assert client.get(f"/api/scans/{scan_id}").json()["status"] == "complete"
        findings = client.get(f"/api/scans/{scan_id}/findings").json()
        assert [item["rule_id"] for item in findings] == ["PYW002"]
        assert (
            client.get(f"/api/scans/{scan_id}/report?format=sarif").json()["version"]
            == "2.1.0"
        )
        assert "PYW002" in client.get(f"/scans/{scan_id}").text
    with TestClient(app) as restarted:
        assert restarted.get(f"/api/scans/{scan_id}").json()["name"] == "integration.py"


@pytest.mark.skipif(
    not os.getenv("WEBSAST_TEST_POSTGRES"), reason="requires migrated PostgreSQL"
)
def test_lease_fencing():
    with sessions().begin() as session:
        scan = enqueue(session, "lease.py", "ast", b"pass")
    with sessions().begin() as session:
        first = claim(session)
        assert first and first.id == scan.id
    with sessions().begin() as session:
        session.get(Scan, scan.id).lease_until = datetime.now(UTC) - timedelta(
            seconds=1
        )
    with sessions().begin() as session:
        second = claim(session)
        assert second and second.id == scan.id and second.token != first.token
        assert not finish(session, first, None)
        assert finish(session, second, None)
    with sessions()() as session:
        assert session.get(ScanInput, scan.id) is None


@pytest.mark.skipif(
    not os.getenv("WEBSAST_TEST_URL"), reason="requires running Compose services"
)
def test_live_compose():
    from time import monotonic, sleep

    import httpx

    with httpx.Client(
        base_url=os.environ["WEBSAST_TEST_URL"], follow_redirects=True
    ) as client:
        response = client.post(
            "/scans",
            files={
                "file": (
                    "compose.py",
                    b"from flask import request\nopen(request.args['name'])",
                )
            },
        )
        assert response.status_code == 200
        scan_id = response.url.path.rsplit("/", 1)[-1]
        deadline = monotonic() + 15
        while monotonic() < deadline:
            response = client.get(f"/api/scans/{scan_id}")
            if response.json()["status"] == "complete":
                break
            sleep(0.25)
        assert response.json()["status"] == "complete"
        assert "PYW004" in client.get(f"/scans/{scan_id}?rule_id=PYW004&severity=").text
        assert (
            "PYW004"
            not in client.get(f"/scans/{scan_id}?rule_id=PYW002").text.split(
                "<article>"
            )[-1]
        )
        report = client.get(f"/api/scans/{scan_id}/report?format=sarif").json()
        assert report["runs"][0]["results"][0]["ruleId"] == "PYW004"


@pytest.mark.parametrize("filename", ["demo/../bad.py", "/demo/bad.py", "bad.py"])
def test_folder_rejects_bad_path(filename):
    app.dependency_overrides[session_dependency] = lambda: None
    try:
        with TestClient(app) as client:
            response = client.post(
                "/api/projects", files=[("files", (filename, b"pass"))]
            )
            assert response.status_code == 422
    finally:
        app.dependency_overrides.clear()


@pytest.mark.parametrize(
    ("mode", "expected"), [("ast", ["sub/entry.py"]), ("flow", [])]
)
def test_folder_job(mode, expected):
    from uuid import uuid4

    from websast.db.project_input import pack_project
    from websast.db.queue import Job
    from websast.worker import analyze_job

    job = Job(
        uuid4(),
        uuid4(),
        "demo",
        mode,
        pack_project({"sub/entry.py": b"open('a' + 'b')", "other.py": b"pass"}),
    )
    report = analyze_job(job)
    assert report.status == "complete"
    assert report.processed == 2
    assert [finding.location.path for finding in report.findings] == expected


@pytest.mark.skipif(
    not os.getenv("WEBSAST_TEST_URL"), reason="requires running Compose services"
)
@pytest.mark.parametrize(
    ("mode", "expected"), [("ast", ["sub/entry.py"]), ("flow", [])]
)
def test_live_folder_upload(mode, expected):
    from time import monotonic, sleep

    import httpx

    with httpx.Client(base_url=os.environ["WEBSAST_TEST_URL"]) as client:
        response = client.post(
            "/api/projects",
            data={"mode": mode},
            files=[
                ("files", ("folder/sub/entry.py", b"open('a' + 'b')")),
                ("files", ("folder/entry.py", b"pass")),
                ("files", ("folder/message.txt", b"pass")),
            ],
        )
        assert response.status_code == 202
        scan_id = response.json()["id"]
        deadline = monotonic() + 15
        while monotonic() < deadline:
            response = client.get(f"/api/scans/{scan_id}")
            if response.json()["status"] in {"complete", "partial", "failed"}:
                break
            sleep(0.25)
        assert response.json()["name"] == "folder"
        assert response.json()["status"] == "complete"
        assert response.json()["statistics"]["processed"] == 2
        report = client.get(f"/api/scans/{scan_id}/report").json()
        assert [item["location"]["path"] for item in report["findings"]] == expected
