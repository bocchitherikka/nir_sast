"""Run queued analysis jobs using the same engine as the local CLI."""

import argparse
import logging
from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep

from sqlalchemy.exc import OperationalError

from .db import sessions
from .db.project_input import PROJECT_PREFIX, restore_project
from .db.queue import Job, claim, finish
from .engine import analyze, analyze_bytes
from .models import ScanOptions, ScanResult
from .reporting import payload

logger = logging.getLogger(__name__)


def analyze_job(job: Job) -> ScanResult:
    if not job.data.startswith(PROJECT_PREFIX):
        return analyze_bytes(job.data, job.name, ScanOptions(Path(job.name), job.mode))
    with TemporaryDirectory(prefix="websast-project-") as directory:
        path = Path(directory)
        restore_project(job.data, path)
        return analyze(ScanOptions(path, job.mode))


def run_once() -> bool:
    with sessions().begin() as session:
        job = claim(session)
    if job is None:
        return False
    try:
        report = payload(analyze_job(job))
    except Exception:  # noqa: BLE001 - mark a failed job without stopping the worker
        logger.error("Analysis failed for job %s", job.id)
        report = None
    with sessions().begin() as session:
        finish(session, job, report)
    return True


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    if args.once:
        run_once()
        return
    while True:
        try:
            if run_once():
                continue
        except OperationalError:
            logger.warning("PostgreSQL unavailable; retrying.")
        sleep(1)


if __name__ == "__main__":
    main()
