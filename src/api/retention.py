"""The 30-day retention purge (run from the API's sweeper loop, at most once an hour).

A scan or paste older than ``RETENTION_DAYS`` is deleted with everything it kept: its job row
(the database cascades its result and its script occurrences), then its artifact folder. Before a
job goes, a small expired-scan record is written in the same transaction (kind, target, options,
dates; nothing the scan found), so a bookmarked link can say the scan expired and offer to run it
again. Script bodies are shared between scans by hash, so a body is deleted only once no occurrence
refers to it and it hasn't been seen for ``BODY_GRACE`` (a scan that is writing it right now has
just touched it); its analyses and emulations go with it. Expired-scan records go after a year.
"""
import logging
import os
import shutil
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from sqlalchemy import delete, exists, select
from sqlalchemy.orm import Session

from ..database import models
from ..scanner.artifacts import resolve_task_folder

logger = logging.getLogger(__name__)

RETENTION_DAYS = int(os.getenv("RETENTION_DAYS", "30"))
BODY_GRACE = timedelta(hours=24)
EXPIRED_RECORD_DAYS = 365
BATCH = 500


def _options(job: models.ScanJob) -> dict:
    """What a rescan needs, read from the job and its result before they go."""
    metadata = (job.results.metadata_json if job.results is not None else None) or {}
    site = metadata.get("site") if isinstance(metadata.get("site"), dict) else {}
    variants = metadata.get("variants") if isinstance(metadata.get("variants"), list) else []
    return {
        "compare": job.kind == "url" and len(variants) > 1,
        "checkout": job.kind == "site" and site.get("checkout") is not None,
        "wordpress_mode": (site.get("wordpress") or {}).get("mode", "passive") if job.kind == "site" else "passive",
    }


def _expired_record(job: models.ScanJob, now: datetime) -> models.ExpiredScan:
    options = _options(job)
    return models.ExpiredScan(
        id=job.id,
        kind=job.kind or "url",
        # Pasted text has no target (its job's target_url is empty); a pasted URL keeps its URL.
        target_url=job.target_url or None,
        profile=job.profile,
        site_host=job.site_host,
        compare=options["compare"],
        checkout=options["checkout"],
        wordpress_mode=options["wordpress_mode"],
        created_at=job.created_at,
        expired_at=now,
    )


def _remove_folder(base_dir: str, job_id: str) -> None:
    try:
        path = resolve_task_folder(base_dir, job_id)
    except (ValueError, PermissionError):
        return
    shutil.rmtree(path, ignore_errors=True)


def _purge_jobs(session: Session, base_dir: str, cutoff: datetime, now: datetime) -> int:
    purged = 0
    while True:
        jobs: List[models.ScanJob] = (
            session.query(models.ScanJob)
            .filter(models.ScanJob.created_at < cutoff)
            .order_by(models.ScanJob.created_at)
            .limit(BATCH)
            .all()
        )
        if not jobs:
            return purged
        ids = [job.id for job in jobs]
        for job in jobs:
            session.merge(_expired_record(job, now))
        # Write the records, then forget the loaded jobs: the core DELETE below and the
        # database's cascades remove them, not the ORM.
        session.flush()
        session.expunge_all()
        session.execute(delete(models.ScanJob).where(models.ScanJob.id.in_(ids)))
        session.commit()
        for job_id in ids:
            _remove_folder(base_dir, job_id)
        purged += len(ids)


def _purge_orphan_bodies(session: Session, now: datetime) -> int:
    referenced = exists().where(models.ScanScript.sha256 == models.ScriptBody.sha256)
    removed = session.execute(
        delete(models.ScriptBody)
        .where(models.ScriptBody.last_seen_at < now - BODY_GRACE, ~referenced)
        .execution_options(synchronize_session=False)
    ).rowcount
    session.commit()
    return removed


def _purge_expired_records(session: Session, now: datetime) -> None:
    session.execute(
        delete(models.ExpiredScan)
        .where(models.ExpiredScan.expired_at < now - timedelta(days=EXPIRED_RECORD_DAYS))
        .execution_options(synchronize_session=False)
    )
    session.commit()


def _purge_stray_folders(session: Session, base_dir: str) -> None:
    """Artifact folders whose job row is gone (from before retention existed, or a lost delete)."""
    try:
        names = os.listdir(base_dir)
    except OSError:
        return
    for name in names:
        try:
            path = resolve_task_folder(base_dir, name)
        except (ValueError, PermissionError):
            continue
        if not os.path.isdir(path) or os.path.islink(path):
            continue
        if session.scalar(select(models.ScanJob.id).where(models.ScanJob.id == name)) is None:
            shutil.rmtree(path, ignore_errors=True)


def purge(session: Session, base_dir: str, now: Optional[datetime] = None, first_run: bool = False) -> int:
    """Run one purge; returns how many jobs it deleted."""
    now = now or datetime.now(timezone.utc)
    purged = _purge_jobs(session, base_dir, now - timedelta(days=RETENTION_DAYS), now)
    _purge_orphan_bodies(session, now)
    _purge_expired_records(session, now)
    if first_run:
        _purge_stray_folders(session, base_dir)
    if purged:
        logger.info("retention: deleted %d scans older than %d days", purged, RETENTION_DAYS)
    return purged
