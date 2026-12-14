"""The client API (``/v1``): URL probes for programs holding a key, such as the QR proxy.

Every probe is a ``mobile-android`` probe compared across all profiles. A client reads a job only
through a ``client_scans`` row of its own; any other job ID, one that exists included, answers 404,
so IDs leak nothing. Reads give a compact verdict (``verdict.compact_result``) and never the raw
engine error, which may hold attacker text.
"""
import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

from fastapi import APIRouter, Depends, Header, HTTPException
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.exc import IntegrityError

from ..database import models
from ..database import session as db_session
from ..database.models import utcnow
from ..ratelimit import RedisCounter
from ..workers.celery_app import run_scan_worker
from .clients import authenticate
from .common import PROBE_URL_PATTERN, assert_public_host, normalize_probe_url, serialize_result
from .verdict import UNKNOWN, compact_result, verdict_of

router = APIRouter(prefix="/v1")

V1_PROFILE = "mobile-android"
POLL_AFTER_SECONDS = 5
FAILED_MESSAGE = "The scan could not be completed."
_UNFINISHED = ("queued", "running")

# A compared mobile-android result this young answers a request for the same URL, whoever asked.
REUSE_WINDOW = timedelta(minutes=int(os.getenv("REUSE_WINDOW_MINUTES", "30")))
# A queued or running job older than the sweeper's queued timeout is about to be failed; don't
# attach to it (main.QUEUED_JOB_TIMEOUT reads the same variable).
IN_FLIGHT_WINDOW = timedelta(minutes=int(os.getenv("QUEUED_JOB_TIMEOUT_MINUTES", "60")))
REUSE_CANDIDATES = 20

_counter: Optional[RedisCounter] = None


def get_counter():
    """The process-wide Redis counter for the client limits (tests override this dependency)."""
    global _counter
    if _counter is None:
        _counter = RedisCounter(os.getenv("REDIS_URL", "redis://localhost:6379/0"))
    return _counter


def require_client(authorization: Optional[str] = Header(None)) -> models.ApiClient:
    """The client whose ``Bearer`` key came with the request; 401 for anything else, alike."""
    key = None
    if authorization and authorization.startswith("Bearer "):
        key = authorization[len("Bearer "):].strip()
    db = db_session.SessionLocal()
    try:
        client = authenticate(db, key)
    finally:
        db.close()
    if client is None:
        raise HTTPException(status_code=401, detail="invalid_key")
    return client  # detached; its columns are loaded


class V1ScanRequest(BaseModel):
    # Validated exactly as POST /scan's url, plus a length cap (a QR code holds about 4 KB).
    url: str = Field(..., pattern=PROBE_URL_PATTERN, max_length=2048)
    fresh: bool = False

    @field_validator("url", mode="before")
    @classmethod
    def _default_https(cls, v):
        return normalize_probe_url(v)


def _iso(value) -> Optional[str]:
    if value is None:
        return None
    if value.tzinfo is None:  # SQLite drops the zone; stored values are UTC
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def _queued(job_id: str) -> dict:
    return {"scan_id": job_id, "status": "queued", "poll_after_seconds": POLL_AFTER_SECONDS}


def _url_jobs(db, url: str, since: datetime, statuses):
    # No index on target_url (long URLs break a btree in Postgres): created_at, which is indexed,
    # narrows the scan to the window first.
    return (
        db.query(models.ScanJob)
        .filter(models.ScanJob.created_at >= since, models.ScanJob.target_url == url,
                models.ScanJob.profile == V1_PROFILE, models.ScanJob.kind == "url",
                models.ScanJob.status.in_(statuses))
        .order_by(models.ScanJob.created_at.desc())
    )


def find_reusable(db, url: str, now: datetime) -> Optional[Tuple[models.ScanJob, str]]:
    """An existing job that can answer a request for ``url``: ``(job, "completed")`` for a compared
    result from the reuse window with a verdict other than unknown, else ``(job, "in_flight")`` for
    a probe of the URL that is queued or running. Any requester's job counts, the dashboard's too.
    The job row carries no compare flag, so an in-flight dashboard probe started without
    comparison is attached to as well."""
    for job in _url_jobs(db, url, now - REUSE_WINDOW, ("completed",)).limit(REUSE_CANDIDATES):
        res = job.results
        if res is None:
            continue
        meta = res.metadata_json or {}
        if not meta.get("variants"):  # not compared across profiles
            continue
        if verdict_of(job.status, res.malicious_score, meta) == UNKNOWN:
            continue
        return job, "completed"
    job = _url_jobs(db, url, now - IN_FLIGHT_WINDOW, _UNFINISHED).first()
    if job is not None:
        return job, "in_flight"
    return None


def _link_reused(db, client: models.ApiClient, job_id: str) -> None:
    """Give the caller a request row for a job it didn't start. A row it already has (a repeated
    request) is kept as it was."""
    existing = db.query(models.ClientScan).filter_by(client_id=client.id, job_id=job_id).one_or_none()
    if existing is not None:
        return
    db.add(models.ClientScan(client_id=client.id, job_id=job_id, reused=True))
    try:
        db.commit()
    except IntegrityError:  # the same client's simultaneous request made the row first
        db.rollback()


def _answer_reused(db, client: models.ApiClient, job: models.ScanJob, state: str) -> JSONResponse:
    _link_reused(db, client, job.id)
    if state == "completed":
        return JSONResponse(status_code=200, content={
            "scan_id": job.id, "status": "completed", "result": compact_result(job, job.results, True)})
    return JSONResponse(status_code=202, content={
        "scan_id": job.id, "status": job.status, "poll_after_seconds": POLL_AFTER_SECONDS})


def _submit(client: models.ApiClient, req: V1ScanRequest) -> JSONResponse:
    db = db_session.SessionLocal()
    try:
        if not req.fresh:
            found = find_reusable(db, req.url, utcnow())
            if found is not None:
                return _answer_reused(db, client, *found)
        return _create_and_dispatch(db, client, req)
    finally:
        db.close()


def _create_and_dispatch(db, client: models.ApiClient, req: V1ScanRequest) -> JSONResponse:
    job_id = str(uuid.uuid4())
    job = models.ScanJob(id=job_id, target_url=req.url, profile=V1_PROFILE, kind="url",
                         client_id=client.id, status="queued")
    db.add(job)
    db.flush()  # the job row first: no relationship orders the link's insert after it
    db.add(models.ClientScan(client_id=client.id, job_id=job_id, reused=False))
    db.commit()
    try:
        run_scan_worker.delay(job_id, req.url, V1_PROFILE, None, True)
    except Exception as exc:  # broker down etc. - don't leave a phantom "queued" job
        job.status = "failed"
        job.error = f"Could not dispatch scan: {exc}"[:500]
        db.commit()
        raise HTTPException(status_code=503, detail="queue_unavailable", headers={"Retry-After": "30"})
    return JSONResponse(status_code=202, content=_queued(job_id))


@router.post("/scans", status_code=202)
async def submit_scan(req: V1ScanRequest, client: models.ApiClient = Depends(require_client)):
    await assert_public_host(req.url)  # async DNS lookup
    return await run_in_threadpool(_submit, client, req)  # sync DB + broker publish


def _own_scan(db, client: models.ApiClient, scan_id: str):
    """The caller's request row and its job, or 404. A job the retention purge deleted is 404 too
    (its row goes with it by cascade); the dashboard's 410 isn't exposed here."""
    link = db.query(models.ClientScan).filter_by(client_id=client.id, job_id=scan_id).one_or_none()
    job = db.get(models.ScanJob, scan_id) if link is not None else None
    if job is None:
        raise HTTPException(status_code=404, detail="not_found")
    return link, job


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str, client: models.ApiClient = Depends(require_client)):
    db = db_session.SessionLocal()
    try:
        link, job = _own_scan(db, client, scan_id)
        return {
            "scan_id": job.id,
            "status": job.status,
            "url": job.target_url,
            "submitted_at": _iso(link.requested_at),
            "result": compact_result(job, job.results, link.reused),
            "error": FAILED_MESSAGE if job.status == "failed" else None,
        }
    finally:
        db.close()


@router.get("/scans/{scan_id}/report")
def get_report(scan_id: str, client: models.ApiClient = Depends(require_client)):
    db = db_session.SessionLocal()
    try:
        _link, job = _own_scan(db, client, scan_id)
        if job.status in _UNFINISHED:
            raise HTTPException(status_code=409, detail="not_finished")
        if job.results is None:  # failed before a result was written
            raise HTTPException(status_code=409, detail="no_report")
        return serialize_result(job.results)
    finally:
        db.close()
