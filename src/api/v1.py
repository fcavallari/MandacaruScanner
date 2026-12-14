"""The client API (``/v1``): URL probes for programs holding a key, such as the QR proxy.

Every probe is a ``mobile-android`` probe compared across all profiles. A client reads a job only
through a ``client_scans`` row of its own; any other job ID, one that exists included, answers 404,
so IDs leak nothing. Reads give a compact verdict (``verdict.compact_result``) and never the raw
engine error, which may hold attacker text.
"""
import math
import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional, Tuple

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, text
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import joinedload

from ..database import models
from ..database import session as db_session
from ..database.models import utcnow
from ..ratelimit import LimitUnavailable, RedisCounter, hit, peek
from ..workers.celery_app import run_scan_worker
from .clients import LIMIT_FIELDS, authenticate
from .common import (
    PROBE_URL_PATTERN, QUEUED_JOB_TIMEOUT, assert_public_host, normalize_probe_url, serialize_result,
)
from .verdict import SAFE, UNFINISHED, UNKNOWN, compact_result, verdict_of

router = APIRouter(prefix="/v1")

V1_PROFILE = "mobile-android"
POLL_AFTER_SECONDS = 5
FAILED_MESSAGE = "The scan could not be completed."

# A compared mobile-android result this young answers a request for the same URL, whoever asked.
REUSE_WINDOW = timedelta(minutes=int(os.getenv("REUSE_WINDOW_MINUTES", "30")))
# A safe result is reused only this long after its page was read (0: never). Anyone can probe a
# link while it is harmless and then switch it; a reused "safe" would hand that old page to
# everyone else. A bad verdict can't be planted that way, so it keeps REUSE_WINDOW.
SAFE_REUSE_WINDOW = timedelta(minutes=int(os.getenv("REUSE_SAFE_WINDOW_MINUTES", "0")))
# A queued or running job older than the sweeper's queued timeout is about to be failed; don't
# attach to it.
IN_FLIGHT_WINDOW = QUEUED_JOB_TIMEOUT
REUSE_CANDIDATES = 20

# Per-client limits: the client's override column, else V1_<NAME> from the environment, else these.
DEFAULT_LIMITS = {"max_in_flight": 5, "probes_per_hour": 200, "submits_per_minute": 120,
                  "reads_per_minute": 1200}
# More URL probes than this waiting in the queue and /v1 starts no new ones, so client traffic
# can't push dashboard probes past the sweeper's queued timeout. Reused results are still served.
MAX_QUEUE_DEPTH_FOR_CLIENTS = int(os.getenv("MAX_QUEUE_DEPTH_FOR_CLIENTS", "20"))
IN_FLIGHT_RETRY_S = 30
BUSY_RETRY_S = 60
UNAVAILABLE_RETRY_S = 30
_HOUR = timedelta(hours=1)

_counter: Optional[RedisCounter] = None


class Refused(Exception):
    """A /v1 refusal whose body is more than a ``detail`` string; answered with a Retry-After."""

    def __init__(self, status_code: int, body: dict, retry_after: int) -> None:
        super().__init__(body.get("detail"))
        self.status_code = status_code
        self.body = body
        self.retry_after = retry_after


def refused_response(_request: Request, exc: Refused) -> JSONResponse:
    """The app's exception handler for ``Refused`` (registered in main)."""
    return JSONResponse(status_code=exc.status_code, content=exc.body,
                        headers={"Retry-After": str(exc.retry_after)})


def _rate_limited(limit: str, retry_after: int) -> Refused:
    return Refused(429, {"detail": "rate_limited", "limit": limit, "retry_after": retry_after}, retry_after)


def _limits_unavailable() -> Refused:
    # Redis can't be reached: refuse rather than let requests through unlimited.
    return Refused(503, {"detail": "limits_unavailable"}, UNAVAILABLE_RETRY_S)


def limits_for(client: models.ApiClient) -> Dict[str, int]:
    out = {}
    for field in LIMIT_FIELDS:
        override = getattr(client, field)
        out[field] = override if override is not None else int(
            os.getenv("V1_" + field.upper(), str(DEFAULT_LIMITS[field])))
    return out


def _counter_name(client: models.ApiClient, kind: str) -> str:
    return f"v1:{client.id}:{kind}"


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


def _charge(counter, client: models.ApiClient, kind: str, limit: str) -> None:
    try:
        retry_after = hit(counter, _counter_name(client, kind), limits_for(client)[limit], 60)
    except LimitUnavailable:
        raise _limits_unavailable()
    if retry_after is not None:
        raise _rate_limited(limit, retry_after)


def charge_submit(client: models.ApiClient = Depends(require_client), counter=Depends(get_counter)):
    """Count a submission against ``submits_per_minute``: every one, reused or not, before any URL
    or DNS work."""
    _charge(counter, client, "submit", "submits_per_minute")
    return client


def charge_read(client: models.ApiClient = Depends(require_client), counter=Depends(get_counter)):
    """Count a read against ``reads_per_minute``, apart from submissions, so polling can't lock out
    new scans."""
    _charge(counter, client, "read", "reads_per_minute")
    return client


class V1ScanRequest(BaseModel):
    # Validated exactly as POST /scan's url, plus a length cap (a QR code holds about 4 KB).
    url: str = Field(..., pattern=PROBE_URL_PATTERN, max_length=2048)
    fresh: bool = False

    @field_validator("url", mode="before")
    @classmethod
    def _default_https(cls, v):
        return normalize_probe_url(v)


def _as_utc(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)  # SQLite drops it


def _iso(value: Optional[datetime]) -> Optional[str]:
    return _as_utc(value).isoformat() if value is not None else None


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
    result from the reuse window with a verdict other than unknown (a safe one only if its page was
    read within ``SAFE_REUSE_WINDOW``), else ``(job, "in_flight")`` for
    a probe of the URL that is queued or running. Any requester's job counts, the dashboard's too.
    The job row carries no compare flag, so an in-flight dashboard probe started without
    comparison is attached to as well."""
    candidates = (_url_jobs(db, url, now - REUSE_WINDOW, ("completed",))
                  .options(joinedload(models.ScanJob.results)).limit(REUSE_CANDIDATES))
    for job in candidates:
        res = job.results
        if res is None:
            continue
        meta = res.metadata_json or {}
        if not meta.get("variants"):  # not compared across profiles
            continue
        verdict = verdict_of(job.status, res.malicious_score, meta)
        if verdict == UNKNOWN:
            continue
        # Counted from the result row, written when the page was read, not from the job: a probe
        # that waited in the queue would otherwise use up the window before it ran.
        if verdict == SAFE and (not SAFE_REUSE_WINDOW or res.created_at is None
                                or _as_utc(res.created_at) < now - SAFE_REUSE_WINDOW):
            continue
        return job, "completed"
    job = _url_jobs(db, url, now - IN_FLIGHT_WINDOW, UNFINISHED).first()
    if job is not None:
        return job, "in_flight"
    return None


def _link_reused(db, client: models.ApiClient, job_id: str) -> bool:
    """Give the caller a request row for a job it didn't start, and return that row's ``reused``.
    A row it already has (a repeated request, or its own probe) is kept as it was, so a client
    that resubmits a URL it probed itself still reads ``reused: false``."""
    def existing():
        return db.query(models.ClientScan).filter_by(client_id=client.id, job_id=job_id).one_or_none()

    row = existing()
    if row is not None:
        return row.reused
    db.add(models.ClientScan(client_id=client.id, job_id=job_id, reused=True))
    try:
        db.commit()
    except IntegrityError:  # the same client's simultaneous request made the row first
        db.rollback()
        row = existing()
        return row.reused if row is not None else True
    return True


def _answer_reused(db, client: models.ApiClient, job: models.ScanJob, state: str) -> JSONResponse:
    reused = _link_reused(db, client, job.id)
    if state == "completed":
        return JSONResponse(status_code=200, content={
            "scan_id": job.id, "status": "completed", "result": compact_result(job, job.results, reused)})
    return JSONResponse(status_code=202, content={
        "scan_id": job.id, "status": job.status, "poll_after_seconds": POLL_AFTER_SECONDS})


def _in_flight(db, client: models.ApiClient) -> int:
    # From Postgres, not a counter, so it can't drift from the jobs themselves.
    return (db.query(func.count(models.ScanJob.id))
            .filter(models.ScanJob.client_id == client.id, models.ScanJob.status.in_(UNFINISHED))
            .scalar())


def _probes_last_hour(db, client: models.ApiClient, now: datetime) -> Tuple[int, Optional[datetime]]:
    """How many probes the client started in the last hour, and when the oldest of them was."""
    count, oldest = (db.query(func.count(models.ScanJob.id), func.min(models.ScanJob.created_at))
                     .filter(models.ScanJob.client_id == client.id,
                             models.ScanJob.created_at >= now - _HOUR)
                     .one())
    return count, oldest


def _check_work_limits(db, client: models.ApiClient, now: datetime) -> None:
    """Refuse a new probe over the client's in-flight or hourly limit, or when the queue is too deep."""
    limits = limits_for(client)
    if _in_flight(db, client) >= limits["max_in_flight"]:
        raise _rate_limited("max_in_flight", IN_FLIGHT_RETRY_S)
    count, oldest = _probes_last_hour(db, client, now)
    if count >= limits["probes_per_hour"]:
        # Until the oldest probe in the hour drops out of it.
        wait = (_as_utc(oldest) + _HOUR - now).total_seconds() if oldest is not None else 1
        raise _rate_limited("probes_per_hour", max(1, math.ceil(wait)))
    waiting = (db.query(func.count(models.ScanJob.id))
               .filter(models.ScanJob.kind == "url", models.ScanJob.status == "queued")
               .scalar())
    if waiting > MAX_QUEUE_DEPTH_FOR_CLIENTS:
        raise Refused(503, {"detail": "busy", "retry_after": BUSY_RETRY_S}, BUSY_RETRY_S)


# Advisory lock namespace for a client's submits ("mkv1" in ASCII); another use picks its own.
SUBMIT_LOCK_NS = 0x6D6B7631


def _lock_client(db, client_id: str) -> None:
    """Hold this client's submit lock until the transaction ends (the insert's commit, or the
    rollback of a refusal), so simultaneous submits count and insert one at a time instead of
    all passing the same count. Postgres only; waits at most 5 s (``lock_timeout``). Two
    clients whose IDs hash alike just share a lock."""
    if db.get_bind().dialect.name != "postgresql":
        return
    db.execute(text("SET LOCAL lock_timeout = '5s'"))
    db.execute(text("SELECT pg_advisory_xact_lock(:ns, hashtext(:client_id))"),
               {"ns": SUBMIT_LOCK_NS, "client_id": client_id})


def _submit(client: models.ApiClient, req: V1ScanRequest) -> JSONResponse:
    db = db_session.SessionLocal()
    try:
        try:
            _lock_client(db, client.id)
        except OperationalError:  # lock_timeout: this client's other submits are holding it
            raise Refused(503, {"detail": "busy", "retry_after": BUSY_RETRY_S}, BUSY_RETRY_S)
        now = utcnow()
        if not req.fresh:
            found = find_reusable(db, req.url, now)
            if found is not None:  # no new probe, so only submits_per_minute was charged
                return _answer_reused(db, client, *found)
        _check_work_limits(db, client, now)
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
async def submit_scan(req: V1ScanRequest, client: models.ApiClient = Depends(charge_submit)):
    await assert_public_host(req.url)  # async DNS lookup
    return await run_in_threadpool(_submit, client, req)  # sync DB + broker publish


def _own_scan(db, client: models.ApiClient, scan_id: str):
    """The caller's request row and its job, or 404. A job the retention purge deleted is 404 too
    (its row goes with it by cascade); the dashboard's 410 isn't exposed here."""
    link = db.query(models.ClientScan).filter_by(client_id=client.id, job_id=scan_id).one_or_none()
    job = (db.get(models.ScanJob, scan_id, options=[joinedload(models.ScanJob.results)])
           if link is not None else None)
    if job is None:
        raise HTTPException(status_code=404, detail="not_found")
    return link, job


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str, client: models.ApiClient = Depends(charge_read)):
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


def _without_engine_errors(report: dict) -> dict:
    """The dashboard's result shape with the engine's errors set to None, the job's and each
    visitor profile's: they may quote the page. Copies, so the stored row is left as it is."""
    report = dict(report, raw_error=None)
    report["variants"] = [dict(v, raw_error=None) if isinstance(v, dict) else v
                          for v in report.get("variants") or []]
    return report


@router.get("/scans/{scan_id}/report")
def get_report(scan_id: str, client: models.ApiClient = Depends(charge_read)):
    db = db_session.SessionLocal()
    try:
        _link, job = _own_scan(db, client, scan_id)
        if job.status in UNFINISHED:
            raise HTTPException(status_code=409, detail="not_finished")
        if job.results is None:  # failed before a result was written
            raise HTTPException(status_code=409, detail="no_report")
        return _without_engine_errors(serialize_result(job.results))
    finally:
        db.close()


@router.get("/usage")
def get_usage(client: models.ApiClient = Depends(charge_read), counter=Depends(get_counter)):
    """The client's limits and what it has used of each (this request counts as a read)."""
    try:
        submits = peek(counter, _counter_name(client, "submit"), 60)
        reads = peek(counter, _counter_name(client, "read"), 60)
    except LimitUnavailable:
        raise _limits_unavailable()
    db = db_session.SessionLocal()
    try:
        probes, _oldest = _probes_last_hour(db, client, utcnow())
        return {
            "client": client.name,
            "limits": limits_for(client),
            "in_flight": _in_flight(db, client),
            "probes_last_hour": probes,
            "submits_this_minute": submits,
            "reads_this_minute": reads,
        }
    finally:
        db.close()
