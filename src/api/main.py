import asyncio
import os
import re
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Optional
from urllib.parse import urlparse

import uuid

from fastapi import FastAPI, HTTPException, Query
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import joinedload

from ..analysis import runs
from ..database.session import SessionLocal, init_db
from ..database import models
from ..scanner.artifacts import artifacts_base_dir, task_folder_for
from . import retention, scripts
from ..scanner.netguard import url_is_allowed
from ..scanner.profiles import PROFILES
from ..scanner.site_identity import host_of as _site_host  # how the survey reads the entered host
from ..scanner.site_identity import normalize_site_input
from ..workers.celery_app import run_scan_worker, run_site_scan_worker  # The Celery tasks
from ..workers.celery_app import redispatch_stale_analyses

# Handlers that touch the DB or the broker are plain `def`, so FastAPI runs them in its
# threadpool instead of blocking the event loop (SQLAlchemy and Celery's publish are sync).

# CORS: open by default for the PoC; restrict via env in production,
# e.g. CORS_ORIGINS="https://a.example,https://b.example"
CORS_ORIGINS = [o.strip() for o in os.getenv("CORS_ORIGINS", "*").split(",") if o.strip()]

# Jobs stuck in "running" longer than this are considered dead (worker crash / lost message).
STUCK_JOB_TIMEOUT = timedelta(minutes=int(os.getenv("STUCK_JOB_TIMEOUT_MINUTES", "15")))
# Jobs still "queued" this long were never picked up (message lost, no worker running).
# Longer than the running timeout: a busy queue legitimately holds jobs for a while.
QUEUED_JOB_TIMEOUT = timedelta(minutes=int(os.getenv("QUEUED_JOB_TIMEOUT_MINUTES", "60")))
SWEEP_INTERVAL_SECONDS = int(os.getenv("SWEEP_INTERVAL_SECONDS", "60"))
# Every non-PNG artifact (saved page source): no scripts, no subresources, a unique origin even if
# a browser renders it.
ARTIFACT_CSP = "sandbox; default-src 'none'"

# Set once create_all has succeeded; until then each sweep retries it (DB came up late).
_db_ready = False


# A leading "<scheme>://"; anything else is treated as a bare host and given https.
_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://")


class ScanRequest(BaseModel):
    url: str = Field(..., pattern=r"^https?://\S")  # [P2] Validated input
    profile: str = "default"
    # Also load the URL in every other browser profile and compare landings (cloaking).
    compare_profiles: bool = True

    @field_validator("url", mode="before")
    @classmethod
    def _default_https(cls, v):
        # "example.com/x" means https://example.com/x. An explicit scheme is kept (lowercased)
        # so ftp:// still fails the pattern instead of becoming https://ftp://...
        if not isinstance(v, str):
            return v
        v = v.strip()
        if not v:
            return v
        m = _SCHEME.match(v)
        if m:
            return m.group(1).lower() + v[m.end(1):]
        return "https://" + v.lstrip("/")

    @field_validator("profile")
    @classmethod
    def _known_profile(cls, v: str) -> str:
        # An unknown name used to scan silently as "default", which reports the wrong persona.
        if v not in PROFILES:
            raise ValueError(f"unknown profile; one of: {', '.join(PROFILES)}")
        return v


class SiteScanRequest(BaseModel):
    site: str = Field(..., min_length=1, max_length=2048)  # a bare host or a URL; normalised below
    checkout: bool = False  # opt in to the checkout test run (adds to a cart on a WooCommerce store)


async def _assert_public_host(url: str) -> None:
    """Fast-fail SSRF check: reject targets whose host resolves to a non-public address.

    This is only the early 400; the engine re-checks every browser request (including
    redirect hops) because a public URL can still redirect inward. See scanner/netguard.py.
    """
    if not await url_is_allowed(url):
        host = urlparse(url).hostname or url
        raise HTTPException(status_code=400, detail=f"Host {host} is not a public address")


def _ensure_db() -> None:
    global _db_ready
    if not _db_ready:
        init_db()  # idempotent table creation; alembic is the source of truth for evolution
        _db_ready = True


def sweep_stale_jobs(now: Optional[datetime] = None) -> int:
    """Mark jobs that no worker is going to finish as failed. Returns how many.

    * running too long: worker crash or wedged browser (acks_late re-queues the message
      on a clean worker loss; this is the fallback when nothing re-runs it).
    * queued too long: the message was lost or no worker is consuming.

    Each rule is one conditional UPDATE, so a worker that flips a job to running/completed
    between "find" and "write" can't be overwritten with a stale failure. Script analysis and
    emulation rows stuck pending or running are failed the same way (``runs.sweep_analysis_rows``),
    and pending analyses whose message may have been lost are re-sent once
    (``redispatch_stale_analyses``); the count returned is jobs only.
    """
    now = now or datetime.now(timezone.utc)
    rules = (
        ("running", STUCK_JOB_TIMEOUT, "timed out: no worker update within timeout"),
        ("queued", QUEUED_JOB_TIMEOUT, "timed out: never picked up by a worker"),
    )
    db = SessionLocal()
    try:
        _ensure_db()
        swept = 0
        for status, timeout, reason in rules:
            swept += (
                db.query(models.ScanJob)
                .filter(models.ScanJob.status == status, models.ScanJob.updated_at < now - timeout)
                .update({"status": "failed", "error": reason, "updated_at": now}, synchronize_session=False)
            )
        db.commit()
        runs.sweep_analysis_rows(db, now)
        # Pending analyses a few minutes old get one more message each, in case theirs was lost.
        redispatch_stale_analyses(db, now)
        return swept
    finally:
        db.close()


RETENTION_INTERVAL = timedelta(hours=1)
# When the retention purge last ran in this process; None until the first run, which also removes
# artifact folders whose job row is gone.
_last_retention: Optional[datetime] = None


def run_retention(now: Optional[datetime] = None) -> bool:
    """Run the 30-day purge (``retention.purge``) unless it ran less than an hour ago. True when it ran."""
    global _last_retention
    now = now or datetime.now(timezone.utc)
    if _last_retention is not None and now - _last_retention < RETENTION_INTERVAL:
        return False
    first_run = _last_retention is None
    db = SessionLocal()
    try:
        _ensure_db()
        retention.purge(db, artifacts_base_dir(), now, first_run=first_run)
    finally:
        db.close()
    _last_retention = now
    return True


async def _sweep_loop():
    while True:
        await asyncio.sleep(SWEEP_INTERVAL_SECONDS)
        try:
            await run_in_threadpool(sweep_stale_jobs)
        except Exception as exc:  # never let the sweeper die
            print(f"[sweeper] error: {exc}")
        try:
            await run_in_threadpool(run_retention)
        except Exception as exc:
            print(f"[retention] error: {exc}")


@asynccontextmanager
async def lifespan(_app):
    try:
        await run_in_threadpool(_ensure_db)
    except Exception as exc:
        print(f"[startup] could not initialize DB (will retry via sweeper): {exc}")
    sweep_task = asyncio.create_task(_sweep_loop())
    yield
    sweep_task.cancel()


app = FastAPI(title="Mandacaru API", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=CORS_ORIGINS, allow_methods=["*"], allow_headers=["*"])
app.include_router(scripts.router)


def serialize_result(res: models.ScanResult) -> dict:
    """The one `result` shape shared by /tasks and /tasks/{id}/results
    (mirrored by ScanResultData in frontend/src/lib/api.ts)."""
    meta = res.metadata_json or {}  # None-safe
    kind = meta.get("kind", "url")
    out = {
        "kind": kind,
        "final_url": res.final_url,
        "malicious_score": res.malicious_score,
        "is_redirect_chain_detected": res.is_redirect_chain_detected,
        "hops": meta.get("hops", []),
        "artifacts": meta.get("artifact_manifest", {}),
        "findings": meta.get("scoring_findings", []),
        "decisive": meta.get("decisive_findings", []),  # also at the head of findings
        "variants": meta.get("variants", []),  # the other profiles, when compared
        "cloaking": meta.get("cloaking"),
        "yara": meta.get("yara"),  # None when the worker had no YARA_RULES_DIR
        "raw_error": meta.get("raw_error"),
    }
    if kind == "site":
        out["site"] = meta.get("site")
        out["cleanup_url"] = os.getenv("CLEANUP_URL", "https://facheiro.space.fast/")
    return out


def _create_and_dispatch(req: ScanRequest) -> dict:
    job_id = str(uuid.uuid4())
    db = SessionLocal()
    try:
        # 1. Persist Intent to DB first (Reliability)
        new_job = models.ScanJob(
            id=job_id,
            target_url=req.url,
            profile=req.profile,
            status="queued",
        )
        db.add(new_job)
        db.commit()

        # 2. Dispatch to Celery. The worker derives the artifact folder from ARTIFACTS_DIR.
        try:
            run_scan_worker.delay(job_id, req.url, req.profile, None, req.compare_profiles)
        except Exception as exc:  # broker down etc. - don't leave a phantom "queued" job
            new_job.status = "failed"
            new_job.error = f"Could not dispatch scan: {exc}"[:500]
            db.commit()
            raise HTTPException(status_code=503, detail="Task queue unavailable; scan not started")

        return {"task_id": job_id, "status": "queued", "artifact_dir": task_folder_for(job_id)}
    finally:
        db.close()


@app.post("/scan", status_code=201)
async def start_scan(req: ScanRequest):
    await _assert_public_host(req.url)  # async DNS lookup
    return await run_in_threadpool(_create_and_dispatch, req)  # sync DB + broker publish


def _create_and_dispatch_site(homepage_url: str, checkout: bool = False) -> dict:
    job_id = str(uuid.uuid4())
    db = SessionLocal()
    try:
        new_job = models.ScanJob(
            id=job_id,
            target_url=homepage_url,
            profile="default",
            kind="site",
            site_host=_site_host(homepage_url) or None,  # as report["site"] reads it; the worker confirms it
            status="queued",
        )
        db.add(new_job)
        db.commit()

        try:
            # The kwarg only when the run was asked for: a worker that predates it (a rolling
            # deploy) still runs every plain survey; only a checkout request needs a new worker.
            run_site_scan_worker.delay(job_id, homepage_url, **({"checkout": True} if checkout else {}))
        except Exception as exc:  # broker down etc. - don't leave a phantom "queued" job
            new_job.status = "failed"
            new_job.error = f"Could not dispatch site scan: {exc}"[:500]
            db.commit()
            raise HTTPException(status_code=503, detail="Task queue unavailable; scan not started")

        return {"task_id": job_id, "status": "queued", "artifact_dir": task_folder_for(job_id)}
    finally:
        db.close()


@app.post("/site-scan", status_code=201)
async def start_site_scan(req: SiteScanRequest):
    try:
        homepage = normalize_site_input(req.site)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    await _assert_public_host(homepage)  # async DNS lookup; normalising accepts private hosts
    return await run_in_threadpool(_create_and_dispatch_site, homepage, req.checkout)


@app.post("/paste", status_code=201)
async def paste(req: scripts.PasteRequest):
    """The paste box: script text (kept as a paste job's one body, analysed ahead of batch work) or
    one script URL (fetched by a scan worker behind the egress proxy, never by the API)."""
    kind, value = scripts.paste_kind(req)
    if kind == "text":
        return await run_in_threadpool(scripts.create_text_paste, value)
    await _assert_public_host(value)
    return await run_in_threadpool(scripts.create_url_paste, value)


@app.get("/tasks/{task_id}/status")
def get_job_status(task_id: str):
    db = SessionLocal()
    try:
        job = db.query(models.ScanJob).filter_by(id=task_id).first()
        if not job:
            raise scripts.gone_or_not_found(db, task_id)  # 410 with the record when it expired
        return {"task_id": job.id, "status": job.status, "error": job.error, "kind": job.kind or "url"}
    finally:
        db.close()


@app.get("/tasks/{task_id}/results")
def get_scan_results(task_id: str):
    db = SessionLocal()
    try:
        res = db.query(models.ScanResult).filter_by(job_id=task_id).first()
        if not res:
            if db.get(models.ScanJob, task_id) is None:
                raise scripts.gone_or_not_found(db, task_id)
            raise HTTPException(404, "No results for this scan yet")
        return {
            "job_id": task_id,
            "target": res.target_url,
            "timestamp": str(res.created_at) if res.created_at else None,
            "result": serialize_result(res),
        }
    finally:
        db.close()


@app.get("/tasks")
def list_recent_tasks(limit: int = Query(20, ge=1, le=100), before: Optional[datetime] = None):
    """Most recent jobs (newest first), with results attached where available. ``before`` (a
    ``created_at`` from the previous page) pages back through the retention window."""
    db = SessionLocal()
    try:
        query = db.query(models.ScanJob).options(joinedload(models.ScanJob.results))  # one query
        if before is not None:
            if before.tzinfo is None:
                before = before.replace(tzinfo=timezone.utc)
            query = query.filter(models.ScanJob.created_at < before)
        jobs = query.order_by(models.ScanJob.created_at.desc()).limit(limit).all()
        out = []
        for job in jobs:
            entry = {
                "task_id": job.id,
                "status": job.status,
                "target_url": job.target_url,
                "profile": job.profile,
                "kind": job.kind or "url",
                "error": job.error,
                "created_at": str(job.created_at) if job.created_at else None,
            }
            if job.results is not None:  # one-to-one relationship
                entry["result"] = serialize_result(job.results)
            out.append(entry)
        return {"tasks": out}
    finally:
        db.close()


@app.get("/tasks/{task_id}/artifacts/{file_path:path}")
def get_artifact(task_id: str, file_path: str):
    """Serve a single artifact (e.g. screenshots/landing_*.png) for a task.

    Screenshots are PNGs; everything else (the page source kept for a flagged load, see
    page_source.py) is the attacker's HTML and scripts, so it goes out as plain text the browser
    may neither sniff nor render: run from this origin, a skimmer would reach the dashboard's API.
    """
    try:
        base = task_folder_for(task_id)  # validated + traversal-safe
    except (ValueError, PermissionError):
        raise HTTPException(404, "Artifact not found")
    full = os.path.abspath(os.path.join(base, file_path))
    if not full.startswith(base + os.sep) or not os.path.isfile(full):
        raise HTTPException(404, "Artifact not found")
    if full.lower().endswith(".png"):
        return FileResponse(full, media_type="image/png", headers={"X-Content-Type-Options": "nosniff"})
    return FileResponse(full, media_type="text/plain; charset=utf-8",
                        headers={"X-Content-Type-Options": "nosniff", "Content-Security-Policy": ARTIFACT_CSP})


@app.get("/health")
async def health():
    return {"status": "alive"}
