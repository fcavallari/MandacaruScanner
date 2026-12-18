import asyncio
import logging
import os
import traceback
from typing import Optional

from celery import Celery
from celery.exceptions import SoftTimeLimitExceeded

logger = logging.getLogger(__name__)

# Initialize Redis Connection
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")

celery_app = Celery("mandacaru", broker=REDIS_URL, backend=REDIS_URL)
celery_app.conf.update(
    # A scan takes tens of seconds; don't ack until it's done so a dead worker re-queues it.
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    # Hard cap so a wedged browser can't pin a worker forever.
    task_time_limit=300,
    task_soft_time_limit=240,
    # Site quick checks open many browser contexts at once, so they get their own queue and a
    # dedicated single-concurrency worker. Everything else stays on the default "celery" queue.
    # Script analysis (JSDecoder) runs only in the analysis-worker, which has no internet. After a
    # scan, one task per newly kept body goes to analysis_batch; an analyst's request (opening a
    # script, emulating it, a paste) goes to analysis_now, which the same worker reads in turn with
    # the batch queue, so it never waits behind a whole backlog.
    task_routes={
        "mandacaru.site_scan": {"queue": "site"},
        "mandacaru.analyze_script": {"queue": "analysis_batch"},
        "mandacaru.emulate_script": {"queue": "analysis_now"},
    },
)

ANALYSIS_NOW = "analysis_now"
ANALYSIS_BATCH = "analysis_batch"


def run_async(coro):
    """Runs an async coroutine in a dedicated event loop for the worker process."""
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


def load_site_domain(target_url: str, final_url: Optional[str]) -> Optional[str]:
    """The site a load's scripts count toward (``scan_scripts.site_domain``): the target's
    registrable domain (an IP or localhost counts as itself), or None when the load ended on
    another site, whose scripts are that site's and must not add to the common-scripts site count.
    Read by registrable domain, the unit ``site_domain`` counts in, so a sibling subdomain stays on
    the target (the survey's ``ended_off_site`` is stricter: the host or its www twin). As there, a
    load without a final URL (stopped part-way) or whose final URL has no host stays on the target."""
    from mandacaru.src.scanner.site_identity import host_of, registrable_domain, same_domain

    host = host_of(target_url)
    site_domain = registrable_domain(host) or host or None
    final_host = host_of(final_url) if final_url is not None else ""
    if final_host and not same_domain(final_host, host):
        return None
    return site_domain


def make_script_sink(job_id: str, target_url: str):
    """The engine's per-load sink for one job: each load's kept bodies, occurrences and not-kept
    entries reach Postgres as the load ends (src/database/script_store.py), and the bodies that got
    a new pending analysis row are dispatched to the batch queue after the commit, so loads written
    before a crash are still analysed. Runs in a worker thread; the engine logs what it raises.

    Each dispatch is tried on its own: one failed publish mustn't strand the rest of the load's
    rows, and a row whose message never left is re-sent by the API sweeper
    (``redispatch_stale_analyses``)."""
    from mandacaru.src.analysis import jsdecoder
    from mandacaru.src.database.script_store import store_load
    from mandacaru.src.database.session import SessionLocal

    build = jsdecoder.current_build()

    def sink(profile: str, page_url: str, final_url: Optional[str], captures) -> None:
        site_domain = load_site_domain(target_url, final_url)
        db = SessionLocal()
        try:
            created = store_load(db, job_id, profile, page_url, final_url, captures, site_domain, build)
        finally:
            db.close()
        for sha256 in created:
            try:
                dispatch_analysis(sha256, build)
            except SoftTimeLimitExceeded:
                raise
            except Exception:
                logger.warning("Analysis dispatch failed [JOB:%s] for %s; the sweeper re-sends it",
                               job_id, sha256, exc_info=True)

    return sink


def _forget_scripts(db, job_id: str) -> None:
    """A re-delivered job keeps only the run that is about to start (no commit): its occurrences
    and the not-kept overflow count the earlier run's loads added up."""
    from mandacaru.src.database import models

    db.query(models.ScanScript).filter_by(job_id=job_id).delete(synchronize_session=False)
    db.query(models.ScanJob).filter_by(id=job_id).update({"scripts_not_kept_more": None},
                                                         synchronize_session=False)


@celery_app.task(name="mandacaru.scan")
def run_scan_worker(job_id: str, url: str, profile: str, task_folder: Optional[str] = None,
                    compare: bool = False):
    """The actual scan execution logic called by the API.

    `task_folder` is ignored. It is kept only so messages queued by an older API
    (which passed it) still deserialize; the engine resolves the folder from ARTIFACTS_DIR.
    `compare` also loads the URL in every other browser profile to catch cloaking; it
    defaults to off so those older messages keep their meaning.
    """
    # Import INSIDE task to prevent serialization errors in Celery workers
    from mandacaru.src.api.verdict import alert_level_of
    from mandacaru.src.scanner.engine import MandacaruEngine
    from mandacaru.src.database.session import SessionLocal
    from mandacaru.src.database import models, ScanResult
    from mandacaru.src.database.models import utcnow

    db = SessionLocal()
    job = None
    try:
        job = db.query(models.ScanJob).filter_by(id=job_id).first()
        if not job:
            return f"Job {job_id} not found in DB"

        if job.status == "completed":
            # Re-queued message after a lost ack: the scan already succeeded.
            # Skip it so a completed job doesn't flip back to "running" (and re-scan).
            return f"Already completed: {job_id}"

        # Always write, even if the row already says "running" (a re-delivered message):
        # updated_at is the sweeper's clock, and it must start from *this* attempt.
        # Set explicitly because onupdate only fires when some column changed.
        job.status = "running"
        job.updated_at = utcnow()
        _forget_scripts(db, job_id)
        db.commit()

        engine = MandacaruEngine(task_id=job_id, script_sink=make_script_sink(job_id, url))

        # EXECUTION: Bridge Sync Celery -> Async Playwright
        result = run_async(engine.scan(url, profile, compare=bool(compare)))

        # DATABASE WRITE: Map Pydantic ScanResult to SQLAlchemy models.
        # Delete any stale row first so a re-queued message (acks_late) can't collide on the PK.
        db.query(ScanResult).filter_by(job_id=job.id).delete()
        res_entry = ScanResult(
            id=f"res_{job_id}",  # Unique ID for result record
            job_id=job.id,
            target_url=result.target_url,
            malicious_score=result.malicious_score,
            final_url=result.final_url,
            is_redirect_chain_detected=result.is_redirect_chain_detected,
            metadata_json={  # Fix key mapping for JSONB field in SQL
                "hops": [h.model_dump(mode="json") for h in result.hops],
                "artifact_manifest": result.metadata.get("artifact_manifest", {}),
                "scoring_findings": result.metadata.get("scoring_findings", []),
                "decisive_findings": result.metadata.get("decisive_findings", []),
                "variants": result.metadata.get("variants", []),
                "cloaking": result.metadata.get("cloaking"),
                "yara": result.metadata.get("yara"),  # rule count and what was scanned; None = off
                "raw_error": result.metadata.get("raw_error"),
                "redirect_loop": result.metadata.get("redirect_loop", False),
                "blocked_hosts": result.metadata.get("blocked_hosts", []),
                "page_read": result.metadata.get("page_read"),  # false: the probe never saw the page
                "scan_time": str(result.end_time) if result.end_time else None,
            }
        )
        db.add(res_entry)

        job.alert_level = alert_level_of("url", "completed", res_entry.malicious_score,
                                         res_entry.metadata_json)
        job.status = "completed"
        job.error = None
        db.commit()
        return f"Success: {job_id}"

    except Exception as e:
        error_trace = traceback.format_exc()
        print(f"Worker Failure [JOB:{job_id}]: {e}\n{error_trace}")
        try:
            if job is not None:
                job.status = "failed"
                job.error = str(e)[:500]
                db.commit()
        except Exception:
            db.rollback()  # Don't mask the original error with a DB failure
        return f"Failed: {str(e)}"
    finally:
        db.close()


PREVIOUS_RUN_LOOKUP = 20  # how many of the site's latest jobs are read to find its previous checkout run


class _UnreadablePrevious(Exception):
    """The site has an earlier checkout run that ran, but no readable ``scripts_raw`` to compare with."""


def _previous_checkout_run(db, job):
    """``(job_id, scripts_raw)`` of the site's previous checkout run, or None when there is none.

    Reads at most ``PREVIOUS_RUN_LOOKUP`` jobs, newest first: completed, ``kind == "site"``, the
    same ``site_host``, another id. The first whose stored report has a checkout that ``ran`` and
    a ``scripts_raw`` list of dicts is the one; the others (a stopped or skipped run, no checkout,
    an older report without ``scripts_raw``, unreadable data) are passed over. When runs that ran
    were found but none was readable it raises ``_UnreadablePrevious``: that is not a first check."""
    from mandacaru.src.database import models
    from sqlalchemy.orm import joinedload

    jobs = (db.query(models.ScanJob).options(joinedload(models.ScanJob.results))
            .filter(models.ScanJob.kind == "site", models.ScanJob.status == "completed",
                    models.ScanJob.site_host == job.site_host, models.ScanJob.id != job.id)
            .order_by(models.ScanJob.created_at.desc(), models.ScanJob.id.desc())
            .limit(PREVIOUS_RUN_LOOKUP).all())
    unreadable = False
    for candidate in jobs:
        meta = candidate.results.metadata_json if candidate.results is not None else None
        site = meta.get("site") if isinstance(meta, dict) else None
        checkout = site.get("checkout") if isinstance(site, dict) else None
        if not isinstance(checkout, dict) or checkout.get("state") != "ran":
            continue
        raw = checkout.get("scripts_raw")
        if isinstance(raw, list) and all(isinstance(entry, dict) for entry in raw):
            return candidate.id, raw
        unreadable = True
    if unreadable:
        raise _UnreadablePrevious()
    return None


FIRST_CHECK = {"new": 0, "changed": 0, "gone": 0, "first_check": True}
COMPARISON_FAILED = {"new": 0, "changed": 0, "gone": 0, "first_check": False, "comparison_failed": True}


def _compare_checkout(db, job, report) -> None:
    """Mark the checkout run's scripts against the site's previous checkout run, in place.

    Compares ``scripts_raw`` with the previous run's ``scripts_raw`` (never the display list,
    whose ``gone`` entries would come back on every run), then sets ``scripts`` (ordered),
    ``changes`` and ``compared_with``; ``scripts_raw`` stays as the survey made it. The ``finding``
    flags on the survey's ``scripts`` are carried over by URL. ``changes`` is always set here:
    ``FIRST_CHECK`` only when the lookup found no earlier run that ran, ``COMPARISON_FAILED`` when
    one was found but couldn't be read or the comparison raised. Never raises (but the soft time
    limit): a failure is logged, the session rolled back (a failed query leaves a Postgres
    transaction aborted) and ``job.site_host`` set again, and the scripts are left as the survey
    built them."""
    from mandacaru.src.scanner import checkout_scripts

    checkout = report.get("checkout") if isinstance(report, dict) else None
    if not isinstance(checkout, dict) or checkout.get("state") != "ran" or not job.site_host:
        return
    site_host, job_id = job.site_host, job.id  # read now: after a failed flush the row can't be loaded
    try:
        current = checkout.get("scripts_raw")
        if not isinstance(current, list):
            raise ValueError("the run's own scripts_raw isn't a list")
        previous = _previous_checkout_run(db, job)
        if previous is None:
            checkout["changes"] = dict(FIRST_CHECK)
            return
        previous_id, previous_raw = previous
        compared, summary = checkout_scripts.compare(current, previous_raw)
        tied = {e.get("url") for e in checkout.get("scripts") or [] if isinstance(e, dict) and e.get("finding") is True}
        marked = [dict(e, finding=e.get("url") in tied) for e in compared]
        # The previous run's gone scripts come on top of this run's (at most MAX_SCRIPTS): keep this
        # run's, fill up to the cap with gone ones and count the rest in scripts_more.
        kept = [e for e in marked if e.get("change") != "gone"]
        gone = [e for e in marked if e.get("change") == "gone"]
        room = max(0, checkout_scripts.MAX_SCRIPTS - len(kept))
        ordered = checkout_scripts.order(kept + gone[:room])
        more = checkout.get("scripts_more") if isinstance(checkout.get("scripts_more"), int) else 0
        checkout["scripts_more"] = max(0, more) + len(gone[room:])
        checkout["scripts"], checkout["changes"], checkout["compared_with"] = ordered, summary, previous_id
    except SoftTimeLimitExceeded:
        raise
    except Exception:
        logger.warning("Checkout comparison failed [JOB:%s]; the report says it couldn't compare",
                       job_id, exc_info=True)
        checkout["changes"], checkout["compared_with"] = dict(COMPARISON_FAILED), None
        try:
            db.rollback()
        except Exception:
            logger.warning("Rollback after the failed comparison failed [JOB:%s]", job_id, exc_info=True)
        job.site_host = site_host  # the rollback dropped the pending value


@celery_app.task(name="mandacaru.site_scan", soft_time_limit=240, time_limit=300)
def run_site_scan_worker(job_id: str, homepage_url: str, checkout: bool = False, wordpress_mode: str = "passive"):
    """Quick-check a whole site from its homepage; same lifecycle and idempotency as run_scan_worker.

    ``checkout`` (default False, so a message queued before the flag existed still runs) adds the
    checkout test run; its scripts are then compared with the site's previous checkout run."""
    # Import INSIDE task to prevent serialization errors in Celery workers
    from mandacaru.src.api.verdict import alert_level_of
    from mandacaru.src.scanner.engine import MandacaruEngine
    from mandacaru.src.scanner.card_match import pick_test_card
    from mandacaru.src.scanner.site_engine import SiteScanner
    from mandacaru.src.scanner.site_identity import host_of, on_site
    from mandacaru.src.scanner.wpscan_runner import scan as scan_wordpress
    from mandacaru.src.database.session import SessionLocal
    from mandacaru.src.database import models, ScanResult
    from mandacaru.src.database.models import utcnow

    db = SessionLocal()
    job = None
    try:
        job = db.query(models.ScanJob).filter_by(id=job_id).first()
        if not job:
            return f"Job {job_id} not found in DB"

        if job.status == "completed":
            return f"Already completed: {job_id}"

        # Always write, even if the row already says "running" (see run_scan_worker).
        job.status = "running"
        job.updated_at = utcnow()
        _forget_scripts(db, job_id)
        db.commit()

        engine = MandacaruEngine(task_id=job_id, script_sink=make_script_sink(job_id, homepage_url))
        outcome = run_async(SiteScanner(engine).scan(homepage_url, checkout=checkout,
                                                     checkout_card=pick_test_card(job_id)))
        site = outcome.report.get("site")
        if isinstance(site, str) and on_site(host_of(outcome.final_url), site) and not outcome.raw_error:
            try:
                options = {"fallback_components": outcome.wordpress_components} if outcome.wordpress_components else {}
                outcome.report["wordpress"] = run_async(scan_wordpress(outcome.final_url, wordpress_mode, **options))
            except SoftTimeLimitExceeded:
                raise
            except Exception:
                outcome.report["wordpress"] = {
                    "state": "incomplete", "mode": wordpress_mode,
                    "reason": "WordPress vulnerability check is not available.",
                }
        else:
            outcome.report["wordpress"] = {
                "state": "incomplete", "mode": wordpress_mode,
                "reason": "WordPress vulnerability check is not available.",
            }
        if isinstance(site, str) and site:
            job.site_host = site  # the host the report is about; the next run's lookup key
        _compare_checkout(db, job, outcome.report)

        # Delete any stale row first so a re-queued message (acks_late) can't collide on the PK.
        db.query(ScanResult).filter_by(job_id=job.id).delete()
        site_result = ScanResult(
            id=f"res_{job_id}",
            job_id=job.id,
            target_url=homepage_url,
            malicious_score=outcome.worst_score,
            final_url=outcome.final_url,
            is_redirect_chain_detected=outcome.redirect_chain,
            metadata_json={
                "kind": "site",
                "site": outcome.report,
                "artifact_manifest": outcome.artifact_manifest,
                "raw_error": outcome.raw_error,
                "blocked_hosts": outcome.report.get("blocked_hosts", []),
                "scan_time": utcnow().isoformat(),
            },
        )
        db.add(site_result)

        job.alert_level = alert_level_of("site", "completed", site_result.malicious_score,
                                         site_result.metadata_json)
        job.status = "completed"
        job.error = None
        db.commit()
        return f"Success: {job_id}"

    except Exception as e:
        error_trace = traceback.format_exc()
        print(f"Site worker failure [JOB:{job_id}]: {e}\n{error_trace}")
        try:
            if job is not None:
                job.status = "failed"
                job.error = str(e)[:500]
                db.commit()
        except Exception:
            db.rollback()  # Don't mask the original error with a DB failure
        return f"Failed: {str(e)}"
    finally:
        db.close()


def queue_analysis(db, sha256: str, now: bool = False) -> bool:
    """Insert the pending analysis row for the current JSDecoder build and dispatch it when this
    call created the row. False when JSDecoder isn't installed here or the row already existed.
    A dispatch that raises is logged and still counts as queued: the row is pending, and the API
    sweeper re-sends it (``redispatch_stale_analyses``)."""
    from mandacaru.src.analysis import jsdecoder, runs

    build = jsdecoder.current_build()
    if build is None or not runs.request_analysis(db, sha256, build):
        return False
    try:
        dispatch_analysis(sha256, build, now=now)
    except SoftTimeLimitExceeded:
        raise
    except Exception:
        logger.warning("Analysis dispatch failed for %s; the sweeper re-sends it", sha256, exc_info=True)
    return True


def redispatch_stale_analyses(db, now=None) -> int:
    """Re-send, once each, pending static analyses of the current build whose message may have been
    lost (``runs.mark_stale_for_redispatch``), to the batch queue. Called by the API's sweeper, in
    its own process. The first dispatch that raises (the broker is down) stops the pass and gives
    that row and the unsent ones their re-send back for the next sweep, instead of spending it on
    nothing or paying every publish's retries in the sweeper thread. Returns how many were sent."""
    from mandacaru.src.analysis import jsdecoder, runs

    build = jsdecoder.current_build()
    marked = runs.mark_stale_for_redispatch(db, build, now)
    for sent, sha256 in enumerate(marked):
        try:
            dispatch_analysis(sha256, build)
        except Exception:
            logger.warning("Re-dispatch of the analysis of %s failed; the next sweep tries again",
                           sha256, exc_info=True)
            runs.unmark_redispatch(db, build, marked[sent:])
            return sent
    return len(marked)


@celery_app.task(name="mandacaru.paste_fetch")
def run_paste_fetch(job_id: str, url: str):
    """Fetch a pasted script URL (src/scanner/paste_fetch.py) in a scan worker, behind the egress
    proxy, keep the script as the paste job's body and queue its analysis ahead of batch work.
    A failure marks the job failed with the reason (``blocked_host``, ``timeout``,
    ``http_status:<code>``, ``not_a_script``, ``too_large``)."""
    from mandacaru.src.database import models
    from mandacaru.src.database.models import utcnow
    from mandacaru.src.database.script_store import store_paste
    from mandacaru.src.database.session import SessionLocal
    from mandacaru.src.scanner import paste_fetch
    from mandacaru.src.scanner.engine import MandacaruEngine

    db = SessionLocal()
    job = None
    try:
        job = db.query(models.ScanJob).filter_by(id=job_id).first()
        if not job:
            return f"Job {job_id} not found in DB"
        if job.status == "completed":
            return f"Already completed: {job_id}"
        job.status = "running"
        job.updated_at = utcnow()
        db.commit()
        _forget_scripts(db, job_id)  # a re-delivered message
        db.commit()

        outcome = run_async(paste_fetch.fetch(MandacaruEngine(task_id=job_id), url))
        if outcome.error is not None:
            reason = outcome.error
            if outcome.error == paste_fetch.HTTP_STATUS and outcome.status is not None:
                reason = f"{reason}:{outcome.status}"
            job.status = "failed"
            job.error = reason
            db.commit()
            return f"Failed: {reason}"
        sha = store_paste(db, job_id, outcome.body, url=(outcome.final_url or url)[:2048])
        job.status = "completed"
        job.error = None
        db.commit()
        try:
            queue_analysis(db, sha, now=True)
        except SoftTimeLimitExceeded:
            raise
        except Exception:
            # The script is kept and the job is done; failing it now would hide a stored script.
            # Opening the script queues its analysis again (closing the session rolls back).
            logger.warning("Queueing the paste's analysis failed [JOB:%s]", job_id, exc_info=True)
        return f"Success: {job_id}"
    except Exception as e:
        print(f"Paste fetch failure [JOB:{job_id}]: {e}\n{traceback.format_exc()}")
        try:
            if job is not None:
                job.status = "failed"
                job.error = str(e)[:500]
                db.commit()
        except Exception:
            db.rollback()
        return f"Failed: {str(e)}"
    finally:
        db.close()


def dispatch_analysis(sha256: str, build: str, now: bool = False) -> None:
    """Queue one static analysis: on analysis_now for an analyst, else after-scan batch work.
    Call it only after this process's insert created the pending row (or a retry reset it)."""
    analyze_script.apply_async((sha256, build), queue=ANALYSIS_NOW if now else ANALYSIS_BATCH)


def dispatch_emulation(sha256: str, build: str, referrer: str) -> None:
    emulate_script.apply_async((sha256, build, referrer), queue=ANALYSIS_NOW)


def _run_analysis(sha256: str, build: str, referrer: Optional[str]) -> str:
    """Claim the row, run JSDecoder on the body, store the outcome. ``referrer`` None is a static
    analysis; otherwise an emulated visit from that referrer (runs.NO_REFERRER for none)."""
    from mandacaru.src.analysis import jsdecoder, runs
    from mandacaru.src.database.session import SessionLocal

    if build != jsdecoder.current_build():
        # A rolling deploy: this worker carries another JSDecoder. Leave the row; the sweeper
        # fails it if no worker with that build takes it.
        return f"Skipped: {sha256} was queued for another JSDecoder build"
    db = SessionLocal()
    try:
        if referrer is None:
            body = runs.claim_analysis(db, sha256, build)
        else:
            body = runs.claim_emulation(db, sha256, build, referrer)
        if body is None:
            return f"Skipped: {sha256} is not claimable (already running, done, or gone)"
        try:
            if referrer is None:
                outcome = jsdecoder.analyse(body)
            else:
                emulated_referrer = None if referrer == runs.NO_REFERRER else referrer
                outcome = jsdecoder.analyse(body, emulate=True, referrer=emulated_referrer)
        except Exception as exc:  # a bug here must not leave the row running until the sweeper
            outcome = jsdecoder.Outcome(jsdecoder.FAILED, None, f"analysis error: {exc}"[:500])
        if referrer is None:
            runs.finish_analysis(db, sha256, build, outcome)
        else:
            runs.finish_emulation(db, sha256, build, referrer, outcome)
        return f"{outcome.state}: {sha256}"
    finally:
        db.close()


@celery_app.task(name="mandacaru.analyze_script")
def analyze_script(sha256: str, build: str):
    """JSDecoder's static analysis of one kept body. Runs only in the analysis-worker."""
    return _run_analysis(sha256, build, None)


@celery_app.task(name="mandacaru.emulate_script")
def emulate_script(sha256: str, build: str, referrer: str):
    """An emulated visit of one kept body, at an analyst's request. Runs only in the analysis-worker."""
    return _run_analysis(sha256, build, referrer)
