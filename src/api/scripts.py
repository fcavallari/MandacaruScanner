"""The researcher view's API: a scan's Scripts tab, one script's analysis page, its raw download,
emulation and retry, and the paste box.

Everything JSDecoder says is shown to the analyst and nothing here feeds a scan's score, findings
or verdict. Analyses are stored without JSDecoder's risk and score (src/analysis/jsdecoder.py).
Handlers are plain ``def``: FastAPI runs them in its threadpool, off the event loop.
"""
import logging
import re
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import func

from ..analysis import jsdecoder, runs
from ..database import models
from ..database.script_store import PASTE, store_paste
from ..database.session import SessionLocal
from ..workers.celery_app import dispatch_analysis, dispatch_emulation, run_paste_fetch

router = APIRouter()
logger = logging.getLogger(__name__)

# A body that ran unchanged on this many sites (registrable domains) folds into the common group.
COMMON_SITES = 5
HIGH_SEVERITIES = ("high", "critical")
SMALL_INLINE_BYTES = 200
MAX_HOSTS = 50
MAX_FINDINGS = 50
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
# The visit an emulated run claims to come from.
REFERRERS = {"none": runs.NO_REFERRER, "search": "https://www.google.com/"}
# The script text shown (as inert text) on a page whose analysis couldn't read it.
SOURCE_STATES = (jsdecoder.COULD_NOT_READ, jsdecoder.TOO_LARGE)
# Scanner marks (stamped on each occurrence at scan time): a mark of one of these kinds means a
# scanner finding points at the script; "obfuscator:<marker>" means it shows obfuscation.
FINDING_MARKS = ("yara:", "runtime_code", "injection")


# ---------- expired and missing scans ----------

def expired_record(db, job_id: str) -> Optional[dict]:
    record = db.get(models.ExpiredScan, job_id)
    if record is None:
        return None
    return {
        "expired": True,
        "task_id": record.id,
        "kind": record.kind,
        "target_url": record.target_url,
        "profile": record.profile,
        "site_host": record.site_host,
        "compare": bool(record.compare),
        "checkout": bool(record.checkout),
        "wordpress_mode": record.wordpress_mode,
        "created_at": str(record.created_at) if record.created_at else None,
        "expired_at": str(record.expired_at) if record.expired_at else None,
    }


def gone_or_not_found(db, job_id: str, message: str = "Scan not found") -> HTTPException:
    """410 with the expired-scan record for a scan the retention purge deleted, else 404."""
    record = expired_record(db, job_id)
    if record is not None:
        return HTTPException(status_code=410, detail=record)
    return HTTPException(status_code=404, detail=message)


def _job_or_raise(db, job_id: str) -> models.ScanJob:
    job = db.get(models.ScanJob, job_id)
    if job is None:
        raise gone_or_not_found(db, job_id)
    return job


def _check_sha(sha256: str) -> str:
    if not SHA_RE.match(sha256 or ""):
        raise HTTPException(status_code=404, detail="Script not found")
    return sha256


# ---------- analysis summaries ----------

def _host_of(value: str) -> Optional[str]:
    if not isinstance(value, str):
        return None
    if "://" not in value:
        return value[:253] or None
    try:
        return urlparse(value).hostname
    except ValueError:
        return None


def _hosts(report: Optional[dict]) -> List[str]:
    indicators = (report or {}).get("indicators")
    if not isinstance(indicators, dict):
        return []
    hosts = []  # type: List[str]
    for key in ("domains", "ipAddresses", "urls", "websocketUrls"):
        items = indicators.get(key)
        for item in items if isinstance(items, list) else []:
            host = _host_of(item)
            if host and host not in hosts:
                hosts.append(host)
            if len(hosts) >= MAX_HOSTS:
                return hosts
    return hosts


def _findings(report: Optional[dict]) -> List[dict]:
    findings = (report or {}).get("findings")
    out = []
    for finding in findings if isinstance(findings, list) else []:
        if isinstance(finding, dict) and isinstance(finding.get("id"), str):
            out.append({"id": finding["id"], "severity": finding.get("severity")})
    return out[:MAX_FINDINGS]


def _summary(analysis: Optional[models.ScriptAnalysis], build: Optional[str]) -> Optional[dict]:
    if analysis is None:
        return None
    findings = _findings(analysis.report)
    return {
        "state": analysis.state,
        "build": analysis.build,
        "stale": build is not None and analysis.build != build,
        "findings": findings,
        "hosts": _hosts(analysis.report),
        "obfuscation": any("obfuscat" in f["id"] for f in findings),
        "error": analysis.error,
    }


def _best_per_hash(rows, build: Optional[str]) -> dict:
    """Per hash, the current build's analysis if any, else the newest from another build (``rows``
    newest first)."""
    best = {}
    for row in rows:
        current = best.get(row.sha256)
        if current is None or (row.build == build and current.build != build):
            best[row.sha256] = row
    return best


def _analyses_for(db, hashes: List[str], build: Optional[str]) -> Dict[str, models.ScriptAnalysis]:
    """Per hash, the current build's analysis if any, else the newest from another build."""
    if not hashes:
        return {}
    rows = (db.query(models.ScriptAnalysis)
            .filter(models.ScriptAnalysis.sha256.in_(hashes))
            .order_by(models.ScriptAnalysis.updated_at.desc())
            .all())
    return _best_per_hash(rows, build)


class _Listed:
    """What the Scripts tab reads of one analysis: the row's state and only the two report keys
    its summary uses, ``findings`` and ``indicators`` (in ``report``, so ``_summary`` reads it as a
    whole row)."""

    __slots__ = ("sha256", "build", "state", "error", "report")

    def __init__(self, row):
        self.sha256, self.build, self.state, self.error = row.sha256, row.build, row.state, row.error
        self.report = {"findings": row.findings, "indicators": row.indicators}


def _analysis_summaries_for(db, hashes: List[str], build: Optional[str]) -> Dict[str, _Listed]:
    """As ``_analyses_for``, for the list: the Scripts tab is polled every few seconds while
    anything is pending, and a full report carries the deobfuscated code. Only the report's
    ``findings`` and ``indicators`` are read (``->`` on PostgreSQL JSONB, ``json_extract`` on the
    tests' SQLite)."""
    if not hashes:
        return {}
    analysis = models.ScriptAnalysis
    rows = (db.query(analysis.sha256, analysis.build, analysis.state, analysis.error,
                     analysis.report["findings"].label("findings"),
                     analysis.report["indicators"].label("indicators"))
            .filter(analysis.sha256.in_(hashes))
            .order_by(analysis.updated_at.desc())
            .all())
    return _best_per_hash([_Listed(row) for row in rows], build)


def _site_counts(db, hashes: List[str]) -> Dict[str, int]:
    if not hashes:
        return {}
    rows = (db.query(models.ScanScript.sha256, func.count(func.distinct(models.ScanScript.site_domain)))
            .filter(models.ScanScript.sha256.in_(hashes), models.ScanScript.site_domain.isnot(None))
            .group_by(models.ScanScript.sha256)
            .all())
    return {sha: count for sha, count in rows}


def _marks(occurrences: List[models.ScanScript]) -> List[str]:
    marks = []  # type: List[str]
    for occurrence in occurrences:
        for mark in occurrence.scanner_marks if isinstance(occurrence.scanner_marks, list) else []:
            if isinstance(mark, str) and mark not in marks:
                marks.append(mark)
    return marks


def _scanner_finding(marks: List[str]) -> bool:
    return any(mark.startswith(FINDING_MARKS) for mark in marks)


def _occurrence(o: models.ScanScript) -> dict:
    return {
        "kind": o.kind,
        "url": o.url,
        "page_url": o.page_url,
        "profile": o.profile,
        "phase": o.phase,
        "final_url": o.final_url,
        "start_line": o.start_line,
        "start_column": o.start_column,
        "caller": o.caller,
        "cut_from": o.cut_from,
    }


# ---------- the Scripts tab ----------

def _missing_loads(job: models.ScanJob) -> int:
    """Loads the survey's time budget stopped (their scripts were never collected)."""
    metadata = (job.results.metadata_json if job.results is not None else None) or {}
    site = metadata.get("site") if isinstance(metadata.get("site"), dict) else {}
    checked = site.get("checked") if isinstance(site.get("checked"), dict) else {}
    missing = 0
    for page in checked.get("pages") or []:
        for load in (page.get("loads") or []) if isinstance(page, dict) else []:
            if isinstance(load, dict) and load.get("state") == "not_checked" and load.get("reason") == "budget":
                missing += 1
    return missing


def _before_scripts_were_kept(db, job: models.ScanJob) -> bool:
    """No scan created at or before this one kept anything: it ran before scripts were kept."""
    if job.created_at is None:
        return True
    earlier = (db.query(models.ScanScript.id)
               .join(models.ScanJob, models.ScanJob.id == models.ScanScript.job_id)
               .filter(models.ScanJob.created_at <= job.created_at)
               .first())
    return earlier is None


def _row_matches(row: dict, finding: Optional[str], obfuscation: Optional[bool], host: Optional[str],
                 scanner: Optional[bool]) -> bool:
    analysis = row["analysis"] or {}
    if finding and finding not in {f["id"] for f in analysis.get("findings", [])}:
        return False
    if obfuscation is not None and row["obfuscation"] != obfuscation:
        return False
    if host and not any(host.lower() in h.lower() for h in analysis.get("hosts", [])):
        return False
    if scanner is not None and row["scanner_finding"] != scanner:
        return False
    return True


def _sort_key(sort: str):
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

    def worst(row):
        findings = (row["analysis"] or {}).get("findings", [])
        return min([severity_rank.get(f.get("severity"), 5) for f in findings] or [6])

    if sort == "findings":
        return lambda row: (worst(row), not row["scanner_finding"], row["first_seen"])
    if sort == "size":
        return lambda row: (-row["size"], row["first_seen"])
    if sort == "scanner":
        return lambda row: (not row["scanner_finding"], not row["obfuscation"], row["first_seen"])
    return lambda row: row["first_seen"]


@router.get("/tasks/{task_id}/scripts")
def list_scan_scripts(
    task_id: str,
    finding: Optional[str] = Query(None, max_length=100),
    obfuscation: Optional[bool] = None,
    host: Optional[str] = Query(None, max_length=253),
    scanner: Optional[bool] = None,
    hide_small_inline: bool = False,
    sort: str = Query("page", pattern="^(page|findings|size|scanner)$"),
):
    db = SessionLocal()
    try:
        job = _job_or_raise(db, task_id)
        build = jsdecoder.current_build()
        occurrences = (db.query(models.ScanScript).filter(models.ScanScript.job_id == task_id)
                       .order_by(models.ScanScript.id).all())
        kept = [o for o in occurrences if o.sha256 is not None]
        hashes = list(OrderedDict.fromkeys(o.sha256 for o in kept))
        sizes = dict(db.query(models.ScriptBody.sha256, models.ScriptBody.size)
                     .filter(models.ScriptBody.sha256.in_(hashes)).all()) if hashes else {}
        analyses = _analysis_summaries_for(db, hashes, build)
        site_counts = _site_counts(db, hashes)

        by_hash = OrderedDict()  # type: Dict[str, List[models.ScanScript]]
        for o in kept:
            by_hash.setdefault(o.sha256, []).append(o)
        bodies_per_url = {}  # type: Dict[str, set]
        for o in kept:
            if o.url and o.kind == "external":
                bodies_per_url.setdefault(o.url, set()).add(o.sha256)

        rows = []
        for position, (sha, its) in enumerate(by_hash.items()):
            marks = _marks(its)
            summary = _summary(analyses.get(sha), build)
            obfuscated = any(m.startswith("obfuscator:") for m in marks) or bool(summary and summary["obfuscation"])
            rows.append({
                "sha256": sha,
                "size": sizes.get(sha, 0),
                "kinds": list(OrderedDict.fromkeys(o.kind for o in its)),
                "occurrences": [_occurrence(o) for o in its],
                "differing": any(len(bodies_per_url.get(o.url, ())) > 1 for o in its if o.kind == "external"),
                "cut_from": max((o.cut_from for o in its if o.cut_from), default=None),
                "scanner_marks": marks,
                "scanner_finding": _scanner_finding(marks),
                "obfuscation": obfuscated,
                "site_count": site_counts.get(sha, 0),
                "analysis": summary,
                "first_seen": position,
            })

        analysed = sum(1 for r in rows if r["analysis"] and r["analysis"]["state"] in jsdecoder.FINAL_STATES)
        pending = sum(1 for r in rows if not r["analysis"] or r["analysis"]["state"] in (runs.PENDING, runs.RUNNING))

        if hide_small_inline:
            rows = [r for r in rows if not (set(r["kinds"]) == {"inline"} and r["size"] < SMALL_INLINE_BYTES)]
        filtering = any(v is not None for v in (finding, obfuscation, scanner)) or bool(host)
        if filtering:
            rows = [r for r in rows if _row_matches(r, finding, obfuscation, host, scanner)]
        rows.sort(key=_sort_key(sort))

        common = []  # type: List[dict]
        listed = []  # type: List[dict]
        for row in rows:
            high = any(f.get("severity") in HIGH_SEVERITIES for f in (row["analysis"] or {}).get("findings", []))
            if (not filtering and row["site_count"] >= COMMON_SITES and not row["scanner_finding"]
                    and not row["obfuscation"] and not high):
                common.append(row)
            else:
                listed.append(row)

        not_kept = [{
            "kind": o.kind, "url": o.url, "caller": o.caller, "page_url": o.page_url,
            "profile": o.profile, "reason": o.not_kept_reason, "size": o.size,
        } for o in occurrences if o.sha256 is None]

        return {
            "job": {
                "task_id": job.id, "kind": job.kind or "url", "status": job.status, "error": job.error,
                "target_url": job.target_url,
                "created_at": str(job.created_at) if job.created_at else None,
            },
            "build": build,
            "notes": {
                "partial": job.status == "failed",
                "missing_loads": _missing_loads(job),
                "before_scripts_were_kept": not occurrences and _before_scripts_were_kept(db, job),
            },
            # not_kept_more: entries seen but not kept that aren't in the not_kept list either
            # (past the 200 each load lists), summed over the scan's loads.
            "counts": {"scripts": len(by_hash), "analysed": analysed, "pending": pending,
                       "not_kept": len(not_kept), "not_kept_more": job.scripts_not_kept_more or 0},
            "filtering": filtering,
            "scripts": listed,
            "common": common,
            "not_kept": not_kept,
        }
    finally:
        db.close()


# ---------- one script ----------

def _queue_now(db, sha256: str, build: Optional[str]) -> bool:
    """Queue an analysis for the current build ahead of batch work; True when this call created
    the pending row. A dispatch that raises (the broker is down) is logged, not turned into a 500:
    the row stays pending and the sweeper re-sends it (``redispatch_stale_analyses``)."""
    if build is None or not runs.request_analysis(db, sha256, build):
        return False
    try:
        dispatch_analysis(sha256, build, now=True)
    except Exception:
        logger.warning("Analysis dispatch failed for %s; the sweeper re-sends it", sha256, exc_info=True)
    return True


def _emulations(db, sha256: str, build: Optional[str]) -> List[dict]:
    rows = (db.query(models.ScriptEmulation)
            .filter(models.ScriptEmulation.sha256 == sha256, models.ScriptEmulation.build == build)
            .order_by(models.ScriptEmulation.created_at).all()) if build else []
    return [{"referrer": r.referrer, "state": r.state, "report": r.report, "error": r.error,
             "updated_at": str(r.updated_at) if r.updated_at else None} for r in rows]


@router.get("/scripts/{sha256}")
def get_script(sha256: str, job: str = Query(..., min_length=1, max_length=64)):
    """One script's analysis page, in the context of the scan (or paste) that kept it. Opening a
    script whose analysis is missing or from another JSDecoder build queues a fresh one; the stored
    one is returned meanwhile, marked stale."""
    sha256 = _check_sha(sha256)
    db = SessionLocal()
    try:
        scan = _job_or_raise(db, job)
        occurrences = (db.query(models.ScanScript)
                       .filter(models.ScanScript.job_id == job, models.ScanScript.sha256 == sha256)
                       .order_by(models.ScanScript.id).all())
        body = db.get(models.ScriptBody, sha256)
        if not occurrences or body is None:
            raise HTTPException(status_code=404, detail="That scan didn't keep this script")
        build = jsdecoder.current_build()
        analysis = _analyses_for(db, [sha256], build).get(sha256)
        refreshing = False
        if analysis is None or analysis.build != build:
            refreshing = _queue_now(db, sha256, build)
            if refreshing and analysis is None:
                analysis = db.get(models.ScriptAnalysis, (sha256, build))
        marks = _marks(occurrences)
        state = analysis.state if analysis is not None else None
        source = None
        if state in SOURCE_STATES:
            source = bytes(body.body).decode("utf-8", "replace")
        site = scan.site_host or (urlparse(scan.target_url).hostname if scan.target_url else None)
        return {
            "sha256": sha256,
            "size": body.size,
            "job": {"task_id": scan.id, "kind": scan.kind or "url", "status": scan.status,
                    "target_url": scan.target_url, "site": site,
                    "created_at": str(scan.created_at) if scan.created_at else None},
            "occurrences": [_occurrence(o) for o in occurrences],
            "cut_from": max((o.cut_from for o in occurrences if o.cut_from), default=None),
            "scanner_marks": marks,
            "scanner_finding": _scanner_finding(marks),
            "build": build,
            "refreshing": refreshing,
            "analysis": None if analysis is None else {
                "state": analysis.state,
                "build": analysis.build,
                "stale": build is not None and analysis.build != build,
                "report": _without_scores(analysis.report),
                "error": analysis.error,
                "updated_at": str(analysis.updated_at) if analysis.updated_at else None,
            },
            "emulations": _emulations(db, sha256, build),
            "source": source,
        }
    finally:
        db.close()


def _without_scores(report):
    """Reports are stored without JSDecoder's risk and score; drop them again if one ever has them."""
    if not isinstance(report, dict):
        return report
    return {k: v for k, v in report.items() if k not in jsdecoder.HIDDEN_FIELDS}


@router.get("/scripts/{sha256}/raw")
def get_script_raw(sha256: str):
    """The kept bytes, only ever as a plain-text download: never rendered, never sniffed."""
    sha256 = _check_sha(sha256)
    db = SessionLocal()
    try:
        body = db.get(models.ScriptBody, sha256)
        if body is None:
            raise HTTPException(status_code=404, detail="Script not found")
        data = bytes(body.body)
    finally:
        db.close()
    return Response(content=data, media_type="text/plain; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="script-{sha256[:16]}.txt"',
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "sandbox; default-src 'none'",
    })


class EmulateRequest(BaseModel):
    referrer: str = Field("none", pattern="^(none|search|page)$")
    job: Optional[str] = Field(None, max_length=64)  # for referrer "page": the scan whose page it ran on


@router.post("/scripts/{sha256}/emulate", status_code=202)
def emulate_script(sha256: str, req: EmulateRequest):
    """An emulated run of one script, inside the analysis-worker's JSDecoder sandbox (never in the
    dashboard). Single flight per script, build and referrer; a failed run is retried."""
    sha256 = _check_sha(sha256)
    db = SessionLocal()
    try:
        if db.get(models.ScriptBody, sha256) is None:
            raise HTTPException(status_code=404, detail="Script not found")
        build = jsdecoder.current_build()
        if build is None:
            raise HTTPException(status_code=503, detail="JSDecoder isn't installed on this server")
        if req.referrer == "page":
            occurrence = None
            if req.job:
                occurrence = (db.query(models.ScanScript)
                              .filter(models.ScanScript.job_id == req.job, models.ScanScript.sha256 == sha256,
                                      models.ScanScript.page_url.isnot(None))
                              .order_by(models.ScanScript.id).first())
            page = occurrence.page_url if occurrence is not None else None
            if not page or urlparse(page).scheme not in ("http", "https"):
                raise HTTPException(status_code=422, detail="No page to use as the referrer")
            referrer = page[:2048]
        else:
            referrer = REFERRERS[req.referrer]
        if runs.request_emulation(db, sha256, build, referrer) or runs.retry_emulation(db, sha256, build, referrer):
            dispatch_emulation(sha256, build, referrer)
            return {"status": "queued", "referrer": referrer}
        return {"status": "already", "referrer": referrer}
    finally:
        db.close()


@router.post("/scripts/{sha256}/analyse", status_code=202)
def retry_analysis(sha256: str):
    """Run the current build's static analysis again after it failed (or when it's missing)."""
    sha256 = _check_sha(sha256)
    db = SessionLocal()
    try:
        if db.get(models.ScriptBody, sha256) is None:
            raise HTTPException(status_code=404, detail="Script not found")
        build = jsdecoder.current_build()
        if build is None:
            raise HTTPException(status_code=503, detail="JSDecoder isn't installed on this server")
        if runs.request_analysis(db, sha256, build) or runs.retry_analysis(db, sha256, build):
            dispatch_analysis(sha256, build, now=True)
            return {"status": "queued"}
        return {"status": "already"}
    finally:
        db.close()


# ---------- the paste box ----------

class PasteRequest(BaseModel):
    text: Optional[str] = None
    url: Optional[str] = Field(None, max_length=2048)


def create_text_paste(text: str) -> dict:
    data = text.encode("utf-8", "surrogatepass")
    if len(data) > jsdecoder.MAX_SOURCE_BYTES:
        raise HTTPException(status_code=413, detail="A paste is limited to 2 MiB (JSDecoder's own limit)")
    if not data.strip():
        raise HTTPException(status_code=422, detail="Nothing was pasted")
    import uuid

    job_id = str(uuid.uuid4())
    db = SessionLocal()
    try:
        # target_url is "" for pasted text: /tasks returns it for every row, so it never holds the text.
        db.add(models.ScanJob(id=job_id, target_url="", profile="default", kind=PASTE, status="completed"))
        db.commit()
        sha = store_paste(db, job_id, data)
        _queue_now(db, sha, jsdecoder.current_build())
        return {"task_id": job_id, "status": "completed", "sha256": sha}
    finally:
        db.close()


def create_url_paste(url: str) -> dict:
    import uuid

    job_id = str(uuid.uuid4())
    db = SessionLocal()
    try:
        job = models.ScanJob(id=job_id, target_url=url, profile="default", kind=PASTE, status="queued")
        db.add(job)
        db.commit()
        try:
            run_paste_fetch.delay(job_id, url)
        except Exception as exc:
            job.status = "failed"
            job.error = f"Could not dispatch the fetch: {exc}"[:500]
            db.commit()
            raise HTTPException(status_code=503, detail="Task queue unavailable; paste not fetched")
        return {"task_id": job_id, "status": "queued"}
    finally:
        db.close()


def paste_url_of(value: str) -> str:
    """A pasted URL as it will be fetched: http(s) only."""
    value = value.strip()
    parsed = urlparse(value)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise HTTPException(status_code=422, detail="A pasted URL must start with http:// or https://")
    return value


def paste_kind(req: PasteRequest) -> Tuple[str, str]:
    has_text = req.text is not None and req.text != ""
    has_url = req.url is not None and req.url.strip() != ""
    if has_text == has_url:
        raise HTTPException(status_code=422, detail="Paste either script text or one script URL")
    return ("text", req.text) if has_text else ("url", paste_url_of(req.url))
