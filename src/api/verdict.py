"""The compact verdict a client reads for a URL probe, from the job and its result row."""
from typing import Optional

from ..database import models
from ..scanner.models import REDIRECT_MECHANISMS

SAFE = "safe"
SUSPICIOUS = "suspicious"
MALICIOUS = "malicious"
UNKNOWN = "unknown"

# Mirror the dashboard's verdictOf in frontend/src/lib/format.ts; change both together. The
# dashboard's "Watch" level (above 0, under SUSPICIOUS_AT) is safe here.
MALICIOUS_AT = 0.75
SUSPICIOUS_AT = 0.4

MAX_FINDINGS = 5
UNFINISHED = ("queued", "running")

COMPROMISED = "compromised"
SITE_ALERT_VERDICTS = (COMPROMISED, SUSPICIOUS)


def alert_level_of(kind: Optional[str], status: str, score: Optional[float],
                   metadata: Optional[dict]) -> Optional[str]:
    """The level stored in ``scan_jobs.alert_level``: "compromised", "suspicious" or None. Only a
    completed site survey or URL probe has one. A survey's is its site verdict when that is
    compromised or suspicious (the verdict wins over the score; couldn't check, partly checked and
    clean have none). A URL probe's (kind "url" or None) is by score: compromised from MALICIOUS_AT,
    suspicious from SUSPICIOUS_AT. Paste jobs and unfinished or failed jobs have none.

    The dashboard mirrors this in ``alertLevelOf`` in frontend/src/lib/format.ts, and the backfill
    SQL in src/database/alert_backfill.py mirrors it too; change all three together."""
    if status != "completed":
        return None
    if kind == "site":
        site = (metadata or {}).get("site")
        verdict = site.get("verdict") if isinstance(site, dict) else None
        level = verdict.get("verdict") if isinstance(verdict, dict) else None
        return level if level in SITE_ALERT_VERDICTS else None
    if kind not in (None, "url") or score is None:
        return None
    if score >= MALICIOUS_AT:
        return COMPROMISED
    if score >= SUSPICIOUS_AT:
        return SUSPICIOUS
    return None


def verdict_of(status: str, score: Optional[float], metadata: Optional[dict]) -> str:
    """safe / suspicious / malicious by score, or unknown when there is nothing to judge: the
    job didn't complete, or the probe never read the page (``page_read`` false) and found nothing
    suspicious, since a low score on a page nobody looked at must not read as safe. A suspicious
    or worse score stands even then: the job score is the worst visitor profile's, and redirects
    before a dead landing are still evidence. Rows from before ``page_read`` was stored are judged
    by their score."""
    if status != "completed" or score is None:
        return UNKNOWN
    if score >= MALICIOUS_AT:
        return MALICIOUS
    if score >= SUSPICIOUS_AT:
        return SUSPICIOUS
    if (metadata or {}).get("page_read") is False:
        return UNKNOWN
    return SAFE


def compact_result(job: models.ScanJob, res: Optional[models.ScanResult], reused: bool) -> Optional[dict]:
    """None while the job is queued or running; otherwise the verdict and a few fields to show
    with it. A job that ended without a result row (failed) is unknown with empty fields."""
    if job.status in UNFINISHED:
        return None
    if res is None:
        return {"verdict": verdict_of(job.status, None, None), "score": None, "final_url": None,
                "redirect_count": None, "cloaking": None, "decisive": [], "findings": [],
                "scanned_at": None, "reused": reused}
    meta = res.metadata_json or {}
    hops = meta.get("hops") or []
    return {
        "verdict": verdict_of(job.status, res.malicious_score, meta),
        "score": res.malicious_score,
        "final_url": res.final_url,
        "redirect_count": sum(1 for h in hops if h.get("mechanism") in REDIRECT_MECHANISMS),
        "cloaking": bool(meta.get("cloaking")),
        "decisive": list(meta.get("decisive_findings") or []),
        "findings": list(meta.get("scoring_findings") or [])[:MAX_FINDINGS],
        "scanned_at": res.created_at.isoformat() if res.created_at else None,
        "reused": reused,
    }
