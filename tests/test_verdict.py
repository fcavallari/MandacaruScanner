"""The compact verdict a client reads: the dashboard's thresholds plus `unknown`."""
import json
from datetime import datetime, timezone


def test_thresholds_match_the_dashboard():
    from mandacaru.src.api.verdict import verdict_of
    m = {"page_read": True}
    assert verdict_of("completed", 0.0, m) == "safe"
    assert verdict_of("completed", 0.39, m) == "safe"      # dashboard "Watch" reads as safe
    assert verdict_of("completed", 0.4, m) == "suspicious"
    assert verdict_of("completed", 0.749, m) == "suspicious"
    assert verdict_of("completed", 0.75, m) == "malicious"


def test_unseen_pages_and_failed_jobs_are_unknown():
    from mandacaru.src.api.verdict import verdict_of
    assert verdict_of("completed", 0.0, {"page_read": False}) == "unknown"
    assert verdict_of("completed", 0.39, {"page_read": False}) == "unknown"
    # Evidence found elsewhere (another visitor profile, the redirects before a dead landing)
    # still counts when the requested profile's page wasn't read.
    assert verdict_of("completed", 0.5, {"page_read": False}) == "suspicious"
    assert verdict_of("completed", 0.9, {"page_read": False}) == "malicious"
    assert verdict_of("failed", None, None) == "unknown"
    assert verdict_of("completed", 0.1, {}) == "safe"  # rows from before page_read: judged by score


def _hop(url, mechanism):
    return {"url": url, "mechanism": mechanism, "evidence": json.dumps({})}


def test_compact_result_fields():
    from mandacaru.src.api.verdict import compact_result
    from mandacaru.src.database import models

    when = datetime(2026, 12, 13, 10, 30, tzinfo=timezone.utc)
    job = models.ScanJob(id="j1", target_url="https://start.example/", status="completed")
    findings = [f"finding {i}" for i in range(7)]
    res = models.ScanResult(
        id="res_j1", job_id="j1", target_url="https://start.example/", malicious_score=0.8,
        final_url="https://end.example/", created_at=when,
        metadata_json={
            "hops": [_hop("https://start.example/", "http_3xx"),
                     _hop("https://mid.example/", "js_location"),
                     _hop("https://end.example/", "popup_open")],
            "cloaking": {"landings": {"mobile-android": "end.example", "default": "other.example"},
                         "common": "other.example", "steered": ["mobile-android"], "suspicious": []},
            "decisive_findings": ["d"],
            "scoring_findings": findings,
            "page_read": True,
        })
    out = compact_result(job, res, reused=False)
    assert out["verdict"] == "malicious" and out["redirect_count"] == 2
    assert out["cloaking"] is True and out["decisive"] == ["d"] and len(out["findings"]) == 5
    assert out["findings"] == findings[:5]
    assert out["reused"] is False and out["final_url"] == "https://end.example/"
    assert out["score"] == 0.8
    assert out["scanned_at"] == "2026-12-13T10:30:00+00:00"
    assert set(out) == {"verdict", "score", "final_url", "redirect_count", "cloaking", "decisive",
                        "findings", "scanned_at", "reused"}


def test_compact_result_is_none_until_finished_and_unknown_when_failed():
    from mandacaru.src.api.verdict import compact_result
    from mandacaru.src.database import models

    for status in ("queued", "running"):
        job = models.ScanJob(id="j2", target_url="https://q.example/", status=status)
        assert compact_result(job, None, reused=False) is None

    job = models.ScanJob(id="j3", target_url="https://f.example/", status="failed")
    assert compact_result(job, None, reused=True) == {
        "verdict": "unknown", "score": None, "final_url": None, "redirect_count": None,
        "cloaking": None, "decisive": [], "findings": [], "scanned_at": None, "reused": True,
    }
