"""Probe input checks and the result shape, shared by the dashboard API and the client API."""
import os
import re
from datetime import timedelta
from typing import Any, Awaitable, Callable, Optional
from urllib.parse import urlparse

from fastapi import HTTPException

from ..database import models
from ..scanner.netguard import url_is_allowed

# Jobs still "queued" this long were never picked up (message lost, no worker running).
# Longer than the running timeout: a busy queue legitimately holds jobs for a while.
QUEUED_JOB_TIMEOUT = timedelta(minutes=int(os.getenv("QUEUED_JOB_TIMEOUT_MINUTES", "60")))

# What a probe URL must look like once normalised.
PROBE_URL_PATTERN = r"^https?://\S"

# A leading "<scheme>://"; anything else is treated as a bare host and given https.
_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://")


def normalize_probe_url(v: Any) -> Any:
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


async def assert_public_host(url: str, check: Optional[Callable[[str], Awaitable[bool]]] = None) -> None:
    """Fast-fail SSRF check: reject targets whose host resolves to a non-public address.

    This is only the early 400; the engine re-checks every browser request (including
    redirect hops) because a public URL can still redirect inward. See scanner/netguard.py.
    ``check`` replaces ``url_is_allowed`` (main passes its own so tests can swap it there).
    """
    if not await (check or url_is_allowed)(url):
        host = urlparse(url).hostname or url
        raise HTTPException(status_code=400, detail=f"Host {host} is not a public address")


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
