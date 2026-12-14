"""Bot-check and challenge pages (Cloudflare, DDoS-Guard, Incapsula, WP Cloud).

A challenge page is the CDN's, not the site's: its content must not be read as a clean
pass. Plain substring checks over capped, lower-cased input (the page is attacker-controlled).
"""
from typing import Any, Optional


def refused_status(status: Any) -> bool:
    """The main document's status says the server turned the visitor away or failed: 401, 403,
    407, 418, 429, 451 or any 5xx. Not 404 or 410, which are the site's own answer."""
    return (isinstance(status, int) and not isinstance(status, bool)
            and (status in (401, 403, 407, 418, 429, 451) or 500 <= status <= 599))


TITLE_MARKERS = ("just a moment...", "attention required! | cloudflare")
HTML_MARKERS = ("cf-chl", "cf_chl_opt", "ddos-guard", "/_incapsula_resource")
# Only on a small 403/503: Cloudflare injects /cdn-cgi/challenge-platform/scripts/jsd/main.js
# into ordinary pages, and plenty of sites mention a captcha.
BLOCKED_PAGE_MARKERS = ("challenge-platform", "captcha") + (
    # WP Cloud's proof-of-work check (WordPress.com, Pressable): a 403 of under 2 kB, served to a
    # desktop browser coming from a datacentre address (wholyme.com, 2026-12-08).
    "/__challenge/", "hashcash_config", "checking your browser")
SMALL_PAGE_BYTES = 20_000
MAX_HTML_CHARS = 2_000_000


def looks_like_challenge(status: Optional[int], title: str, html: str) -> bool:
    """True for a challenge title or a challenge-only HTML marker at any status, and for a
    403/503 whose HTML is under 20 kB and mentions challenge-platform or a captcha."""
    title = (title or "")[:1000].lower()
    if any(m in title for m in TITLE_MARKERS):
        return True
    html = html or ""
    text = html[:MAX_HTML_CHARS].lower()
    if any(m in text for m in HTML_MARKERS):
        return True
    small = len(html) < SMALL_PAGE_BYTES and len(html.encode("utf-8", "replace")) < SMALL_PAGE_BYTES
    return status in (403, 503) and small and any(m in text or m in title for m in BLOCKED_PAGE_MARKERS)


# Who put the check up, for the report's alert. Read only once a load is already a challenge.
VENDOR_MARKERS = (
    ("cloudflare", ("just a moment...", "attention required! | cloudflare", "cf-chl", "cf_chl_opt",
                    "challenge-platform")),
    ("ddos-guard", ("ddos-guard",)),
    ("incapsula", ("/_incapsula_resource", "incapsula incident")),
    ("wpcloud", ("/__challenge/probes.js", "hashcash_config")),
)
VENDORS = tuple(name for name, _ in VENDOR_MARKERS)


def challenge_vendor(title: Optional[str], html: Optional[str]) -> Optional[str]:
    """The CDN whose bot check this is ("cloudflare", "ddos-guard", "incapsula", "wpcloud"), or None."""
    text = (title or "")[:1000].lower() + "\n" + (html or "")[:MAX_HTML_CHARS].lower()
    for name, markers in VENDOR_MARKERS:
        if any(m in text for m in markers):
            return name
    return None
