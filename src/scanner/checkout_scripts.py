"""The scripts a checkout page loads, each labelled, and what changed since the last run.

Pure functions, no I/O. ``script_list`` turns the ``ScriptTracer`` records and the
``ScriptCollector`` bodies of one checkout load into a bounded list; ``compare`` marks each
entry new, changed or unchanged against the previous run's list (and appends the ones that
disappeared); ``order`` puts the entries worth a look first.

Everything in the records is page-supplied: URLs are cut to ``MAX_URL_CHARS`` and the list
to ``MAX_SCRIPTS`` entries, the overflow is counted. Only hashes and URLs are kept, never a
body.

A script's identity across runs is its URL without the query and fragment. A changed query
(``?ver=`` bumps, usually) or a changed body hash on the same identity is "changed". An
identity that is not in the other list is "new" or "gone": the two are never paired by a
looser rule, because a skimmer renaming its file must read as a new script, not as an update.
"""
import hashlib
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit

from .code_origin import KNOWN_VENDORS, PAYMENT_PROVIDERS
from .site_identity import on_site, registrable_domain

MAX_SCRIPTS = 300
MAX_URL_CHARS = 300

_CHANGE_KEYS = ("change", "ver_from", "ver_to", "finding")  # per-run marks a stored entry must not carry over


def _cut(value: Any) -> str:
    return value[:MAX_URL_CHARS] if isinstance(value, str) else ""


def _defrag(url: str) -> str:
    return url.split("#", 1)[0]


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _identity(url: str) -> str:
    """Scheme, host and path of ``url``: no query, no fragment, no credentials."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if parts.scheme and host:
            port = ":{}".format(parts.port) if parts.port else ""
            return "{}://{}{}{}".format(parts.scheme.lower(), host, port, parts.path)
    except ValueError:
        pass
    return _defrag(url).split("?", 1)[0]


def _label(host: str, store_host: str) -> Tuple[str, str, Optional[str]]:
    """``(group, label, vendor)`` for a script host. Label precedence: provider, vendor,
    own (on the site), unknown. Matching is by registrable domain, as ``code_origin`` does."""
    key = registrable_domain(host) or host.rstrip(".")
    own = on_site(host, store_host)
    group = "own" if own else "other"
    if key in PAYMENT_PROVIDERS:
        return group, "provider", None
    if key in KNOWN_VENDORS:
        return group, "vendor", KNOWN_VENDORS[key]
    return group, ("own" if own else "unknown"), None


def _loaded_by(record: Dict[str, Any], page_url: str) -> str:
    """``html`` (inserted by the parser), the initiating script's URL, or ``inline`` (an
    inline script on the page, or one with no URL, did it)."""
    if record.get("initiator") != "script":
        return "html"  # parser, or a request the tracer couldn't tie to a script
    initiator_url = record.get("initiator_url")
    if not isinstance(initiator_url, str) or not initiator_url:
        return "inline"
    documents = {_defrag(page_url or ""), _defrag(_cut(record.get("frame_url")))} - {""}
    if _defrag(initiator_url) in documents:
        return "inline"
    if not initiator_url.lower().startswith(("http://", "https://")):
        return "inline"  # a bare name (a `//# sourceURL=` WordPress prints on inline blocks), data: or blob:
    return _cut(initiator_url)


def script_list(records: List[dict], bodies: List[Tuple[str, bytes]], store_host: str,
                page_url: str, method_from: Optional[int]) -> Tuple[List[dict], int]:
    """The checkout page's scripts, labelled. ``method_from`` is the index in ``records`` of
    the first tracer record made after the first payment-method selection (None: none).

    Scripts with the same identity (URL without query and fragment) are listed once, the
    first one wins. Returns ``(entries, left_out)``: at most ``MAX_SCRIPTS`` entries and how
    many more there were."""
    hashes = {}  # type: Dict[str, str]
    for url, body in bodies or []:
        if isinstance(url, str) and isinstance(body, (bytes, bytearray)):
            hashes.setdefault(_cut(url), hashlib.sha256(bytes(body)).hexdigest())
    entries = []  # type: List[dict]
    seen = set()
    for index, record in enumerate(records or []):
        if not isinstance(record, dict):
            continue
        url = _cut(record.get("url"))
        if not url.lower().startswith(("http://", "https://")):
            continue  # data:/blob: scripts are runtime code, reported by the eval capture
        host = _host(url)
        identity = _identity(url)
        if not host or identity in seen:
            continue
        seen.add(identity)
        group, label, vendor = _label(host, store_host)
        entries.append({
            "url": url,
            "host": host,
            "group": group,
            "label": label,
            "vendor": vendor,
            "loaded_by": _loaded_by(record, page_url),
            "after_method": method_from is not None and index >= method_from,
            "sha256": hashes.get(url),
        })
    return entries[:MAX_SCRIPTS], max(0, len(entries) - MAX_SCRIPTS)


def _query(url: str) -> List[Tuple[str, str]]:
    try:
        return parse_qsl(urlsplit(_defrag(url)).query, keep_blank_values=True)
    except ValueError:
        return []


def _ver_change(cur_url: str, prev_url: str) -> Optional[Tuple[Optional[str], Optional[str]]]:
    """``(from, to)`` when ``ver=`` is the only query difference, else None."""
    cur, prev = _query(cur_url), _query(prev_url)
    cur_rest = [pair for pair in cur if pair[0] != "ver"]
    prev_rest = [pair for pair in prev if pair[0] != "ver"]
    cur_ver = [value for key, value in cur if key == "ver"]
    prev_ver = [value for key, value in prev if key == "ver"]
    if cur_rest != prev_rest or cur_ver == prev_ver or len(cur_ver) > 1 or len(prev_ver) > 1:
        return None
    return (prev_ver[0] if prev_ver else None, cur_ver[0] if cur_ver else None)


def _clean(entry: Dict[str, Any]) -> Dict[str, Any]:
    return {key: value for key, value in entry.items() if key not in _CHANGE_KEYS}


def compare(current: List[dict], previous: Optional[List[dict]]) -> Tuple[List[dict], dict]:
    """Mark each current entry against the previous run's list. New dicts are returned; the
    inputs are left alone. ``previous`` that is not a list of dicts counts as no previous run
    (``first``). Entries that were there before and are not now are appended as ``gone``."""
    current = [entry for entry in current or [] if isinstance(entry, dict)]
    if not isinstance(previous, list) or not all(isinstance(entry, dict) for entry in previous):
        previous = None
    if previous is None:
        out = [dict(entry, change="first") for entry in current]
        return out, {"new": 0, "changed": 0, "gone": 0, "first_check": True}

    before = {}  # type: Dict[str, dict]
    for entry in previous:
        if isinstance(entry.get("url"), str):
            before.setdefault(_identity(entry["url"]), entry)
    out = []
    now = set()
    counts = {"new": 0, "changed": 0, "gone": 0}
    for entry in current:
        url = entry.get("url") if isinstance(entry.get("url"), str) else ""
        identity = _identity(url)
        now.add(identity)
        old = before.get(identity)
        marked = dict(entry)
        if old is None:
            change = "new"
        elif _defrag(url) != _defrag(old["url"]):
            change = "changed"
            ver = _ver_change(url, old["url"])
            if ver is not None:
                marked["ver_from"], marked["ver_to"] = ver
        else:
            cur_hash, old_hash = entry.get("sha256"), old.get("sha256")
            changed = bool(cur_hash and old_hash and cur_hash != old_hash)
            change = "changed" if changed else "unchanged"
        marked["change"] = change
        if change in counts:
            counts[change] += 1
        out.append(marked)
    for identity, old in before.items():
        if identity not in now:
            out.append(dict(_clean(old), change="gone"))
            counts["gone"] += 1
    counts["first_check"] = False
    return out, counts


def order(entries: List[dict]) -> List[dict]:
    """Other sites' scripts before the store's own. Within each group: scripts tied to a
    finding (``finding`` true, set by the report), then new, changed and gone ones, then
    unknown hosts, then the rest. Stable; ``entries`` is not changed."""
    def rank(entry: dict) -> Tuple[int, int]:
        if entry.get("finding") is True:
            tier = 0
        elif entry.get("change") in ("new", "changed", "gone"):
            tier = 1
        elif entry.get("label") == "unknown":
            tier = 2
        else:
            tier = 3
        return (1 if entry.get("group") == "own" else 0, tier)
    return sorted(entries, key=rank)
