"""Finding blocks for the site quick check: what the site owner reads (spec §5.1-5.5, §6.2).

``build_blocks`` turns the per-load results of one site check into blocks, one per place
the owner has to fix something: a page URL for HTML matches, behaviours, cloaking and the
off-site homepage, or a script URL for a match in a script file. Identical findings on
several pages merge into one finding that lists every page. Pure: no I/O, no browser.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from ..intelligence.scorer import MandacaruScorer
from .behavior import LOCK_BEHAVIORS, behavior_events, evidence_of
from .models import ScanResult
from .profiles import PROFILES
from .script_trace import FLAGGED_VENDORS, MAX_URL_CHARS  # 300, the external-scripts rule
from .site_identity import on_site, same_domain
from .yara_scan import YARA_MECHANISM

# Report size caps (global constraints): they bound the result's metadata_json.
MAX_BLOCKS = 50
MAX_BLOCK_FINDINGS = 20  # findings per block; the rest are counted in the block's findings_more
MAX_FINDINGS = 200     # findings in all blocks together (cap_findings); the rest in findings_more_total
MAX_PAGES = 20         # pages listed per finding; the rest are counted in pages_more
MAX_URLS = 20          # URLs in loaded_by / loaded; the rest in loaded_by_more / loaded_more
MAX_DETAIL_ITEMS = 20  # screenshots and scoring strings kept in a finding's details
MAX_DETAIL_TEXT = 300  # characters kept from a scoring string
MAX_CARD_FRAMES = 10   # frame URLs kept in a card_inputs finding's details (card_watch keeps 10 too)
MAX_SCRIPT_HASHES = 10  # kept bodies a finding rests on (details.script_hashes), across merged loads

SUSPICIOUS_SCORE = 0.4

MESSAGES: Dict[str, str] = {
    "yara": "Code matching a known malware pattern",
    "clipboard": "The page tries to put a command on visitors' clipboard",
    "download": "The page starts a download on its own",
    "browser_lock": "The page tries to lock visitors' browser",
    "cloaking": "Some visitors are sent to a different website",
    "offsite_homepage": "Your homepage sends desktop visitors to {domain}",
    "injection": "Hidden code loads a script from another website into your page",
    "injection_obfuscated": "Code on this page loads an obfuscated script from another website",
    "flagged_script": "A script this page loads is blocked by {vendor} as suspected malware",
    "runtime_obfuscated": "Code on this page builds and runs hidden, scrambled code",
    "card_inputs": "Code from outside your site adds card payment fields to this page",
    "page_score": "This page does things malicious pages do",
    # The checkout test run (checkout_check.py), located at the checkout page it loaded.
    "card_exfil": "The test card number was sent to another website",
    "card_exfil_self": "The test card number was sent to an unexpected address on your own site",
    "card_read": "Code from outside your site reads the card number typed at checkout",
    "place_order_covered": "Something covers the Place Order button",
    "card_inputs_after_method": ("Card fields appear once a payment method is chosen, while the payment "
                                 "provider's own form is hidden"),
}
# Why the checkout test run stopped (record["stopped"]; checkout_check.py writes the codes).
STOP_REASONS: Dict[str, str] = {
    "no_product": "No purchasable product",
    "cart_empty": "The product couldn't be added to the cart",
    "login": "The checkout asks visitors to log in",
    "not_open": "The store isn't open to visitors",
    "challenge": "A bot check kept the check out",
    "no_checkout": "The checkout page didn't load",
    "deadline": "The check ran out of time",
}
# Why the checkout test run didn't click Place Order (record["not_clicked"]), and the other lines
# the report's Checkout section can carry.
NOT_CLICKED: Dict[str, str] = {
    "guard": "Place Order wasn't clicked: the order guard isn't available",
    "no_button": "Place Order wasn't clicked: the button wasn't found",
    "disabled": "Place Order wasn't clicked: the button was disabled",
    "frame": "Place Order wasn't clicked: another site's frame covers the button",
}
# Place Order was clicked and the guard failed no order request: the page itself sent none.
NO_SUBMIT = "Place Order was clicked, but the page sent no order request"
# The same, when no test card was typed and the chosen method's card form is the provider's own
# visible frame: the provider's check (WooPayments' empty-card check) stopped the submit.
NO_SUBMIT_PROVIDER = "Place Order didn't send an order: the payment provider's own card form was left empty"
CARD_READS_INCOMPLETE = "Some card-field reads weren't recorded, so this check isn't complete"
BODIES_UNREAD = "Some request bodies couldn't be read in full, so the search for the test card number isn't complete"
CHECKOUT_PROFILE = "checkout"  # the profile name of the checkout test run's Load
CHECKOUT_KINDS = ("card_exfil", "card_exfil_self", "card_read", "place_order_covered", "card_inputs_after_method")
# card_match.card_hits classes that make a finding (provider and store_checkout hits never do).
_EXFIL_CLASSES = {"other": "card_exfil", "store_other": "card_exfil_self"}
_HIT_TEXT_KEYS = ("host", "url", "method", "phase", "encoding")
MOVED_SITE = "If you moved your site, check the new domain"

_HTML_ORIGINS = {"served": "served", "page": "rendered", "frame": "frame"}
_PROFILE_ORDER = {name: i for i, name in enumerate(PROFILES)}


@dataclass
class Load:
    """One (page, profile) load of a site check."""
    page_index: int
    page_url: str
    profile: str
    state: str  # "checked" | "partial" | "not_checked"
    reason: Optional[str]
    result: Optional[ScanResult]
    shot: Optional[str]
    source: Optional[str] = None  # the load's page source folder (page_source.py), relative to the task folder


class _Finding:
    """A finding while loads are folded in; ``out()`` gives the report dict."""

    def __init__(self, key: tuple, severity: str, kind: str, message: str, snippet: Optional[dict],
                 origin: Optional[str], location: str, location_kind: str, mechanism: str,
                 rule: Optional[str] = None, signature_id: Optional[int] = None, initiator: Optional[str] = None,
                 offsite: bool = False):
        self.key = key
        self.severity = severity
        self.kind = kind
        self.message = message
        self.snippet = snippet
        self.origin = origin
        self.location = location
        self.location_kind = location_kind
        self.mechanism = mechanism
        self.rule = rule
        self.signature_id = signature_id
        self.initiator = initiator
        self.offsite = offsite  # code on the page a visitor was sent to on another site
        self.frames: Optional[List[str]] = None  # card_inputs: the inserting call's frame URLs
        self.extra: Dict[str, Any] = {}  # kind-specific details (the checkout run's findings)
        self.first_unknown = ""  # card_inputs: the first unknown frame's URL among them
        self.visitors: List[str] = []
        self.pages: List[str] = []
        self.loaded_by: List[str] = []
        self.loaded: List[str] = []
        self.screenshots: List[str] = []
        self.sources: List[str] = []  # page source folders of the loads it came from (kept for researchers)
        self.scoring: List[str] = []
        self.script_hashes: List[str] = []  # SHA-256 of the kept bodies it rests on (the script store's keys)

    def out(self, profiles_by_page: Dict[str, set]) -> dict:
        visitors = sorted(self.visitors, key=lambda p: (_PROFILE_ORDER.get(p, len(_PROFILE_ORDER)), p))
        checked = set()
        for page in self.pages:
            checked |= profiles_by_page.get(page, set())
        return {
            "id": "{}:{}".format(self.kind, hashlib.sha1(json.dumps(self.key).encode("utf-8")).hexdigest()[:16]),
            "severity": self.severity,
            "kind": self.kind,
            "message": self.message,
            "snippet": self.snippet,
            "origin": self.origin,
            "visitors": visitors,
            "all_visitors": bool(visitors) and bool(checked) and checked <= set(visitors),
            "pages": self.pages[:MAX_PAGES],
            "pages_more": max(0, len(self.pages) - MAX_PAGES),
            "loaded_by": self.loaded_by[:MAX_URLS],
            "loaded_by_more": max(0, len(self.loaded_by) - MAX_URLS),
            "loaded": self.loaded[:MAX_URLS],
            "loaded_more": max(0, len(self.loaded) - MAX_URLS),
            "details": {
                "rule": self.rule,
                "signature_id": self.signature_id,
                "mechanism": self.mechanism,
                "profiles": visitors,
                "screenshots": self.screenshots[:MAX_DETAIL_ITEMS],
                "sources": self.sources[:MAX_DETAIL_ITEMS],
                "scoring": self.scoring[:MAX_DETAIL_ITEMS],
                "initiator": self.initiator,
                "offsite": self.offsite,
                **({"frames": self.frames, "first_unknown": self.first_unknown} if self.frames is not None else {}),
                **({"script_hashes": list(self.script_hashes)} if self.script_hashes else {}),
                **self.extra,
            },
        }


def _append(items: List[str], value: Optional[str]) -> None:
    if value and value not in items:
        items.append(value)


def _url(value: Any) -> str:
    """Every URL in a finding (and in its merge key) is cut to MAX_URL_CHARS."""
    return value[:MAX_URL_CHARS] if isinstance(value, str) else ""


def _hostname(url: Any) -> str:
    try:
        return (urlsplit(url).hostname or "") if isinstance(url, str) else ""
    except ValueError:
        return ""


def usable_load(load: Load) -> bool:
    """not_checked loads and bot-challenge pages say nothing about the site."""
    return (load.state != "not_checked" and load.result is not None
            and not load.result.metadata.get("challenge"))


def ended_off_site(result: ScanResult, site_host: str) -> bool:
    """The load ended on another site's page, so its HTML and scripts are that site's."""
    host = _hostname(result.final_url)
    return bool(host) and not on_site(host, site_host)


def _injections(result: ScanResult) -> List[dict]:
    return [i for i in result.metadata.get("injections") or []
            if isinstance(i, dict) and isinstance(i.get("requested_url"), str)]


def _flagged_scripts(result: ScanResult) -> List[Tuple[str, str]]:
    """``(url, vendor)`` for each script the CDN blocked as malware, known reasons only."""
    out = []  # type: List[Tuple[str, str]]
    for entry in result.metadata.get("flagged_scripts") or []:
        if not isinstance(entry, dict) or not isinstance(entry.get("url"), str):
            continue
        vendor = FLAGGED_VENDORS.get(str(entry.get("reason") or ""))
        if vendor:
            out.append((_url(entry["url"]), vendor))
    return out


def _snippet(value: Any) -> Optional[dict]:
    return value if isinstance(value, dict) else None


def own_score(result: ScanResult) -> Tuple[float, List[str]]:
    """The load's own score and scoring strings. combine() folds the other profiles into the
    page's default result (worst score, "[profile] ..." findings); its summary keeps the default
    load's own score from before the fold."""
    findings = [f for f in result.metadata.get("scoring_findings") or [] if isinstance(f, str)]
    variants = [v for v in result.metadata.get("variants") or [] if isinstance(v, dict)]
    requested = next((v for v in variants if v.get("requested")), None)
    if requested is None or not isinstance(requested.get("malicious_score"), (int, float)):
        return result.malicious_score, findings
    others = ["[{}] ".format(v.get("profile")) for v in variants if not v.get("requested")]
    return float(requested["malicious_score"]), [f for f in findings if not f.startswith(tuple(others))]


def visitor(load: Load) -> str:
    """The visitor a load was made as: the checkout test run browses as the default visitor."""
    return "default" if load.profile == CHECKOUT_PROFILE else load.profile


class _Collector:
    def __init__(self):
        self.found: Dict[tuple, _Finding] = {}
        self.compromised_loads: set = set()  # id() of loads with a compromised finding of their own

    def add(self, load: Load, key: tuple, *, visitors: Optional[List[str]] = None,
            hashes: Tuple[Any, ...] = (), **fields) -> _Finding:
        finding = self.found.get(key)
        if finding is None:
            finding = self.found[key] = _Finding(key, **fields)
        elif fields["severity"] == "compromised":
            finding.severity = "compromised"
        for sha in hashes:
            if (isinstance(sha, str) and sha not in finding.script_hashes
                    and len(finding.script_hashes) < MAX_SCRIPT_HASHES):
                finding.script_hashes.append(sha)
        if fields["severity"] == "compromised":
            self.compromised_loads.add(id(load))
        for profile in (visitors if visitors is not None else [visitor(load)]):
            _append(finding.visitors, profile)
        _append(finding.pages, load.page_url)
        _append(finding.screenshots, load.shot)
        _append(finding.sources, load.source)
        return finding


def _yara_and_injections(c: _Collector, load: Load, site_host: str) -> None:
    result = load.result
    hits = evidence_of(result.hops, YARA_MECHANISM)
    injections = _injections(result)
    tied = set()  # indexes of injections attached to a YARA finding
    served_rules = {str(h.get("rule") or "") for h in hits if h.get("source") == "served"}
    served_missing = result.metadata.get("served_bytes") == 0
    offsite = ended_off_site(result, site_host)
    landing = _url(result.final_url)

    for hit in hits:
        source = hit.get("source")
        rule = str(hit.get("rule") or "")
        snippet = _snippet(hit.get("context"))
        common = dict(
            severity="compromised" if MandacaruScorer._yara_tier(hit) == "decisive" else "suspicious",
            kind="yara", message=hit.get("description") or MESSAGES["yara"], snippet=snippet,
            mechanism=YARA_MECHANISM, rule=rule, signature_id=hit.get("signature_id"),
            hashes=(hit.get("sha256"),),
        )
        if offsite:
            # The visitor was sent to another site: this code is that page's, not the owner's.
            # It sits at the landing (HTML) or the script URL; the owner's page is only in `pages`.
            if source == "script":
                url = _url(hit.get("url"))
                c.add(load, ("yara", rule, url, "offsite"), origin="script", location=url, location_kind="script",
                      offsite=True, **common)
            elif source in _HTML_ORIGINS and not (source == "page" and rule in served_rules):
                text = snippet.get("text", "") if snippet else ""
                c.add(load, ("yara", rule, text, "offsite", landing), origin=None, location=landing,
                      location_kind="page", offsite=True, **common)
            elif source == "eval":  # code that page built at runtime
                text = snippet.get("text", "") if snippet else ""
                c.add(load, ("yara", rule, text, "offsite", landing, "runtime"), origin=None, location=landing,
                      location_kind="page", offsite=True, **common)
            continue
        if source == "script":
            url = _url(hit.get("url"))
            finding = c.add(load, ("yara", rule, url), origin="script", location=url, location_kind="script", **common)
            _append(finding.loaded_by, load.page_url)
            for i, inj in enumerate(injections):
                if _url(inj["requested_url"]) == url:  # this script was injected: name the code that did it
                    tied.add(i)
                    _append(finding.loaded_by, "inline on {}".format(load.page_url)
                            if inj.get("initiator_kind") == "inline" else _url(inj.get("initiator_url")))
                if inj.get("initiator_kind") == "script" and _url(inj.get("initiator_url")) == url:
                    tied.add(i)  # this script injected another one
                    _append(finding.loaded, _url(inj["requested_url"]))
        elif source == "eval":
            # Code the page built and ran (eval, new Function, an inserted script). The finding is the page's.
            # The hit's url is the code that built it, as that code names itself (a //# sourceURL can forge
            # it), so it is only ever shown as that, never as where the finding lives.
            caller = _url(hit.get("url"))
            text = snippet.get("text", "") if snippet else ""
            builder = None if caller in (load.page_url, landing) else caller
            c.add(load, ("yara", rule, text, "runtime"), origin="runtime", location=load.page_url,
                  location_kind="page", initiator=builder, **common)
        elif source in _HTML_ORIGINS:
            if source == "page" and rule in served_rules:
                continue  # already reported from the HTML the server sent
            # Without the served HTML we can't tell whether a script added it.
            origin = None if source == "page" and served_missing else _HTML_ORIGINS[source]
            text = snippet.get("text", "") if snippet else ""
            finding = c.add(load, ("yara", rule, text), origin=origin, location=load.page_url,
                            location_kind="page", **common)
            offset = hit.get("offset")
            if source == "served" and isinstance(offset, int):
                for i, inj in enumerate(injections):
                    block = inj.get("block")
                    if (inj.get("initiator_kind") == "inline" and isinstance(block, dict)
                            and isinstance(block.get("start"), int) and isinstance(block.get("end"), int)
                            and block["start"] <= offset < block["end"]):
                        tied.add(i)
                        _append(finding.loaded, _url(inj["requested_url"]))

    # A script the CDN refused as malware never ran, so no rule could match it; the refusal
    # is the finding, at the script URL like a YARA script hit, naming the code that loaded it.
    for url, vendor in _flagged_scripts(result):
        common = dict(severity="suspicious", kind="flagged_script",
                      message=MESSAGES["flagged_script"].format(vendor=vendor), snippet=None,
                      mechanism="flagged_script")
        if offsite:
            c.add(load, ("flagged", vendor, url, "offsite"), origin="script", location=url, location_kind="script",
                  offsite=True, **common)
            continue
        finding = c.add(load, ("flagged", vendor, url), origin="script", location=url, location_kind="script", **common)
        _append(finding.loaded_by, load.page_url)
        for i, inj in enumerate(injections):
            if _url(inj["requested_url"]) == url:
                tied.add(i)
                _append(finding.loaded_by, "inline on {}".format(load.page_url)
                        if inj.get("initiator_kind") == "inline" else _url(inj.get("initiator_url")))

    if offsite:
        return  # another site's injectors are not the owner's page code
    # An inline or on-site injector of a cross-site script (find_injections only keeps
    # cross-site requests) is suspicious on its own when the injecting code is obfuscated,
    # or when what it loaded is (a plain loader whose URL is built at runtime fetching
    # obfuscator.io output shows nothing in the loader and everything in the body).
    for i, inj in enumerate(injections):
        if i in tied or not (inj.get("markers") or inj.get("body_markers")):
            continue
        kind = inj.get("initiator_kind")
        if kind == "script" and not on_site(_hostname(inj.get("initiator_url")), site_host):
            continue
        if kind not in ("inline", "script"):
            continue
        snippet = _snippet(inj.get("context"))
        initiator = _url(inj.get("initiator_url")) if kind == "script" else None
        requested = _url(inj["requested_url"])
        if inj.get("markers"):
            message = MESSAGES["injection"]
            key = ("injection", kind, initiator or "", snippet.get("text", "") if snippet else "")
        else:  # only the loaded body is obfuscated: the finding is about that script
            message = MESSAGES["injection_obfuscated"]
            key = ("injection_body", kind, initiator or "", requested)
        finding = c.add(load, key, severity="suspicious", kind="injection", message=message,
                        snippet=snippet, origin="served" if kind == "inline" else "script",
                        location=load.page_url, location_kind="page", mechanism="script_injection",
                        initiator=initiator, hashes=(inj.get("initiator_sha256"), inj.get("body_sha256")))
        _append(finding.loaded, requested)


def _runtime_code(c: _Collector, load: Load, site_host: str) -> None:
    """Code the page built and ran that carries obfuscator markers and that no rule matched (the
    ones a rule matched are reported from the YARA hit). The finding is at the page; the caller is
    only what the building code calls itself, shown as the code that built it. Stages too long to
    read, and the counts of stages left out, are not findings."""
    if ended_off_site(load.result, site_host):
        return  # another site's runtime code is not the owner's page code
    for stage in load.result.metadata.get("eval_stages") or []:
        if (not isinstance(stage, dict) or stage.get("oversized") or stage.get("yara_matched")
                or not stage.get("markers")):
            continue
        snippet = _snippet(stage.get("context"))
        caller = _url(stage.get("caller"))
        c.add(load, ("runtime", caller, snippet.get("text", "") if snippet else ""), severity="suspicious",
              kind="runtime_code", message=MESSAGES["runtime_obfuscated"], snippet=snippet, origin="runtime",
              location=load.page_url, location_kind="page", mechanism="runtime_code", initiator=caller or None,
              hashes=(stage.get("sha256"),))


def card_insertions(result: ScanResult) -> List[dict]:
    """``metadata["card_inputs"]["inserted"]`` entries that are dicts (page-supplied: the rest is
    checked where it is read)."""
    cards = result.metadata.get("card_inputs")
    inserted = cards.get("inserted") if isinstance(cards, dict) else None
    return [e for e in inserted if isinstance(e, dict)] if isinstance(inserted, list) else []


def _card_inputs(c: _Collector, load: Load, site_host: str) -> None:
    """Card inputs that unknown code put into the page (card_watch.summarize): one finding per
    page (key ``("card_inputs", page)``), so every visitor that saw it merges into it. Its
    ``details.frames`` and ``details.first_unknown`` come from the first verified-unknown
    insertion that names its first unknown frame, else from the first verified-unknown one; a
    later load can only replace an unnamed one. An insertion is outside code only when it is
    ``verified``: one that is unknown solely through what the load couldn't check is the
    scanner's failure and is noted on the page instead (site_report). A missing flag counts as
    verified. The store's, a payment provider's and known vendors' insertions are not findings
    either; the page's details list them."""
    if ended_off_site(load.result, site_host):
        return  # another site's checkout is not the owner's page
    outside = [e for e in card_insertions(load.result)
               if e.get("owner") == "unknown" and e.get("verified") is not False]
    if not outside:
        return
    event = next((e for e in outside if _url(e.get("first_unknown"))), outside[0])
    frames = event.get("frames")
    frames = [_url(f) for f in frames if isinstance(f, str)][:MAX_CARD_FRAMES] if isinstance(frames, list) else []
    first = _url(event.get("first_unknown"))
    finding = c.add(load, ("card_inputs", load.page_url), severity="suspicious", kind="card_inputs",
                    message=MESSAGES["card_inputs"], snippet=None, origin="rendered", location=load.page_url,
                    location_kind="page", mechanism="card_inputs")
    if finding.frames is None or (not finding.first_unknown and first):
        finding.frames, finding.first_unknown = frames, first


def _int(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _text(value: Any, cap: int = 20) -> str:
    return value[:cap] if isinstance(value, str) else ""


def _hit_fields(hit: dict) -> Dict[str, str]:
    """A card hit's whitelisted, bounded fields (never a body; the snippet is kept apart)."""
    return {"host": _url(hit.get("host")), "url": _url(hit.get("url")), "method": _text(hit.get("method")),
            "phase": _text(hit.get("phase")), "encoding": _text(hit.get("encoding"))}


def _hit_snippet(value: Any) -> Optional[dict]:
    """The masked snippet's own keys only (card_match.masked_window: a cut_snippet window)."""
    if not isinstance(value, dict) or not isinstance(value.get("text"), str):
        return None
    return {"text": value["text"][:600], "match_start": value.get("match_start"),
            "match_end": value.get("match_end"), "line": value.get("line")}


def _checkout_dict(result: ScanResult, key: str) -> dict:
    value = result.metadata.get(key)
    return value if isinstance(value, dict) else {}


def _checkout_signals(c: _Collector, load: Load, site_host: str) -> None:
    """The checkout test run's own findings, at the checkout page it loaded (origin rendered, key
    ``(kind, page)``: several requests or reads of one kind make one finding).

    * ``card_exfil`` / ``card_exfil_self``: a request that carried the test card number to another
      site (``card_match`` class ``other``, compromised) or to an unexpected address on the store's
      own site (``store_other``, suspicious). Payment providers and the store's own checkout routes
      are never findings. The first request is the finding (its host, URL, method, phase, encoding
      and masked snippet); the rest are listed in ``details.other_requests``.
    * ``card_read``: code from outside the site read the typed card number (owner unknown, and
      ``verified`` not false), suspicious.
    * ``place_order_covered``: something covers Place Order, suspicious.
    * ``card_inputs_after_method``: a snapshot taken after a payment method was chosen has more
      card inputs than the load snapshot, while a payment provider's frame in it is hidden.
    """
    if load.profile != CHECKOUT_PROFILE:
        return
    result = load.result
    common = dict(origin="rendered", location=load.page_url, location_kind="page")

    hits = _checkout_dict(result, "checkout_requests").get("hits")
    per_kind: Dict[str, List[dict]] = {}
    for hit in hits if isinstance(hits, list) else []:
        if isinstance(hit, dict) and hit.get("class") in _EXFIL_CLASSES:
            per_kind.setdefault(_EXFIL_CLASSES[hit["class"]], []).append(hit)
    for kind, kind_hits in per_kind.items():
        first, rest = kind_hits[0], kind_hits[1:]
        finding = c.add(load, (kind, load.page_url), kind=kind, message=MESSAGES[kind],
                        severity="compromised" if kind == "card_exfil" else "suspicious",
                        snippet=_hit_snippet(first.get("snippet")), mechanism=kind, **common)
        if not finding.extra:
            finding.extra = dict(_hit_fields(first), other_requests=[_hit_fields(h) for h in rest[:MAX_DETAIL_ITEMS]],
                                 other_requests_more=max(0, len(rest) - MAX_DETAIL_ITEMS))

    reads = _checkout_dict(result, "card_reads").get("reads")
    outside = [r for r in (reads if isinstance(reads, list) else [])
               if isinstance(r, dict) and r.get("owner") == "unknown" and r.get("verified") is not False]
    if outside:
        event = next((r for r in outside if _url(r.get("first_unknown"))), outside[0])
        frames = event.get("frames")
        finding = c.add(load, ("card_read", load.page_url), kind="card_read", message=MESSAGES["card_read"],
                        severity="suspicious", snippet=None, mechanism="card_read", **common)
        if finding.frames is None:
            finding.frames = ([_url(f) for f in frames if isinstance(f, str)][:MAX_CARD_FRAMES]
                              if isinstance(frames, list) else [])
            finding.first_unknown = _url(event.get("first_unknown"))
            finding.extra = {"via": _text(event.get("via"), 40), "reads": sum(_int(r.get("count")) or 1 for r in outside)}

    record = _checkout_dict(result, "checkout")
    cover = record.get("cover")
    if isinstance(cover, dict) and cover.get("covered") is True:
        finding = c.add(load, ("place_order_covered", load.page_url), kind="place_order_covered",
                        message=MESSAGES["place_order_covered"], severity="suspicious", snippet=None,
                        mechanism="place_order_covered", **common)
        finding.extra = {"covered_by": _text(cover.get("by"), 100)}

    # The load snapshot comes first and one snapshot follows each method tried, in record order
    # (``after`` is the page's own method value, so it is never used to find them).
    snapshots = [s for s in record.get("snapshots") or [] if isinstance(s, dict)] \
        if isinstance(record.get("snapshots"), list) else []
    methods = record.get("methods") if isinstance(record.get("methods"), list) else []
    if snapshots:
        base = _int(snapshots[0].get("card_inputs"))
        for snap in snapshots[1:1 + len(methods)]:
            frames = snap.get("provider_frames") if isinstance(snap.get("provider_frames"), list) else []
            hidden = [f for f in frames if isinstance(f, dict) and f.get("visible") is False]
            if _int(snap.get("card_inputs")) > base and hidden:
                finding = c.add(load, ("card_inputs_after_method", load.page_url), kind="card_inputs_after_method",
                                message=MESSAGES["card_inputs_after_method"], severity="suspicious", snippet=None,
                                mechanism="card_inputs_after_method", **common)
                finding.extra = {"method": _text(snap.get("after"), 60), "card_inputs_at_load": base,
                                 "card_inputs_after": _int(snap.get("card_inputs")),
                                 "hidden_provider": _text(hidden[0].get("host"), 253)}
                break


def _behaviour(c: _Collector, load: Load) -> None:
    events = behavior_events(load.result.hops)
    groups = {
        "clipboard": [e for e in events if e.get("id") == "clipboard_write"],
        "download": [e for e in events if e.get("id") == "download"],
        "browser_lock": [e for e in events if e.get("id") in LOCK_BEHAVIORS],
    }
    for kind, subset in groups.items():
        decisive = MandacaruScorer._decisive(subset)  # each subset can only meet its own rule
        if decisive:
            finding = c.add(load, (kind, load.page_url), severity="compromised", kind=kind, message=MESSAGES[kind],
                            snippet=None, origin=None, location=load.page_url, location_kind="page",
                            mechanism="page_behavior")
            for text in decisive:
                _append(finding.scoring, text[:MAX_DETAIL_TEXT])


def _page_cloaking(load: Load) -> Optional[dict]:
    if load.profile != "default":
        return None  # combine() writes the page's cloaking on its default result
    cloaking = load.result.metadata.get("cloaking")
    return cloaking if isinstance(cloaking, dict) else None


def _names(value: Any) -> List[str]:
    return [p for p in value if isinstance(p, str)] if isinstance(value, list) else []


def _cloaking_decisive(load: Load) -> Optional[dict]:
    cloaking = _page_cloaking(load)
    return cloaking if cloaking is not None and cloaking.get("suspicious") else None


def _cloaking_steered(load: Load) -> Optional[dict]:
    """Cloaking that isn't decisive (no profile's own page is Suspicious) but lifts the page's
    combined score to Suspicious: some visitors are sent to another domain."""
    cloaking = _page_cloaking(load)
    if cloaking is None or cloaking.get("suspicious") or not _names(cloaking.get("steered")):
        return None
    return cloaking if load.result.malicious_score >= SUSPICIOUS_SCORE else None


def _cloaking_strings(load: Load) -> List[str]:
    decisive = [f for f in load.result.metadata.get("decisive_findings") or []
                if isinstance(f, str) and f.startswith("Decisive: cloaking")]
    plain = [f for f in load.result.metadata.get("scoring_findings") or []
             if isinstance(f, str) and f.startswith("Cloaking: ")]
    return [f[:MAX_DETAIL_TEXT] for f in decisive + plain]


def _sent_away(cloaking: dict, site_host: str) -> List[str]:
    """The profiles that landed off the site's domain; combine()'s "steered" (the minority
    landing) when its landings don't say."""
    landings = cloaking.get("landings")
    away = [p for p, apex in (landings.items() if isinstance(landings, dict) else ())
            if isinstance(p, str) and isinstance(apex, str) and apex
            and not (on_site(apex, site_host) or same_domain(apex, site_host))]
    return away or _names(cloaking.get("steered"))


def _landing_snippet(visitors: List[str], landed: Dict[str, str], cloaking: dict) -> Optional[dict]:
    """Where the sent-away visitors land: one "<profile> → <landing URL>" line each."""
    landings = cloaking.get("landings") if isinstance(cloaking.get("landings"), dict) else {}
    lines = []
    for profile in visitors[:MAX_DETAIL_ITEMS]:
        where = landed.get(profile) or landings.get(profile)
        if isinstance(where, str) and where:
            lines.append((profile, _url(where)))
    if not lines:
        return None
    start = len(lines[0][0]) + 3
    return {"text": "\n".join("{} → {}".format(p, w) for p, w in lines), "match_start": start,
            "match_end": start + len(lines[0][1]), "line": None}


def _cloaking(c: _Collector, load: Load, site_host: str, landed: Dict[str, str], offsite_homepage: bool,
              sources: Optional[Dict[str, str]] = None) -> None:
    """``sources``: the page's loads' page source folders by profile; the sent-away visitors'
    are kept with the finding (theirs is the page that shows the cloaking)."""
    cloaking = _cloaking_decisive(load)
    severity = "compromised"
    if cloaking is None:
        cloaking = _cloaking_steered(load)
        if cloaking is None or (offsite_homepage and load.page_index == 0):
            return  # the off-site homepage finding carries the homepage's own (non-decisive) cloaking
        severity = "suspicious"
    visitors = _sent_away(cloaking, site_host)
    finding = c.add(load, ("cloaking", load.page_url), visitors=visitors or [load.profile], severity=severity,
                    kind="cloaking", message=MESSAGES["cloaking"], snippet=_landing_snippet(visitors, landed, cloaking),
                    origin=None, location=load.page_url, location_kind="page", mechanism="cloaking")
    for profile in visitors:
        _append(finding.sources, (sources or {}).get(profile))
    for text in _cloaking_strings(load):
        _append(finding.scoring, text)


def _offsite(c: _Collector, homepage: List[Load], site_host: str, domain: str) -> None:
    landed = [l for l in homepage if same_domain(_hostname(l.result.final_url), domain)]
    cloaked = [l for l in homepage if _cloaking_decisive(l) is not None]
    message = MESSAGES["offsite_homepage"].format(domain=domain)
    if landed and len(landed) == len(homepage):
        message = "{}. {}".format(message, MOVED_SITE)
    location = homepage[0].page_url if homepage else _url("https://{}/".format(site_host))
    fields = dict(severity="compromised" if cloaked else "suspicious", kind="offsite_homepage", message=message,
                  snippet=None, origin=None, location=location, location_kind="page", mechanism="offsite_homepage")
    key = ("offsite_homepage", domain)
    if not landed:  # the default load decided the domain, but wasn't usable
        anchor = Load(0, location, "default", "not_checked", None, None, None)
        c.add(anchor, key, **fields)
    for load in landed:
        c.add(load, key, **fields)
    for load in cloaked:
        finding = c.add(load, key, visitors=[], **fields)
        for text in _cloaking_strings(load):
            _append(finding.scoring, text)
    for load in homepage:
        if _cloaking_steered(load) is not None:  # evidence only: it doesn't make the finding compromised
            for text in _cloaking_strings(load):
                _append(c.found[key].scoring, text)


def _page_score(c: _Collector, load: Load) -> None:
    if id(load) in c.compromised_loads:
        return
    score, findings = own_score(load.result)
    if score < SUSPICIOUS_SCORE:
        return
    finding = c.add(load, ("page_score", load.page_url), severity="suspicious", kind="page_score",
                    message=MESSAGES["page_score"], snippet=None, origin=None, location=load.page_url,
                    location_kind="page", mechanism="page_score")
    for text in findings:
        _append(finding.scoring, text[:MAX_DETAIL_TEXT])


def build_blocks(loads: List[Load], site_host: str, offsite_domain: Optional[str]) -> List[dict]:
    """The report's finding blocks: compromised first, then by location, at most MAX_BLOCKS."""
    return build_blocks_and_overflow(loads, site_host, offsite_domain)[0]


def build_blocks_and_overflow(loads: List[Load], site_host: str,
                              offsite_domain: Optional[str]) -> Tuple[List[dict], int]:
    """``build_blocks`` plus the number of blocks dropped past MAX_BLOCKS.

    Each block holds at most MAX_BLOCK_FINDINGS findings (compromised first, then by kind and
    message); ``findings_more`` counts the ones dropped.
    """
    usable = [replace(l, page_url=_url(l.page_url))
              for l in sorted(loads, key=lambda l: l.page_index) if usable_load(l)]
    profiles_by_page: Dict[str, set] = {}
    landed: Dict[str, Dict[str, str]] = {}  # page URL -> profile -> where that load ended
    sources: Dict[str, Dict[str, str]] = {}  # page URL -> profile -> that load's page source folder
    for load in usable:
        profiles_by_page.setdefault(load.page_url, set()).add(visitor(load))
        if load.profile != CHECKOUT_PROFILE:
            landed.setdefault(load.page_url, {})[load.profile] = _url(load.result.final_url)
            if load.source:
                sources.setdefault(load.page_url, {})[load.profile] = load.source

    c = _Collector()
    for load in usable:
        _yara_and_injections(c, load, site_host)
        _runtime_code(c, load, site_host)
        _card_inputs(c, load, site_host)
        _behaviour(c, load)
        _checkout_signals(c, load, site_host)
        _cloaking(c, load, site_host, landed.get(load.page_url, {}), bool(offsite_domain),
                  sources.get(load.page_url, {}))
    if offsite_domain:
        _offsite(c, [l for l in usable if l.page_index == 0], site_host, offsite_domain)
    for load in usable:
        _page_score(c, load)

    grouped: Dict[Tuple[str, str], List[dict]] = {}
    for finding in c.found.values():
        grouped.setdefault((finding.location_kind, finding.location), []).append(finding.out(profiles_by_page))
    blocks = []
    for (kind, location), findings in grouped.items():
        findings.sort(key=lambda f: (f["severity"] != "compromised", f["kind"], f["message"]))
        blocks.append({"location": location, "location_kind": kind, "findings": findings[:MAX_BLOCK_FINDINGS],
                       "findings_more": max(0, len(findings) - MAX_BLOCK_FINDINGS)})
    blocks.sort(key=lambda b: (b["findings"][0]["severity"] != "compromised", b["location"]))
    return blocks[:MAX_BLOCKS], max(0, len(blocks) - MAX_BLOCKS)


def cap_findings(blocks: List[dict]) -> Tuple[List[dict], int, int]:
    """At most MAX_FINDINGS findings over all blocks: compromised ones first, then in block order.

    Returns the kept blocks (a block left without findings is dropped), how many blocks were
    dropped, and how many findings were. A block's own ``findings_more`` is left as it was.
    """
    order = sorted((f.get("severity") != "compromised", bi, fi)
                   for bi, block in enumerate(blocks) for fi, f in enumerate(block["findings"]))
    keep = {(bi, fi) for _, bi, fi in order[:MAX_FINDINGS]}
    kept = []
    for bi, block in enumerate(blocks):
        findings = [f for fi, f in enumerate(block["findings"]) if (bi, fi) in keep]
        if findings:
            kept.append(dict(block, findings=findings))
    return kept, len(blocks) - len(kept), max(0, len(order) - MAX_FINDINGS)
