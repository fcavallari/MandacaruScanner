"""Find the checkout run's test card number in recorded requests, and say where each request went.

Pure: no I/O. Requests are attacker-controlled, so every search is ``bytes.find`` over at most
``MAX_SCAN_BYTES`` (linear), and a snippet is a bounded window with the number masked to its last
four digits: neither the report nor a log ever holds the whole number.

The number is looked for as plain digits, as four groups of four (space, ``%20`` or ``+``
between them) and inside base64 (standard or URL-safe alphabet, any of the three alignments, plain
or grouped). A number sent through anything else (XOR, a cipher, per-digit escapes) is not found.
"""
import base64
import hashlib
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, quote, unquote, urlsplit

from .code_origin import PAYMENT_PROVIDERS, _owner_key
from .site_identity import on_site
from .snippets import cut_snippet

# Published test numbers only (never 4111111111111111 or 4242424242424242), rotated by job.
TEST_CARDS = ("5555555555554444", "4000056655665556", "6011111111111117", "5200828282828210")  # type: Tuple[str, ...]

MAX_SCAN_BYTES = 65_536  # of a URL; the gate already caps a body at the same size
MAX_URL_CHARS = 300      # a URL or host kept in a report
MASK_CHAR = "•"

# Store routes whose requests legitimately carry the card number (the order itself, the cart
# and the classic checkout's refresh): not card theft whatever they contain.
_EXEMPT_ROUTES = frozenset(("/wc/store/v1/checkout", "/wc/store/v1/batch", "/wc/store/v1/cart"))
_EXEMPT_ROUTE_TREE = "/wc/store/v1/cart/"
_EXEMPT_AJAX = frozenset(("checkout", "update_order_review"))


def pick_test_card(seed: str) -> str:
    """One of ``TEST_CARDS``, by a SHA-256 of ``seed`` (the job id): the same in every process."""
    digest = hashlib.sha256(str(seed).encode("utf-8", "replace")).digest()
    return TEST_CARDS[int.from_bytes(digest, "big") % len(TEST_CARDS)]


# --- the number in its forms ---------------------------------------------------------------------

def _valid(number: object) -> bool:
    return isinstance(number, str) and number.isascii() and number.isdigit() and len(number) >= 12


def _groups(number: str) -> List[str]:
    return [number[i:i + 4] for i in range(0, len(number), 4)]


def _b64_cores(text: bytes) -> List[bytes]:
    """The base64 characters that depend on ``text`` alone, for each of the three alignments
    (0, 1 or 2 bytes ahead of it in the stream), in both alphabets. Output character j covers
    bits 6j..6j+5, so it is fixed by ``text`` when those bits all lie inside bytes k..k+len-1."""
    cores = []  # type: List[bytes]
    for lead in range(3):
        first = -(-8 * lead // 6)                        # ceil(8*lead / 6)
        last = (8 * (lead + len(text))) // 6             # one past the last fully covered character
        std = base64.b64encode(b"\x00" * lead + text).rstrip(b"=")[first:last]
        url = base64.urlsafe_b64encode(b"\x00" * lead + text).rstrip(b"=")[first:last]
        for core in (std, url):
            if core and core not in cores:
                cores.append(core)
    return cores


def _needles(number: str) -> List[Tuple[str, bytes]]:
    """``(encoding, bytes)`` for every form searched, in the order a match is reported."""
    if not _valid(number):
        return []
    groups = _groups(number)
    plain = number.encode("ascii")
    spaced = " ".join(groups).encode("ascii")
    out = [("plain", plain), ("spaced", spaced),
           ("url", "%20".join(groups).encode("ascii")), ("url", "+".join(groups).encode("ascii"))]
    for text in (plain, spaced):
        out.extend(("base64", core) for core in _b64_cores(text))
    return out


def _find(data: bytes, number: str) -> Optional[Tuple[str, int, int]]:
    """``(encoding, offset, length)`` of the first form found, in the order of ``_needles``."""
    if not isinstance(data, (bytes, bytearray)):
        return None
    data = bytes(data)
    for encoding, needle in _needles(number):
        offset = data.find(needle)
        if offset >= 0:
            return encoding, offset, len(needle)
    return None


def find_card(data: bytes, number: str) -> Optional[Tuple[str, int]]:
    """``(encoding, offset)`` of the first form of ``number`` found in ``data``, else None.

    Encoding is ``plain``, ``spaced``, ``url`` or ``base64``; the offset is where the match starts
    (for base64, where the matching core starts). Forms are tried in that order."""
    found = _find(data, number)
    return None if found is None else (found[0], found[1])


# --- masking --------------------------------------------------------------------------------------

def _mask_text(number: str) -> str:
    return MASK_CHAR * 12 + number[-4:]


def _occurrences(data: bytes, number: str) -> List[Tuple[int, int]]:
    """Every occurrence of every form as non-overlapping ``(start, end)``, in order."""
    spans = []  # type: List[Tuple[int, int]]
    for _, needle in _needles(number):
        pos = data.find(needle)
        while pos >= 0:
            spans.append((pos, pos + len(needle)))
            pos = data.find(needle, pos + 1)
    spans.sort()
    merged = []  # type: List[Tuple[int, int]]
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _masked(data: bytes, number: str) -> Tuple[bytes, List[Tuple[int, int]]]:
    """``data`` with every occurrence replaced by the mask, and the spans that were replaced."""
    spans = _occurrences(data, number)
    if not spans:
        return data, spans
    mask = _mask_text(number).encode("utf-8")
    out, last = [], 0
    for start, end in spans:
        out.append(data[last:start])
        out.append(mask)
        last = end
    out.append(data[last:])
    return b"".join(out), spans


def _shift(pos: int, spans: Sequence[Tuple[int, int]], mask_len: int, end: bool) -> int:
    """Where ``pos`` of the original data lands once the spans are masked. A position inside a
    span moves to the start of its mask (``end`` False) or to the end of it (``end`` True)."""
    moved = 0
    for start, stop in spans:
        if stop <= pos:
            moved += mask_len - (stop - start)
        elif start < pos:
            return start + moved + (mask_len if end else 0)
        else:
            break
    return pos + moved


def masked_window(data: bytes, offset: int, length: int, number: str) -> dict:
    """A ``cut_snippet`` window around ``data[offset:offset + length]`` with every occurrence of
    ``number`` in the data (any of the four forms, a base64 core included) replaced by twelve
    bullets and the number's last four digits. The data is masked before the window is cut, so
    an occurrence at the window's edge is never left half-shown."""
    if not isinstance(data, (bytes, bytearray)) or not _valid(number):
        return cut_snippet(b"", 0, 0)
    masked, spans = _masked(bytes(data), number)
    mask_len = len(_mask_text(number).encode("utf-8"))
    start = _shift(offset, spans, mask_len, False)
    end = _shift(offset + max(0, length), spans, mask_len, True)
    return cut_snippet(masked, start, end)


# --- where a request went -------------------------------------------------------------------------

# The payment providers a card number may be sent to: code_origin's list (kept whole there for
# attribution and labels) without wordpress.com. Anyone can host a free *.wordpress.com site that
# takes form posts, and WooPayments never sends the number to a wordpress.com host from the
# browser: it tokenizes through Stripe (js.stripe.com, api.stripe.com) and talks to
# public-api.wordpress.com from the store's server. The WooPayments test-mode run (2026-12-07)
# loaded no script from, and named no browser endpoint on, any *.wordpress.com host.
CARD_PROVIDERS = frozenset(PAYMENT_PROVIDERS - {"wordpress.com"})


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _bare_host(site_host: str) -> str:
    """``site_host`` without a port, lower-case."""
    try:
        return (urlsplit("//" + (site_host or "")).hostname or "").lower()
    except ValueError:
        return ""


def _exempt_route(route: str) -> bool:
    route = route.rstrip("/")
    return route in _EXEMPT_ROUTES or route.startswith(_EXEMPT_ROUTE_TREE)


# WordPress's own folders: no store route is served from under them, not even by an index.php there.
_WP_DIRS = frozenset({"wp-content", "wp-includes", "wp-admin"})


def _decoded(path: str) -> str:
    """``path`` percent-decoded until it stops changing (at most 4 rounds), as a server or a
    rewrite in front of PHP may read it; still encoded after that, ``""``."""
    for _ in range(4):
        decoded = unquote(path)
        if decoded == path:
            return path
        path = decoded
    return "" if unquote(path) != path else path


def _traverses(segments: List[str]) -> bool:
    """A ``.`` or ``..`` segment or a backslash: a server may normalise the path to another file."""
    return any(segment in (".", "..") or "\\" in segment for segment in segments)


def _off_front_controller(segments: List[str]) -> bool:
    """A segment names a file other than WordPress's ``index.php`` (it has a ``.``) or is one of
    WordPress's own folders."""
    return any(("." in segment and segment.lower() != "index.php") or segment.lower() in _WP_DIRS
               for segment in segments)


def _is_store_route(path: str, query: str) -> bool:
    """The path or query names one of the exempt store routes. Segments are matched whole
    (``/wc/store/v1/checkoutX`` is not the checkout) and ``rest_route`` is read URL-decoded.

    Only WordPress's front controller serves them (the root, a subdirectory install, or
    index.php, as wc_ajax_url and rest_url build them): never another file, such as a skimmer's
    own /wp-content/uploads/x.php?wc-ajax=checkout drop or its PATH_INFO
    (/x.php/wp-json/wc/store/v1/checkout), nor anything under wp-content, wp-includes or wp-admin
    (an index.php or a directory index there). The path is read percent-decoded, as the server
    reads it (x%2Ephp is x.php), and one with a ``.``/``..`` segment or a backslash
    (``/wp-json/wc/store/v1/cart/..%2F..%2Fx.php``, which nginx normalises) is never exempt.

    The exemption isn't tied to the store root's own path: the survey's root is the domain's, a
    subdirectory install serves the routes under its own directory, and another application's
    index.php elsewhere on the host still reads as the front controller."""
    decoded = _decoded(path)
    segments = decoded.split("/")
    if not decoded or _traverses(segments):
        return False
    if "wp-json" in segments:  # also a WordPress install in a subdirectory
        at = segments.index("wp-json")
        if _exempt_route("/" + "/".join(segments[at + 1:])) and not _off_front_controller(segments[:at]):
            return True
    if _off_front_controller(segments):
        return False
    params = parse_qsl(query, keep_blank_values=True)
    last = {}  # type: Dict[str, str]
    for key, value in params:  # PHP keeps the last of a repeated key
        last[key] = value
    route = last.get("rest_route", "")
    if route and _traverses(route.split("/")):
        route = ""
    return _exempt_route(route) or last.get("wc-ajax") in _EXEMPT_AJAX


def request_class(url: str, store_host: str) -> str:
    """``provider`` (a ``CARD_PROVIDERS`` host), ``store_checkout`` (the store's own
    order, cart or checkout-refresh route), ``store_other`` (anything else on the store's site)
    or ``other`` (everything else, an unparseable URL included). Ports are ignored."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower().rstrip(".")
    except (ValueError, AttributeError):
        return "other"
    if not host:
        return "other"
    if _owner_key(host) in CARD_PROVIDERS:
        return "provider"
    if on_site(host, _bare_host(store_host)):
        return "store_checkout" if _is_store_route(parts.path, parts.query) else "store_other"
    return "other"


# --- hits -----------------------------------------------------------------------------------------

def _mask_url(url: bytes, number: str) -> str:
    return _masked(url, number)[0].decode("utf-8", "replace").replace("\x00", "")


def mask_text(text: str, number: str) -> str:
    """``text`` with every form of ``number`` in it masked to its last four digits."""
    return _mask_url(str(text or "").encode("utf-8", "replace")[:MAX_SCAN_BYTES], number)


MAX_OUTBOUND = 30  # outbound_summary entries kept


def outbound_summary(requests: list, store_host: str, email: str,
                     limit: int = MAX_OUTBOUND) -> Tuple[List[dict], int]:
    """The data the checkout page sent to other sites (``request_class`` ``other``), grouped by
    host and method: ``host``, ``method`` (``WebSocket`` for a socket's frames), ``count``,
    ``bytes`` (summed body sizes as recorded), ``email`` (the test email, plain or URL-encoded,
    was in a URL or body) and ``phases``. GETs and HEADs are left out (page views and pixels).
    At most ``limit`` groups, in first-seen order, and how many more there were. No body is kept."""
    needles = [email.encode("utf-8")] if email else []
    if email:
        needles.append(quote(email, safe="").encode("ascii"))
    groups: Dict[Tuple[str, str], dict] = {}
    beyond = set()
    for request in requests:
        method = str(getattr(request, "method", "") or "")
        if method.upper() in ("GET", "HEAD", "OPTIONS"):
            continue
        url = str(getattr(request, "url", "") or "")
        if request_class(url, store_host) != "other":
            continue
        host = _host(url)[:MAX_URL_CHARS]
        key = (host, method[:20])
        body = request.body if isinstance(request.body, (bytes, bytearray)) else b""
        if key not in groups:
            if len(groups) >= limit:
                beyond.add(key)
                continue
            groups[key] = {"host": host, "method": method[:20], "count": 0, "bytes": 0, "email": False,
                           "phases": []}
        entry = groups[key]
        entry["count"] += 1
        entry["bytes"] += len(body)
        head = url.encode("utf-8", "replace")[:MAX_SCAN_BYTES]
        if not entry["email"] and any(n in head or n in body for n in needles):
            entry["email"] = True
        phase = str(getattr(request, "phase", "") or "")
        if phase and phase not in entry["phases"]:
            entry["phases"].append(phase)
    return list(groups.values()), len(beyond)


def card_hits(requests: list, number: str, store_host: str, limit: int = 20) -> Tuple[List[dict], int]:
    """The requests that carry ``number``, at most ``limit`` of them, and how many more there were.

    Each request counts once: the first match in its URL, else in its body. Requests to a payment
    provider or on a store checkout route are skipped (not counted). A hit is ``class``,
    ``host`` and ``url`` (both masked, at most 300 characters each), ``method``, ``phase``, ``encoding`` and a masked
    ``snippet`` of the matching text. Only the first 65 536 bytes of a URL are read."""
    hits = []  # type: List[dict]
    beyond = 0
    for request in requests:
        url = str(request.url or "")
        klass = request_class(url, store_host)
        if klass in ("provider", "store_checkout"):
            continue
        url_bytes = url.encode("utf-8", "replace")[:MAX_SCAN_BYTES]
        data, found = url_bytes, _find(url_bytes, number)
        if found is None:
            data = request.body if isinstance(request.body, (bytes, bytearray)) else b""
            found = _find(data, number)
        if found is None:
            continue
        if len(hits) >= limit:
            beyond += 1
            continue
        encoding, offset, length = found
        masked_url = _mask_url(url_bytes, number)  # the host is read from this: a label can carry the number
        hits.append({
            "class": klass,
            "host": _host(masked_url)[:MAX_URL_CHARS],
            "url": masked_url[:MAX_URL_CHARS],
            "method": request.method,
            "phase": request.phase,
            "encoding": encoding,
            "snippet": masked_window(bytes(data), offset, length, number),
        })
    return hits, beyond
