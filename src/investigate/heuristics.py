"""Tool 5: scored checks for an obfuscated skimmer loader, shared by tools 2, 3 and 4.

``analyze(code, context)`` returns ``{"score", "severity", "reasons", "decoded_urls", "hosts"}``.
Each reason is ``{"id", "reason", "weight"}``, counted once per id. A finding is reported at
``report.LOW_SCORE`` and above, so one weak sign (a URL built by concatenation, a ``new Function``)
never flags legitimate minified code on its own; the field case's injector scores far above it.

Checks:

* a script ``src`` (or ``fetch`` / ``WebSocket`` / ``EventSource`` / XHR / beacon URL) built with
  ``atob()``, ``String.fromCharCode``, a reversed string or concatenation (concatenation onto a
  literal URL of the site or a known vendor, as Google Tag Manager's own snippet does, is exempt);
* string literals that decode to a URL: base64, base64 of the reversed URL, reversed,
  ``fromCharCode`` lists (``decoded_urls`` lists every one);
* analytics look-alikes: the ``(i,s,o,g,r)`` wrapper called with ``(window, document, ...)`` whose
  vendor URL argument is never used, whose body is not the vendor's or decodes something; a
  ``gtag()`` whose body is not ``dataLayer.push(arguments)``;
* scripts, sockets and URLs on a checkout or cart page to a host outside the allowlist (the
  site's own registrable domain, payment providers, analytics and known vendors, plus any extra);
* a WebSocket next to code built at runtime, a socket message handed to ``eval`` / ``Function``;
* obfuscator.io: the string-array function with its rotation IIFE (``obfuscation.py``), hex
  identifier density, an RC4 / base64 string decoder, the self-defending regex
  ``(((.+)+)+)+$`` (looked for as text, never compiled);
* the script removing itself (``document.currentScript.remove()`` and the like);
* for tool 4: large JavaScript in a socket frame, cross-origin scripts served ``no-store`` with
  wildcard CORS (``frame_reasons``, ``header_reasons``).

Pure functions over hostile text; regexes are linear and the input is cut to ``MAX_CODE_CHARS``.
"""
import re
from typing import Any, Dict, Iterable, List, Optional, Set

from ..scanner.code_origin import KNOWN_VENDORS, PAYMENT_PROVIDERS, STORE_CDN_HOSTS
from ..scanner.obfuscation import obfuscator_markers
from ..scanner.site_identity import host_of, registrable_domain, same_domain
from .layers import b64_text, charcode_text, looks_like_url
from .report import severity_for

MAX_CODE_CHARS = 5_000_000
MAX_SINKS = 500
LARGE_FRAME_CHARS = 10_000

ANALYTICS_DOMAINS = {
    "google-analytics.com", "googletagmanager.com", "google.com", "gstatic.com", "googleapis.com",
    "doubleclick.net", "googleadservices.com", "googlesyndication.com", "facebook.net", "facebook.com",
    "bing.com", "clarity.ms", "hotjar.com", "pinterest.com", "pinimg.com", "tiktok.com", "snapchat.com",
    "linkedin.com", "licdn.com", "twitter.com", "yandex.ru",
}
WORDPRESS_DOMAINS = {"wp.com", "wordpress.com", "gravatar.com", "jetpack.com", "woocommerce.com", "jquery.com"}
DEFAULT_ALLOWLIST: Set[str] = (set(PAYMENT_PROVIDERS) | set(KNOWN_VENDORS) | ANALYTICS_DOMAINS | WORDPRESS_DOMAINS
                               | {registrable_domain(h) or h for h in STORE_CDN_HOSTS})

_SINK_RE = re.compile(
    r"""(?P<sink>\.src\s{0,5}=(?!=)|\[\s{0,5}['"]src['"]\s{0,5}\]\s{0,5}=(?!=)"""
    r"""|\.setAttribute\s{0,5}\(\s{0,5}['"](?:src|href)['"]\s{0,5},"""
    r"""|new\s{1,5}WebSocket\s{0,5}\(|new\s{1,5}EventSource\s{0,5}\(|(?<![\w$.])fetch\s{0,5}\("""
    r"""|\.open\s{0,5}\(\s{0,5}['"](?:GET|POST)['"]\s{0,5},|importScripts\s{0,5}\(|\$\.getScript\s{0,5}\("""
    r"""|\.sendBeacon\s{0,5}\()""", re.IGNORECASE)
_EXPR_END_RE = re.compile(r"[;\n]")
_LITERAL_URL_RE = re.compile(r"""^\s{0,5}['"`]((?:https?|wss?):)?//([^/'"`\s:]{1,253})""", re.IGNORECASE)
_IDENT_RE = re.compile(r"^\s{0,5}([A-Za-z_$][\w$]{0,40})\s{0,5}\)?\s{0,5}$")
_B64_LITERAL_RE = re.compile(r"""(['"`])([A-Za-z0-9+/]{12,8000}={0,2})\1""")
_STRING_LITERAL_RE = re.compile(r"""(['"`])([^'"`\\\r\n]{8,4000})\1""")
_CHARCODE_RE = re.compile(r"fromCharCode\s{0,5}\(\s{0,5}((?:0[xX][0-9A-Fa-f]{1,6}|\d{1,7})"
                          r"(?:\s{0,5},\s{0,5}(?:0[xX][0-9A-Fa-f]{1,6}|\d{1,7})){3,20000})\s{0,5}\)")
_IIFE_RE = re.compile(r"\(\s{0,10}function\s{0,10}\(\s{0,10}([\w$]{1,20}(?:\s{0,10},\s{0,10}[\w$]{1,20}){2,9})"
                      r"\s{0,10}\)\s{0,10}\{")
_TAIL_RE = re.compile(r"\}\s{0,10}\)\s{0,10}\(\s{0,10}window\s{0,10},\s{0,10}document\s{0,10},")
_ARG_RE = re.compile(r"""'([^'\\]{0,2000})'|"([^"\\]{0,2000})"|([\w$.]{1,100})|(\))""")
_GTAG_RE = re.compile(r"function\s{1,5}gtag\s{0,5}\(\s{0,5}\)\s{0,5}\{([^{}]{0,1000})\}")
_VENDOR_ARG_RE = re.compile(
    r"google-analytics\.com/(?:analytics|ga|urchin)\.js|googletagmanager\.com/(?:gtm\.js|gtag/js)"
    r"|connect\.facebook\.net/[^'\"]{0,40}/fbevents\.js", re.IGNORECASE)
_DECODE_CALL_RE = re.compile(r"\batob\s{0,5}\(|fromCharCode|\beval\s{0,5}\(|\bFunction\s{0,5}\(|unescape\s{0,5}\(")
_BASE64_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/="
_RC4_MOD_RE = re.compile(r"%\s{0,3}(?:0x100|256)\b")
SELF_DEFENDING = "(((.+)+)+)+$"
_SELF_REMOVE_RE = re.compile(
    r"currentScript\s{0,5}\)?\s{0,5}\.\s{0,5}(?:remove\s{0,5}\(|parentNode\s{0,5}\.\s{0,5}removeChild)"
    r"|removeChild\s{0,5}\(\s{0,5}document\s{0,5}\.\s{0,5}currentScript"
    r"|\[\s{0,5}['\"]currentScript['\"]\s{0,5}\]\s{0,5}\[\s{0,5}['\"]remove['\"]")
_CURRENT_SCRIPT_VAR_RE = re.compile(
    r"([A-Za-z_$][\w$]{0,40})\s{0,5}=\s{0,5}document\s{0,5}(?:\.\s{0,5}currentScript|\[\s{0,5}['\"]currentScript['\"]\s{0,5}\])")


def _removes_current_script(code: str) -> bool:
    """``document.currentScript`` removed directly, or through a variable it was put in first
    (``var me=document.currentScript; ... me.remove()``)."""
    if _SELF_REMOVE_RE.search(code):
        return True
    head = code[:200_000]
    names: List[str] = []
    for match in _CURRENT_SCRIPT_VAR_RE.finditer(head):  # bounded: hostile code can repeat the assignment
        if match.group(1) not in names:
            names.append(match.group(1))
        if len(names) >= 20:
            break
    for name in names:
        escaped = re.escape(name)
        if re.search(r"(?<![\w$.])" + escaped + r"\s{0,5}(?:\.\s{0,5}remove\s{0,5}\(|\[\s{0,5}['\"]remove['\"]"
                     r"|\.\s{0,5}parentNode\s{0,5}\.\s{0,5}removeChild)"
                     r"|removeChild\s{0,5}\(\s{0,5}" + escaped + r"\s{0,5}\)", head):
            return True
    return False


_DYNAMIC_CODE_RE = re.compile(r"new\s{1,5}Function\s{0,5}\(|(?<![\w$.])eval\s{0,5}\((?!\s{0,5}['\"])")
_BLOB_SCRIPT_RE = re.compile(r"new\s{1,5}Blob\s{0,5}\(")
_WEBSOCKET_RE = re.compile(r"\bWebSocket\b")
_ONMESSAGE_RE = re.compile(r"onmessage|['\"]message['\"]")
_JS_LOOK_RE = re.compile(r"\bfunction\b|=>|\bvar\s|\blet\s|\bconst\s|\breturn\b|document\.|window\.")


class Reasons:
    """Reasons counted once per id."""

    def __init__(self) -> None:
        self.items: List[Dict[str, Any]] = []
        self._ids: Set[str] = set()

    def add(self, rid: str, weight: int, reason: str) -> None:
        if rid in self._ids:
            return
        self._ids.add(rid)
        self.items.append({"id": rid, "reason": reason[:600], "weight": weight})

    @property
    def score(self) -> int:
        return sum(r["weight"] for r in self.items)

    def has(self, rid: str) -> bool:
        return rid in self._ids


def host_allowed(host: str, site_host: Optional[str], extra: Iterable[str] = ()) -> bool:
    """The site's own registrable domain (or the site host itself, for an IP or localhost), or a
    domain on the allowlist."""
    host = (host or "").lower().rstrip(".")
    if not host:
        return True
    if site_host and (host == site_host.lower() or same_domain(host, site_host)):
        return True
    domain = registrable_domain(host) or host
    allowed = DEFAULT_ALLOWLIST | {e.lower() for e in extra}
    return domain in allowed or host in allowed


def _expression(code: str, start: int) -> str:
    window = code[start:start + 400]
    end = _EXPR_END_RE.search(window)
    return window[:end.start()] if end else window


def _literal_is_trusted(expr: str, site_host: Optional[str], extra: Iterable[str]) -> bool:
    match = _LITERAL_URL_RE.match(expr)
    return bool(match) and host_allowed(match.group(2), site_host, extra)


def _sinks(code: str, reasons: Reasons, site_host: Optional[str], extra: Iterable[str]) -> None:
    for count, match in enumerate(_SINK_RE.finditer(code)):
        if count >= MAX_SINKS:
            break
        sink = re.sub(r"\s+", "", match.group("sink"))
        expr = _expression(code, match.end())
        shown = "{} {}".format(sink, expr.strip())[:200]
        if re.search(r"\batob\s{0,5}\(", expr):
            reasons.add("url_from_atob", 4, "URL built with atob(): " + shown)
        if "fromCharCode" in expr:
            reasons.add("url_from_charcode", 4, "URL built with String.fromCharCode: " + shown)
        if re.search(r"reverse['\"]?\s{0,3}\]?\s{0,5}\(\s{0,5}\)", expr):
            reasons.add("url_from_reversed", 4, "URL built from a reversed string: " + shown)
        ident = _IDENT_RE.match(expr)
        if ident:
            name = re.escape(ident.group(1))
            if re.search(r"(?<![\w$.])" + name + r"\s{0,5}=\s{0,5}(?:window\s{0,5}\.\s{0,5})?atob\s{0,5}\(", code):
                reasons.add("url_from_atob", 4, "URL taken from a variable set with atob(): " + shown)
        elif "+" in expr and not _literal_is_trusted(expr, site_host, extra):
            reasons.add("url_from_concat", 1, "URL built by concatenation: " + shown)


def _literals(code: str, reasons: Reasons, urls: List[str]) -> None:
    for match in _B64_LITERAL_RE.finditer(code):
        decoded = b64_text(match.group(2))
        if not decoded:
            continue
        if looks_like_url(decoded):
            urls.append(decoded.strip())
            reasons.add("encoded_url_literal", 3, "base64 string literal decodes to a URL: " + decoded.strip()[:200])
        elif looks_like_url(decoded.strip()[::-1]):
            urls.append(decoded.strip()[::-1])
            reasons.add("encoded_reversed_url_literal", 4,
                        "base64 string literal decodes to a reversed URL: " + decoded.strip()[::-1][:200])
    for match in _STRING_LITERAL_RE.finditer(code):
        backwards = match.group(2)[::-1]
        if looks_like_url(backwards):
            urls.append(backwards)
            reasons.add("reversed_url_literal", 3, "string literal is a URL written backwards: " + backwards[:200])
    for match in _CHARCODE_RE.finditer(code):
        decoded = charcode_text(match.group(1))
        if looks_like_url(decoded) or looks_like_url(decoded[::-1]):
            url = decoded if looks_like_url(decoded) else decoded[::-1]
            urls.append(url)
            reasons.add("charcode_url_literal", 3, "String.fromCharCode list spells a URL: " + url[:200])


def _call_args(code: str, start: int) -> List[str]:
    """String and identifier arguments of the call whose ``(`` is at ``start``."""
    args: List[str] = []
    pos = start + 1
    for _ in range(12):
        match = _ARG_RE.search(code, pos, pos + 4200)
        if match is None or match.group(4):
            break
        args.append(next(g for g in match.groups()[:3] if g is not None))
        pos = match.end()
        comma = code.find(",", pos, pos + 50)
        close = code.find(")", pos, pos + 50)
        if comma < 0 or (0 <= close < comma):
            break
        pos = comma + 1
    return args


def _wrappers(code: str, reasons: Reasons) -> None:
    for header in _IIFE_RE.finditer(code):
        tail = _TAIL_RE.search(code, header.end(), header.end() + 20000)
        if tail is None:
            continue
        params = [p.strip() for p in header.group(1).split(",")]
        body = code[header.end():tail.start()]
        args = _call_args(code, code.rfind("(", tail.start(), tail.end()))
        shown = "({}) called with ({})".format(",".join(params), ", ".join(a[:60] for a in args))[:300]
        vendor_index = next((i for i, a in enumerate(args) if _VENDOR_ARG_RE.search(a)), None)
        if vendor_index is not None and vendor_index < len(params):
            name = params[vendor_index]
            if not re.search(r"(?<![\w$])" + re.escape(name) + r"(?![\w$])", body):
                reasons.add("analytics_vendor_arg_unused", 4,
                            "analytics-style wrapper passes the vendor URL {!r} as {} but never uses it: {}".format(
                                args[vendor_index][:100], name, shown))
            if "google-analytics.com" in args[vendor_index].lower() and "GoogleAnalyticsObject" not in body:
                reasons.add("analytics_wrapper_altered", 2,
                            "Google Analytics wrapper whose body is not Google's snippet: " + shown)
        gtm_shape = any(a == "dataLayer" for a in args) and any(a.startswith("GTM-") for a in args)
        if gtm_shape and "gtm.js" not in body:
            reasons.add("analytics_wrapper_altered", 2, "Tag Manager wrapper whose body is not Google's snippet: "
                        + shown)
        if (vendor_index is not None or gtm_shape) and _DECODE_CALL_RE.search(body):
            reasons.add("analytics_wrapper_decodes", 3,
                        "analytics-style wrapper decodes or evaluates something: " + shown)
    for match in _GTAG_RE.finditer(code):
        if re.sub(r"\s+", "", match.group(1)).rstrip(";") not in ("dataLayer.push(arguments)",
                                                                    "window.dataLayer.push(arguments)"):
            reasons.add("gtag_altered", 2, "gtag() whose body is not dataLayer.push(arguments): "
                        + match.group(0)[:200])


def _obfuscation(code: str, reasons: Reasons) -> None:
    markers = obfuscator_markers(code)
    if "string_array_rotation" in markers:
        reasons.add("obfuscator_string_array", 3, "obfuscator.io string-array function with its rotation IIFE")
    if "hex_identifier_density" in markers:
        reasons.add("obfuscator_hex_identifiers", 2, "dense _0x… identifiers (obfuscator.io)")
    if _BASE64_ALPHABET in code:
        if _RC4_MOD_RE.search(code):
            reasons.add("obfuscator_rc4_decoder", 3, "RC4 string decoder: base64 alphabet and a % 256 key schedule")
        else:
            reasons.add("custom_base64_decoder", 1, "hand-written base64 decoder (the alphabet as a literal)")
    if SELF_DEFENDING in code:
        reasons.add("obfuscator_self_defending", 3, "obfuscator.io self-defending regex '(((.+)+)+)+$'")


def analyze(code: str, page_kind: Optional[str] = None, site_host: Optional[str] = None,
            src: Optional[str] = None, allow: Iterable[str] = ()) -> Dict[str, Any]:
    """Score one piece of code. ``page_kind`` is checkout | cart | my-account | None; ``src`` the
    script's own URL when it has one (an external script); ``allow`` extra allowed domains."""
    code = (code or "")[:MAX_CODE_CHARS]
    allow = list(allow)
    reasons = Reasons()
    urls: List[str] = []
    _sinks(code, reasons, site_host, allow)
    _literals(code, reasons, urls)
    _wrappers(code, reasons)
    _obfuscation(code, reasons)
    if _removes_current_script(code):
        reasons.add("self_removal", 2, "the script removes its own element (document.currentScript)")
    dynamic = bool(_DYNAMIC_CODE_RE.search(code))
    if dynamic:
        reasons.add("dynamic_code", 1, "runs code built at runtime (eval / new Function)")
    if _BLOB_SCRIPT_RE.search(code) and "createObjectURL" in code:
        reasons.add("blob_script", 2, "builds a Blob and an object URL (a script from memory)")
    if _WEBSOCKET_RE.search(code):
        reasons.add("websocket", 1, "opens a WebSocket")
        if dynamic and _ONMESSAGE_RE.search(code):
            reasons.add("websocket_code_loader", 3, "handles WebSocket messages and runs code built at runtime")
    hosts = []
    for url in ([src] if src else []) + urls:
        host = host_of(url if "//" in url[:10] or url.startswith("//") else "//" + url) if url else ""
        if host and host not in hosts:
            hosts.append(host)
    outside = [h for h in hosts if not host_allowed(h, site_host, allow)]
    if src and host_of(src) in outside:
        reasons.add("offsite_script", 1, "script loaded from a host outside the allowlist: " + host_of(src))
    if page_kind in ("checkout", "cart", "my-account"):
        if outside:
            reasons.add("offsite_host_on_" + page_kind.replace("-", "_"), 3,
                        "{} page code points at a host outside the allowlist: {}".format(page_kind, ", ".join(outside[:5])))
    score = reasons.score
    return {"score": score, "severity": severity_for(score), "reasons": reasons.items,
            "decoded_urls": list(dict.fromkeys(urls)), "hosts": hosts}


def frame_reasons(payload: str, executed: bool) -> List[Dict[str, Any]]:
    """Reasons for one received WebSocket message (tool 4); ``executed`` when the capture saw its
    code run."""
    reasons = Reasons()
    if len(payload) >= LARGE_FRAME_CHARS and len(_JS_LOOK_RE.findall(payload[:200000])) >= 5:
        reasons.add("ws_frame_javascript", 4,
                    "a WebSocket message carries {} characters of JavaScript".format(len(payload)))
    if executed:
        reasons.add("ws_message_executed", 5, "code from a WebSocket message was run (eval / new Function / script)")
    return reasons.items


def header_reasons(headers: Dict[str, str], cross_origin: bool) -> List[Dict[str, Any]]:
    """``no-store`` plus wildcard CORS on a cross-origin script (tool 4)."""
    lowered = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    if cross_origin and "no-store" in lowered.get("cache-control", "").lower() \
            and lowered.get("access-control-allow-origin", "").strip() == "*":
        return [{"id": "no_store_wildcard_cors", "weight": 2,
                 "reason": "cross-origin script served with cache-control: no-store and access-control-allow-origin: *"}]
    return []
