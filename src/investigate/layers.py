"""Recursive decoding of stored or served text, shared by the indicator search and the stored-content
decoder.

A stored value can hide what it holds under several encodings. The field case: a WPBakery Raw JS
element stores ``base64(rawurlencode(html))``, and the HTML inside passes its real script URL as a
base64 string literal, so the host is three encodings away from the stored bytes.
``decode_layers(text)`` returns every layer it can peel off, to ``MAX_DEPTH`` levels, each with the
steps that led to it, outermost first:

* page-builder containers: WPBakery ``[vc_raw_js]`` / ``[vc_raw_html]`` (base64 of rawurlencode,
  with or without the ``#E-8_`` prefix newer versions add), Divi ``[et_pb_code]`` (HTML entities and
  its line-break placeholders), JSON documents such as Elementor's ``_elementor_data`` (every long
  string value that looks like markup or code);
* base64 runs (decoded only when the result is UTF-8 and printable), percent-encoded runs, ``\\xNN``
  and ``\\uNNNN`` escape runs, ``String.fromCharCode(...)`` lists, HTML entities;
* reversal: a string literal, or a short decoded layer, that reads as a URL backwards.

Nothing is evaluated: every step is a pure decoding. The input is hostile, so the regexes are
linear (single character classes, bounded repetitions), each layer is cut to ``MAX_LAYER_CHARS``
and there are at most ``MAX_LAYERS``.
"""
import base64
import binascii
import hashlib
import html as htmllib
import json
import re
from collections import deque
from typing import Any, Dict, Iterator, List, Optional, Tuple
from urllib.parse import unquote

MAX_DEPTH = 4
MAX_LAYERS = 200
MAX_INPUT_CHARS = 20_000_000
MAX_LAYER_CHARS = 5_000_000
MIN_B64_CHARS = 16
MIN_DECODED_CHARS = 8
PRINTABLE_RATIO = 0.9
MAX_JSON_CHARS = 20_000_000
MAX_JSON_STRINGS = 100
MIN_JSON_STRING = 20

_WPB_RE = re.compile(r"\[(vc_raw_js|vc_raw_html)\b[^\]]{0,2000}\]([^\[]{0,20000000})\[/\1\]")
_DIVI_RE = re.compile(r"\[(et_pb_code|et_pb_fullwidth_code)\b[^\]]{0,2000}\](.{0,5000000}?)\[/\1\]", re.DOTALL)
_DIVI_BREAK = "<!-- [et_pb_line_break_holder] -->"
_B64_RUN_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{%d,20000000}={0,2}" % MIN_B64_CHARS)
_PCT_RUN_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9._~+-]){12,20000000}")
_PCT_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_HEX_RUN_RE = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){4,5000000}")
_UNI_RUN_RE = re.compile(r"(?:\\u[0-9A-Fa-f]{4}){4,5000000}")
_CHARCODE_RE = re.compile(
    r"String\s{0,5}\.\s{0,5}fromCharCode\s{0,5}\(\s{0,5}((?:0[xX][0-9A-Fa-f]{1,6}|\d{1,7})"
    r"(?:\s{0,5},\s{0,5}(?:0[xX][0-9A-Fa-f]{1,6}|\d{1,7})){2,100000})\s{0,5}\)")
_CHARCODE_NUM_RE = re.compile(r"0[xX][0-9A-Fa-f]{1,6}|\d{1,7}")
_LITERAL_RE = re.compile(r"""(['"`])([^'"`\\\r\n]{8,4000})\1""")
_URL_START_RE = re.compile(r"^(?:https?|wss?):/{2}[^\s/]{1,300}", re.IGNORECASE)
_ENTITY_HINT_RE = re.compile(r"&(?:lt|gt|quot|amp|#\d{1,7}|#x[0-9A-Fa-f]{1,6});", re.IGNORECASE)
_CODE_HINT_RE = re.compile(r"<script|javascript:|\son[a-z]{2,30}\s{0,5}=|atob\(|eval\(|Function\(", re.IGNORECASE)

Decoding = Tuple[int, int, List[str], str]  # start, end (in the parent text), steps, decoded text


def printable_text(raw: bytes) -> Optional[str]:
    """``raw`` as strict UTF-8 text when it is mostly printable (at least ``PRINTABLE_RATIO``),
    else None. Random bytes almost never pass, so a word that merely looks like base64 is not
    taken for an encoded string."""
    if len(raw) < MIN_DECODED_CHARS:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    good = sum(1 for c in text if c.isprintable() or c in "\t\r\n")
    return text if good >= PRINTABLE_RATIO * len(text) else None


def b64_bytes(run: str) -> Optional[bytes]:
    """Standard or URL-safe base64 decoded, padding repaired, a dangling sixth-bit char dropped."""
    run = re.sub(r"\s+", "", run)
    run = run.rstrip("=")
    if len(run) % 4 == 1:
        run = run[:-1]
    if not run:
        return None
    run = run.replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(run + "=" * (-len(run) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def b64_text(run: str) -> Optional[str]:
    raw = b64_bytes(run)
    return printable_text(raw) if raw is not None else None


def looks_like_url(text: str) -> bool:
    return bool(_URL_START_RE.match(text.strip()))


def charcode_text(numbers: str) -> str:
    out = []
    for token in _CHARCODE_NUM_RE.findall(numbers):
        value = int(token, 16) if token[:2].lower() == "0x" else int(token)
        if 0 <= value <= 0x10FFFF:
            out.append(chr(value))
    return "".join(out)


def unescape_hex(run: str) -> str:
    return re.sub(r"\\x([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), run)


def unescape_unicode(run: str) -> str:
    return re.sub(r"\\u([0-9A-Fa-f]{4})", lambda m: chr(int(m.group(1), 16)), run)


def wpbakery_decode(content: str) -> Optional[str]:
    """``rawurldecode(base64_decode(content))``, as WPBakery reads a Raw JS / Raw HTML element.
    Tags and whitespace are stripped first (WPBakery strips tags too); ``#E-8_`` is the prefix its
    newer versions put on the encoded value."""
    value = re.sub(r"<[^>]{0,200}>|\s+", "", content)
    if value.startswith("#E-8_"):
        value = value[5:]
    raw = b64_bytes(value)
    if raw is None:
        return None
    try:
        return unquote(raw.decode("utf-8"), errors="replace")
    except UnicodeDecodeError:
        return unquote(raw.decode("latin-1"), errors="replace")


def _inside(start: int, end: int, spans: List[Tuple[int, int]]) -> bool:
    return any(s <= start and end <= e for s, e in spans)


def _json_strings(node: Any, path: str, out: List[Tuple[str, str]], depth: int = 0) -> None:
    if len(out) >= MAX_JSON_STRINGS or depth > 60:
        return
    if isinstance(node, str):
        if len(node) >= MIN_JSON_STRING and ("<" in node or _CODE_HINT_RE.search(node) or _B64_RUN_RE.search(node)):
            out.append((path, node))
    elif isinstance(node, dict):
        for key, value in node.items():
            _json_strings(value, "{}.{}".format(path, str(key)[:40]), out, depth + 1)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            _json_strings(value, "{}[{}]".format(path, index), out, depth + 1)


def _decodings(text: str) -> Iterator[Decoding]:
    covered: List[Tuple[int, int]] = []
    for match in _WPB_RE.finditer(text):
        decoded = wpbakery_decode(match.group(2))
        if decoded:
            covered.append((match.start(2), match.end(2)))
            yield match.start(2), match.end(2), ["wpbakery:" + match.group(1), "base64", "rawurldecode"], decoded
    for match in _DIVI_RE.finditer(text):
        body = match.group(2)
        decoded = htmllib.unescape(body.replace(_DIVI_BREAK, "\n"))
        if decoded != body:
            yield match.start(2), match.end(2), ["divi:" + match.group(1), "html_entities"], decoded
    stripped = text.lstrip()
    if stripped[:1] in ("{", "[") and len(text) <= MAX_JSON_CHARS:
        try:
            doc = json.loads(text)
        except ValueError:
            doc = None
        if isinstance(doc, (dict, list)):
            found: List[Tuple[str, str]] = []
            _json_strings(doc, "$", found)
            for path, value in found:
                yield 0, len(text), ["json:" + path], value
    for match in _B64_RUN_RE.finditer(text):
        if _inside(match.start(), match.end(), covered):
            continue
        decoded = b64_text(match.group(0))
        if decoded:
            yield match.start(), match.end(), ["base64"], decoded
    for match in _PCT_RUN_RE.finditer(text):
        run = match.group(0)
        if len(_PCT_RE.findall(run)) < 3 or _inside(match.start(), match.end(), covered):
            continue
        decoded = unquote(run, errors="replace")
        if decoded != run:
            yield match.start(), match.end(), ["urldecode"], decoded
    for match in _HEX_RUN_RE.finditer(text):
        yield match.start(), match.end(), ["hex_escape"], unescape_hex(match.group(0))
    for match in _UNI_RUN_RE.finditer(text):
        yield match.start(), match.end(), ["unicode_escape"], unescape_unicode(match.group(0))
    for match in _CHARCODE_RE.finditer(text):
        yield match.start(), match.end(), ["fromCharCode"], charcode_text(match.group(1))
    if _ENTITY_HINT_RE.search(text):
        decoded = htmllib.unescape(text)
        if decoded != text and _CODE_HINT_RE.search(decoded) and not _CODE_HINT_RE.search(text):
            yield 0, len(text), ["html_entities"], decoded
    for match in _LITERAL_RE.finditer(text):
        backwards = match.group(2)[::-1]
        if looks_like_url(backwards):
            yield match.start(2), match.end(2), ["reverse"], backwards
    short = text.strip()
    if 8 <= len(short) <= 4000 and not re.search(r"\s", short) and looks_like_url(short[::-1]):
        yield 0, len(text), ["reverse"], short[::-1]


def decode_layers(text: str, max_depth: int = MAX_DEPTH, max_layers: int = MAX_LAYERS) -> List[Dict[str, Any]]:
    """Every layer under ``text``, breadth first:
    ``{"steps", "text", "encoded", "root_encoded", "origin", "depth"}``.

    ``encoded`` is the span of the parent layer that was decoded; ``root_encoded`` and ``origin``
    are the outermost of those spans as it sits in ``text`` itself and where it starts (so a hit
    deep inside can be placed in the stored value). Identical decoded texts are kept once."""
    root = (text or "")[:MAX_INPUT_CHARS]
    seen = {hashlib.sha1(root.encode("utf-8", "surrogatepass")).digest()}
    layers: List[Dict[str, Any]] = []
    queue = deque([(root, [], None, 0, None)])  # type: deque
    while queue and len(layers) < max_layers:
        current, steps, origin, depth, root_encoded = queue.popleft()
        if depth >= max_depth:
            continue
        for start, end, how, decoded in _decodings(current):
            if len(layers) >= max_layers:
                break
            decoded = decoded[:MAX_LAYER_CHARS]
            if not decoded.strip():
                continue
            key = hashlib.sha1(decoded.encode("utf-8", "surrogatepass")).digest()
            if key in seen:
                continue
            seen.add(key)
            layer = {"steps": steps + how, "text": decoded, "encoded": current[start:end],
                     "root_encoded": current[start:end] if root_encoded is None else root_encoded,
                     "origin": start if origin is None else origin, "depth": depth + 1}
            layers.append(layer)
            queue.append((decoded, layer["steps"], layer["origin"], depth + 1, layer["root_encoded"]))
    return layers


def line_col(text: str, offset: int) -> Tuple[int, int]:
    """1-based line and column of character ``offset`` in ``text``."""
    offset = max(0, min(offset, len(text)))
    line = text.count("\n", 0, offset) + 1
    last = text.rfind("\n", 0, offset)
    return line, offset - last
