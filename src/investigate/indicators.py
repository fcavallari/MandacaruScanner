"""Tool 1: an indicator (domain, URL, string) searched for in every form a loader hides it in.

``indicator_forms(indicator)`` gives the forms: plain, reversed, base64, base64 of the reversed
string, URL-encoded (``rawurlencode`` and every byte as ``%XX``), base64 of URL-encoded, ``\\xNN``
and ``\\uNNNN`` escapes, HTML numeric entities and ``String.fromCharCode`` lists (decimal or hex).
Base64 is matched at all three byte alignments: an indicator inside a longer encoded string starts
at byte offset 0, 1 or 2 of a 3-byte group, and only the characters fully determined by its own
bytes are searched for.

A single form is not enough when encodings nest (the field case stored the host as base64 inside
the rawurlencoded HTML inside a base64 WPBakery element), so ``search_text`` searches the text and
every layer ``layers.decode_layers`` peels off. A match reports where it is, the decoding steps to
the layer it sat in, the form that matched there and the decoded context. Matches of one indicator
that come from the same stored span are folded into one, keeping the shallowest and listing every
path in ``paths``.

``search_files`` walks a directory (symlinks are not followed); ``search_dump`` reads a database
export (``sqldump``). Nothing found is executed or evaluated.
"""
import base64
import os
import re
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Pattern, Sequence, Tuple
from urllib.parse import quote, unquote

from .layers import (MAX_INPUT_CHARS, b64_bytes, charcode_text, decode_layers, line_col, unescape_hex,
                     unescape_unicode)
from .report import EvidenceStore, clip, make_finding
from .sqldump import iter_rows

MIN_INDICATOR_CHARS = 4
MAX_MATCHES_PER_FORM = 50
MAX_FILE_BYTES = 50 * 1024 * 1024
CONTEXT_CHARS = 200
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_B64_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=-_")
_PCT_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~+-%")
_ESCAPE_CHARS = frozenset("\\xuXU0123456789abcdefABCDEF")
_CHARCODE_CALL_RE = re.compile(r"String\s{0,5}\.\s{0,5}fromCharCode\s{0,5}\(([^)]{0,200000})\)")


def ascii_lower(text: str) -> str:
    """Lower-cases A-Z only, so character offsets stay those of ``text``."""
    return text.translate(_ASCII_LOWER)


@dataclass
class Form:
    encoding: str
    needle: str = ""                 # searched for as is (lower-cased first when ``ci``)
    ci: bool = False
    regex: Optional[Pattern] = None  # instead of ``needle``


def b64_fragments(data: bytes) -> List[str]:
    """The base64 characters ``data`` fully determines when it starts at byte offset 0, 1 and 2 of
    a 3-byte group (for a longer encoded string holding it)."""
    out = []
    for k in range(3):
        encoded = base64.b64encode(b"\0" * k + data).decode("ascii")
        first = -(-8 * k // 6)
        last = (8 * (k + len(data))) // 6
        fragment = encoded[first:last]
        if fragment and fragment not in out:
            out.append(fragment)
    return out


def _charcode_regex(text: str, hexa: bool) -> Pattern:
    if hexa:
        parts = [r"0[xX]0{0,4}%x" % ord(c) for c in text]
    else:
        parts = [r"0{0,4}%d" % ord(c) for c in text]
    return re.compile(r"(?<![0-9A-Fa-fxX])" + r"\s{0,5},\s{0,5}".join(parts) + r"(?![0-9])", re.IGNORECASE)


def indicator_forms(indicator: str) -> List[Form]:
    """Every encoded form of ``indicator`` to search for, deduplicated."""
    indicator = indicator.strip()
    if len(indicator) < MIN_INDICATOR_CHARS:
        raise ValueError("an indicator needs at least {} characters".format(MIN_INDICATOR_CHARS))
    variants = list(dict.fromkeys([indicator, indicator.lower()]))
    forms: List[Form] = []
    seen = set()

    def add(form: Form) -> None:
        key = (form.needle if form.regex is None else form.regex.pattern, form.ci)
        if key in seen or (form.regex is None and len(form.needle) < 3):
            return
        seen.add(key)
        forms.append(form)

    lower = indicator.lower()
    raw = lower.encode("utf-8")
    add(Form("plain", lower, ci=True))
    add(Form("reversed", lower[::-1], ci=True))
    add(Form("urlencoded", ascii_lower(quote(indicator, safe="")), ci=True))
    add(Form("urlencoded_all", "".join("%%%02x" % b for b in raw), ci=True))
    add(Form("hex_escape", "".join("\\x%02x" % b for b in raw), ci=True))
    add(Form("unicode_escape", "".join("\\u%04x" % ord(c) for c in lower), ci=True))
    add(Form("html_entities", "".join("&#%d;" % ord(c) for c in lower), ci=True))
    add(Form("fromCharCode", regex=_charcode_regex(indicator, False)))
    add(Form("fromCharCode_hex", regex=_charcode_regex(indicator, True)))
    if lower != indicator:
        add(Form("fromCharCode", regex=_charcode_regex(lower, False)))
    for variant in variants:
        data = variant.encode("utf-8")
        for fragment in b64_fragments(data):
            add(Form("base64", fragment))
            add(Form("base64url", fragment.replace("+", "-").replace("/", "_")))
        for fragment in b64_fragments(data[::-1]):
            add(Form("base64_reversed", fragment))
        for fragment in b64_fragments(quote(variant, safe="").encode("ascii")):
            add(Form("base64_urlencoded", fragment))
    return forms


def _expand(text: str, start: int, end: int, chars: frozenset, limit: int = 1_000_000) -> Tuple[int, int]:
    lo, hi = start, end
    floor, ceil = max(0, start - limit), min(len(text), end + limit)
    while lo > floor and text[lo - 1] in chars:
        lo -= 1
    while hi < ceil and text[hi] in chars:
        hi += 1
    return lo, hi


def _window(text: str, needle: str, around: int = CONTEXT_CHARS) -> str:
    at = ascii_lower(text).find(ascii_lower(needle))
    if at < 0:
        return text[:2 * around + len(needle)]
    return text[max(0, at - around):at + len(needle) + around]


def decoded_context(text: str, start: int, end: int, encoding: str, indicator: str) -> Tuple[str, str]:
    """``(encoded span, decoded context)`` for a match of ``encoding`` at ``text[start:end]``."""
    if encoding.startswith("base64"):
        lo, hi = _expand(text, start, end, _B64_CHARS)
        span = text[lo:hi]
        best = ""
        for skip in range(4):  # the run may begin mid-group; try each alignment
            raw = b64_bytes(span[skip:])
            if raw is None:
                continue
            decoded = raw.decode("utf-8", "replace")
            if encoding == "base64_reversed":
                decoded = decoded[::-1]
            if encoding == "base64_urlencoded":
                decoded = unquote(decoded, errors="replace")
            if ascii_lower(indicator) in ascii_lower(decoded):
                best = _window(decoded, indicator)
                break
        return span, best
    if encoding == "reversed":
        lo, hi = max(0, start - CONTEXT_CHARS), min(len(text), end + CONTEXT_CHARS)
        return text[lo:hi], text[lo:hi][::-1]
    if encoding.startswith("urlencoded"):
        lo, hi = _expand(text, start, end, _PCT_CHARS, 20000)
        return text[lo:hi], _window(unquote(text[lo:hi], errors="replace"), indicator)
    if encoding in ("hex_escape", "unicode_escape"):
        lo, hi = _expand(text, start, end, _ESCAPE_CHARS, 20000)
        span = text[lo:hi]
        return span, _window(unescape_unicode(unescape_hex(span)), indicator)
    if encoding.startswith("fromCharCode"):
        lo = max(0, start - 200000)
        calls = list(_CHARCODE_CALL_RE.finditer(text, lo, min(len(text), end + 200000)))
        for call in calls:
            if call.start(1) <= start and end <= call.end(1):
                return call.group(0), _window(charcode_text(call.group(1)), indicator)
        return text[start:end], _window(charcode_text(text[start:end]), indicator)
    if encoding == "html_entities":
        import html as htmllib
        return text[start:end], htmllib.unescape(text[max(0, start - CONTEXT_CHARS):end + CONTEXT_CHARS])
    lo, hi = max(0, start - CONTEXT_CHARS), min(len(text), end + CONTEXT_CHARS)
    return text[start:end], text[lo:hi]


def find_forms(text: str, forms: Sequence[Form]) -> List[Tuple[Form, int, int]]:
    """Every match of every form in ``text``: ``(form, start, end)``, at most
    ``MAX_MATCHES_PER_FORM`` per form."""
    lowered: Optional[str] = None
    hits: List[Tuple[Form, int, int]] = []
    for form in forms:
        count = 0
        if form.regex is not None:
            for match in form.regex.finditer(text):
                hits.append((form, match.start(), match.end()))
                count += 1
                if count >= MAX_MATCHES_PER_FORM:
                    break
            continue
        haystack = text
        if form.ci:
            if lowered is None:
                lowered = ascii_lower(text)
            haystack = lowered
        at = haystack.find(form.needle)
        while at >= 0 and count < MAX_MATCHES_PER_FORM:
            hits.append((form, at, at + len(form.needle)))
            count += 1
            at = haystack.find(form.needle, at + 1)
    return hits


def search_text(text: str, indicators: Iterable[str], layers: Optional[List[Dict[str, Any]]] = None
                ) -> List[Dict[str, Any]]:
    """Matches of each indicator in ``text`` and in every decoded layer of it.

    Each match: ``indicator``, ``encoding`` (the form that matched in its layer), ``steps`` (the
    decoding steps to that layer, outermost first), ``offset`` / ``line`` / ``column`` in ``text``
    (for a layer match, of the outermost encoded span it came from), ``layer_line`` /
    ``layer_column`` in the layer, ``encoded`` and ``decoded`` (context), and ``paths``: every
    (steps + encoding) path that led to the same indicator from the same place."""
    text = text[:MAX_INPUT_CHARS]
    if layers is None:
        layers = decode_layers(text)
    sources = [{"steps": [], "text": text, "origin": None, "depth": 0, "encoded": "", "root_encoded": ""}]
    sources += list(layers)
    kept: List[Dict[str, Any]] = []
    for indicator in indicators:
        forms = indicator_forms(indicator)
        candidates = []  # (depth, span start, span end, source, form, start, end)
        for source in sources:  # breadth first, so shallower layers come first
            for form, start, end in find_forms(source["text"], forms):
                if source["origin"] is None:
                    span = (start, end)
                else:
                    span = (source["origin"], source["origin"] + max(1, len(source.get("root_encoded") or "")))
                candidates.append((source["depth"], span[0], span[1], source, form, start, end))
        mine: List[Dict[str, Any]] = []
        for depth, lo, hi, source, form, start, end in sorted(candidates, key=lambda c: (c[0], c[1])):
            path = source["steps"] + [form.encoding]
            held = next((m for m in mine if lo < m["_span"][1] and m["_span"][0] < hi), None)
            if held is not None:  # the same stored span, reached another way
                if path not in held["paths"]:
                    held["paths"].append(path)
                continue
            encoded, decoded = decoded_context(source["text"], start, end, form.encoding, indicator)
            line, column = line_col(text, lo)
            layer_line, layer_column = line_col(source["text"], start)
            mine.append({
                "indicator": indicator, "encoding": form.encoding, "steps": list(source["steps"]),
                "offset": lo, "line": line, "column": column,
                "layer_line": layer_line, "layer_column": layer_column,
                "encoded": source.get("root_encoded") if source["steps"] else encoded,
                "match": encoded, "decoded": decoded, "paths": [path], "depth": depth, "_span": (lo, hi),
            })
        kept.extend(mine)
    for match in kept:
        match.pop("_span", None)
    return sorted(kept, key=lambda m: (m["offset"], m["indicator"]))


def _finding(match: Dict[str, Any], location: Dict[str, Any], evidence: EvidenceStore, label: str,
             raw: str) -> Dict[str, Any]:
    hidden = bool(match["steps"]) or match["encoding"] != "plain"
    steps = match["steps"] + ([] if match["encoding"] == "plain" else ["match:" + match["encoding"]])
    reason = "'{}' found {}".format(
        clip(match["indicator"], 200),
        "as plain text" if not hidden else "as {} after {}".format(
            match["encoding"], " -> ".join(match["steps"]) or "no decoding"))
    ev = [evidence.save(label, raw)]
    position = {"line": match["line"], "column": match["column"]}
    if match["steps"]:
        position.update(layer_line=match["layer_line"], layer_column=match["layer_column"])
    if location.get("kind") == "file":
        location = dict(location, **position)
    else:  # a database location's "column" is the table column
        location = dict(location, position=position)
    return make_finding(
        "indicator_search", location,
        heuristics=[{"id": "indicator_" + match["encoding"], "reason": reason, "weight": 5 if hidden else 3}],
        encoded=match["encoded"] or match["match"], steps=steps, decoded=match["decoded"], evidence=ev,
        severity="high" if hidden else "medium", indicator=match["indicator"], encoding=match["encoding"],
        paths=[" -> ".join(p) for p in match["paths"]][:20])


def search_files(root: str, indicators: Sequence[str], evidence: Optional[EvidenceStore] = None,
                 max_file_bytes: int = MAX_FILE_BYTES) -> List[Dict[str, Any]]:
    """Tool 1 over the files under ``root`` (a copy of the site's files). A file is read as Latin-1,
    so columns are byte columns and no byte is lost; files over ``max_file_bytes`` are read up to
    that size."""
    evidence = evidence or EvidenceStore()
    findings: List[Dict[str, Any]] = []
    for directory, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        for name in sorted(files):
            path = os.path.join(directory, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            try:
                with open(path, "rb") as handle:
                    data = handle.read(max_file_bytes)
            except OSError:
                continue
            text = data.decode("latin-1")
            for match in search_text(text, indicators):
                rel = os.path.relpath(path, root)
                findings.append(_finding(match, {"kind": "file", "path": rel}, evidence,
                                         "file-" + rel.replace(os.sep, "_"), text))
    return findings


def _cell_text(value: Any) -> Optional[str]:
    if isinstance(value, str):
        return value
    if isinstance(value, bytes):
        return value.decode("latin-1")
    return None


def row_key(columns: Sequence[str], values: Sequence[Any]) -> Dict[str, Any]:
    """The identifying columns of a WordPress row (post ID, meta key, option name ...)."""
    out: Dict[str, Any] = {}
    names = {c.lower(): i for i, c in enumerate(columns)}
    for key in ("id", "meta_id", "umeta_id", "option_id", "post_id", "post_parent", "meta_key",
                "option_name", "post_type", "post_status", "autoload", "user_id"):
        index = names.get(key)
        if index is not None and index < len(values) and not isinstance(values[index], (bytes,)):
            value = values[index]
            out[key if key != "id" else "row"] = clip(value, 200) if isinstance(value, str) else value
    if "row" not in out and values:
        first = values[0]
        out["row"] = clip(first, 200) if isinstance(first, str) else first
    return out


def search_dump(path: str, indicators: Sequence[str], evidence: Optional[EvidenceStore] = None,
                min_chars: int = MIN_INDICATOR_CHARS) -> List[Dict[str, Any]]:
    """Tool 1 over every string column of every row of a database export."""
    evidence = evidence or EvidenceStore()
    findings: List[Dict[str, Any]] = []
    for table, columns, values in iter_rows(path):
        for column, value in zip(columns, values):
            text = _cell_text(value)
            if text is None or len(text) < min_chars:
                continue
            for match in search_text(text, indicators):
                location = dict({"kind": "db", "table": table, "column": column}, **row_key(columns, values))
                findings.append(_finding(match, location, evidence,
                                         "db-{}-{}-{}".format(table, column, location.get("row")), text))
    return findings
