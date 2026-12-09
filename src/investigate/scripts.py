"""Code in a piece of HTML: every ``<script>`` (inline body or ``src``), inline event handler and
``javascript:`` URL, with its 1-based line and column in that HTML.

Linear, bounded regexes over hostile markup; at most ``MAX_SCRIPTS`` entries.
"""
import html as htmllib
import re
from typing import Any, Dict, List

from .layers import line_col

MAX_SCRIPTS = 2000
MAX_HTML_CHARS = 20_000_000

_OPEN_RE = re.compile(r"<script\b([^>]{0,4000})>", re.IGNORECASE)
_SRC_RE = re.compile(r"""\ssrc\s{0,10}=\s{0,10}(?:"([^"]{0,4000})"|'([^']{0,4000})'|([^\s"'>]{1,4000}))""",
                     re.IGNORECASE)
_TYPE_RE = re.compile(r"""\stype\s{0,10}=\s{0,10}["']?([^"'\s>]{0,100})""", re.IGNORECASE)
_TAG_RE = re.compile(r"<[a-zA-Z][^<>]{0,40000}>")
_HANDLER_RE = re.compile(r"""\s(on[a-z]{2,30})\s{0,10}=\s{0,10}(?:"([^"]{0,20000})"|'([^']{0,20000})')""",
                         re.IGNORECASE)
_JS_URL_RE = re.compile(
    r"""\s(?:href|src|action|formaction|data)\s{0,10}=\s{0,10}(?:"\s{0,20}javascript:([^"]{0,20000})"|"""
    r"""'\s{0,20}javascript:([^']{0,20000})')""", re.IGNORECASE)
NON_JS_TYPES = ("application/ld+json", "application/json", "text/template", "text/html", "text/x-template",
                "importmap", "speculationrules", "text/x-handlebars-template")


def extract(html: str) -> List[Dict[str, Any]]:
    """``{"kind": inline|external|handler|javascript_url, "text", "src", "line", "column", "offset",
    "attrs"}`` for each piece of code, in document order. ``line`` / ``column`` are where the code
    itself starts (the script body, the attribute value)."""
    html = (html or "")[:MAX_HTML_CHARS]
    lowered = html.lower()
    out: List[Dict[str, Any]] = []
    pos = 0
    while len(out) < MAX_SCRIPTS:
        match = _OPEN_RE.search(html, pos)
        if match is None:
            break
        attrs = match.group(1)
        start = match.end()
        end = lowered.find("</script", start)
        if end < 0:
            end = len(html)
        src = _SRC_RE.search(" " + attrs)
        kind_type = _TYPE_RE.search(" " + attrs)
        script_type = (kind_type.group(1).lower() if kind_type else "")
        if src is not None:
            url = htmllib.unescape(src.group(1) or src.group(2) or src.group(3) or "")
            line, column = line_col(html, match.start())
            out.append({"kind": "external", "src": url, "text": html[start:end], "line": line, "column": column,
                        "offset": match.start(), "attrs": attrs[:500], "type": script_type})
        elif script_type not in NON_JS_TYPES and html[start:end].strip():
            line, column = line_col(html, start)
            out.append({"kind": "inline", "src": None, "text": html[start:end], "line": line, "column": column,
                        "offset": start, "attrs": attrs[:500], "type": script_type})
        pos = end + 1
    for tag in _TAG_RE.finditer(html):
        if len(out) >= MAX_SCRIPTS:
            break
        if " on" not in tag.group(0).lower().replace("\n", " ").replace("\t", " "):
            continue
        for match in _HANDLER_RE.finditer(html, tag.start(), tag.end()):
            group = 2 if match.group(2) is not None else 3
            line, column = line_col(html, match.start(group))
            out.append({"kind": "handler", "src": None, "text": htmllib.unescape(match.group(group)), "line": line,
                        "column": column, "offset": match.start(group), "attrs": match.group(1).lower(), "type": ""})
    for match in _JS_URL_RE.finditer(html):
        if len(out) >= MAX_SCRIPTS:
            break
        group = 1 if match.group(1) is not None else 2
        line, column = line_col(html, match.start(group))
        out.append({"kind": "javascript_url", "src": None, "text": htmllib.unescape(match.group(group)),
                    "line": line, "column": column, "offset": match.start(group), "attrs": "", "type": ""})
    out.sort(key=lambda s: s["offset"])
    return out


def normalized(code: str) -> str:
    """Whitespace collapsed, for comparing the same script across two pages."""
    return re.sub(r"\s+", " ", code or "").strip()
