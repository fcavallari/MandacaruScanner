"""The full body of every script a page load ran, for storage and analysis: what the load
kept, where each piece came from, and what it saw but did not keep.

A load keeps four kinds of body:

* ``external``: a script response's body (``yara_scan.ScriptCollector``), with its URL and the
  URL of the frame that loaded it;
* ``inline``: an inline ``<script>`` block of the page. A site survey cuts the blocks from the
  served HTML (``code_origin.served_inline_blocks``); a URL probe, which has no served HTML,
  reads the main frame document's own inline scripts through the debugger
  (``EvalCapture(read_inline=True)``). Both give the text the browser runs (CRLF and CR as LF,
  UTF-8), so the same block hashes the same in both modes and matches V8's script hash.
  ``position`` is ``{"line", "column", "index"}``: the 0-based line and UTF-16 column where the
  text starts, as CDP ``Debugger.scriptParsed`` reports it, and the block's order on its page;
* ``runtime``: code the page built while it ran (``eval_capture.EvalCapture`` stages), with the
  caller the capture recorded and, for a ``data:`` or ``blob:`` script, that URL. The debugger
  gives the source as text; the body is that text encoded as UTF-8;
* ``document``: the load's document once as a whole (the served HTML in a survey, the rendered
  DOM in a probe), so event-handler attributes and ``javascript:`` links are kept too.

Every body is as the scanner's own limits left it: none is raised here. ``sha256`` is the
SHA-256 (hex) of the bytes as kept; a body cut to a limit carries ``cut_from``, its original
length in bytes. Bodies of the same hash are listed once per occurrence; storage dedups them.

What a load saw but did not keep is a ``NotKept`` entry with its reason (``REASONS``). Each
recorder lists at most ``MAX_NOT_KEPT`` and counts the rest, and so does a load's
``LoadCaptures``. ``size`` is what was known of the script: the bytes of a body read or of a
response's Content-Length, or the characters the debugger reported for a script it did not read.

Everything here is page-supplied. Bodies are never put in a result's metadata, its stored JSON
or the artifact folder; ``CapturedScript``'s repr leaves the body out, so a log line can't carry one.
"""
import hashlib
from dataclasses import dataclass, field
from typing import Any, List, Optional, Tuple

from .code_origin import served_inline_blocks

MAX_NOT_KEPT = 200  # not-kept entries per recorder and per load; the rest are counted

KINDS = ("external", "inline", "runtime", "document")
# page_cap: past a count limit (scripts, stages or inline blocks per load); byte_budget: past a
# byte limit per load; too_large: one script over its size limit, never read; body_unavailable:
# the browser could not give the body; stage_budget: past the runtime-code read budget;
# replaced: a kept runtime stage gave its slot to one with obfuscator markers.
REASONS = ("page_cap", "byte_budget", "too_large", "body_unavailable", "stage_budget", "replaced")


@dataclass
class CapturedScript:
    kind: str  # one of KINDS
    body: bytes = field(repr=False)
    sha256: str
    page_url: str  # the document the script ran on
    url: Optional[str] = None  # external: the script's URL; runtime: a data:/blob: URL; document: its URL
    position: Optional[dict] = None  # inline: {"line", "column", "index"}
    caller: Optional[str] = None  # runtime: the top frame of the stack that built it, when recorded
    frame_url: Optional[str] = None  # external: the frame that loaded it
    cut_from: Optional[int] = None  # the original length in bytes, when the body was cut
    scanner_marks: list = field(default_factory=list)  # what the scanner found on it (filled in later)


@dataclass
class NotKept:
    kind: str  # one of KINDS
    reason: str  # one of REASONS
    url: Optional[str] = None
    caller: Optional[str] = None
    size: Optional[int] = None
    page_url: Optional[str] = None


class NotKeptLog:
    """A recorder's not-kept entries: the first ``MAX_NOT_KEPT``, the rest counted in ``more``."""

    def __init__(self) -> None:
        self.entries: List[NotKept] = []
        self.more = 0

    def add(self, entry: NotKept) -> None:
        if len(self.entries) < MAX_NOT_KEPT:
            self.entries.append(entry)
        else:
            self.more += 1


@dataclass
class LoadCaptures:
    scripts: List[CapturedScript] = field(default_factory=list)
    not_kept: List[NotKept] = field(default_factory=list)
    not_kept_more: int = 0  # not-kept entries past MAX_NOT_KEPT


def captured(kind: str, body: bytes, page_url: str, **origin: Any) -> CapturedScript:
    """A ``CapturedScript`` of ``body`` as kept, hashed here."""
    return CapturedScript(kind=kind, body=body, sha256=hashlib.sha256(body).hexdigest(), page_url=page_url, **origin)


def build_load_captures(page_url: str, collector: Any = None, evals: Any = None,
                        served_html: Optional[bytes] = None,
                        document: Optional[Tuple[str, bytes, Optional[int]]] = None) -> LoadCaptures:
    """One load's captures from whatever it has: every piece may be missing (a load that failed
    or was cancelled part-way), and what the recorders hold is copied, not shared.

    ``page_url``: the load's document URL. ``collector``: its ``ScriptCollector``. ``evals``: its
    ``EvalCapture`` (runtime stages, and in a probe the inline scripts it read). ``served_html``: the
    served body of a survey load, whose inline blocks are cut here. ``document``: ``(url, body,
    cut_from)`` of the load's document as kept.
    """
    scripts: List[CapturedScript] = []
    if document is not None:
        url, body, cut_from = document
        scripts.append(captured("document", body, page_url, url=url, cut_from=cut_from))
    for index, (text, line, column) in enumerate(served_inline_blocks(served_html)):
        scripts.append(captured("inline", text.encode("utf-8", "replace"), page_url,
                                position={"line": line, "column": column, "index": index}))
    if evals is not None:
        for block in sorted(list(evals.inline), key=lambda b: b.index):
            scripts.append(captured("inline", block.source, block.page_url,
                                    position={"line": block.line, "column": block.column, "index": block.index}))
    if collector is not None:
        for (url, body), (frame_url, cut_from) in zip(list(collector.scripts), list(collector.script_origins)):
            scripts.append(captured("external", body, page_url, url=url, frame_url=frame_url, cut_from=cut_from))
    if evals is not None:
        for stage in list(evals.stages):
            if stage.oversized:
                continue  # never read: listed as not kept (too_large) by the capture
            scripts.append(captured("runtime", stage.source, page_url, url=stage.url,
                                    caller=stage.caller_url or None, cut_from=stage.cut_from))

    log = NotKeptLog()
    for recorder in (collector, evals):
        if recorder is None:
            continue
        for entry in list(recorder.not_kept.entries):
            log.add(NotKept(kind=entry.kind, reason=entry.reason, url=entry.url, caller=entry.caller,
                            size=entry.size, page_url=entry.page_url or page_url))
        log.more += recorder.not_kept.more
    return LoadCaptures(scripts=scripts, not_kept=log.entries, not_kept_more=log.more)
