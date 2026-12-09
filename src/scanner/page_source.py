"""The page source of a flagged load, kept for researchers next to its screenshot.

Every load writes ``<shot_dir>/source/``: the HTML the server sent (site mode only), the
rendered DOM and the iframe documents, plus ``index.json`` (kind, URL, bytes, SHA-256, whether
a file was cut). Once the job is scored, the source of every load without a threat is pruned:
a URL probe keeps all of its profiles' sources when the job is a threat (cloaking is told by
the difference), a site survey keeps the loads its report's findings name (``details.sources``).

The files are attacker HTML. They are never named ``.html`` (opened from disk they would run),
and the artifact endpoint serves them as plain text the browser may not sniff or render.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
from typing import Iterable, List, Optional, Set, Tuple

from .yara_scan import MAX_BUFFER_BYTES, MAX_TOTAL_BYTES as YARA_TOTAL_BYTES, YARA_MECHANISM

SOURCE_DIR = "source"
MAX_FILE_BYTES = MAX_BUFFER_BYTES  # 2 000 000: as much of each document as YARA reads
MAX_TOTAL_BYTES = YARA_TOTAL_BYTES  # 12 000 000 per load, across files
MAX_URL_CHARS = 2048
THREAT_SCORE = 0.4  # the dashboard's Suspicious threshold (format.ts) and the site survey's


def is_threat(result) -> bool:
    """A load worth keeping the source of: a score of Suspicious or more, or any YARA match
    (an exploratory rule never decides a verdict alone, but its hit is what a researcher reviews)."""
    return result.malicious_score >= THREAT_SCORE or any(h.mechanism == YARA_MECHANISM for h in result.hops)


def write_page_source(task_folder: str, shot_dir: str, served: Optional[Tuple[str, bytes]],
                      rendered: Optional[Tuple[str, str]], frames: Iterable[Tuple[str, str]]) -> Optional[str]:
    """Write a load's documents to ``<shot_dir>/source/`` (an earlier attempt's files are removed
    first) and return that folder relative to the task folder; None when there was nothing to write.

    ``served`` is (url, body bytes), ``rendered`` (url, DOM), ``frames`` [(url, document)].
    Each file is cut at MAX_FILE_BYTES; past MAX_TOTAL_BYTES the remaining documents are
    counted in ``index.json``'s ``dropped`` and not written.
    """
    docs: List[Tuple[str, str, str, bytes]] = []  # (kind, file, url, bytes)
    if served is not None and served[1]:
        docs.append(("served", "served.html.txt", served[0], served[1]))
    if rendered is not None and rendered[1]:
        docs.append(("rendered", "rendered.html.txt", rendered[0], rendered[1].encode("utf-8", "replace")))
    for n, (url, html) in enumerate(frames, start=1):
        if html:
            docs.append(("frame", "frame-{:02d}.html.txt".format(n), url, html.encode("utf-8", "replace")))
    folder = os.path.join(shot_dir, SOURCE_DIR)
    shutil.rmtree(folder, ignore_errors=True)  # a redelivered job or the http rerun: never mix attempts
    if not docs:
        return None
    os.makedirs(folder, exist_ok=True)
    left = MAX_TOTAL_BYTES
    entries, dropped = [], 0
    for kind, name, url, data in docs:
        if left <= 0:
            dropped += 1
            continue
        kept = data[:min(MAX_FILE_BYTES, left)]
        left -= len(kept)
        with open(os.path.join(folder, name), "wb") as fh:
            fh.write(kept)
        # The served body reaches us already cut at MAX_BUFFER_BYTES (engine._served_body).
        cut_upstream = kind == "served" and len(data) >= MAX_BUFFER_BYTES
        entries.append({"kind": kind, "file": name, "url": url[:MAX_URL_CHARS], "bytes": len(kept),
                        "truncated": len(kept) < len(data) or cut_upstream,
                        "sha256": hashlib.sha256(kept).hexdigest()})
    with open(os.path.join(folder, "index.json"), "w", encoding="utf-8") as fh:
        json.dump({"files": entries, "dropped": dropped}, fh, indent=2)
    return os.path.relpath(folder, task_folder)


def sources_in(report) -> Set[str]:
    """Every source folder a site report's findings name (``details.sources``), wherever they sit."""
    found: Set[str] = set()

    def walk(node) -> None:
        if isinstance(node, dict):
            details = node.get("details")
            if isinstance(details, dict) and isinstance(details.get("sources"), list):
                found.update(s for s in details["sources"] if isinstance(s, str))
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(report)
    return found


def prune_page_sources(task_folder: str, keep: Set[str]) -> None:
    """Remove every ``source/`` folder under the task folder whose relative path isn't in ``keep``."""
    keep = {os.path.normpath(k) for k in keep}
    for root, dirs, _files in os.walk(task_folder):
        if SOURCE_DIR in dirs:
            path = os.path.join(root, SOURCE_DIR)
            dirs.remove(SOURCE_DIR)  # nothing to walk into either way
            if os.path.normpath(os.path.relpath(path, task_folder)) not in keep:
                shutil.rmtree(path, ignore_errors=True)
