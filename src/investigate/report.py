"""Findings, saved evidence and the report the investigation tools write.

A finding is a plain dict, so it goes to JSON as it is:

``severity``     high | medium | low | info
``tool``         indicator_search | stored_content | rendered_fetch | dynamic_capture
``location``     ``{"kind": "file", "path", "line", "column"}``,
                 ``{"kind": "db", "table", "column", "row", ...}`` or
                 ``{"kind": "url", "url", "line", "column"}``
``heuristics``   ``[{"id", "reason", "weight"}]``
``score``        the heuristics' summed weight
``encoded``      the value as stored or served (cut)
``steps``        every decoding step, outermost first
``decoded``      the value after those steps (cut)
``evidence``     ``[{"path", "sha256", "bytes", "label"}]``

Evidence files are written as ``<label>.<sha256 prefix>.txt``: a hostile page or script saved as
``.html`` or ``.js`` could be opened, and run, by whoever reviews the case.
"""
import hashlib
import json
import os
import re
import time
from typing import Any, Dict, Iterable, List, Optional

SEVERITIES = ("high", "medium", "low", "info")
HIGH_SCORE = 7
MEDIUM_SCORE = 4
LOW_SCORE = 2
MAX_FIELD_CHARS = 4000   # encoded / decoded values kept in a finding
MAX_EVIDENCE_BYTES = 64 * 1024 * 1024  # one saved artefact
_LABEL_RE = re.compile(r"[^A-Za-z0-9._-]+")


def clip(value: Any, limit: int = MAX_FIELD_CHARS) -> str:
    """``value`` as text, NULs stripped, cut to ``limit`` characters with a marker when cut."""
    text = value if isinstance(value, str) else ("" if value is None else str(value))
    text = text.replace("\x00", "")
    if len(text) <= limit:
        return text
    return text[:limit] + "…[{} more characters]".format(len(text) - limit)


def severity_for(score: int) -> str:
    if score >= HIGH_SCORE:
        return "high"
    if score >= MEDIUM_SCORE:
        return "medium"
    if score >= LOW_SCORE:
        return "low"
    return "info"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def as_bytes(data: Any) -> bytes:
    if isinstance(data, bytes):
        return data
    return (data if isinstance(data, str) else str(data)).encode("utf-8", "surrogatepass")


class EvidenceStore:
    """Writes artefacts under ``root`` once each (by content hash) and names them by hash.

    ``root`` None keeps hashes only and writes nothing (the pure functions and the tests)."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root = root
        self.saved: Dict[str, Dict[str, Any]] = {}
        if root:
            os.makedirs(root, exist_ok=True)

    def save(self, label: str, data: Any) -> Dict[str, Any]:
        raw = as_bytes(data)[:MAX_EVIDENCE_BYTES]
        digest = sha256_hex(raw)
        key = digest + "|" + label
        if key in self.saved:
            return dict(self.saved[key])
        safe = _LABEL_RE.sub("_", label)[:80].strip("._") or "artefact"
        entry = {"label": label[:200], "sha256": digest, "bytes": len(raw), "path": None}
        if self.root:
            path = os.path.join(self.root, "{}.{}.txt".format(safe, digest[:12]))
            if not os.path.exists(path):
                with open(path, "wb") as handle:
                    handle.write(raw)
            entry["path"] = path
        self.saved[key] = entry
        return dict(entry)


def make_finding(tool: str, location: Dict[str, Any], heuristics: Iterable[Dict[str, Any]] = (),
                 encoded: Any = "", steps: Iterable[str] = (), decoded: Any = "",
                 evidence: Iterable[Dict[str, Any]] = (), severity: Optional[str] = None,
                 **extra: Any) -> Dict[str, Any]:
    reasons = [dict(h) for h in heuristics]
    score = sum(int(h.get("weight", 0)) for h in reasons)
    finding = {
        "severity": severity or severity_for(score),
        "tool": tool,
        "location": location,
        "heuristics": reasons,
        "score": score,
        "encoded": clip(encoded),
        "steps": list(steps),
        "decoded": clip(decoded),
        "evidence": [dict(e) for e in evidence],
    }
    finding.update(extra)
    return finding


def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Most severe first; within a severity, priority pages (checkout, cart, my account) first,
    then by score."""
    order = {name: i for i, name in enumerate(SEVERITIES)}
    return sorted(findings, key=lambda f: (order.get(f.get("severity"), len(order)),
                                           0 if f.get("priority") else 1, -int(f.get("score") or 0)))


def _where(location: Dict[str, Any]) -> str:
    kind = location.get("kind")
    if kind == "file":
        return "{}:{}:{}".format(location.get("path"), location.get("line"), location.get("column"))
    if kind == "db":
        bits = ["{}.{}".format(location.get("table"), location.get("column"))]
        for key in ("row", "post_id", "meta_key", "option_name"):
            if location.get(key) not in (None, ""):
                bits.append("{}={}".format(key, location.get(key)))
        position = location.get("position") or {}
        if position.get("line"):
            bits.append("line {}:{}".format(position.get("line"), position.get("column")))
        return " ".join(bits)
    if kind == "url":
        tail = ":{}:{}".format(location.get("line"), location.get("column")) if location.get("line") else ""
        return "{}{}".format(location.get("url"), tail)
    return json.dumps(location)[:300]


def summary_text(findings: List[Dict[str, Any]], title: str = "Investigation", notes: Iterable[str] = ()) -> str:
    """A short plain-text account: counts, then one block per finding above ``info``."""
    lines = [title, "=" * len(title)]
    counts = {name: 0 for name in SEVERITIES}
    for finding in findings:
        counts[finding.get("severity", "info")] = counts.get(finding.get("severity", "info"), 0) + 1
    lines.append("Findings: " + ", ".join("{} {}".format(counts[s], s) for s in SEVERITIES))
    for note in notes:
        lines.append("Note: " + note)
    for finding in sort_findings(findings):
        if finding.get("severity") == "info":
            continue
        lines.append("")
        lines.append("[{}] {} — {}".format(finding["severity"].upper(), finding["tool"], _where(finding["location"])))
        if finding.get("title"):
            lines.append("  " + clip(finding["title"], 300))
        for h in finding.get("heuristics", [])[:8]:
            lines.append("  - {} (+{}): {}".format(h.get("id"), h.get("weight"), clip(h.get("reason"), 300)))
        if finding.get("steps"):
            lines.append("  decoding: " + " -> ".join(finding["steps"]))
        if finding.get("decoded"):
            lines.append("  decoded: " + clip(finding["decoded"].replace("\n", "\\n"), 300))
        for url in finding.get("decoded_urls", [])[:5]:
            lines.append("  decoded URL: " + clip(url, 300))
        for node in finding.get("chain", [])[:12]:
            lines.append("  chain: {} {}{}".format(node.get("kind"), clip(node.get("url") or "", 200),
                                                   ":{}:{}".format(node.get("line"), node.get("column"))
                                                   if node.get("line") is not None else ""))
        for ev in finding.get("evidence", [])[:6]:
            lines.append("  evidence: {} sha256={}".format(ev.get("path") or ev.get("label"), ev.get("sha256")))
    return "\n".join(lines) + "\n"


def write_report(out_dir: str, findings: List[Dict[str, Any]], meta: Dict[str, Any],
                 title: str = "Investigation", notes: Iterable[str] = ()) -> Dict[str, str]:
    """``report.json`` and ``summary.txt`` under ``out_dir``; returns both paths."""
    os.makedirs(out_dir, exist_ok=True)
    notes = list(notes)
    ordered = sort_findings(findings)
    doc = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "meta": meta,
           "notes": notes, "findings": ordered}
    json_path = os.path.join(out_dir, "report.json")
    with open(json_path, "w", encoding="utf-8") as handle:
        json.dump(doc, handle, indent=2, ensure_ascii=False, default=str)
    text_path = os.path.join(out_dir, "summary.txt")
    with open(text_path, "w", encoding="utf-8") as handle:
        handle.write(summary_text(ordered, title, notes))
    return {"json": json_path, "summary": text_path}
