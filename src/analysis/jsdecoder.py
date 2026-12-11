"""Run JSDecoder (github.com/fcavallari/jsdecoder) over one kept script and turn its JSON report
into an analysis state an analyst can read.

The source is attacker code, so the process is boxed in:

- it runs in an empty network namespace (``unshare --user --map-root-user --net``) on top of the
  analysis-worker's network, which already has no route out, so even code that escaped
  JSDecoder's interpreter or parser could reach neither the internet nor Postgres or Redis;
- Node's permission model lets it read only its own install and start worker threads (JSDecoder
  formats its output in one and emulates in another), with no file writes, child processes or
  addons;
- its environment holds only ``PATH`` (no database or broker URL), its heap is capped, the source
  goes in on stdin and the run has a wall clock.

JSDecoder's overall ``risk``, ``score`` and ``scoreBreakdown`` are dropped before anything is
stored: they don't tell a skimmer from clean code and would read as a verdict. The analyst
decides; nothing here feeds the scanner's judgement.
"""
import json
import os
import re
import subprocess
from dataclasses import dataclass
from typing import Any, List, Optional, Tuple

JSDECODER_DIR = os.getenv("JSDECODER_DIR", "/opt/jsdecoder")
NODE = os.getenv("NODE_BINARY", "node")

# JSDecoder refuses a larger source (and exits 2); the API caps pastes at the same size.
MAX_SOURCE_BYTES = 2 * 1024 * 1024
# A static run: the analysis itself is usually well under a second, plus up to 8 s for JSDecoder
# to format the readable code in its own worker.
STATIC_TIMEOUT_S = 30
# How long the emulated visit runs inside JSDecoder's interpreter.
EMULATE_MS = 2000
# An emulated run does a full static pass inside the emulation worker, which JSDecoder ends at
# EMULATE_MS plus a 4 s margin, then the static pass again on the main thread, then formatting:
# the static allowance plus all of that.
EMULATE_TIMEOUT_S = 50
HEAP_MB = 512
ERROR_CHARS = 500

# Only the namespace keeps the process off db and redis: the analysis network reaches both.
NETWORK_ISOLATION = ["unshare", "--user", "--map-root-user", "--net"]
ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin"}

# States an analysis (or emulation) row can end in.
READ = "read"
NOTHING_RECOGNISED = "nothing_recognised"
PARTLY_READ = "partly_read"
COULD_NOT_READ = "could_not_read"
TOO_LARGE = "too_large"
FAILED = "failed"
FINAL_STATES = (READ, NOTHING_RECOGNISED, PARTLY_READ, COULD_NOT_READ, TOO_LARGE, FAILED)

HIDDEN_FIELDS = ("risk", "score", "scoreBreakdown")
_SURROGATE = re.compile("[\ud800-\udfff]")


@dataclass
class Outcome:
    state: str
    report: Optional[dict]
    error: Optional[str]
    not_utf8: bool = False


def current_build() -> Optional[str]:
    """The JSDecoder commit this image carries (``BUILD``, written when the image was built), or
    None when JSDecoder isn't installed here. Analyses are stamped with it; one stamped with
    another build is out of date."""
    try:
        with open(os.path.join(JSDECODER_DIR, "BUILD"), encoding="utf-8") as handle:
            build = handle.read().strip()
    except OSError:
        return None
    return build or None


def command(emulate: bool = False, referrer: Optional[str] = None) -> List[str]:
    """The argv of one run. ``referrer`` is the page the emulated visit claims to come from;
    None sends no referrer. JSDecoder fixes the emulated page's own location."""
    argv = NETWORK_ISOLATION + [
        NODE, "--max-old-space-size=%d" % HEAP_MB, "--permission",
        "--allow-fs-read=%s" % JSDECODER_DIR, "--allow-worker",
        os.path.join(JSDECODER_DIR, "bin", "jsdecoder.js"), "analyze", "-", "--json",
    ]
    if emulate:
        argv += ["--emulate", "--emulate-ms", str(EMULATE_MS), "--referrer", referrer or "none"]
    return argv


def _clean(value: Any) -> Any:
    """Postgres jsonb rejects U+0000 and unpaired surrogates, and the report copies attacker
    text: drop the one and replace the other with U+FFFD (a surrogate left after JSON decoding
    is always unpaired; a valid pair decodes to one character)."""
    if isinstance(value, str):
        return _SURROGATE.sub("�", value.replace("\x00", ""))
    if isinstance(value, list):
        return [_clean(item) for item in value]
    if isinstance(value, dict):
        return {_clean(key): _clean(item) for key, item in value.items()}
    return value


def _has_indicators(report: dict) -> bool:
    indicators = report.get("indicators")
    if not isinstance(indicators, dict):
        return False
    return any(isinstance(items, list) and items for items in indicators.values())


def state_of(report: dict) -> str:
    """Read the state from fields JSDecoder emits: whether it parsed the source, its confidence,
    its findings and its indicators."""
    metadata = report.get("metadata") if isinstance(report.get("metadata"), dict) else {}
    verdict = report.get("verdict") if isinstance(report.get("verdict"), dict) else {}
    findings = report.get("findings") if isinstance(report.get("findings"), list) else []
    parsed = metadata.get("parsed") is not False
    if not parsed and not findings:
        return COULD_NOT_READ
    if not parsed or verdict.get("confidence") != "high":
        return PARTLY_READ
    if not findings and not _has_indicators(report):
        return NOTHING_RECOGNISED
    return READ


def _tail(stream: bytes) -> str:
    return (stream or b"").decode("utf-8", "replace").strip()[-ERROR_CHARS:]


def classify(returncode: int, stdout: bytes, stderr: bytes) -> Tuple[str, Optional[dict], Optional[str]]:
    """(state, stored report, error) for a finished run."""
    if returncode == 2:
        return TOO_LARGE, None, _tail(stderr) or "the script is over JSDecoder's 2 MiB limit"
    if returncode != 0:
        return FAILED, None, "JSDecoder exited with %d: %s" % (returncode, _tail(stderr) or "no message")
    try:
        report = json.loads((stdout or b"").decode("utf-8", "replace"))
    except ValueError:
        return FAILED, None, "JSDecoder did not return valid JSON"
    if not isinstance(report, dict):
        return FAILED, None, "JSDecoder did not return valid JSON"
    for field in HIDDEN_FIELDS:
        report.pop(field, None)
    report = _clean(report)
    return state_of(report), report, None


def analyse(body: bytes, emulate: bool = False, referrer: Optional[str] = None) -> Outcome:
    """Analyse one script body (statically, or with an emulated visit when ``emulate``). Bytes
    that aren't valid UTF-8 are read with replacement characters, and the outcome says so."""
    text = body.decode("utf-8", "replace")
    not_utf8 = text.encode("utf-8") != body
    timeout = EMULATE_TIMEOUT_S if emulate else STATIC_TIMEOUT_S
    try:
        done = subprocess.run(command(emulate, referrer), input=text.encode("utf-8"), capture_output=True,
                              timeout=timeout, env=dict(ENV), cwd=JSDECODER_DIR if os.path.isdir(JSDECODER_DIR) else None)
    except subprocess.TimeoutExpired:
        return Outcome(FAILED, None, "JSDecoder timed out after %d s" % timeout, not_utf8)
    except OSError as error:
        return Outcome(FAILED, None, "JSDecoder could not start: %s" % error, not_utf8)
    state, report, error = classify(done.returncode, done.stdout, done.stderr)
    return Outcome(state, report, error, not_utf8)
