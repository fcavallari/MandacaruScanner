"""The JSDecoder runner: how its exit codes and reports become analysis states, what is stored,
and the command it runs (no network of its own, no secrets in its environment)."""
import json
import os
import shutil
import subprocess

import pytest


def _report(**overrides):
    report = {
        "metadata": {"parsed": True, "diagnostics": []},
        "verdict": {"confidence": "high", "reasons": []},
        "findings": [{"id": "websocket", "severity": "medium"}],
        "indicators": {"urls": [], "websocketUrls": ["wss://example.test/ws"], "domains": [], "ipAddresses": []},
        "deobfuscated": {"code": "x()", "changed": False, "layers": []},
        "input": {"kind": "javascript"},
        "risk": "high",
        "score": 55,
        "scoreBreakdown": [{"id": "websocket", "points": 10}],
    }
    for key, value in overrides.items():
        report[key] = value
    return report


class _Done:
    def __init__(self, returncode=0, stdout=b"", stderr=b""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _run_with(monkeypatch, outcome, body=b"x()", **kwargs):
    from mandacaru.src.analysis import jsdecoder

    calls = []

    def fake_run(argv, **kw):
        calls.append((argv, kw))
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr(jsdecoder.subprocess, "run", fake_run)
    return jsdecoder.analyse(body, **kwargs), calls


def _stdout(report):
    return json.dumps(report).encode()


def test_unparsed_with_no_findings_could_not_be_read(monkeypatch):
    report = _report(metadata={"parsed": False, "diagnostics": []}, findings=[],
                     verdict={"confidence": "low", "reasons": ["Part of the source could not be parsed."]})
    outcome, _ = _run_with(monkeypatch, _Done(stdout=_stdout(report)))
    assert outcome.state == "could_not_read"


def test_unparsed_with_a_finding_or_a_medium_confidence_was_partly_read(monkeypatch):
    unparsed = _report(metadata={"parsed": False, "diagnostics": []},
                       verdict={"confidence": "low", "reasons": ["Part of the source could not be parsed."]})
    outcome, _ = _run_with(monkeypatch, _Done(stdout=_stdout(unparsed)))
    assert outcome.state == "partly_read"
    assert outcome.report["verdict"]["reasons"] == ["Part of the source could not be parsed."]

    medium = _report(verdict={"confidence": "medium", "reasons": ["The analysis budget ran out."]})
    outcome, _ = _run_with(monkeypatch, _Done(stdout=_stdout(medium)))
    assert outcome.state == "partly_read"
    assert outcome.report["verdict"]["reasons"] == ["The analysis budget ran out."]


def test_read_with_nothing_found_is_nothing_recognised(monkeypatch):
    report = _report(findings=[], indicators={"urls": [], "websocketUrls": [], "domains": [], "ipAddresses": []})
    outcome, _ = _run_with(monkeypatch, _Done(stdout=_stdout(report)))
    assert outcome.state == "nothing_recognised"


def test_read_with_findings_is_read(monkeypatch):
    outcome, _ = _run_with(monkeypatch, _Done(stdout=_stdout(_report())))
    assert outcome.state == "read"
    assert outcome.error is None


def test_exit_code_2_is_too_large(monkeypatch):
    outcome, _ = _run_with(monkeypatch, _Done(returncode=2, stderr=b"source exceeds the 2 MiB limit\n"))
    assert outcome.state == "too_large"
    assert outcome.report is None


def test_timeout_exit_1_and_bad_json_are_failed_runs_not_could_not_read(monkeypatch):
    timed_out, _ = _run_with(monkeypatch, subprocess.TimeoutExpired(cmd="node", timeout=30))
    assert timed_out.state == "failed"
    assert "timed out" in timed_out.error

    crashed, _ = _run_with(monkeypatch, _Done(returncode=1, stderr=b"boom\n"))
    assert crashed.state == "failed"
    assert "boom" in crashed.error

    garbled, _ = _run_with(monkeypatch, _Done(stdout=b"{not json"))
    assert garbled.state == "failed"
    assert "JSON" in garbled.error


def test_the_stored_report_has_no_risk_or_score(monkeypatch):
    outcome, _ = _run_with(monkeypatch, _Done(stdout=_stdout(_report())))
    assert "risk" not in outcome.report
    assert "score" not in outcome.report
    assert "scoreBreakdown" not in outcome.report


def test_nul_and_lone_surrogates_are_made_storable(monkeypatch):
    # JSDecoder copies attacker text into its report; Postgres jsonb takes neither.
    raw = '{"metadata": {"parsed": true}, "verdict": {"confidence": "high", "reasons": []}, ' \
          '"findings": [{"id": "x", "title": "a\\u0000b\\ud800c"}], "indicators": {"urls": []}, ' \
          '"deobfuscated": {"code": "\\ud83d\\ude00 \\udfff"}}'
    outcome, _ = _run_with(monkeypatch, _Done(stdout=raw.encode()))
    assert outcome.report["findings"][0]["title"] == "ab�c"
    assert outcome.report["deobfuscated"]["code"] == "\U0001F600 �"
    json.dumps(outcome.report).encode("utf-8")  # encodable: no surrogates left


def test_bytes_that_are_not_utf8_are_read_with_replacement(monkeypatch):
    outcome, calls = _run_with(monkeypatch, _Done(stdout=_stdout(_report())), body=b"var a='\xff';")
    assert outcome.not_utf8 is True
    assert calls[0][1]["input"] == "var a='�';".encode("utf-8")


def test_the_process_runs_with_no_network_and_no_secrets(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql://secret")
    monkeypatch.setenv("REDIS_URL", "redis://secret")
    _, calls = _run_with(monkeypatch, _Done(stdout=_stdout(_report())))
    argv, kwargs = calls[0]
    assert argv[:4] == ["unshare", "--user", "--map-root-user", "--net"]
    assert "--permission" in argv and "--json" in argv and "--emulate" not in argv
    assert set(kwargs["env"]) == {"PATH"}
    assert kwargs["timeout"] == 30


def test_emulation_adds_its_flags_referrer_and_longer_clock(monkeypatch):
    report = _report(emulation={"ran": True, "events": [], "stopped": None})
    outcome, calls = _run_with(monkeypatch, _Done(stdout=_stdout(report)), emulate=True,
                               referrer="https://www.google.com/")
    argv, kwargs = calls[0]
    assert outcome.state == "read"
    assert argv[argv.index("--referrer") + 1] == "https://www.google.com/"
    assert "--emulate" in argv and "--allow-worker" in argv
    assert kwargs["timeout"] > 30

    _, calls = _run_with(monkeypatch, _Done(stdout=_stdout(report)), emulate=True, referrer=None)
    argv = calls[0][0]
    assert argv[argv.index("--referrer") + 1] == "none"


def test_build_is_the_pinned_commit(tmp_path, monkeypatch):
    from mandacaru.src.analysis import jsdecoder

    (tmp_path / "BUILD").write_text("08cd85fd3c086ce00af19f5a55a408c3cded3fae\n")
    monkeypatch.setattr(jsdecoder, "JSDECODER_DIR", str(tmp_path))
    assert jsdecoder.current_build() == "08cd85fd3c086ce00af19f5a55a408c3cded3fae"
    monkeypatch.setattr(jsdecoder, "JSDECODER_DIR", str(tmp_path / "missing"))
    assert jsdecoder.current_build() is None


_CLI_DIR = os.getenv("JSDECODER_DIR", "")


@pytest.mark.skipif(not (shutil.which("node") and _CLI_DIR and os.path.isfile(os.path.join(_CLI_DIR, "bin", "jsdecoder.js"))),
                    reason="needs Node and a JSDecoder checkout in JSDECODER_DIR")
def test_the_real_cli_reads_a_harmless_script():
    from mandacaru.src.analysis import jsdecoder

    argv = jsdecoder.command()
    if shutil.which("unshare") is None:  # macOS: no network namespaces; the image always has one
        argv = argv[4:]
    data = b"var _0x1a=['bG9n'];console[atob(_0x1a[0])]('hi');"
    done = subprocess.run(argv, input=data, capture_output=True, timeout=60, env={"PATH": os.environ["PATH"]},
                          cwd=_CLI_DIR)
    state, report, error = jsdecoder.classify(done.returncode, done.stdout, done.stderr)
    assert error is None
    assert state in {"read", "partly_read", "nothing_recognised"}
    assert "risk" not in report
