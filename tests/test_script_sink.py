"""The engine's script sink is bounded in time (no browser: the load itself is a stand-in).

A stalled database must not hold an already-finished load until the job's time limit fails it,
so ``_scan_in_context`` waits for the sink at most ``SINK_TIMEOUT_S`` (``SINK_FAILURE_WAIT_S``
after a failed or cancelled load), logs the timeout and goes on. What the sink raises is still
logged, except ``SoftTimeLimitExceeded``, which is the job's own deadline and must propagate."""
import asyncio
import threading
import time

import pytest

PAGE = "https://shop.example/"
LANDING = "https://shop.example/home"


def _engine(tmp_path, monkeypatch, sink):
    from mandacaru.src.scanner.engine import MandacaruEngine

    monkeypatch.setenv("ARTIFACTS_DIR", str(tmp_path))  # ArtifactManager makes its root on init
    return MandacaruEngine(task_id="sink-job", script_sink=sink)


def _finished_load(captures):
    """A stand-in for ``_load_in_context`` that finishes with ``captures`` on its result."""
    from mandacaru.src.scanner.models import ScanResult

    async def load(browser, target_url, profile_name, task_folder, primary, options=None, captures_ref=None):
        result = ScanResult(target_url=target_url, final_url=LANDING)
        result._script_captures = captures
        return result

    return load


def _failing_load(make_captures, error):
    """A stand-in for ``_load_in_context`` that hands over its captures closure, then raises."""
    async def load(browser, target_url, profile_name, task_folder, primary, options=None, captures_ref=None):
        captures_ref.append(make_captures)
        raise error

    return load


@pytest.fixture
def release():
    """Lets a blocked fake sink go at the end of the test, so no thread outlives it."""
    gate = threading.Event()
    yield gate
    gate.set()


def _blocking_sink(gate, calls):
    def sink(profile, page_url, final_url, captures):
        calls.append((profile, page_url, final_url, captures))
        gate.wait(10)

    return sink


@pytest.mark.asyncio
async def test_a_stalled_sink_does_not_hold_a_finished_load(tmp_path, monkeypatch, caplog, release):
    from mandacaru.src.scanner import engine as engine_mod
    from mandacaru.src.scanner.script_capture import LoadCaptures

    monkeypatch.setattr(engine_mod, "SINK_TIMEOUT_S", 0.2)
    calls = []
    engine = _engine(tmp_path, monkeypatch, _blocking_sink(release, calls))
    captures = LoadCaptures()
    engine._load_in_context = _finished_load(captures)
    started = time.monotonic()
    result = await engine._scan_in_context(None, PAGE, "default", str(tmp_path), primary=True)
    assert time.monotonic() - started < 5  # the sink blocks for 10 s
    assert result.final_url == LANDING and result._script_captures is None
    assert calls == [("default", PAGE, LANDING, captures)]  # it did get the load
    assert "Script sink still running after 0.2s for {} (default)".format(PAGE) in caplog.text


@pytest.mark.asyncio
async def test_a_prompt_sink_logs_no_timeout(tmp_path, monkeypatch, caplog):
    from mandacaru.src.scanner.script_capture import LoadCaptures

    calls = []
    engine = _engine(tmp_path, monkeypatch, lambda *args: calls.append(args))
    captures = LoadCaptures()
    engine._load_in_context = _finished_load(captures)
    result = await engine._scan_in_context(None, PAGE, "mobile-ios", str(tmp_path), primary=False)
    assert calls == [("mobile-ios", PAGE, LANDING, captures)] and result._script_captures is None
    assert "Script sink" not in caplog.text


@pytest.mark.asyncio
async def test_a_stalled_sink_after_a_failed_load_is_bounded_and_the_load_error_propagates(
        tmp_path, monkeypatch, caplog, release):
    from mandacaru.src.scanner import engine as engine_mod
    from mandacaru.src.scanner.script_capture import LoadCaptures

    monkeypatch.setattr(engine_mod, "SINK_FAILURE_WAIT_S", 0.2)
    calls = []
    built_on = []
    captures = LoadCaptures()

    def make_captures():
        built_on.append(threading.get_ident())
        return captures

    engine = _engine(tmp_path, monkeypatch, _blocking_sink(release, calls))
    engine._load_in_context = _failing_load(make_captures, RuntimeError("disk full"))
    started = time.monotonic()
    with pytest.raises(RuntimeError, match="disk full"):
        await engine._scan_in_context(None, PAGE, "default", str(tmp_path), primary=True)
    assert time.monotonic() - started < 5
    # Built once, on the loop's own thread: the load's live state is torn down after the wait.
    assert built_on == [threading.get_ident()]
    assert calls == [("default", PAGE, None, captures)]
    assert "Script sink still running after 0.2s for {} (default)".format(PAGE) in caplog.text


@pytest.mark.asyncio
async def test_a_cancelled_load_still_sinks_within_the_bound(tmp_path, monkeypatch, caplog, release):
    from mandacaru.src.scanner import engine as engine_mod
    from mandacaru.src.scanner.script_capture import LoadCaptures

    monkeypatch.setattr(engine_mod, "SINK_FAILURE_WAIT_S", 0.2)
    calls = []
    captures = LoadCaptures()
    entered = asyncio.Event()

    async def hanging_load(browser, target_url, profile_name, task_folder, primary, options=None, captures_ref=None):
        captures_ref.append(lambda: captures)
        entered.set()
        await asyncio.sleep(60)

    engine = _engine(tmp_path, monkeypatch, _blocking_sink(release, calls))
    engine._load_in_context = hanging_load
    task = asyncio.ensure_future(engine._scan_in_context(None, PAGE, "googlebot", str(tmp_path), primary=False))
    await entered.wait()
    task.cancel()  # as the survey's budget cut does
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 5)
    assert calls == [("googlebot", PAGE, None, captures)]
    assert "Script sink still running" in caplog.text


@pytest.mark.asyncio
async def test_a_failure_building_the_captures_is_logged_and_the_load_error_kept(tmp_path, monkeypatch, caplog):
    calls = []

    def broken_captures():
        raise ValueError("bad capture")

    engine = _engine(tmp_path, monkeypatch, lambda *args: calls.append(args))
    engine._load_in_context = _failing_load(broken_captures, RuntimeError("disk full"))
    with pytest.raises(RuntimeError, match="disk full"):
        await engine._scan_in_context(None, PAGE, "default", str(tmp_path), primary=True)
    assert calls == [] and "Script sink failed for {} (default)".format(PAGE) in caplog.text


@pytest.mark.asyncio
async def test_the_soft_time_limit_raised_in_the_sink_propagates_after_a_finished_load(tmp_path, monkeypatch):
    from mandacaru.src.scanner import engine as engine_mod
    from mandacaru.src.scanner.script_capture import LoadCaptures

    def deadline(*_args):
        raise engine_mod.SoftTimeLimitExceeded()

    engine = _engine(tmp_path, monkeypatch, deadline)
    engine._load_in_context = _finished_load(LoadCaptures())
    with pytest.raises(engine_mod.SoftTimeLimitExceeded):
        await engine._scan_in_context(None, PAGE, "default", str(tmp_path), primary=True)


@pytest.mark.asyncio
async def test_the_soft_time_limit_raised_in_the_sink_propagates_after_a_failed_load(tmp_path, monkeypatch):
    from mandacaru.src.scanner import engine as engine_mod
    from mandacaru.src.scanner.script_capture import LoadCaptures

    def deadline(*_args):
        raise engine_mod.SoftTimeLimitExceeded()

    captures = LoadCaptures()
    engine = _engine(tmp_path, monkeypatch, deadline)
    engine._load_in_context = _failing_load(lambda: captures, RuntimeError("disk full"))
    with pytest.raises(engine_mod.SoftTimeLimitExceeded):
        await engine._scan_in_context(None, PAGE, "default", str(tmp_path), primary=True)


@pytest.mark.asyncio
async def test_any_other_sink_error_is_only_logged(tmp_path, monkeypatch, caplog):
    from mandacaru.src.scanner.script_capture import LoadCaptures

    def broken(*_args):
        raise RuntimeError("database down")

    engine = _engine(tmp_path, monkeypatch, broken)
    engine._load_in_context = _finished_load(LoadCaptures())
    result = await engine._scan_in_context(None, PAGE, "default", str(tmp_path), primary=True)
    assert result.final_url == LANDING and "Script sink failed for {} (default)".format(PAGE) in caplog.text
