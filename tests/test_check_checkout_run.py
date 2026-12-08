"""The testbed's live harness (tools/woo-testbed/check_checkout_run.py): the no-order check holds
even when the run crashes, and a wp-cli failure is an exit code, not a traceback. No browser, no
Docker: the scan, the order snapshots and wp-cli are stand-ins."""
import importlib.util
import os
import sys

import pytest

HARNESS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "tools", "woo-testbed", "check_checkout_run.py")


@pytest.fixture
def harness(monkeypatch, tmp_path):
    spec = importlib.util.spec_from_file_location("check_checkout_run_under_test", HARNESS)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    async def version():
        return "test browser"

    monkeypatch.setattr(mod, "browser_version", version)
    monkeypatch.setattr(mod, "collector_logged", lambda: 0)
    for name in ("CHECKOUT_FLAVOUR", "SKIMMER", "STORE_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(sys, "argv", ["check_checkout_run.py", "--out", str(tmp_path)])
    return mod


def _snap(n):
    return {"any": [[i, "processing", "t"] for i in range(n)], "checkout-draft": [], "trash": [],
            "rows": [{"ID": i, "post_status": "wc-processing"} for i in range(n)], "counts": {"wc-processing": n}}


def _scanner(mod, monkeypatch, error):
    class Crashing:
        def __init__(self, engine):
            pass

        async def scan(self, *a, **k):
            raise error

    monkeypatch.setattr(mod, "SiteScanner", Crashing)


def test_a_crashing_run_that_changed_the_orders_exits_3(harness, monkeypatch, capsys):
    snaps = iter([_snap(0), _snap(1)])
    calls = []
    monkeypatch.setattr(harness, "orders", lambda: calls.append(1) or next(snaps))
    _scanner(harness, monkeypatch, RuntimeError("the run crashed"))
    assert harness.main() == 3
    assert len(calls) == 2  # the after-snapshot was taken although the scan raised
    out = capsys.readouterr().out
    assert "ORDERS CHANGED" in out and "the run crashed" in out


def test_a_crashing_run_with_the_orders_unchanged_still_raises(harness, monkeypatch):
    calls = []
    monkeypatch.setattr(harness, "orders", lambda: calls.append(1) or _snap(2))
    _scanner(harness, monkeypatch, ValueError("boom"))
    with pytest.raises(ValueError, match="boom"):
        harness.main()
    assert len(calls) == 2


def test_a_wp_cli_failure_exits_non_zero_and_says_so(harness, monkeypatch, capsys):
    class Done:
        returncode, stdout, stderr = 1, "", "Error: no such container"

    monkeypatch.setattr(harness.subprocess, "run", lambda *a, **k: Done())
    _scanner(harness, monkeypatch, AssertionError("never reached"))
    code = harness.main()
    assert code == 4
    assert "wp-cli failed" in capsys.readouterr().out
