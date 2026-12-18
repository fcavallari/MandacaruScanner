"""API, sweeper and worker tests against a throwaway SQLite database (no Postgres/Redis)."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import sessionmaker


@compiles(JSONB, "sqlite")
def _jsonb_as_json_on_sqlite(_type, _compiler, **_kw):
    return "JSON"


@pytest.fixture
def db(tmp_path, monkeypatch):
    """Point the API module and the worker's session import at a fresh SQLite DB."""
    from mandacaru.src.api import main
    from mandacaru.src.database import session as db_session
    from mandacaru.src.database.session import Base

    engine = create_engine(f"sqlite:///{tmp_path / 'test.db'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    monkeypatch.setattr(main, "SessionLocal", Session)
    monkeypatch.setattr(db_session, "SessionLocal", Session)  # the worker imports it at call time
    monkeypatch.setattr(main, "_db_ready", True)
    monkeypatch.setenv("ARTIFACTS_DIR", str(tmp_path / "artifacts"))
    yield engine, Session
    engine.dispose()


def _add_job(Session, job_id, status, updated_at=None, created_at=None, kind="url"):
    from mandacaru.src.database import models

    s = Session()
    s.add(models.ScanJob(id=job_id, target_url=f"https://{job_id}.example/", status=status,
                         created_at=created_at or updated_at, updated_at=updated_at, kind=kind))
    s.commit()
    s.close()


def _job(Session, job_id):
    from mandacaru.src.database import models

    s = Session()
    try:
        return s.query(models.ScanJob).filter_by(id=job_id).one()
    finally:
        s.close()


def _as_utc(dt):
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)  # SQLite drops tzinfo


# ---------- sweeper ----------

def test_sweeper_fails_stale_running_and_queued_jobs(db):
    from mandacaru.src.api.main import sweep_stale_jobs

    _engine, Session = db
    now = datetime.now(timezone.utc)
    _add_job(Session, "run-old", "running", now - timedelta(minutes=20))
    _add_job(Session, "run-fresh", "running", now - timedelta(minutes=1))
    _add_job(Session, "queued-old", "queued", now - timedelta(hours=2))
    _add_job(Session, "queued-fresh", "queued", now - timedelta(minutes=5))
    _add_job(Session, "done-old", "completed", now - timedelta(days=1))

    assert sweep_stale_jobs(now) == 2
    assert _job(Session, "run-old").status == "failed"
    assert "no worker update" in _job(Session, "run-old").error
    assert _job(Session, "queued-old").status == "failed"
    assert "never picked up" in _job(Session, "queued-old").error
    assert _job(Session, "run-fresh").status == "running"
    assert _job(Session, "queued-fresh").status == "queued"
    assert _job(Session, "done-old").status == "completed"


def test_sweeper_also_fails_a_stuck_script_analysis(db):
    from mandacaru.src.analysis import runs
    from mandacaru.src.api.main import sweep_stale_jobs
    from mandacaru.src.database import models

    _engine, Session = db
    now = datetime.now(timezone.utc)
    s = Session()
    s.add(models.ScriptBody(sha256="a" * 64, body=b"x()", size=3))
    s.commit()
    s.add(models.ScriptAnalysis(sha256="a" * 64, build="b" * 40, state="running",
                                updated_at=now - timedelta(minutes=10)))
    s.commit()
    s.close()

    assert sweep_stale_jobs(now) == 0
    s = Session()
    row = s.query(models.ScriptAnalysis).one()
    assert (row.state, row.error) == ("failed", runs.TIMED_OUT_RUNNING)
    s.close()


def test_retention_runs_at_most_once_an_hour_and_folders_go_on_the_first(db, tmp_path, monkeypatch):
    from mandacaru.src.api import main
    from mandacaru.src.database import models

    monkeypatch.setattr(main, "_last_retention", None)
    _engine, Session = db
    now = datetime.now(timezone.utc)
    _add_job(Session, "old", "completed", now - timedelta(days=40))
    stray = tmp_path / "artifacts" / "stray"
    stray.mkdir(parents=True)

    assert main.run_retention(now) is True
    s = Session()
    assert s.query(models.ScanJob).count() == 0
    assert s.get(models.ExpiredScan, "old") is not None
    s.close()
    assert not stray.exists()
    assert main.run_retention(now + timedelta(minutes=30)) is False
    assert main.run_retention(now + timedelta(minutes=61)) is True


# ---------- worker ----------

class _FakeEngine:
    """Stands in for MandacaruEngine; `behaviour` decides what scan() does."""
    behaviour = None
    calls = []
    compared = []

    def __init__(self, **kwargs):
        _FakeEngine.calls.append(kwargs)

    async def scan(self, url, profile, compare=False):
        _FakeEngine.compared.append(compare)
        return _FakeEngine.behaviour(url, profile)


@pytest.fixture
def fake_engine(monkeypatch):
    from mandacaru.src.scanner import engine as engine_mod

    _FakeEngine.calls = []
    _FakeEngine.compared = []
    monkeypatch.setattr(engine_mod, "MandacaruEngine", _FakeEngine)
    return _FakeEngine


def test_worker_redelivery_refreshes_updated_at(db, fake_engine):
    from mandacaru.src.workers.celery_app import run_scan_worker

    _engine, Session = db
    long_ago = datetime.now(timezone.utc) - timedelta(minutes=14)
    _add_job(Session, "redeliv", "running", long_ago)  # row left "running" by a dead worker
    seen = {}

    def scan(_url, _profile):
        seen["updated_at"] = _as_utc(_job(Session, "redeliv").updated_at)
        raise RuntimeError("boom")

    fake_engine.behaviour = scan
    # Old-API message shape (4 args, incl. the now-ignored task_folder) still runs.
    run_scan_worker("redeliv", "https://redeliv.example/", "default", "/old/artifacts/redeliv")

    assert seen["updated_at"] > datetime.now(timezone.utc) - timedelta(minutes=1)
    [call] = fake_engine.calls
    assert call["task_id"] == "redeliv" and set(call) == {"task_id", "script_sink"}  # no base_dir patching
    assert fake_engine.compared == [False]  # old messages carry no compare flag
    job = _job(Session, "redeliv")
    assert (job.status, job.error) == ("failed", "boom")


def test_worker_success_writes_result_and_replaces_stale_row(db, fake_engine):
    from mandacaru.src.database import models
    from mandacaru.src.scanner.models import RedirectHop, ScanResult
    from mandacaru.src.workers.celery_app import run_scan_worker

    _engine, Session = db
    _add_job(Session, "ok", "queued", datetime.now(timezone.utc))
    s = Session()
    s.add(models.ScanResult(id="res_ok", job_id="ok", target_url="stale"))  # from an earlier attempt
    s.commit()
    s.close()

    def scan(url, _profile):
        r = ScanResult(target_url=url, final_url="https://landing.example/", malicious_score=0.25)
        r.hops = [RedirectHop(url=url, status_code=302, mechanism="http_3xx")]
        r.is_redirect_chain_detected = True
        r.metadata = {"scoring_findings": ["x"], "blocked_hosts": ["db"],
                      "variants": [{"profile": "mobile-ios", "final_url": "https://x.example/"}],
                      "cloaking": {"common": "landing.example"}, "page_read": False}
        return r

    fake_engine.behaviour = scan
    assert run_scan_worker("ok", "https://ok.example/", "default", None, True) == "Success: ok"
    assert fake_engine.compared == [True]

    s = Session()
    res = s.query(models.ScanResult).filter_by(job_id="ok").one()
    assert res.target_url == "https://ok.example/"
    assert res.metadata_json["blocked_hosts"] == ["db"]
    assert res.metadata_json["variants"][0]["profile"] == "mobile-ios"
    assert res.metadata_json["cloaking"] == {"common": "landing.example"}
    assert res.metadata_json["page_read"] is False
    assert s.query(models.ScanJob).filter_by(id="ok").one().status == "completed"
    s.close()


def test_url_worker_stores_the_alert_level_when_the_job_completes(db, fake_engine):
    from mandacaru.src.scanner.models import ScanResult
    from mandacaru.src.workers.celery_app import run_scan_worker

    _engine, Session = db
    _add_job(Session, "hot", "queued", datetime.now(timezone.utc))
    fake_engine.behaviour = lambda url, _profile: ScanResult(target_url=url, final_url=url, malicious_score=0.8)

    assert run_scan_worker("hot", "https://hot.example/", "default") == "Success: hot"
    job = _job(Session, "hot")
    assert (job.status, job.alert_level) == ("completed", "compromised")


def test_a_failed_worker_leaves_the_alert_level_empty(db, fake_engine):
    from mandacaru.src.workers.celery_app import run_scan_worker

    _engine, Session = db
    _add_job(Session, "broke", "queued", datetime.now(timezone.utc))

    def scan(_url, _profile):
        raise RuntimeError("boom")

    fake_engine.behaviour = scan
    assert run_scan_worker("broke", "https://broke.example/", "default").startswith("Failed:")
    job = _job(Session, "broke")
    assert (job.status, job.alert_level) == ("failed", None)


@pytest.fixture
def fake_site_scanner(monkeypatch):
    from mandacaru.src.scanner import engine as engine_mod
    from mandacaru.src.scanner import site_engine
    from mandacaru.src.scanner.site_engine import SiteOutcome

    class _FakeSiteScanner:
        behaviour = None
        engines = []
        scans = []

        def __init__(self, engine, *args, **kwargs):
            _FakeSiteScanner.engines.append(engine)

        async def scan(self, url, **kwargs):
            _FakeSiteScanner.scans.append(kwargs)
            if _FakeSiteScanner.behaviour is not None:
                return _FakeSiteScanner.behaviour(url)
            return SiteOutcome(report={"verdict": {"verdict": "clean"}, "blocked_hosts": ["db"]},
                               homepage_url=url, final_url=url, worst_score=0.0,
                               redirect_chain=False, artifact_manifest={}, raw_error=None)

    _FakeSiteScanner.behaviour = None
    _FakeSiteScanner.engines = []
    _FakeSiteScanner.scans = []
    monkeypatch.setattr(site_engine, "SiteScanner", _FakeSiteScanner)
    monkeypatch.setattr(engine_mod, "MandacaruEngine", _FakeEngine)
    _FakeEngine.calls = []
    return _FakeSiteScanner


def test_site_worker_writes_report_and_is_idempotent(db, fake_site_scanner):
    from mandacaru.src.database import models
    from mandacaru.src.workers.celery_app import run_site_scan_worker

    _engine, Session = db
    _add_job(Session, "s1", "queued", kind="site")
    s = Session()
    s.add(models.ScanResult(id="res_s1", job_id="s1", target_url="stale"))  # from an earlier attempt
    s.commit()
    s.close()

    assert run_site_scan_worker("s1", "https://s.com/") == "Success: s1"
    assert [c["task_id"] for c in _FakeEngine.calls] == ["s1"] and callable(_FakeEngine.calls[0]["script_sink"])
    s = Session()
    row = s.query(models.ScanResult).filter_by(job_id="s1").one()
    s.close()
    assert row.target_url == "https://s.com/" and row.final_url == "https://s.com/"
    assert row.malicious_score == 0.0 and row.is_redirect_chain_detected is False
    assert row.metadata_json["kind"] == "site" and row.metadata_json["site"]["verdict"]["verdict"] == "clean"
    assert row.metadata_json["blocked_hosts"] == ["db"]
    assert row.metadata_json["scan_time"]
    assert _job(Session, "s1").status == "completed"
    assert run_site_scan_worker("s1", "https://s.com/").startswith("Already completed")


def test_site_report_checkout_section_reaches_the_api_without_card_numbers(db, fake_site_scanner):
    """report["checkout"] is built by build_report and stored inside metadata_json["site"]; the
    worker stores it and serialize_result hands it over whole. Hits keep only masked snippets."""
    import json

    from _support import _load
    from mandacaru.src.api import main
    from mandacaru.src.database import models
    from mandacaru.src.scanner.site_engine import SiteOutcome
    from mandacaru.src.scanner.site_report import build_report
    from mandacaru.src.workers.celery_app import run_site_scan_worker

    card = "5555555555554444"
    run = _load(1, "https://s.com/checkout/", "checkout")
    hit = {"class": "other", "host": "evil.example", "url": "https://evil.example/c", "method": "POST",
           "phase": "after", "encoding": "plain", "body": "cc=" + card,
           "snippet": {"text": "cc=\u2022\u2022\u2022\u20224444", "match_start": 3, "match_end": 19, "line": 1}}
    run.result.metadata.update({
        "checkout": {"stopped": None, "method": "cod", "card_typed": True, "card_last4": "4444", "clicked": True,
                     "not_clicked": None, "no_submit": False, "card_reads_incomplete": True, "methods": ["cod"],
                     "snapshots": [{"after": "load", "card_inputs": 1, "provider_frames": []}], "cover": None},
        "checkout_requests": {"hits": [hit], "hits_more": 0, "requests": 5, "dropped": 0, "blocked_after_arm": 1},
        "card_reads": {"reads": [], "dropped": 3, "unverifiable": None},
        "checkout_scripts": [{"url": "https://evil.example/s.js", "host": "evil.example", "group": "other",
                              "label": "unknown", "vendor": None, "loaded_by": "html", "after_method": True,
                              "sha256": None}],
        "checkout_scripts_more": 0,
    })
    report = build_report("s.com", "s.com", None, [_load(0, "https://s.com/", "default"), run], 0, [], [],
                          checkout={"state": None, "why": None, "version": {"version": "10.8.0", "parts": [10, 8, 0]}})
    fake_site_scanner.behaviour = lambda url: SiteOutcome(report=report, homepage_url=url, final_url=url,
                                                          worst_score=1.0, redirect_chain=False,
                                                          artifact_manifest={}, raw_error=None)
    _engine, Session = db
    _add_job(Session, "s9", "queued", kind="site")
    assert run_site_scan_worker("s9", "https://s.com/") == "Success: s9"
    s = Session()
    row = s.query(models.ScanResult).filter_by(job_id="s9").one()
    s.close()
    out = json.loads(json.dumps(main.serialize_result(row)))
    checkout = out["site"]["checkout"]
    assert set(checkout) >= {"requested", "state", "reason", "version", "record", "scripts", "scripts_more",
                             "scripts_raw", "changes", "compared_with", "conditions", "blocked_requests", "notes"}
    assert checkout["state"] == "ran" and checkout["record"]["card_reads_incomplete"] is True
    assert checkout["notes"] == ["Some card-field reads weren't recorded, so this check isn't complete"]
    assert checkout["scripts"][0]["finding"] is False and checkout["scripts_raw"][0]["url"] == "https://evil.example/s.js"
    [finding] = [f for b in out["site"]["blocks"] for f in b["findings"]]
    assert finding["kind"] == "card_exfil" and finding["snippet"]["text"].endswith("4444")
    text = json.dumps(out)
    assert card not in text and '"body"' not in text and "snapshots" not in json.dumps(checkout)


def test_site_worker_stores_the_site_verdict_as_the_alert_level(db, fake_site_scanner):
    _engine, Session = db
    _run_site(db, fake_site_scanner, "sus", {"site": "s.com", "verdict": {"verdict": "suspicious"}})
    job = _job(Session, "sus")
    assert (job.status, job.alert_level) == ("completed", "suspicious")


def test_site_worker_failure_marks_job_failed_with_truncated_error(db, fake_site_scanner):
    from mandacaru.src.workers.celery_app import run_site_scan_worker

    _engine, Session = db
    long_ago = datetime.now(timezone.utc) - timedelta(minutes=14)
    _add_job(Session, "s2", "running", long_ago, kind="site")

    def boom(_url):
        raise RuntimeError("x" * 900)

    fake_site_scanner.behaviour = boom
    assert run_site_scan_worker("s2", "https://s.com/").startswith("Failed:")
    job = _job(Session, "s2")
    assert job.status == "failed" and job.error == "x" * 500


def test_site_task_is_routed_to_site_queue():
    from mandacaru.src.workers.celery_app import celery_app

    assert celery_app.conf.task_routes["mandacaru.site_scan"] == {"queue": "site"}


def _paste_job(Session, job_id):
    from mandacaru.src.database import models

    s = Session()
    s.add(models.ScanJob(id=job_id, target_url="https://cdn.example/app.js", kind="paste", status="queued"))
    s.commit()
    s.close()


def test_paste_fetch_keeps_the_script_and_queues_its_analysis_ahead_of_the_batch(db, monkeypatch):
    from mandacaru.src.analysis import jsdecoder
    from mandacaru.src.database import models
    from mandacaru.src.scanner import paste_fetch
    from mandacaru.src.workers import celery_app

    _engine, Session = db
    _paste_job(Session, "paste-1")

    async def fake_fetch(engine, url, **_kw):
        return paste_fetch.FetchOutcome(body=b"var a = 1;", final_url="https://cdn.example/app.min.js", status=200)

    monkeypatch.setattr(paste_fetch, "fetch", fake_fetch)
    monkeypatch.setattr(jsdecoder, "current_build", lambda: "f" * 40)
    dispatched = []
    monkeypatch.setattr(celery_app, "dispatch_analysis", lambda sha, build, now=False: dispatched.append((sha, now)))

    assert celery_app.run_paste_fetch("paste-1", "https://cdn.example/app.js").startswith("Success")
    assert celery_app.run_paste_fetch("paste-1", "https://cdn.example/app.js").startswith("Already")

    s = Session()
    occurrence = s.query(models.ScanScript).one()
    assert (occurrence.kind, occurrence.url) == ("paste", "https://cdn.example/app.min.js")
    assert s.get(models.ScriptBody, occurrence.sha256).body == b"var a = 1;"
    assert s.get(models.ScriptAnalysis, (occurrence.sha256, "f" * 40)).state == "pending"
    s.close()
    assert dispatched == [(occurrence.sha256, True)]
    assert _job(Session, "paste-1").status == "completed"


def test_paste_fetch_failure_names_its_reason_and_keeps_nothing(db, monkeypatch):
    from mandacaru.src.database import models
    from mandacaru.src.scanner import paste_fetch
    from mandacaru.src.workers import celery_app

    _engine, Session = db
    _paste_job(Session, "paste-2")

    async def fake_fetch(engine, url, **_kw):
        return paste_fetch.FetchOutcome(error=paste_fetch.HTTP_STATUS, status=404, final_url=url)

    monkeypatch.setattr(paste_fetch, "fetch", fake_fetch)
    celery_app.run_paste_fetch("paste-2", "https://cdn.example/missing.js")

    job = _job(Session, "paste-2")
    assert (job.status, job.error) == ("failed", "http_status:404")
    s = Session()
    assert s.query(models.ScanScript).count() == 0
    s.close()


def test_scan_job_kind_defaults_to_url(db):
    from mandacaru.src.database import models

    _engine, Session = db
    s = Session()
    s.add(models.ScanJob(id="k1", target_url="https://k1.example/", status="queued"))
    s.commit()
    assert s.query(models.ScanJob).filter_by(id="k1").one().kind == "url"
    s.close()


# ---------- the script store sink ----------

SINK_BUILD = "b" * 40


@pytest.fixture
def sink_env(db, fake_site_scanner, monkeypatch):
    """The fake survey's engine kwargs carry the job's sink; analysis dispatches are recorded."""
    from mandacaru.src.analysis import jsdecoder
    from mandacaru.src.workers import celery_app

    dispatched = []
    monkeypatch.setattr(jsdecoder, "current_build", lambda: SINK_BUILD)
    monkeypatch.setattr(celery_app, "dispatch_analysis",
                        lambda sha, build, now=False: dispatched.append((sha, build, now)))
    return db, fake_site_scanner, dispatched


def _captures(*bodies, not_kept=()):
    from mandacaru.src.scanner.script_capture import LoadCaptures, NotKept, captured

    scripts = [captured("external", body, "https://s.com/", url=f"https://s.com/{i}.js",
                        scanner_marks=["yara:r1"] if body == b"marked" else [])
               for i, body in enumerate(bodies)]
    return LoadCaptures(scripts=scripts, not_kept=[NotKept(kind="external", reason=r, url="https://s.com/big.js")
                                                     for r in not_kept])


def _sink():
    return _FakeEngine.calls[-1]["script_sink"]


def _occurrences(Session, job_id):
    from mandacaru.src.database import models

    s = Session()
    rows = [(r.profile, r.sha256, r.not_kept_reason, r.scanner_marks, r.site_domain)
            for r in s.query(models.ScanScript).filter_by(job_id=job_id).order_by(models.ScanScript.id)]
    s.close()
    return rows


def test_a_survey_that_fails_after_two_loads_keeps_both_loads_scripts(sink_env):
    import hashlib

    from mandacaru.src.workers.celery_app import run_site_scan_worker

    (_engine, Session), scanner, dispatched = sink_env
    _add_job(Session, "s1", "queued", kind="site")

    def crash(url):
        _sink()("default", url, url, _captures(b"a()", b"marked", not_kept=("too_large",)))
        _sink()("googlebot", url, url, _captures(b"a()"))
        raise RuntimeError("boom")

    scanner.behaviour = crash
    assert run_site_scan_worker("s1", "https://www.s.com/").startswith("Failed")
    assert _job(Session, "s1").status == "failed"
    a, marked = hashlib.sha256(b"a()").hexdigest(), hashlib.sha256(b"marked").hexdigest()
    assert _occurrences(Session, "s1") == [
        ("default", a, None, None, "s.com"), ("default", marked, None, ["yara:r1"], "s.com"),
        ("default", None, "too_large", None, "s.com"), ("googlebot", a, None, None, "s.com")]
    assert sorted(dispatched) == sorted([(a, SINK_BUILD, False), (marked, SINK_BUILD, False)])


def test_page_text_with_nul_or_a_lone_surrogate_is_stored_clean():
    """Postgres rejects NUL in text and UTF-8 can't encode a lone surrogate; a stage's caller and a
    script's URL are whatever the page wrote, so either would otherwise fail the load's transaction."""
    from mandacaru.src.database.script_store import MAX_URL_CHARS, _cut

    assert _cut("https://s.com/a\x00b.js") == "https://s.com/ab.js"
    cleaned = _cut("evil\ud800.js")
    assert cleaned.encode("utf-8") and "\ud800" not in cleaned and cleaned.startswith("evil")
    assert len(_cut("x" * (MAX_URL_CHARS + 10))) == MAX_URL_CHARS
    assert _cut(None) is None


def test_the_same_body_in_two_loads_is_stored_once_and_analysed_once(sink_env):
    from mandacaru.src.database import models
    from mandacaru.src.workers.celery_app import run_site_scan_worker

    (_engine, Session), scanner, dispatched = sink_env
    _add_job(Session, "s1", "queued", kind="site")
    s = Session()
    s.add(models.ScriptBody(sha256="0" * 64, body=b"old", size=3))
    s.add(models.ScriptAnalysis(sha256="0" * 64, build=SINK_BUILD, state="read"))
    s.commit()
    s.close()

    def two_loads(url):
        _sink()("default", url, url, _captures(b"x()", b"y()"))
        _sink()("mobile-ios", url, url, _captures(b"y()", b"x()"))  # same bodies, opposite order
        return fake_outcome(url)

    scanner.behaviour = two_loads
    run_site_scan_worker("s1", "https://s.com/")
    s = Session()
    assert s.query(models.ScriptBody).count() == 3
    s.close()
    assert len(_occurrences(Session, "s1")) == 4
    assert len(dispatched) == 2  # one per new body; none for the one already read


def test_a_redelivered_survey_keeps_only_the_second_runs_scripts(sink_env):
    from mandacaru.src.workers.celery_app import run_site_scan_worker

    (_engine, Session), scanner, _dispatched = sink_env
    _add_job(Session, "s1", "queued", kind="site")
    runs = iter([b"first()", b"second()"])

    def once(url):
        _sink()("default", url, url, _captures(next(runs)))
        raise RuntimeError("worker lost")

    scanner.behaviour = once
    run_site_scan_worker("s1", "https://s.com/")
    run_site_scan_worker("s1", "https://s.com/")  # the message comes back
    import hashlib
    assert [row[1] for row in _occurrences(Session, "s1")] == [hashlib.sha256(b"second()").hexdigest()]


def test_one_failed_dispatch_does_not_strand_the_loads_other_analyses(sink_env, monkeypatch):
    import hashlib

    from mandacaru.src.database import models
    from mandacaru.src.workers import celery_app
    from mandacaru.src.workers.celery_app import run_site_scan_worker

    (_engine, Session), scanner, _dispatched = sink_env
    _add_job(Session, "s1", "queued", kind="site")
    first = min(hashlib.sha256(b).hexdigest() for b in (b"p()", b"q()", b"r()"))  # dispatched first
    sent = []

    def flaky(sha, build, now=False):
        if sha == first:
            raise ConnectionError("redis unavailable")
        sent.append(sha)

    monkeypatch.setattr(celery_app, "dispatch_analysis", flaky)

    def one_load(url):
        _sink()("default", url, url, _captures(b"p()", b"q()", b"r()"))  # must not raise
        return fake_outcome(url)

    scanner.behaviour = one_load
    assert run_site_scan_worker("s1", "https://s.com/") == "Success: s1"
    assert len(sent) == 2 and first not in sent
    s = Session()
    assert {r.state for r in s.query(models.ScriptAnalysis)} == {"pending"}  # the sweeper re-sends `first`
    assert s.query(models.ScriptAnalysis).count() == 3
    s.close()


def test_a_load_that_ended_on_another_site_stores_no_site_domain(sink_env):
    """Its scripts are the other site's: they mustn't count toward the common-scripts fold."""
    import hashlib

    from mandacaru.src.api import scripts
    from mandacaru.src.workers.celery_app import run_site_scan_worker

    (_engine, Session), scanner, _dispatched = sink_env
    _add_job(Session, "s1", "queued", kind="site")
    away = hashlib.sha256(b"away()").hexdigest()

    def loads(url):
        _sink()("default", url, "https://shop.s.com/cart", _captures(b"home()"))  # a subdomain: same site
        _sink()("googlebot", url, "https://elsewhere.example/landing", _captures(b"away()"))
        _sink()("mobile-ios", url, None, _captures(b"cut()"))  # stopped part-way: no final URL
        return fake_outcome(url)

    scanner.behaviour = loads
    run_site_scan_worker("s1", "https://www.s.com/")
    assert [(row[0], row[4]) for row in _occurrences(Session, "s1")] == [
        ("default", "s.com"), ("googlebot", None), ("mobile-ios", "s.com")]
    s = Session()
    try:
        assert scripts._site_counts(s, [away]) == {}
    finally:
        s.close()


def test_load_site_domain_reads_the_final_url_by_registrable_domain():
    from mandacaru.src.workers.celery_app import load_site_domain

    assert load_site_domain("https://www.s.com/", None) == "s.com"
    assert load_site_domain("https://www.s.com/", "https://s.com/") == "s.com"
    assert load_site_domain("https://www.s.com/", "https://other.example/") is None
    assert load_site_domain("https://www.s.com/", "about:blank") == "s.com"  # no host: not off site
    assert load_site_domain("http://127.0.0.1:8000/", "http://127.0.0.1:8000/x") == "127.0.0.1"
    assert load_site_domain("http://127.0.0.1:8000/", "http://localhost:8000/") is None


def test_a_paste_whose_analysis_cannot_be_queued_stays_completed(db, monkeypatch):
    from mandacaru.src.database import models
    from mandacaru.src.scanner import paste_fetch
    from mandacaru.src.workers import celery_app

    _engine, Session = db
    _paste_job(Session, "paste-3")

    async def fake_fetch(engine, url, **_kw):
        return paste_fetch.FetchOutcome(body=b"var c = 3;", final_url=url, status=200)

    def broker_down(*_a, **_k):
        raise ConnectionError("redis unavailable")

    monkeypatch.setattr(paste_fetch, "fetch", fake_fetch)
    monkeypatch.setattr(celery_app, "queue_analysis", broker_down)
    assert celery_app.run_paste_fetch("paste-3", "https://cdn.example/c.js") == "Success: paste-3"
    job = _job(Session, "paste-3")
    assert (job.status, job.error) == ("completed", None)
    s = Session()
    assert s.query(models.ScanScript).filter_by(job_id="paste-3").count() == 1
    s.close()


def test_a_paste_whose_dispatch_fails_keeps_its_pending_row(db, monkeypatch):
    from mandacaru.src.analysis import jsdecoder
    from mandacaru.src.database import models
    from mandacaru.src.scanner import paste_fetch
    from mandacaru.src.workers import celery_app

    _engine, Session = db
    _paste_job(Session, "paste-4")

    async def fake_fetch(engine, url, **_kw):
        return paste_fetch.FetchOutcome(body=b"var d = 4;", final_url=url, status=200)

    def broker_down(*_a, **_k):
        raise ConnectionError("redis unavailable")

    monkeypatch.setattr(paste_fetch, "fetch", fake_fetch)
    monkeypatch.setattr(jsdecoder, "current_build", lambda: SINK_BUILD)
    monkeypatch.setattr(celery_app, "dispatch_analysis", broker_down)
    assert celery_app.run_paste_fetch("paste-4", "https://cdn.example/d.js") == "Success: paste-4"
    assert _job(Session, "paste-4").status == "completed"
    s = Session()
    assert [r.state for r in s.query(models.ScriptAnalysis)] == ["pending"]
    s.close()


def test_the_sweeper_redispatches_a_stale_pending_analysis_once(db, monkeypatch):
    from mandacaru.src.analysis import jsdecoder
    from mandacaru.src.api import main
    from mandacaru.src.database import models
    from mandacaru.src.workers import celery_app

    _engine, Session = db
    now = datetime.now(timezone.utc)
    s = Session()
    for c in "ab":
        s.add(models.ScriptBody(sha256=c * 64, body=c.encode(), size=1))
    s.flush()
    s.add(models.ScriptAnalysis(sha256="a" * 64, build=SINK_BUILD, state="pending",
                                updated_at=now - timedelta(minutes=7)))
    s.add(models.ScriptAnalysis(sha256="b" * 64, build=SINK_BUILD, state="pending",
                                updated_at=now - timedelta(minutes=1)))
    s.commit()
    s.close()
    monkeypatch.setattr(jsdecoder, "current_build", lambda: SINK_BUILD)
    sent = []
    monkeypatch.setattr(celery_app, "dispatch_analysis", lambda sha, build, now=False: sent.append((sha, build, now)))

    main.sweep_stale_jobs(now)
    main.sweep_stale_jobs(now + timedelta(minutes=1))
    assert sent == [("a" * 64, SINK_BUILD, False)]


def test_a_probe_job_gets_a_sink_bound_to_it(db, fake_engine, monkeypatch):
    from mandacaru.src.analysis import jsdecoder
    from mandacaru.src.scanner.models import ScanResult as EngineResult
    from mandacaru.src.workers import celery_app

    _engine, Session = db
    monkeypatch.setattr(jsdecoder, "current_build", lambda: None)  # no JSDecoder here: nothing queued
    monkeypatch.setattr(celery_app, "dispatch_analysis", lambda *a, **k: pytest.fail("dispatched"))
    _add_job(Session, "p1", "queued")

    def scan(url, profile):
        _FakeEngine.calls[-1]["script_sink"](profile, url, url, _captures(b"z()"))
        return EngineResult(task_id="p1", target_url=url)

    fake_engine.behaviour = scan
    assert celery_app.run_scan_worker("p1", "https://p1.example/", "default") == "Success: p1"
    assert [(row[0], row[4]) for row in _occurrences(Session, "p1")] == [("default", "p1.example")]


def fake_outcome(url):
    from mandacaru.src.scanner.site_engine import SiteOutcome

    return SiteOutcome(report={"verdict": {"verdict": "clean"}, "blocked_hosts": []}, homepage_url=url,
                       final_url=url, worst_score=0.0, redirect_chain=False, artifact_manifest={}, raw_error=None)


# ---------- checkout flag, site_host and the comparison with the previous checkout run ----------

def _script(url, **extra):
    host = url.split("/")[2]
    return dict({"url": url, "host": host, "group": "other", "label": "unknown", "vendor": None,
                 "loaded_by": "html", "after_method": False, "sha256": None}, **extra)


def _checkout_report(site, raw, state="ran", finding_urls=()):
    """The shape Task 9's report["checkout"] has: ``scripts`` is compare(raw, None) then order,
    with a ``finding`` flag on each entry; ``scripts_raw`` is the unmarked list."""
    from mandacaru.src.scanner.checkout_scripts import compare, order

    marked = [dict(e, finding=e["url"] in finding_urls) for e in compare(raw, None)[0]]
    return {"site": site, "verdict": {"verdict": "clean"}, "checkout": {
        "requested": True, "state": state, "reason": None, "version": None, "record": None,
        "scripts": order(marked), "scripts_more": 0, "scripts_raw": raw,
        "changes": None, "compared_with": None,  # as site_report builds it: the worker words the comparison
        "conditions": {}, "blocked_requests": 0, "notes": [], "summary": None}}


FIRST = {"new": 0, "changed": 0, "gone": 0, "first_check": True}
FAILED = {"new": 0, "changed": 0, "gone": 0, "first_check": False, "comparison_failed": True}


def _run_site(db, fake_site_scanner, job_id, report, created_at=None, kind="site"):
    """Queue a site job and run the worker on it with a fake scan that returns ``report``."""
    from mandacaru.src.scanner.site_engine import SiteOutcome
    from mandacaru.src.workers.celery_app import run_site_scan_worker

    _engine, Session = db
    _add_job(Session, job_id, "queued", created_at=created_at, kind=kind)
    fake_site_scanner.behaviour = lambda url: SiteOutcome(report=report, homepage_url=url, final_url=url,
                                                          worst_score=0.0, redirect_chain=False,
                                                          artifact_manifest={}, raw_error=None)
    assert run_site_scan_worker(job_id, "https://s.com/", checkout=True) == "Success: " + job_id
    return _result_site(Session, job_id)


def _result_site(Session, job_id):
    from mandacaru.src.database import models

    s = Session()
    try:
        return s.query(models.ScanResult).filter_by(job_id=job_id).one().metadata_json["site"]
    finally:
        s.close()


def _seed_checkout_job(Session, job_id, created_at, site_host="s.com", status="completed", kind="site",
                       state="ran", raw=None, report=None):
    """A finished job with a stored site report, written directly (no worker)."""
    from mandacaru.src.database import models

    raw = raw if raw is not None else [_script("https://old.example/a.js")]
    report = report if report is not None else _checkout_report(site_host, raw, state=state)
    s = Session()
    s.add(models.ScanJob(id=job_id, target_url="https://s.com/", status=status, kind=kind,
                         site_host=site_host, created_at=created_at, updated_at=created_at))
    s.add(models.ScanResult(id="res_" + job_id, job_id=job_id, target_url="https://s.com/",
                            metadata_json={"kind": kind, "site": report}))
    s.commit()
    s.close()


def _at(minutes_ago):
    return datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)


def test_site_scan_checkout_defaults_false_and_is_passed_through(client, monkeypatch):
    from mandacaru.src.api import main

    sent = []

    class FakeTask:
        @staticmethod
        def delay(*args, **kwargs):
            sent.append((args, kwargs))

    monkeypatch.setattr(main, "run_site_scan_worker", FakeTask)

    async def _noop_async(*a, **k):
        return None

    monkeypatch.setattr(main, "_assert_public_host", _noop_async)
    first = client.post("/site-scan", json={"site": "example.com"}).json()["task_id"]
    second = client.post("/site-scan", json={"site": "example.com", "checkout": True}).json()["task_id"]
    # Without the flag no checkout kwarg is sent at all: during a rolling deploy a worker that
    # predates the flag still runs every plain survey (it would raise TypeError on the kwarg).
    assert sent == [((first, "https://example.com/"), {}),
                    ((second, "https://example.com/"), {"checkout": True})]

    def old_worker(job_id, homepage_url):  # the task's signature before the checkout run
        return job_id
    for args, kwargs in sent[:1]:
        assert old_worker(*args, **kwargs) == first
    assert client.post("/site-scan", json={"site": "example.com", "checkout": "maybe"}).status_code == 422


def test_site_scan_sets_site_host(client, db, monkeypatch):
    from mandacaru.src.api import main

    class FakeTask:
        @staticmethod
        def delay(*args, **kwargs):
            pass

    monkeypatch.setattr(main, "run_site_scan_worker", FakeTask)

    async def _noop_async(*a, **k):
        return None

    monkeypatch.setattr(main, "_assert_public_host", _noop_async)
    _engine, Session = db
    # Normalised as report["site"] is: lower case, no port, no path; "www." is kept.
    for text, host in (("Example.COM/blog", "example.com"), ("https://WWW.Shop.Example:8443/x?y=1", "www.shop.example")):
        task_id = client.post("/site-scan", json={"site": text}).json()["task_id"]
        assert _job(Session, task_id).site_host == host


def test_old_queued_site_message_without_checkout_still_runs(db, fake_site_scanner):
    from mandacaru.src.scanner.card_match import TEST_CARDS
    from mandacaru.src.workers.celery_app import run_site_scan_worker

    _engine, Session = db
    _add_job(Session, "old1", "queued", kind="site")
    assert run_site_scan_worker("old1", "https://s.com/") == "Success: old1"  # two positional arguments
    [kwargs] = fake_site_scanner.scans
    assert kwargs["checkout"] is False and kwargs["checkout_card"] in TEST_CARDS
    assert _job(Session, "old1").status == "completed"


def test_worker_passes_the_checkout_flag_and_a_rotated_test_card(db, fake_site_scanner):
    from mandacaru.src.scanner.card_match import pick_test_card
    from mandacaru.src.workers.celery_app import run_site_scan_worker

    _engine, Session = db
    _add_job(Session, "fl1", "queued", kind="site")
    assert run_site_scan_worker("fl1", "https://s.com/", checkout=True) == "Success: fl1"
    assert fake_site_scanner.scans == [{"checkout": True, "checkout_card": pick_test_card("fl1")}]


def test_worker_sets_site_host_from_the_report(db, fake_site_scanner):
    _engine, Session = db
    _run_site(db, fake_site_scanner, "h1", {"site": "www.s.com", "verdict": {"verdict": "clean"}})
    assert _job(Session, "h1").site_host == "www.s.com"


def test_worker_compares_with_previous_checkout_run_of_same_host(db, fake_site_scanner):
    _engine, Session = db
    kept = _script("https://cdn.example/kept.js", sha256="a" * 64)
    _run_site(db, fake_site_scanner, "c1", _checkout_report("s.com", [kept]), created_at=_at(30))
    new = _script("https://evil.example/skim.js")
    site = _run_site(db, fake_site_scanner, "c2", _checkout_report("s.com", [kept, new],
                                                                   finding_urls={new["url"]}),
                     created_at=_at(20))
    checkout = site["checkout"]
    assert checkout["compared_with"] == "c1"
    assert checkout["changes"] == {"new": 1, "changed": 0, "gone": 0, "first_check": False}
    assert [(e["url"], e["change"]) for e in checkout["scripts"]] == [
        (new["url"], "new"), (kept["url"], "unchanged")]
    # The finding flags Task 9 set are carried over by URL, so order() still puts them first.
    assert [e["finding"] for e in checkout["scripts"]] == [True, False]
    # The raw list is stored as the survey made it, ready for the next run's comparison.
    assert checkout["scripts_raw"] == [kept, new]
    assert all("change" not in e and "finding" not in e for e in checkout["scripts_raw"])


def test_comparison_uses_the_raw_list_so_a_gone_script_does_not_come_back(db, fake_site_scanner):
    _engine, Session = db
    keep, drop = _script("https://cdn.example/keep.js"), _script("https://cdn.example/drop.js")
    _run_site(db, fake_site_scanner, "g1", _checkout_report("s.com", [keep, drop]), created_at=_at(30))
    second = _run_site(db, fake_site_scanner, "g2", _checkout_report("s.com", [keep]), created_at=_at(20))
    assert second["checkout"]["changes"] == {"new": 0, "changed": 0, "gone": 1, "first_check": False}
    assert {(e["url"], e["change"]) for e in second["checkout"]["scripts"]} == {
        (keep["url"], "unchanged"), (drop["url"], "gone")}
    third = _run_site(db, fake_site_scanner, "g3", _checkout_report("s.com", [keep]), created_at=_at(10))
    assert third["checkout"]["compared_with"] == "g2"
    assert third["checkout"]["changes"] == {"new": 0, "changed": 0, "gone": 0, "first_check": False}
    assert [(e["url"], e["change"]) for e in third["checkout"]["scripts"]] == [(keep["url"], "unchanged")]


def test_gone_scripts_never_push_the_display_list_past_its_cap(db, fake_site_scanner):
    from mandacaru.src.scanner.checkout_scripts import MAX_SCRIPTS

    _engine, Session = db
    old = [_script("https://cdn.example/old%d.js" % i) for i in range(MAX_SCRIPTS)]
    _seed_checkout_job(Session, "full", _at(30), raw=old)
    current = [_script("https://cdn.example/now%d.js" % i) for i in range(5)]
    site = _run_site(db, fake_site_scanner, "capped", _checkout_report("s.com", current), created_at=_at(1))
    scripts = site["checkout"]["scripts"]
    assert len(scripts) == MAX_SCRIPTS
    assert sum(e["change"] == "new" for e in scripts) == 5  # every current script is kept
    assert site["checkout"]["scripts_more"] == 5  # the gone ones past the cap are counted
    assert site["checkout"]["changes"]["gone"] == MAX_SCRIPTS  # the summary still counts them all


def test_first_checkout_run_has_no_comparison(db, fake_site_scanner):
    raw = [_script("https://cdn.example/a.js"), _script("https://evil.example/b.js")]
    report = _checkout_report("s.com", raw, finding_urls={"https://evil.example/b.js"})
    expected = [dict(e) for e in report["checkout"]["scripts"]]
    site = _run_site(db, fake_site_scanner, "f1", report)
    checkout = site["checkout"]
    assert checkout["compared_with"] is None
    assert checkout["changes"] == FIRST  # set by the worker: no earlier run that ran
    assert checkout["scripts"] == expected and all(e["change"] == "first" for e in checkout["scripts"])
    assert checkout["scripts_raw"] == raw


def test_previous_lookup_ignores_other_hosts_and_failed_jobs(db, fake_site_scanner):
    _engine, Session = db
    old = _script("https://cdn.example/old.js")
    _seed_checkout_job(Session, "valid", _at(100), raw=[old])  # the only usable one
    _seed_checkout_job(Session, "failed", _at(10), status="failed", raw=[_script("https://x.example/f.js")])
    _seed_checkout_job(Session, "running", _at(11), status="running")
    _seed_checkout_job(Session, "other", _at(12), site_host="other.com")
    _seed_checkout_job(Session, "probe", _at(13), kind="url")
    _seed_checkout_job(Session, "stopped", _at(14), state="stopped")
    _seed_checkout_job(Session, "nocheckout", _at(15), report={"site": "s.com", "checkout": None})
    site = _run_site(db, fake_site_scanner, "now", _checkout_report("s.com", [old]), created_at=_at(1))
    assert site["checkout"]["compared_with"] == "valid"
    assert site["checkout"]["changes"] == {"new": 0, "changed": 0, "gone": 0, "first_check": False}


def test_previous_lookup_skips_runs_without_a_raw_list_and_reads_at_most_twenty_jobs(db, fake_site_scanner):
    _engine, Session = db
    _seed_checkout_job(Session, "legacy", _at(40),
                       report={"site": "s.com", "checkout": {"state": "ran",
                                                            "scripts": [_script("https://a.example/a.js")]}})  # no scripts_raw
    site = _run_site(db, fake_site_scanner, "n1", _checkout_report("s.com", [_script("https://a.example/a.js")]),
                     created_at=_at(30))
    # an earlier run that ran but whose list can't be read: not a first check, a comparison that failed
    assert site["checkout"]["compared_with"] is None and site["checkout"]["changes"] == FAILED

    for i in range(20):  # twenty newer jobs of the same host, none of them usable
        _seed_checkout_job(Session, "stop%d" % i, _at(20 - i * 0.5 - 1), state="stopped")
    _seed_checkout_job(Session, "deep", _at(500))  # a usable one, but 21 jobs back
    site = _run_site(db, fake_site_scanner, "n2", _checkout_report("s.com", [_script("https://a.example/a.js")]),
                     created_at=_at(0))
    assert site["checkout"]["compared_with"] is None


def test_unreadable_previous_data_never_fails_the_job(db, fake_site_scanner, monkeypatch):
    _engine, Session = db
    for index, bad in enumerate(("garbage", [1, 2], [{"url": 5}, "x"])):
        _seed_checkout_job(Session, "bad%d" % index, _at(60 - index), raw=bad)
    cur = [_script("https://a.example/a.js")]
    site = _run_site(db, fake_site_scanner, "u1", _checkout_report("s.com", cur), created_at=_at(1))
    assert site["checkout"]["compared_with"] is None and site["checkout"]["scripts_raw"] == cur
    assert site["checkout"]["changes"] == FAILED
    assert _job(Session, "u1").status == "completed"

    # And a comparison that raises is logged, not fatal: the report keeps what the survey built.
    from mandacaru.src.scanner import checkout_scripts

    _seed_checkout_job(Session, "good", _at(50), raw=cur)

    def boom(*a, **k):
        raise ValueError("bad previous data")

    report = _checkout_report("s.com", cur)  # built with the real compare
    before = [dict(e) for e in report["checkout"]["scripts"]]
    monkeypatch.setattr(checkout_scripts, "compare", boom)
    site = _run_site(db, fake_site_scanner, "u2", report, created_at=_at(0))
    assert site["checkout"]["compared_with"] is None and site["checkout"]["scripts"] == before
    assert site["checkout"]["changes"] == FAILED  # never "the first check"
    assert _job(Session, "u2").status == "completed"


def test_a_database_error_in_the_comparison_is_rolled_back_and_the_job_completes(db, fake_site_scanner,
                                                                                  monkeypatch):
    """A failed lookup leaves the session needing a rollback (Postgres: an aborted transaction).
    The worker rolls back, keeps site_host and still stores the report, worded as a failed comparison."""
    from mandacaru.src.database import models
    from mandacaru.src.workers import celery_app

    _engine, Session = db
    _seed_checkout_job(Session, "taken", _at(30))

    def broken_lookup(session, job):
        session.add(models.ScanJob(id="taken", target_url="https://s.com/", status="queued"))  # duplicate key
        session.flush()

    monkeypatch.setattr(celery_app, "_previous_checkout_run", broken_lookup)
    site = _run_site(db, fake_site_scanner, "dberr", _checkout_report("s.com", [_script("https://a.example/a.js")]),
                     created_at=_at(1))
    assert site["checkout"]["changes"] == FAILED and site["checkout"]["compared_with"] is None
    job = _job(Session, "dberr")
    assert job.status == "completed" and job.site_host == "s.com"


def test_worker_handles_a_report_with_no_checkout_run(db, fake_site_scanner):
    _engine, Session = db
    site = _run_site(db, fake_site_scanner, "r1", {"site": "s.com", "checkout": None})
    assert site["checkout"] is None and _job(Session, "r1").site_host == "s.com"
    site = _run_site(db, fake_site_scanner, "r2", {"site": "s.com"})  # no key at all
    assert "checkout" not in site and _job(Session, "r2").site_host == "s.com"
    _seed_checkout_job(Session, "prev", _at(5))
    for state in ("skipped", "stopped", "not_finished"):  # only a run that ran is compared
        site = _run_site(db, fake_site_scanner, "s_" + state, _checkout_report("s.com", [], state=state))
        assert site["checkout"]["compared_with"] is None


# ---------- HTTP endpoints ----------

@pytest.fixture
def client(db):
    from fastapi.testclient import TestClient
    from mandacaru.src.api import main

    return TestClient(main.app)  # no `with`: skip lifespan (real DB init + sweeper)


def test_scan_dispatches_without_task_folder(client, monkeypatch):
    from mandacaru.src.api import main

    sent = []

    class FakeTask:
        @staticmethod
        def delay(*args):
            sent.append(args)

    monkeypatch.setattr(main, "run_scan_worker", FakeTask)
    resp = client.post("/scan", json={"url": "http://8.8.8.8/", "profile": "mobile-ios"})
    assert resp.status_code == 201
    task_id = resp.json()["task_id"]
    assert sent == [(task_id, "http://8.8.8.8/", "mobile-ios", None, True)]  # compares by default
    assert resp.json()["artifact_dir"].endswith(task_id)
    client.post("/scan", json={"url": "http://8.8.8.8/", "compare_profiles": False})
    assert sent[1][1:] == ("http://8.8.8.8/", "default", None, False)


def test_scan_defaults_to_https_without_scheme(client, monkeypatch):
    from mandacaru.src.api import main

    sent = []

    class FakeTask:
        @staticmethod
        def delay(*args):
            sent.append(args)

    monkeypatch.setattr(main, "run_scan_worker", FakeTask)
    for given, expected in [
        ("8.8.8.8/landing?x=1", "https://8.8.8.8/landing?x=1"),
        ("  8.8.8.8  ", "https://8.8.8.8"),
        ("//8.8.8.8/", "https://8.8.8.8/"),
        ("HTTP://8.8.8.8/", "http://8.8.8.8/"),  # scheme is case-insensitive; kept, not doubled
        ("http://8.8.8.8/", "http://8.8.8.8/"),  # an explicit http stays http
    ]:
        resp = client.post("/scan", json={"url": given})
        assert resp.status_code == 201, given
        assert sent[-1][1] == expected
    # A scheme other than http(s) is still refused, never wrapped as https://ftp://...
    assert client.post("/scan", json={"url": "ftp://8.8.8.8/"}).status_code == 422
    assert client.post("/scan", json={"url": "   "}).status_code == 422


def test_scan_rejects_internal_host(client):
    resp = client.post("/scan", json={"url": "http://localhost:8000/"})
    assert resp.status_code == 400


def test_task_list_is_one_query_and_matches_results_shape(client, db):
    from mandacaru.src.database import models

    engine, Session = db
    now = datetime.now(timezone.utc)
    s = Session()
    for i in range(3):
        s.add(models.ScanJob(id=f"j{i}", target_url=f"https://j{i}.example/", status="completed",
                             created_at=now - timedelta(minutes=i), updated_at=now))
        s.add(models.ScanResult(id=f"res_j{i}", job_id=f"j{i}", target_url=f"https://j{i}.example/",
                                final_url="https://end.example/", malicious_score=0.1 * i,
                                metadata_json={"hops": [], "scoring_findings": [f"f{i}"]}))
    s.commit()
    s.close()

    selects = []

    def count(_conn, _cursor, statement, *_args):
        if statement.lstrip().upper().startswith("SELECT"):
            selects.append(statement)

    event.listen(engine, "before_cursor_execute", count)
    try:
        listed = client.get("/tasks").json()["tasks"]
    finally:
        event.remove(engine, "before_cursor_execute", count)

    assert [t["task_id"] for t in listed] == ["j0", "j1", "j2"]
    assert len(selects) == 1
    detail = client.get("/tasks/j1/results").json()["result"]
    assert listed[1]["result"] == detail
    assert detail["findings"] == ["f1"]


@pytest.fixture
def alert_jobs(db):
    """Five jobs, newest first: suspicious, clean, compromised, failed, paste. The alert level is set
    as the workers set it: only a completed job that is flagged has one."""
    from mandacaru.src.database import models

    _engine, Session = db
    now = datetime.now(timezone.utc)
    s = Session()
    for age, (job_id, status, kind, level) in enumerate([
        ("sus", "completed", "site", "suspicious"),
        ("clean", "completed", "url", None),
        ("comp", "completed", "url", "compromised"),
        ("failed", "failed", "url", None),
        ("paste", "completed", "paste", None),
    ]):
        s.add(models.ScanJob(id=job_id, target_url=f"https://{job_id}.example/", status=status, kind=kind,
                             alert_level=level, created_at=now - timedelta(minutes=age), updated_at=now))
    s.commit()
    s.close()


def test_task_list_filters_by_alert_level(client, alert_jobs):
    def ids(**params):
        return [t["task_id"] for t in client.get("/tasks", params=params).json()["tasks"]]

    assert ids() == ["sus", "clean", "comp", "failed", "paste"]
    assert ids(alert="flagged") == ["sus", "comp"]
    assert ids(alert="compromised") == ["comp"]
    assert client.get("/tasks", params={"alert": "bogus"}).status_code == 422


def test_filtered_task_list_pages_back_over_the_matches_only(client, alert_jobs):
    first = client.get("/tasks", params={"alert": "flagged", "limit": 1}).json()["tasks"]
    assert [t["task_id"] for t in first] == ["sus"]
    second = client.get("/tasks", params={"alert": "flagged", "limit": 1,
                                          "before": first[0]["created_at"]}).json()["tasks"]
    assert [t["task_id"] for t in second] == ["comp"]  # the clean job between them is skipped


def test_filtered_task_list_is_still_one_query(client, db, alert_jobs):
    engine, _Session = db
    selects = []

    def count(_conn, _cursor, statement, *_args):
        if statement.lstrip().upper().startswith("SELECT"):
            selects.append(statement)

    event.listen(engine, "before_cursor_execute", count)
    try:
        listed = client.get("/tasks", params={"alert": "flagged"}).json()["tasks"]
    finally:
        event.remove(engine, "before_cursor_execute", count)

    assert [t["task_id"] for t in listed] == ["sus", "comp"]
    assert len(selects) == 1


def test_task_list_names_the_client(client, db):
    from mandacaru.src.database import models

    engine, Session = db
    now = datetime.now(timezone.utc)
    s = Session()
    s.add(models.ApiClient(id="c1", name="qr-proxy", key_prefix="abcd1234", key_hash="0" * 64))
    s.add(models.ScanJob(id="from-client", target_url="https://a.example/", status="completed",
                         created_at=now, updated_at=now, client_id="c1"))
    s.add(models.ScanJob(id="from-dashboard", target_url="https://b.example/", status="completed",
                         created_at=now - timedelta(minutes=1), updated_at=now))
    s.commit()
    s.close()

    selects = []

    def count(_conn, _cursor, statement, *_args):
        if statement.lstrip().upper().startswith("SELECT"):
            selects.append(statement)

    event.listen(engine, "before_cursor_execute", count)
    try:
        listed = client.get("/tasks").json()["tasks"]
    finally:
        event.remove(engine, "before_cursor_execute", count)

    assert [(t["task_id"], t["client"]) for t in listed] == [("from-client", "qr-proxy"),
                                                             ("from-dashboard", None)]
    assert len(selects) == 1


# ---------- site quick check ----------

def test_site_scan_dispatches_and_lists_kind(client, monkeypatch):
    from mandacaru.src.api import main

    sent = []

    class FakeTask:
        @staticmethod
        def delay(*args, **kwargs):
            sent.append((args, kwargs))

    monkeypatch.setattr(main, "run_site_scan_worker", FakeTask)

    async def _noop_async(*a, **k):
        return None

    monkeypatch.setattr(main, "_assert_public_host", _noop_async)
    resp = client.post("/site-scan", json={"site": "Example.COM/blog"})
    assert resp.status_code == 201
    body = resp.json()
    assert body["status"] == "queued" and body["artifact_dir"].endswith(body["task_id"])
    assert sent == [((body["task_id"], "https://example.com/"), {})]  # no checkout kwarg without the flag
    listed = client.get("/tasks").json()["tasks"][0]
    assert listed["kind"] == "site" and listed["profile"] == "default"
    assert listed["target_url"] == "https://example.com/"


def test_site_scan_rejects_bad_input_and_internal_host(client):
    assert client.post("/site-scan", json={"site": "ftp://x"}).status_code == 422
    assert client.post("/site-scan", json={"site": ""}).status_code == 422
    assert client.post("/site-scan", json={"site": "x" * 2049}).status_code == 422
    assert client.post("/site-scan", json={"site": "127.0.0.1"}).status_code == 400


def test_site_scan_marks_job_failed_when_dispatch_fails(client, db, monkeypatch):
    from mandacaru.src.api import main

    class BrokenTask:
        @staticmethod
        def delay(*args, **kwargs):
            raise RuntimeError("broker down")

    monkeypatch.setattr(main, "run_site_scan_worker", BrokenTask)

    async def _noop_async(*a, **k):
        return None

    monkeypatch.setattr(main, "_assert_public_host", _noop_async)
    resp = client.post("/site-scan", json={"site": "example.com"})
    assert resp.status_code == 503
    job = client.get("/tasks").json()["tasks"][0]
    assert job["status"] == "failed" and "broker down" in job["error"]


def test_tasks_lists_url_jobs_as_kind_url(client, db):
    _engine, Session = db
    _add_job(Session, "u1", "queued")
    assert client.get("/tasks").json()["tasks"][0]["kind"] == "url"


def test_serialize_result_site_fields(monkeypatch):
    from mandacaru.src.api import main
    from mandacaru.src.database import models

    monkeypatch.setenv("CLEANUP_URL", "https://clean.example/")
    row = models.ScanResult(id="r", job_id="j", target_url="https://s.com/",
                            metadata_json={"kind": "site", "site": {"verdict": {}}})
    out = main.serialize_result(row)
    assert out["kind"] == "site" and out["site"] == {"verdict": {}}
    assert out["cleanup_url"] == "https://clean.example/"
    url_out = main.serialize_result(models.ScanResult(id="r2", job_id="j2", target_url="x", metadata_json={}))
    assert url_out["kind"] == "url" and "site" not in url_out and "cleanup_url" not in url_out


def test_serialize_result_site_cleanup_url_defaults(monkeypatch):
    from mandacaru.src.api import main
    from mandacaru.src.database import models

    monkeypatch.delenv("CLEANUP_URL", raising=False)
    row = models.ScanResult(id="r", job_id="j", target_url="https://s.com/",
                            metadata_json={"kind": "site", "site": None})
    assert main.serialize_result(row)["cleanup_url"] == "https://facheiro.space.fast/"


def test_api_title_and_404_messages(client, db):
    from mandacaru.src.api import main
    from mandacaru.src.database import models

    assert main.app.title == "Mandacaru API"
    resp = client.get("/tasks/no-such-id/status")
    assert resp.status_code == 404 and resp.json()["detail"] == "Scan not found"
    _, Session = db
    s = Session()
    s.add(models.ScanJob(id="unfinished", target_url="https://unfinished.example/", status="queued"))
    s.commit()
    s.close()
    resp = client.get("/tasks/unfinished/results")
    assert resp.status_code == 404 and resp.json()["detail"] == "No results for this scan yet"


# ---------- artifacts ----------

def test_artifact_paths_share_one_validator(tmp_path):
    from mandacaru.src.scanner.artifacts import ArtifactManager, resolve_task_folder

    am = ArtifactManager(base_dir=str(tmp_path))
    with pytest.raises(ValueError):
        am.create_task_folder("")
    assert am.get_task_manifest("../etc") == {"artifacts": []}
    assert am.create_task_folder("abc-1") == resolve_task_folder(str(tmp_path), "abc-1")


def test_saved_page_source_is_served_as_inert_plain_text(client, tmp_path):
    # A flagged page's HTML holds the attacker's scripts: served from the API's origin as HTML,
    # it would run in the researcher's browser. Only PNGs keep an image type; everything else
    # is plain text the browser may not sniff or render.
    folder = tmp_path / "artifacts" / "srcjob" / "screenshots"
    (folder / "source").mkdir(parents=True)
    (folder / "source" / "rendered.html.txt").write_text("<script>alert(1)</script>")
    (folder / "source" / "index.json").write_text("{}")
    (folder / "source" / "sneaky.html").write_text("<script>alert(2)</script>")
    (folder / "landing_1.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    for name in ("source/rendered.html.txt", "source/index.json", "source/sneaky.html"):
        resp = client.get(f"/tasks/srcjob/artifacts/screenshots/{name}")
        assert resp.status_code == 200
        assert resp.headers["content-type"] == "text/plain; charset=utf-8"
        assert resp.headers["x-content-type-options"] == "nosniff"
        assert "sandbox" in resp.headers["content-security-policy"]
    png = client.get("/tasks/srcjob/artifacts/screenshots/landing_1.png")
    assert png.headers["content-type"] == "image/png" and png.headers["x-content-type-options"] == "nosniff"
    assert "content-security-policy" not in png.headers  # "Open full page" shows the PNG as a document


def test_scan_rejects_unknown_profile(client):
    # Used to fall back to "default" silently, reporting a persona that never ran.
    resp = client.post("/scan", json={"url": "http://8.8.8.8/", "profile": "no-such-persona"})
    assert resp.status_code == 422


def test_site_scan_wordpress_mode_defaults_and_validation(client, monkeypatch):
    from mandacaru.src.api import main

    sent = []

    class FakeTask:
        @staticmethod
        def delay(*args, **kwargs):
            sent.append((args, kwargs))

    async def allowed(*args, **kwargs):
        return None

    monkeypatch.setattr(main, 'run_site_scan_worker', FakeTask)
    monkeypatch.setattr(main, '_assert_public_host', allowed)
    default = client.post('/site-scan', json={'site': 'example.com'})
    broad = client.post('/site-scan', json={'site': 'example.com', 'wordpress_mode': 'broad'})
    invalid = client.post('/site-scan', json={'site': 'example.com', 'wordpress_mode': 'other'})
    assert default.status_code == broad.status_code == 201
    assert sent[0][1] == {}
    assert sent[1][1] == {'wordpress_mode': 'broad'}
    assert invalid.status_code == 422


def test_site_worker_reports_unavailable_wordpress_check(db, fake_site_scanner):
    from mandacaru.src.database import models
    from mandacaru.src.workers.celery_app import run_site_scan_worker

    _, Session = db
    session = Session()
    session.add(models.ScanJob(id='wp1', target_url='https://s.com/', profile='default',
                               kind='site', status='queued'))
    session.commit()
    session.close()
    assert run_site_scan_worker('wp1', 'https://s.com/', wordpress_mode='broad') == 'Success: wp1'
    session = Session()
    result = session.query(models.ScanJob).filter_by(id='wp1').one().results
    assert result.metadata_json['site']['wordpress'] == {
        'state': 'incomplete', 'mode': 'broad',
        'reason': 'WordPress vulnerability check is not available.',
    }
    session.close()


def test_site_worker_invokes_isolated_wordpress_inventory(db, fake_site_scanner, monkeypatch):
    from mandacaru.src.database import models
    from mandacaru.src.scanner import wpscan_runner
    from mandacaru.src.scanner.site_engine import SiteOutcome
    from mandacaru.src.workers.celery_app import run_site_scan_worker

    seen = []

    async def fake_scan(url, mode):
        seen.append((url, mode))
        return {'state': 'incomplete', 'mode': mode, 'reason': 'Database not checked.', 'components': []}

    monkeypatch.setattr(wpscan_runner, 'scan', fake_scan)
    fake_site_scanner.behaviour = lambda url: SiteOutcome(
        report={'site': 's.com', 'verdict': {'verdict': 'clean'}}, homepage_url=url, final_url=url,
        worst_score=0.0, redirect_chain=False, artifact_manifest={}, raw_error=None)
    _, Session = db
    session = Session()
    session.add(models.ScanJob(id='wp2', target_url='https://s.com/', profile='default', kind='site', status='queued'))
    session.commit()
    session.close()
    assert run_site_scan_worker('wp2', 'https://s.com/', wordpress_mode='broad') == 'Success: wp2'
    assert seen == [('https://s.com/', 'broad')]
    session = Session()
    assert session.get(models.ScanJob, 'wp2').results.metadata_json['site']['wordpress']['reason'] == 'Database not checked.'
    session.close()


def test_wordpress_runner_failure_does_not_fail_site_survey(db, fake_site_scanner, monkeypatch):
    from mandacaru.src.database import models
    from mandacaru.src.scanner import wpscan_runner
    from mandacaru.src.scanner.site_engine import SiteOutcome
    from mandacaru.src.workers.celery_app import run_site_scan_worker

    async def fail(*args):
        raise RuntimeError('sensitive error')

    monkeypatch.setattr(wpscan_runner, 'scan', fail)
    fake_site_scanner.behaviour = lambda url: SiteOutcome(
        report={'site': 's.com', 'verdict': {'verdict': 'clean'}}, homepage_url=url, final_url=url,
        worst_score=0.0, redirect_chain=False, artifact_manifest={}, raw_error=None)
    _, Session = db
    session = Session()
    session.add(models.ScanJob(id='wp3', target_url='https://s.com/', profile='default', kind='site', status='queued'))
    session.commit()
    session.close()
    assert run_site_scan_worker('wp3', 'https://s.com/') == 'Success: wp3'
    session = Session()
    result = session.get(models.ScanJob, 'wp3').results.metadata_json['site']
    assert result['wordpress']['state'] == 'incomplete'
    assert 'sensitive error' not in str(result)
    session.close()
