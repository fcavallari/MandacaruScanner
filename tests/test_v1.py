"""The client API (/v1): keys, submitting probes, reading compact verdicts and reports, and the rule
that a client sees only scans of its own, against a throwaway SQLite database (no Postgres/Redis)."""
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
    """A fresh SQLite DB behind the API module and the session module (read at call time)."""
    from mandacaru.src.api import main
    from mandacaru.src.database import session as db_session
    from mandacaru.src.database.session import Base

    engine = create_engine(f"sqlite:///{tmp_path / 'test.db'}", connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _foreign_keys_on(dbapi_connection, _record):  # Postgres cascades; make SQLite do it too
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    monkeypatch.setattr(main, "SessionLocal", Session)
    monkeypatch.setattr(db_session, "SessionLocal", Session)
    monkeypatch.setattr(main, "_db_ready", True)
    monkeypatch.setenv("ARTIFACTS_DIR", str(tmp_path / "artifacts"))
    yield engine, Session
    engine.dispose()


@pytest.fixture
def counter(monkeypatch):
    """One in-memory counter for the whole test, standing in for Redis, with the clock held
    30 s into a minute so no window ends mid-test."""
    from types import SimpleNamespace

    from mandacaru.src import ratelimit
    from mandacaru.src.api import main, v1
    from mandacaru.src.ratelimit import MemoryCounter

    monkeypatch.setattr(ratelimit, "time", SimpleNamespace(time=lambda: 60 * 28_333_333 + 30.0))
    for name in ("V1_MAX_IN_FLIGHT", "V1_PROBES_PER_HOUR", "V1_SUBMITS_PER_MINUTE", "V1_READS_PER_MINUTE"):
        monkeypatch.delenv(name, raising=False)
    shared = MemoryCounter()
    main.app.dependency_overrides[v1.get_counter] = lambda: shared
    yield shared
    main.app.dependency_overrides.pop(v1.get_counter, None)


@pytest.fixture
def sent(monkeypatch):
    """What would have been sent to the scan worker."""
    from mandacaru.src.api import v1

    calls = []

    class FakeTask:
        @staticmethod
        def delay(*args):
            calls.append(args)

    monkeypatch.setattr(v1, "run_scan_worker", FakeTask)
    return calls


@pytest.fixture
def keys(db):
    from mandacaru.src.api.clients import rotate_client

    _engine, Session = db
    with Session() as s:
        return {"alpha": rotate_client(s, "alpha"), "beta": rotate_client(s, "beta")}


@pytest.fixture
def api(db, counter, sent, keys):
    from fastapi.testclient import TestClient
    from mandacaru.src.api import main

    return TestClient(main.app)  # no `with`: skip lifespan (real DB init + sweeper)


def _auth(key):
    return {"Authorization": f"Bearer {key}"}


def _client_id(Session, name):
    from mandacaru.src.database import models

    with Session() as s:
        return s.query(models.ApiClient).filter_by(name=name).one().id


def _job(Session, job_id):
    from mandacaru.src.database import models

    with Session() as s:
        return s.get(models.ScanJob, job_id)


def _submit(api, key, url="http://8.8.8.8/", **extra):
    return api.post("/v1/scans", json={"url": url, **extra}, headers=_auth(key))


def _finish(Session, job_id, score, metadata=None, status="completed"):
    """Complete a job the way the worker does: a result row and the job's status."""
    from mandacaru.src.database import models

    with Session() as s:
        job = s.get(models.ScanJob, job_id)
        job.status = status
        s.add(models.ScanResult(id=f"res_{job_id}", job_id=job_id, target_url=job.target_url,
                                final_url="https://landing.example/", malicious_score=score,
                                metadata_json=metadata if metadata is not None else {
                                    "hops": [], "scoring_findings": ["f1"], "variants": [{"profile": "x"}],
                                    "page_read": True}))
        s.commit()


# ---------- auth ----------

def test_no_key_bad_key_and_revoked_key_get_401(api, db, keys):
    from mandacaru.src.api.clients import revoke_client

    _engine, Session = db
    with Session() as s:
        revoke_client(s, "beta")
    prefix = keys["alpha"].split("_")[1]
    for headers in ({}, {"Authorization": keys["alpha"]}, _auth("mk_" + prefix + "_wrong"),
                    _auth("not-a-key"), _auth(keys["beta"])):
        for resp in (api.post("/v1/scans", json={"url": "http://8.8.8.8/"}, headers=headers),
                     api.get("/v1/scans/x", headers=headers)):
            assert resp.status_code == 401, headers
            assert resp.json() == {"detail": "invalid_key"}


# ---------- submit ----------

def test_submit_queues_a_mobile_android_compared_probe(api, db, keys, sent):
    _engine, Session = db
    resp = _submit(api, keys["alpha"])
    assert resp.status_code == 202
    body = resp.json()
    scan_id = body["scan_id"]
    assert body == {"scan_id": scan_id, "status": "queued", "poll_after_seconds": 5}
    assert sent == [(scan_id, "http://8.8.8.8/", "mobile-android", None, True)]
    job = _job(Session, scan_id)
    assert job.client_id == _client_id(Session, "alpha")
    assert (job.kind, job.profile, job.status) == ("url", "mobile-android", "queued")


def test_submit_validates_like_post_scan(api, keys, sent):
    resp = _submit(api, keys["alpha"], url="8.8.8.8/x")
    assert resp.status_code == 202
    assert sent[-1][1] == "https://8.8.8.8/x"
    assert _submit(api, keys["alpha"], url="ftp://8.8.8.8/").status_code == 422
    assert _submit(api, keys["alpha"], url="http://localhost/").status_code == 400
    long_url = "http://8.8.8.8/" + "a" * (2049 - len("http://8.8.8.8/"))
    assert len(long_url) == 2049
    assert _submit(api, keys["alpha"], url=long_url).status_code == 422
    assert len(sent) == 1


def test_dispatch_failure_marks_the_job_failed_and_answers_503(api, db, keys, monkeypatch):
    from mandacaru.src.api import v1
    from mandacaru.src.database import models

    class BrokenTask:
        @staticmethod
        def delay(*args):
            raise ConnectionError("broker down")

    monkeypatch.setattr(v1, "run_scan_worker", BrokenTask)
    resp = _submit(api, keys["alpha"])
    assert resp.status_code == 503
    assert resp.headers["Retry-After"]
    _engine, Session = db
    with Session() as s:
        jobs = s.query(models.ScanJob).all()
        assert [j.status for j in jobs] == ["failed"]


# ---------- read ----------

def test_poll_returns_compact_verdict_when_completed(api, db, keys):
    _engine, Session = db
    scan_id = _submit(api, keys["alpha"]).json()["scan_id"]

    queued = api.get(f"/v1/scans/{scan_id}", headers=_auth(keys["alpha"])).json()
    assert queued["status"] == "queued"
    assert queued["result"] is None
    assert queued["error"] is None
    assert queued["url"] == "http://8.8.8.8/"
    assert queued["submitted_at"]

    _finish(Session, scan_id, 0.5)
    resp = api.get(f"/v1/scans/{scan_id}", headers=_auth(keys["alpha"]))
    assert resp.status_code == 200
    body = resp.json()
    assert body["scan_id"] == scan_id
    assert body["status"] == "completed"
    assert body["error"] is None
    assert body["result"]["verdict"] == "suspicious"
    assert body["result"]["score"] == 0.5
    assert body["result"]["final_url"] == "https://landing.example/"
    assert body["result"]["findings"] == ["f1"]
    assert body["result"]["reused"] is False


def test_failed_scan_reports_unknown_and_a_generic_error(api, db, keys):
    from mandacaru.src.database import models

    _engine, Session = db
    scan_id = _submit(api, keys["alpha"]).json()["scan_id"]
    with Session() as s:
        job = s.get(models.ScanJob, scan_id)
        job.status = "failed"
        job.error = "Traceback (most recent call last): attacker text <script>"
        s.commit()

    body = api.get(f"/v1/scans/{scan_id}", headers=_auth(keys["alpha"])).json()
    assert body["status"] == "failed"
    assert body["error"] == "The scan could not be completed."
    assert body["result"]["verdict"] == "unknown"
    assert "attacker" not in str(body)


def test_another_clients_scan_and_a_dashboard_scan_are_404(api, db, keys):
    from mandacaru.src.database import models

    _engine, Session = db
    alphas = _submit(api, keys["alpha"]).json()["scan_id"]
    _finish(Session, alphas, 0.1)
    with Session() as s:
        s.add(models.ScanJob(id="dash", target_url="https://dash.example/", profile="mobile-android",
                             status="queued"))
        s.commit()
    _finish(Session, "dash", 0.1)

    for scan_id in (alphas, "dash", "no-such-scan"):
        for path in (f"/v1/scans/{scan_id}", f"/v1/scans/{scan_id}/report"):
            resp = api.get(path, headers=_auth(keys["beta"]))
            assert resp.status_code == 404, path
            assert resp.json() == {"detail": "not_found"}
    assert api.get(f"/v1/scans/{alphas}", headers=_auth(keys["alpha"])).status_code == 200


def test_report_is_409_until_finished_then_the_full_result(api, db, keys):
    _engine, Session = db
    scan_id = _submit(api, keys["alpha"]).json()["scan_id"]
    resp = api.get(f"/v1/scans/{scan_id}/report", headers=_auth(keys["alpha"]))
    assert resp.status_code == 409
    assert resp.json() == {"detail": "not_finished"}

    _finish(Session, scan_id, 0.8, metadata={"hops": [{"mechanism": "http_3xx"}], "scoring_findings": ["bad"],
                                             "variants": [{"profile": "x"}], "cloaking": {"x": 1}})
    resp = api.get(f"/v1/scans/{scan_id}/report", headers=_auth(keys["alpha"]))
    assert resp.status_code == 200
    report = resp.json()
    assert report["malicious_score"] == 0.8
    assert report["final_url"] == "https://landing.example/"
    assert report["hops"] == [{"mechanism": "http_3xx"}]
    assert report["findings"] == ["bad"]
    assert report["cloaking"] == {"x": 1}


def test_report_never_carries_the_engine_error(api, db, keys):
    # The engine's error (job-level and per visitor) may quote the page: /v1 reads never send it.
    _engine, Session = db
    scan_id = _submit(api, keys["alpha"]).json()["scan_id"]
    _finish(Session, scan_id, 0.1, metadata={
        "hops": [], "scoring_findings": [], "page_read": True,
        "raw_error": "net::ERR_FAILED <script>attacker</script>",
        "variants": [{"profile": "mobile-android", "score": 0.1, "raw_error": None},
                     {"profile": "googlebot", "score": 0.0, "raw_error": "Timeout at <attacker text>"}]})
    report = api.get(f"/v1/scans/{scan_id}/report", headers=_auth(keys["alpha"])).json()
    assert report["raw_error"] is None
    assert [v["raw_error"] for v in report["variants"]] == [None, None]
    assert [v["profile"] for v in report["variants"]] == ["mobile-android", "googlebot"]
    assert "attacker" not in str(report)

    # The dashboard's own read keeps it: blanking is /v1's, not the stored row's.
    from mandacaru.src.database import models
    with Session() as s:
        assert s.get(models.ScanJob, scan_id).results.metadata_json["raw_error"].startswith("net::")


def test_a_scan_deleted_by_retention_is_404(api, db, keys, tmp_path):
    from mandacaru.src.api import retention
    from mandacaru.src.database import models

    _engine, Session = db
    scan_id = _submit(api, keys["alpha"]).json()["scan_id"]
    _finish(Session, scan_id, 0.1)
    old = datetime.now(timezone.utc) - timedelta(days=40)
    with Session() as s:
        s.get(models.ScanJob, scan_id).created_at = old
        s.commit()
        assert retention.purge(s, str(tmp_path / "artifacts"), datetime.now(timezone.utc)) >= 1
        assert s.get(models.ExpiredScan, scan_id) is not None  # the dashboard would answer 410

    for path in (f"/v1/scans/{scan_id}", f"/v1/scans/{scan_id}/report"):
        resp = api.get(path, headers=_auth(keys["alpha"]))
        assert resp.status_code == 404
        assert resp.json() == {"detail": "not_found"}


# ---------- reuse ----------

COMPARED = {"hops": [], "scoring_findings": ["f1"], "variants": [{"profile": "mobile-android"}, {"profile": "default"}],
            "page_read": True}


def _seed(Session, job_id, url, minutes_old=10, profile="mobile-android", status="completed", score=0.5,
          metadata=None, client_id=None, read_minutes_old=None):
    """A job someone else started (the dashboard unless client_id), with a result when completed.
    ``read_minutes_old`` dates the result (when the page was read) apart from the job."""
    from mandacaru.src.database import models

    created = datetime.now(timezone.utc) - timedelta(minutes=minutes_old)
    read = (created if read_minutes_old is None
            else datetime.now(timezone.utc) - timedelta(minutes=read_minutes_old))
    with Session() as s:
        s.add(models.ScanJob(id=job_id, target_url=url, profile=profile, kind="url", status=status,
                             client_id=client_id, created_at=created, updated_at=created))
        s.flush()
        if status == "completed":
            s.add(models.ScanResult(id=f"res_{job_id}", job_id=job_id, target_url=url,
                                    final_url="https://landing.example/", malicious_score=score,
                                    metadata_json=metadata if metadata is not None else COMPARED,
                                    created_at=read))
        s.commit()


def _links(Session, job_id):
    from mandacaru.src.database import models

    with Session() as s:
        rows = s.query(models.ClientScan).filter_by(job_id=job_id).all()
        return {row.client_id: row.reused for row in rows}


def test_a_recent_compared_result_is_reused_without_a_new_probe(api, db, keys, sent):
    _engine, Session = db
    _seed(Session, "dash", "http://8.8.8.8/", minutes_old=10, score=0.5)

    resp = _submit(api, keys["alpha"])
    assert resp.status_code == 200
    body = resp.json()
    assert body["scan_id"] == "dash"
    assert body["status"] == "completed"
    assert body["result"]["verdict"] == "suspicious"
    assert body["result"]["reused"] is True
    assert sent == []

    read = api.get("/v1/scans/dash", headers=_auth(keys["alpha"]))
    assert read.status_code == 200
    assert read.json()["result"]["reused"] is True
    assert _links(Session, "dash") == {_client_id(Session, "alpha"): True}
    assert api.get("/v1/scans/dash", headers=_auth(keys["beta"])).status_code == 404


def test_reuse_skips_old_unknown_uncompared_and_other_profile_results(api, db, keys, sent):
    _engine, Session = db
    seeded = {
        "old": "http://8.8.8.1/",
        "unread": "http://8.8.8.2/",
        "uncompared": "http://8.8.8.3/",
        "desktop": "http://8.8.8.4/",
    }
    _seed(Session, "old", seeded["old"], minutes_old=31)
    _seed(Session, "unread", seeded["unread"], score=0.1, metadata={**COMPARED, "page_read": False})
    _seed(Session, "uncompared", seeded["uncompared"], metadata={**COMPARED, "variants": []})
    _seed(Session, "desktop", seeded["desktop"], profile="default")

    for count, (job_id, url) in enumerate(seeded.items(), start=1):
        resp = _submit(api, keys["alpha"], url=url)
        assert resp.status_code == 202, job_id
        assert resp.json()["scan_id"] != job_id
        assert len(sent) == count
        assert sent[-1][1] == url


def test_a_safe_result_is_not_reused_by_default(api, db, keys, sent):
    # Someone probes their own link while it is harmless, then switches it: a reused "safe" would
    # answer everyone else with the old page. A bad verdict can't be seeded that way.
    _engine, Session = db
    _seed(Session, "clean", "http://8.8.8.8/", minutes_old=1, score=0.0)
    _seed(Session, "bad", "http://8.8.8.9/", minutes_old=29, score=0.9)

    clean = _submit(api, keys["alpha"])
    assert clean.status_code == 202
    assert clean.json()["scan_id"] != "clean"
    assert len(sent) == 1

    bad = _submit(api, keys["alpha"], url="http://8.8.8.9/")
    assert bad.status_code == 200
    assert bad.json()["scan_id"] == "bad"
    assert bad.json()["result"]["verdict"] == "malicious"
    assert bad.json()["result"]["reused"] is True
    assert len(sent) == 1


def test_a_safe_window_counts_from_when_the_page_was_read(api, db, keys, sent, monkeypatch):
    from mandacaru.src.api import v1

    monkeypatch.setattr(v1, "SAFE_REUSE_WINDOW", timedelta(minutes=2))
    _engine, Session = db
    # Queued for 10 minutes, read a minute ago: young enough.
    _seed(Session, "fresh-read", "http://8.8.8.1/", minutes_old=10, read_minutes_old=1, score=0.0)
    # Read 3 minutes ago: too old for a safe answer, though inside the 30-minute window.
    _seed(Session, "stale-read", "http://8.8.8.2/", minutes_old=4, read_minutes_old=3, score=0.0)

    young = _submit(api, keys["alpha"], url="http://8.8.8.1/")
    assert young.status_code == 200
    assert young.json()["scan_id"] == "fresh-read"
    assert young.json()["result"]["verdict"] == "safe"
    stale = _submit(api, keys["alpha"], url="http://8.8.8.2/")
    assert stale.status_code == 202
    assert stale.json()["scan_id"] != "stale-read"
    assert len(sent) == 1


def test_a_safe_result_never_hides_an_older_bad_one_or_a_probe_in_flight(api, db, keys, sent):
    _engine, Session = db
    _seed(Session, "bad", "http://8.8.8.1/", minutes_old=20, score=0.9)
    _seed(Session, "clean", "http://8.8.8.1/", minutes_old=2, score=0.0)
    resp = _submit(api, keys["alpha"], url="http://8.8.8.1/")
    assert resp.status_code == 200
    assert resp.json()["scan_id"] == "bad"

    _seed(Session, "clean2", "http://8.8.8.2/", minutes_old=2, score=0.0)
    _seed(Session, "running", "http://8.8.8.2/", minutes_old=1, status="running")
    resp = _submit(api, keys["alpha"], url="http://8.8.8.2/")
    assert resp.status_code == 202
    assert resp.json()["scan_id"] == "running"
    assert sent == []


def test_fresh_true_always_queues(api, db, keys, sent):
    _engine, Session = db
    _seed(Session, "dash", "http://8.8.8.8/", minutes_old=5)

    first = _submit(api, keys["alpha"], fresh=True)
    assert first.status_code == 202
    assert first.json()["scan_id"] != "dash"
    second = _submit(api, keys["alpha"], fresh=True)  # the first is still queued
    assert second.status_code == 202
    assert second.json()["scan_id"] not in ("dash", first.json()["scan_id"])
    assert len(sent) == 2


def test_a_second_submit_attaches_to_the_queued_probe(api, db, keys, sent):
    from mandacaru.src.database import models

    _engine, Session = db
    first = _submit(api, keys["alpha"]).json()
    scan_id = first["scan_id"]
    again = _submit(api, keys["alpha"])
    assert again.status_code == 202
    assert again.json() == {"scan_id": scan_id, "status": "queued", "poll_after_seconds": 5}
    assert len(sent) == 1
    assert _links(Session, scan_id) == {_client_id(Session, "alpha"): False}  # one row, as first made

    with Session() as s:
        s.get(models.ScanJob, scan_id).status = "running"
        s.commit()
    other = _submit(api, keys["beta"])
    assert other.status_code == 202
    assert other.json() == {"scan_id": scan_id, "status": "running", "poll_after_seconds": 5}
    assert len(sent) == 1
    assert _links(Session, scan_id) == {_client_id(Session, "alpha"): False, _client_id(Session, "beta"): True}
    assert api.get(f"/v1/scans/{scan_id}", headers=_auth(keys["beta"])).json()["status"] == "running"


def test_resubmitting_your_own_finished_probe_is_not_reported_as_reused(api, db, keys, sent):
    _engine, Session = db
    scan_id = _submit(api, keys["alpha"]).json()["scan_id"]
    _finish(Session, scan_id, 0.5, metadata=COMPARED)

    again = _submit(api, keys["alpha"])
    assert again.status_code == 200
    assert again.json()["scan_id"] == scan_id
    assert again.json()["result"]["reused"] is False
    read = api.get(f"/v1/scans/{scan_id}", headers=_auth(keys["alpha"]))
    assert read.json()["result"]["reused"] is False
    assert len(sent) == 1

    other = _submit(api, keys["beta"])  # someone else's probe is still reused
    assert other.json()["result"]["reused"] is True


# ---------- limits ----------

def _set_limits(Session, name, **limits):
    from mandacaru.src.api.clients import set_limits

    with Session() as s:
        assert set_limits(s, name, **limits)


def _assert_limited(resp, limit, retry_after=None):
    assert resp.status_code == 429
    body = resp.json()
    assert body["detail"] == "rate_limited"
    assert body["limit"] == limit
    assert resp.headers["Retry-After"] == str(body["retry_after"])
    if retry_after is not None:
        assert body["retry_after"] == retry_after
    return body["retry_after"]


def _url(i):
    return f"http://8.8.4.{i}/"


def _set_status(Session, job_id, status):
    from mandacaru.src.database import models

    with Session() as s:
        s.get(models.ScanJob, job_id).status = status
        s.commit()


def test_submits_per_minute_limit(api, db, keys, sent):
    _engine, Session = db
    _set_limits(Session, "alpha", submits_per_minute=3)
    for i in range(3):
        assert _submit(api, keys["alpha"], url=_url(i)).status_code == 202
    _assert_limited(_submit(api, keys["alpha"], url=_url(9)), "submits_per_minute", retry_after=30)
    assert len(sent) == 3
    assert _submit(api, keys["beta"], url=_url(9)).status_code == 202  # counted per client


def test_in_flight_limit_counts_only_queued_and_running(api, db, keys, sent):
    _engine, Session = db
    alpha = _client_id(Session, "alpha")
    _seed(Session, "done-before", "http://9.9.9.1/", status="completed", client_id=alpha)
    _seed(Session, "failed-before", "http://9.9.9.2/", status="failed", client_id=alpha)

    ids = [_submit(api, keys["alpha"], url=_url(i)).json()["scan_id"] for i in range(5)]
    _set_status(Session, ids[0], "running")
    _assert_limited(_submit(api, keys["alpha"], url=_url(5)), "max_in_flight", retry_after=30)
    assert len(sent) == 5

    _finish(Session, ids[1], 0.1)
    assert _submit(api, keys["alpha"], url=_url(5)).status_code == 202


def test_probes_per_hour_limit_and_retry_after(api, db, keys, sent):
    _engine, Session = db
    alpha = _client_id(Session, "alpha")
    _set_limits(Session, "alpha", probes_per_hour=3)
    _seed(Session, "hour-ago", "http://9.9.9.1/", minutes_old=61, client_id=alpha)  # outside the hour
    _seed(Session, "earlier", "http://9.9.9.2/", minutes_old=50, client_id=alpha)

    assert _submit(api, keys["alpha"], url=_url(1)).status_code == 202
    assert _submit(api, keys["alpha"], url=_url(2)).status_code == 202
    retry = _assert_limited(_submit(api, keys["alpha"], url=_url(3)), "probes_per_hour")
    assert 590 <= retry <= 600  # until the 50-minute-old probe is an hour old
    assert len(sent) == 2


def test_reused_results_dont_count_against_work_limits(api, db, keys, sent):
    _engine, Session = db
    _set_limits(Session, "alpha", max_in_flight=1, probes_per_hour=1)
    _seed(Session, "dash", "http://9.9.9.9/", minutes_old=5)

    assert _submit(api, keys["alpha"], url=_url(1)).status_code == 202  # in flight 1, hour 1
    assert _submit(api, keys["alpha"], url=_url(1)).status_code == 202  # attached, not a new probe
    assert _submit(api, keys["beta"], url=_url(1)).status_code == 202
    assert _submit(api, keys["alpha"], url="http://9.9.9.9/").status_code == 200  # reused result
    _assert_limited(_submit(api, keys["alpha"], url=_url(2)), "max_in_flight")
    assert len(sent) == 1


def test_reads_are_limited_apart_from_submits(api, db, keys, sent):
    _engine, Session = db
    _set_limits(Session, "alpha", reads_per_minute=2)
    scan_id = _submit(api, keys["alpha"]).json()["scan_id"]
    assert api.get(f"/v1/scans/{scan_id}", headers=_auth(keys["alpha"])).status_code == 200
    assert api.get(f"/v1/scans/{scan_id}/report", headers=_auth(keys["alpha"])).status_code == 409
    _assert_limited(api.get(f"/v1/scans/{scan_id}", headers=_auth(keys["alpha"])), "reads_per_minute",
                    retry_after=30)
    _assert_limited(api.get("/v1/usage", headers=_auth(keys["alpha"])), "reads_per_minute")
    assert _submit(api, keys["alpha"], url=_url(1)).status_code == 202


def test_queue_guard_answers_503_but_still_serves_reuse(api, db, keys, sent):
    _engine, Session = db
    for i in range(19):
        _seed(Session, f"waiting-{i}", f"http://9.9.{i}.1/", status="queued")
    _seed(Session, "dash", "http://9.9.9.9/", minutes_old=5)
    _seed(Session, "site", "https://site.example/", status="queued", profile="default")
    with Session() as s:
        from mandacaru.src.database import models

        s.get(models.ScanJob, "site").kind = "site"  # only URL probes count
        s.commit()

    assert _submit(api, keys["alpha"], url=_url(1)).status_code == 202  # 20 queued now
    assert _submit(api, keys["alpha"], url=_url(2)).status_code == 202  # 21: more than 20
    resp = _submit(api, keys["alpha"], url=_url(3))
    assert resp.status_code == 503
    assert resp.json() == {"detail": "busy", "retry_after": 60}
    assert resp.headers["Retry-After"] == "60"
    assert len(sent) == 2

    assert _submit(api, keys["alpha"], url="http://9.9.9.9/").status_code == 200
    assert _submit(api, keys["beta"], url=_url(1)).status_code == 202  # attached to a queued probe
    assert len(sent) == 2

    # A safe result isn't reused, so a repeat of a clean URL needs a probe, and waits too.
    _seed(Session, "clean", "http://9.9.9.8/", minutes_old=5, score=0.0)
    assert _submit(api, keys["alpha"], url="http://9.9.9.8/").status_code == 503
    assert len(sent) == 2


def test_per_client_overrides_beat_defaults(api, db, keys, monkeypatch):
    from mandacaru.src.api import v1
    from mandacaru.src.database import models

    _engine, Session = db
    monkeypatch.setenv("V1_SUBMITS_PER_MINUTE", "2")
    _set_limits(Session, "alpha", submits_per_minute=4, reads_per_minute=7)

    for i in range(4):
        assert _submit(api, keys["alpha"], url=_url(i)).status_code == 202
    _assert_limited(_submit(api, keys["alpha"], url=_url(9)), "submits_per_minute")
    for i in range(2):
        assert _submit(api, keys["beta"], url=_url(10 + i)).status_code == 202
    _assert_limited(_submit(api, keys["beta"], url=_url(19)), "submits_per_minute")

    with Session() as s:
        alpha = s.query(models.ApiClient).filter_by(name="alpha").one()
        assert v1.limits_for(alpha) == {"max_in_flight": 5, "probes_per_hour": 200,
                                        "submits_per_minute": 4, "reads_per_minute": 7}


def test_redis_down_is_503_not_500(api, db, keys, sent):
    from mandacaru.src.api import main, v1
    from mandacaru.src.database import models
    from mandacaru.src.ratelimit import LimitUnavailable

    class DownCounter:
        def incr(self, key, ttl_s):
            raise LimitUnavailable("connection refused")

        def get(self, key):
            raise LimitUnavailable("connection refused")

    main.app.dependency_overrides[v1.get_counter] = lambda: DownCounter()
    _engine, Session = db
    for resp in (_submit(api, keys["alpha"]),
                 api.get("/v1/scans/x", headers=_auth(keys["alpha"])),
                 api.get("/v1/scans/x/report", headers=_auth(keys["alpha"])),
                 api.get("/v1/usage", headers=_auth(keys["alpha"]))):
        assert resp.status_code == 503
        assert resp.json() == {"detail": "limits_unavailable"}
        assert resp.headers["Retry-After"] == "30"
    assert sent == []
    with Session() as s:
        assert s.query(models.ScanJob).count() == 0


def test_usage_reports_limits_and_counts(api, db, keys):
    _engine, Session = db
    _set_limits(Session, "alpha", probes_per_hour=50)
    first = _submit(api, keys["alpha"], url=_url(1)).json()["scan_id"]
    _submit(api, keys["alpha"], url=_url(2))
    _finish(Session, first, 0.1)
    api.get(f"/v1/scans/{first}", headers=_auth(keys["alpha"]))
    _submit(api, keys["beta"], url=_url(3))  # another client's work isn't counted

    resp = api.get("/v1/usage", headers=_auth(keys["alpha"]))
    assert resp.status_code == 200
    assert resp.json() == {
        "client": "alpha",
        "limits": {"max_in_flight": 5, "probes_per_hour": 50, "submits_per_minute": 120,
                   "reads_per_minute": 1200},
        "in_flight": 1,
        "probes_last_hour": 2,
        "submits_this_minute": 2,
        "reads_this_minute": 2,  # the poll and this read
    }


# ---------- simultaneous submits ----------

def test_a_submit_locks_its_client_on_postgres_only():
    from types import SimpleNamespace

    from mandacaru.src.api.v1 import _lock_client

    class FakeSession:
        def __init__(self, dialect):
            self.dialect, self.sql = dialect, []

        def get_bind(self):
            return SimpleNamespace(dialect=SimpleNamespace(name=self.dialect))

        def execute(self, statement, params=None):
            self.sql.append((str(statement), params))

    postgres, sqlite = FakeSession("postgresql"), FakeSession("sqlite")
    _lock_client(postgres, "client-1")
    _lock_client(sqlite, "client-1")
    assert postgres.sql == [
        ("SET LOCAL lock_timeout = '5s'", None),
        ("SELECT pg_advisory_xact_lock(:ns, hashtext(:client_id))", {"ns": 0x6D6B7631, "client_id": "client-1"}),
    ]
    assert sqlite.sql == []


def test_a_submit_takes_the_lock_before_it_counts(db, sent, keys, monkeypatch):
    # The lock only helps if it is held from before the count until the insert commits.
    from mandacaru.src.api import v1
    from mandacaru.src.database import models

    _engine, Session = db
    order = []
    real_check = v1._check_work_limits
    monkeypatch.setattr(v1, "_lock_client", lambda db, client_id: order.append("lock"))
    monkeypatch.setattr(v1, "_check_work_limits",
                        lambda *a: (order.append("count"), real_check(*a))[1])
    with Session() as s:
        client = s.query(models.ApiClient).filter_by(name="alpha").one()
        s.expunge(client)
    assert v1._submit(client, v1.V1ScanRequest(url=_url(1))).status_code == 202
    assert order == ["lock", "count"]


@pytest.fixture
def pg(monkeypatch):
    """A throwaway Postgres database behind the API, from MANDACARU_TEST_POSTGRES_URL. Its
    tables are dropped and made again: never point it at a database you want to keep."""
    import os

    url = os.environ.get("MANDACARU_TEST_POSTGRES_URL")
    if not url:
        pytest.skip("set MANDACARU_TEST_POSTGRES_URL to a throwaway Postgres database")
    from mandacaru.src.api import main
    from mandacaru.src.database import session as db_session
    from mandacaru.src.database.session import Base

    engine = create_engine(url, pool_size=10)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    monkeypatch.setattr(main, "SessionLocal", Session)
    monkeypatch.setattr(db_session, "SessionLocal", Session)
    yield Session
    Base.metadata.drop_all(engine)
    engine.dispose()


def test_simultaneous_submits_cannot_overshoot_max_in_flight(pg, sent, monkeypatch):
    # Eight submits at once with room for two. Each one waits between its count and its
    # insert, so without the per-client lock every one of them would see room.
    import time
    from concurrent.futures import ThreadPoolExecutor

    from mandacaru.src.api import v1
    from mandacaru.src.api.clients import rotate_client, set_limits
    from mandacaru.src.database import models

    with pg() as s:
        rotate_client(s, "alpha")
        set_limits(s, "alpha", max_in_flight=2)
        s.commit()
        client = s.query(models.ApiClient).filter_by(name="alpha").one()
        s.expunge(client)
    real_check = v1._check_work_limits

    def slow_check(db, c, now):
        real_check(db, c, now)
        time.sleep(0.3)

    monkeypatch.setattr(v1, "_check_work_limits", slow_check)

    def submit(i):
        try:
            return v1._submit(client, v1.V1ScanRequest(url=_url(i), fresh=True)).status_code
        except v1.Refused as refused:
            return refused.status_code

    with ThreadPoolExecutor(8) as pool:
        codes = sorted(pool.map(submit, range(8)))
    assert codes == [202, 202] + [429] * 6
    with pg() as s:
        assert s.query(models.ScanJob).count() == 2
    assert len(sent) == 2


def test_a_submit_that_cannot_get_the_lock_in_5s_is_busy(pg, sent):
    from sqlalchemy import text

    from mandacaru.src.api import v1
    from mandacaru.src.api.clients import rotate_client
    from mandacaru.src.database import models

    with pg() as s:
        rotate_client(s, "alpha")
        s.commit()
        client = s.query(models.ApiClient).filter_by(name="alpha").one()
        s.expunge(client)
    holder = pg()
    try:  # another submit of this client, stuck while holding the lock
        holder.execute(text("SELECT pg_advisory_xact_lock(:ns, hashtext(:cid))"),
                       {"ns": v1.SUBMIT_LOCK_NS, "cid": client.id})
        with pytest.raises(v1.Refused) as refused:
            v1._submit(client, v1.V1ScanRequest(url=_url(1)))
        assert refused.value.status_code == 503
        assert refused.value.body == {"detail": "busy", "retry_after": v1.BUSY_RETRY_S}
    finally:
        holder.rollback()
        holder.close()
    assert sent == []
    assert v1._submit(client, v1.V1ScanRequest(url=_url(1))).status_code == 202  # released
