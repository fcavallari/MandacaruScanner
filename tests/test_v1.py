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
def counter():
    """One in-memory counter for the whole test, standing in for Redis."""
    from mandacaru.src.api import main, v1
    from mandacaru.src.ratelimit import MemoryCounter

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
