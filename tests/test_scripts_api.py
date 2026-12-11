"""The researcher view's API: the Scripts tab, one script's page, the raw download, emulation and
retry, the paste box, paging back through scans, and expired scans answering 410."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import sessionmaker

BUILD = "08cd85fd3c086ce00af19f5a55a408c3cded3fae"
OLD_BUILD = "1" * 40


@compiles(JSONB, "sqlite")
def _jsonb_as_json_on_sqlite(_type, _compiler, **_kw):
    return "JSON"


def _sha(c):
    return c * 64


@pytest.fixture
def api(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from mandacaru.src.analysis import jsdecoder
    from mandacaru.src.api import main, scripts
    from mandacaru.src.database import session as db_session
    from mandacaru.src.database.session import Base

    engine = create_engine(f"sqlite:///{tmp_path / 'api.db'}", connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _foreign_keys_on(dbapi_connection, _record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    monkeypatch.setattr(main, "SessionLocal", Session)
    monkeypatch.setattr(scripts, "SessionLocal", Session)
    monkeypatch.setattr(db_session, "SessionLocal", Session)
    monkeypatch.setattr(main, "_db_ready", True)
    monkeypatch.setattr(jsdecoder, "current_build", lambda: BUILD)
    dispatched = {"analysis": [], "emulation": [], "fetch": []}
    monkeypatch.setattr(scripts, "dispatch_analysis",
                        lambda sha, build, now=False: dispatched["analysis"].append((sha, build, now)))
    monkeypatch.setattr(scripts, "dispatch_emulation",
                        lambda sha, build, referrer: dispatched["emulation"].append((sha, referrer)))

    class FakeFetch:
        @staticmethod
        def delay(*args):
            dispatched["fetch"].append(args)

    monkeypatch.setattr(scripts, "run_paste_fetch", FakeFetch)
    yield TestClient(main.app), Session, dispatched, engine
    engine.dispose()


def _job(s, job_id, kind="site", status="completed", created=None, target="https://shop.example/", metadata=None):
    from mandacaru.src.database import models

    s.add(models.ScanJob(id=job_id, target_url=target, kind=kind, status=status,
                         created_at=created or datetime.now(timezone.utc)))
    s.flush()
    if metadata is not None:
        s.add(models.ScanResult(id=f"res_{job_id}", job_id=job_id, target_url=target, metadata_json=metadata))


def _body(s, sha, data=b"x()"):
    from mandacaru.src.database import models

    if s.get(models.ScriptBody, sha) is None:
        s.add(models.ScriptBody(sha256=sha, body=data, size=len(data)))
        s.flush()


def _occ(s, job_id, sha, kind="external", url="https://shop.example/a.js", domain="shop.example", marks=None,
         reason=None, size=None, cut_from=None, page="https://shop.example/", profile="default"):
    from mandacaru.src.database import models

    s.add(models.ScanScript(job_id=job_id, sha256=sha, kind=kind, url=url, site_domain=domain,
                            scanner_marks=marks, not_kept_reason=reason, size=size, cut_from=cut_from,
                            page_url=page, profile=profile))


def _analysis(s, sha, build=BUILD, state="read", report=None, error=None):
    from mandacaru.src.database import models

    s.add(models.ScriptAnalysis(sha256=sha, build=build, state=state, report=report, error=error))


def test_a_not_kept_script_is_listed_with_its_reason(api):
    client, Session, _d, _e = api
    with Session() as s:
        _job(s, "scan")
        _body(s, _sha("a"))
        _occ(s, "scan", _sha("a"))
        _occ(s, "scan", None, url="https://cdn.example/huge.js", reason="too_large", size=9_000_000)
        s.commit()

    tab = client.get("/tasks/scan/scripts").json()
    assert tab["counts"]["not_kept"] == 1
    assert tab["not_kept"][0]["reason"] == "too_large"
    assert tab["not_kept"][0]["url"] == "https://cdn.example/huge.js"
    assert [r["sha256"] for r in tab["scripts"]] == [_sha("a")]


def test_common_scripts_fold_unless_marked_obfuscated_or_high_and_filters_unfold_them(api):
    client, Session, _d, _e = api
    with Session() as s:
        _job(s, "scan")
        for n in range(5):
            _job(s, f"other-{n}")
        for sha, marks, report in (
            (_sha("a"), None, {"findings": []}),                                   # plain jquery
            (_sha("b"), ["yara:some_rule"], {"findings": []}),                      # scanner finding
            (_sha("c"), ["obfuscator:string_array_rotation"], {"findings": []}),    # obfuscation
            (_sha("d"), None, {"findings": [{"id": "data-exfiltration", "severity": "high"}]}),
        ):
            _body(s, sha)
            _occ(s, "scan", sha, url=f"https://cdn.example/{sha[0]}.js", marks=marks)
            for n in range(5):
                _occ(s, f"other-{n}", sha, url=f"https://cdn.example/{sha[0]}.js", domain=f"site{n}.example")
            _analysis(s, sha, report=report)
        _body(s, _sha("e"))
        _occ(s, "scan", _sha("e"), url="https://shop.example/own.js")
        s.commit()

    tab = client.get("/tasks/scan/scripts").json()
    assert [r["sha256"][0] for r in tab["common"]] == ["a"]
    assert tab["common"][0]["site_count"] == 6
    assert sorted(r["sha256"][0] for r in tab["scripts"]) == ["b", "c", "d", "e"]

    filtered = client.get("/tasks/scan/scripts", params={"scanner": "false"}).json()
    assert filtered["common"] == []
    assert sorted(r["sha256"][0] for r in filtered["scripts"]) == ["a", "c", "d", "e"]


def test_one_url_with_two_bodies_gives_two_rows_marked_differing(api):
    client, Session, _d, _e = api
    with Session() as s:
        _job(s, "scan")
        _body(s, _sha("a"))
        _body(s, _sha("b"), b"y()")
        _occ(s, "scan", _sha("a"), url="https://shop.example/x.js", profile="default")
        _occ(s, "scan", _sha("b"), url="https://shop.example/x.js", profile="googlebot")
        s.commit()

    rows = client.get("/tasks/scan/scripts").json()["scripts"]
    assert len(rows) == 2 and all(r["differing"] for r in rows)


def test_rescans_of_one_domain_count_once_and_pastes_do_not_count(api):
    client, Session, _d, _e = api
    with Session() as s:
        _job(s, "scan")
        _job(s, "again")
        _job(s, "paste", kind="paste", target="")
        _body(s, _sha("a"))
        _occ(s, "scan", _sha("a"))
        _occ(s, "again", _sha("a"))
        _occ(s, "paste", _sha("a"), kind="paste", url=None, domain=None)
        s.commit()

    assert client.get("/tasks/scan/scripts").json()["scripts"][0]["site_count"] == 1


def test_opening_a_stale_analysis_returns_it_marked_and_queues_one_refresh(api):
    client, Session, dispatched, _e = api
    with Session() as s:
        _job(s, "scan")
        _body(s, _sha("a"))
        _occ(s, "scan", _sha("a"))
        _analysis(s, _sha("a"), build=OLD_BUILD, report={"findings": [{"id": "websocket", "severity": "medium"}]})
        s.commit()

    first = client.get(f"/scripts/{_sha('a')}", params={"job": "scan"}).json()
    second = client.get(f"/scripts/{_sha('a')}", params={"job": "scan"}).json()
    assert first["analysis"]["stale"] is True
    assert first["analysis"]["build"] == OLD_BUILD
    assert first["refreshing"] is True and second["refreshing"] is False
    assert dispatched["analysis"] == [(_sha("a"), BUILD, True)]


def test_a_failed_dispatch_when_opening_or_pasting_leaves_the_row_pending_not_a_500(api, monkeypatch):
    """The broker being down mustn't turn a request into a 500: the row stays pending and the
    sweeper re-sends it (test_api.py)."""
    from mandacaru.src.api import scripts
    from mandacaru.src.database import models

    client, Session, _d, _e = api

    def broker_down(*_a, **_k):
        raise ConnectionError("redis unavailable")

    monkeypatch.setattr(scripts, "dispatch_analysis", broker_down)
    with Session() as s:
        _job(s, "scan")
        _body(s, _sha("a"))
        _occ(s, "scan", _sha("a"))
        s.commit()

    opened = client.get(f"/scripts/{_sha('a')}", params={"job": "scan"})
    assert opened.status_code == 200
    assert opened.json()["refreshing"] is True and opened.json()["analysis"]["state"] == "pending"
    pasted = client.post("/paste", json={"text": "var b = 2;"})
    assert pasted.status_code == 201
    with Session() as s:
        assert s.get(models.ScriptAnalysis, (pasted.json()["sha256"], BUILD)).state == "pending"


def test_the_list_reads_only_the_findings_and_indicators_of_each_report(api):
    """The Scripts tab is polled while anything is pending; a full report carries the decoded code,
    so the list selects two keys of it and never the whole column. The script page still does."""
    from sqlalchemy import event
    from sqlalchemy.dialects import postgresql

    from mandacaru.src.database import models

    client, Session, _d, engine = api
    with Session() as s:
        _job(s, "scan")
        for c in "abc":
            _body(s, _sha(c), c.encode())
            _occ(s, "scan", _sha(c), url=f"https://shop.example/{c}.js")
        _analysis(s, _sha("a"), report={"findings": [{"id": "obfuscation-string-array", "severity": "high"}],
                                        "indicators": {"domains": ["collector.invalid"]},
                                        "deobfuscated": "x" * 50_000})
        _analysis(s, _sha("b"), state="pending", report=None)
        _analysis(s, _sha("c"), report={"findings": [{"id": "websocket", "severity": "low"}]})
        s.commit()

    statements = []

    def record(_conn, _cursor, statement, *_args):
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", record)
    try:
        tab = client.get("/tasks/scan/scripts").json()
    finally:
        event.remove(engine, "before_cursor_execute", record)
    whole_report = "script_analyses.report AS script_analyses_report"
    assert any("script_analyses" in sql for sql in statements)
    assert not any(whole_report in sql for sql in statements)

    rows = {r["sha256"][0]: r["analysis"] for r in tab["scripts"]}
    assert rows["a"]["findings"] == [{"id": "obfuscation-string-array", "severity": "high"}]
    assert rows["a"]["hosts"] == ["collector.invalid"] and rows["a"]["obfuscation"] is True
    assert (rows["b"]["state"], rows["b"]["findings"], rows["b"]["hosts"]) == ("pending", [], [])
    assert rows["c"]["findings"] == [{"id": "websocket", "severity": "low"}] and rows["c"]["hosts"] == []
    assert tab["counts"]["analysed"] == 2 and tab["counts"]["pending"] == 1

    # On PostgreSQL the same subscript reads one key server-side: JSONB subscripting (14+, the
    # deployed 15) or the -> operator on an older server, never the whole column.
    subscript = str(models.ScriptAnalysis.report["findings"].compile(dialect=postgresql.dialect()))
    assert "report[" in subscript or "->" in subscript

    statements.clear()
    event.listen(engine, "before_cursor_execute", record)
    try:
        page = client.get(f"/scripts/{_sha('a')}", params={"job": "scan"}).json()
    finally:
        event.remove(engine, "before_cursor_execute", record)
    assert any(whole_report in sql for sql in statements)
    assert len(page["analysis"]["report"]["deobfuscated"]) == 50_000


def test_the_not_kept_overflow_is_counted(api):
    from mandacaru.src.database import models

    client, Session, _d, _e = api
    with Session() as s:
        _job(s, "scan")
        _job(s, "none")
        s.get(models.ScanJob, "scan").scripts_not_kept_more = 37
        s.commit()

    assert client.get("/tasks/scan/scripts").json()["counts"]["not_kept_more"] == 37
    assert client.get("/tasks/none/scripts").json()["counts"]["not_kept_more"] == 0


def test_the_page_carries_no_risk_or_score(api):
    client, Session, _d, _e = api
    with Session() as s:
        _job(s, "scan")
        _body(s, _sha("a"))
        _occ(s, "scan", _sha("a"))
        _analysis(s, _sha("a"), report={"findings": [], "risk": "high", "score": 90, "scoreBreakdown": []})
        s.commit()

    text = client.get(f"/scripts/{_sha('a')}", params={"job": "scan"}).text
    assert '"risk"' not in text and '"score"' not in text and "scoreBreakdown" not in text


def test_a_could_not_read_page_carries_the_script_text(api):
    client, Session, _d, _e = api
    with Session() as s:
        _job(s, "scan")
        _body(s, _sha("a"), b"response[.]id")
        _occ(s, "scan", _sha("a"))
        _analysis(s, _sha("a"), state="could_not_read", report={"findings": []})
        s.commit()

    page = client.get(f"/scripts/{_sha('a')}", params={"job": "scan"}).json()
    assert page["source"] == "response[.]id"


def test_a_script_from_another_scan_is_not_found_in_this_one(api):
    client, Session, _d, _e = api
    with Session() as s:
        _job(s, "scan")
        _job(s, "other")
        _body(s, _sha("a"))
        _occ(s, "other", _sha("a"))
        s.commit()

    assert client.get(f"/scripts/{_sha('a')}", params={"job": "scan"}).status_code == 404


def test_raw_is_a_plain_text_attachment(api):
    client, Session, _d, _e = api
    with Session() as s:
        _body(s, _sha("a"), b"<html><script>alert(1)</script></html>")
        s.commit()

    raw = client.get(f"/scripts/{_sha('a')}/raw")
    assert raw.headers["content-type"] == "text/plain; charset=utf-8"
    assert raw.headers["content-disposition"].startswith("attachment;")
    assert '.txt"' in raw.headers["content-disposition"]
    assert raw.headers["x-content-type-options"] == "nosniff"
    assert raw.content == b"<html><script>alert(1)</script></html>"


def test_emulation_is_single_flight_and_a_failed_one_retries(api):
    from mandacaru.src.database import models

    client, Session, dispatched, _e = api
    with Session() as s:
        _job(s, "scan")
        _body(s, _sha("a"))
        _occ(s, "scan", _sha("a"), page="https://shop.example/checkout/")
        s.commit()

    url = f"/scripts/{_sha('a')}/emulate"
    assert client.post(url, json={"referrer": "none"}).json()["status"] == "queued"
    assert client.post(url, json={"referrer": "none"}).json()["status"] == "already"
    page = client.post(url, json={"referrer": "page", "job": "scan"}).json()
    assert page["referrer"] == "https://shop.example/checkout/"
    with Session() as s:
        s.get(models.ScriptEmulation, (_sha("a"), BUILD, "none")).state = "failed"
        s.commit()
    assert client.post(url, json={"referrer": "none"}).json()["status"] == "queued"
    assert dispatched["emulation"] == [(_sha("a"), "none"), (_sha("a"), "https://shop.example/checkout/"),
                                       (_sha("a"), "none")]


def test_a_failed_analysis_can_be_retried(api):
    client, Session, dispatched, _e = api
    with Session() as s:
        _body(s, _sha("a"))
        _analysis(s, _sha("a"), state="failed", error="JSDecoder timed out after 30 s")
        s.commit()

    assert client.post(f"/scripts/{_sha('a')}/analyse").json()["status"] == "queued"
    assert client.post(f"/scripts/{_sha('a')}/analyse").json()["status"] == "already"
    assert dispatched["analysis"] == [(_sha("a"), BUILD, True)]


def test_a_text_paste_is_kept_and_analysed_ahead_of_the_batch(api):
    client, Session, dispatched, _e = api

    created = client.post("/paste", json={"text": "var a = 1;"}).json()
    page = client.get(f"/scripts/{created['sha256']}", params={"job": created["task_id"]}).json()
    assert page["job"]["kind"] == "paste"
    assert page["job"]["target_url"] == ""
    assert dispatched["analysis"] == [(created["sha256"], BUILD, True)]


def test_a_paste_over_2_mib_is_refused_naming_the_limit(api):
    client, _S, _d, _e = api
    response = client.post("/paste", json={"text": "a" * (3 * 1024 * 1024)})
    assert response.status_code == 413
    assert "2 MiB" in response.json()["detail"]


def test_a_paste_url_on_a_private_address_is_refused(api, monkeypatch):
    from mandacaru.src.api import main

    client, _S, dispatched, _e = api

    async def private(url):
        return False

    monkeypatch.setattr(main, "url_is_allowed", private)
    assert client.post("/paste", json={"url": "http://10.0.0.1/a.js"}).status_code == 400
    assert dispatched["fetch"] == []


def test_a_paste_url_is_fetched_by_the_worker(api, monkeypatch):
    from mandacaru.src.api import main

    client, _S, dispatched, _e = api

    async def public(url):
        return True

    monkeypatch.setattr(main, "url_is_allowed", public)
    created = client.post("/paste", json={"url": "https://cdn.example/app.js"}).json()
    assert dispatched["fetch"] == [(created["task_id"], "https://cdn.example/app.js")]


def test_a_failed_scan_is_partial_and_budget_stopped_loads_are_counted(api):
    client, Session, _d, _e = api
    report = {"checked": {"pages": [{"loads": [
        {"profile": "default", "state": "checked", "reason": None},
        {"profile": "googlebot", "state": "not_checked", "reason": "budget"},
        {"profile": "mobile-ios", "state": "not_checked", "reason": "budget"},
    ]}]}}
    with Session() as s:
        _job(s, "scan", status="failed", metadata={"kind": "site", "site": report})
        _body(s, _sha("a"))
        _occ(s, "scan", _sha("a"))
        s.commit()

    notes = client.get("/tasks/scan/scripts").json()["notes"]
    assert notes == {"partial": True, "missing_loads": 2, "before_scripts_were_kept": False}


def test_a_scan_from_before_scripts_were_kept_says_so(api):
    client, Session, _d, _e = api
    now = datetime.now(timezone.utc)
    with Session() as s:
        _job(s, "old", created=now - timedelta(days=3))
        _job(s, "new", created=now)
        _body(s, _sha("a"))
        _occ(s, "new", _sha("a"))
        _job(s, "empty-new", created=now + timedelta(minutes=1))
        s.commit()

    assert client.get("/tasks/old/scripts").json()["notes"]["before_scripts_were_kept"] is True
    assert client.get("/tasks/empty-new/scripts").json()["notes"]["before_scripts_were_kept"] is False


def test_tasks_page_back_with_before_in_one_select(api):
    client, Session, _d, engine = api
    now = datetime.now(timezone.utc)
    with Session() as s:
        for n in range(5):
            _job(s, f"j{n}", created=now - timedelta(minutes=n))
        s.commit()

    first = client.get("/tasks", params={"limit": 2}).json()["tasks"]
    selects = []

    def count(conn, cursor, statement, *args):
        if statement.lstrip().upper().startswith("SELECT"):
            selects.append(statement)

    event.listen(engine, "before_cursor_execute", count)
    try:
        second = client.get("/tasks", params={"limit": 2, "before": first[-1]["created_at"]}).json()["tasks"]
    finally:
        event.remove(engine, "before_cursor_execute", count)
    assert [t["task_id"] for t in first] == ["j0", "j1"]
    assert [t["task_id"] for t in second] == ["j2", "j3"]
    assert len(selects) == 1


def test_an_expired_scan_answers_410_with_its_record_and_an_unknown_one_404(api):
    from mandacaru.src.database import models

    client, Session, _d, _e = api
    with Session() as s:
        s.add(models.ExpiredScan(id="gone", kind="site", target_url="https://shop.example/",
                                 site_host="shop.example", checkout=True,
                                 created_at=datetime(2026, 11, 1, tzinfo=timezone.utc)))
        s.commit()

    for path in ("/tasks/gone/status", "/tasks/gone/results", "/tasks/gone/scripts"):
        response = client.get(path)
        assert response.status_code == 410, path
        record = response.json()["detail"]
        assert (record["kind"], record["target_url"], record["checkout"]) == ("site", "https://shop.example/", True)
        assert record["created_at"] and record["expired_at"]
    assert client.get(f"/scripts/{_sha('a')}", params={"job": "gone"}).status_code == 410
    assert client.get("/tasks/never/status").status_code == 404
    assert client.get("/tasks/never/results").status_code == 404
