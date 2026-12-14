"""The QR proxy against the real /v1 app (not a stand-in): the two were built side by side, so
this pins that what /v1 answers is what the proxy expects. SQLite and in-memory counters on both
sides; no Postgres, Redis or browser."""
import pytest

from test_proxy_app import auth, proxy  # noqa: F401 (fixtures)
from test_v1 import _finish, counter, db, keys, sent  # noqa: F401 (fixtures)


@pytest.fixture
def wired(proxy, db, counter, sent, keys):  # noqa: F811
    """The proxy's upstream is Mandacaru's own app, called with client alpha's key."""
    from fastapi.testclient import TestClient

    from mandacaru.src.api import main
    from mandacaru.src.proxy.upstream import Upstream

    upstream = Upstream("http://testserver", keys["alpha"])
    upstream._session = TestClient(main.app)  # no `with`: no lifespan (real DB init, sweeper)
    proxy.upstream = upstream
    _engine, Session = db
    proxy.v1_session = Session
    proxy.sent = sent
    return proxy


def test_a_scan_goes_through_v1_and_its_verdict_comes_back(wired):
    r = wired.submit("http://8.8.8.8/qr-poster")
    assert r.status_code == 202, r.text
    scan_id = r.json()["scan_id"]
    assert r.json()["status"] == "queued"
    assert [args[1:] for args in wired.sent] == [("http://8.8.8.8/qr-poster", "mobile-android", None, True)]

    r = wired.client.get("/qr/scans/" + scan_id, headers=auth())
    assert r.status_code == 200
    assert r.json() == {"scan_id": scan_id, "status": "queued", "result": None, "error": None}

    _finish(wired.v1_session, scan_id, 0.9)
    r = wired.client.get("/qr/scans/" + scan_id, headers=auth())
    body = r.json()
    assert body["status"] == "completed"
    assert body["result"]["verdict"] == "malicious"
    assert body["result"]["reused"] is False

    # Another tester scanning the same poster gets the result at once, from the same probe.
    r = wired.submit("http://8.8.8.8/qr-poster", token="tok-carol")
    assert r.status_code == 200, r.text
    assert r.json()["scan_id"] == scan_id
    assert r.json()["result"]["verdict"] == "malicious"
    assert len(wired.sent) == 1
    # Both may read it now; a scan id nobody here asked for is 404 from the proxy itself.
    assert wired.client.get("/qr/scans/" + scan_id, headers=auth("tok-carol")).status_code == 200
    assert wired.client.get("/qr/scans/not-a-scan", headers=auth()).status_code == 404


def test_a_failed_probe_reads_as_unknown_with_a_fixed_message(wired):
    scan_id = wired.submit("http://8.8.8.8/dead").json()["scan_id"]
    _finish(wired.v1_session, scan_id, None, status="failed")
    body = wired.client.get("/qr/scans/" + scan_id, headers=auth()).json()
    assert body["status"] == "failed"
    assert body["result"]["verdict"] == "unknown"
    assert body["error"] == "The scan could not be completed."


def test_v1_refusals_reach_the_app_as_the_app_can_act_on_them(wired):
    from mandacaru.src.api.clients import revoke_client, set_limits

    with wired.v1_session() as s:
        set_limits(s, "alpha", max_in_flight=1)
        s.commit()
    wired.set(max_in_flight=5)
    assert wired.submit("http://8.8.8.8/one").status_code == 202
    r = wired.submit("http://8.8.8.8/two")
    assert r.status_code == 429
    assert r.json() == {"detail": "rate_limited", "limit": "max_in_flight", "retry_after": 30}
    assert r.headers["Retry-After"] == "30"

    # /v1's free-text 400 for a private host reaches the app as a fixed code, never the text.
    r = wired.submit("http://10.0.0.1/router")
    assert r.status_code == 400
    assert r.json() == {"detail": "host_not_allowed"}

    # A key Mandacaru no longer accepts is the operator's problem, not the user's: 503.
    with wired.v1_session() as s:
        revoke_client(s, "alpha")
        s.commit()
    r = wired.submit("http://8.8.8.8/three")
    assert r.status_code == 503
    assert r.json() == {"detail": "upstream_unavailable"}
