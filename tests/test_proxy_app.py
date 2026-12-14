"""The QR proxy's /qr API: app checks, per-user limits, ownership, and the call to /v1."""
import dataclasses
import logging
import time
from types import SimpleNamespace

import pytest

UA = "MandacaruQRScanner/1.0"
TOKENS = {
    "tok-alice": {"sub": "100", "email": "alice@example.com", "email_verified": True},
    "tok-carol": {"sub": "300", "email": "carol@example.com", "email_verified": True},
    "tok-bob": {"sub": "200", "email": "bob@example.com", "email_verified": True},
    "tok-mallory": {"sub": "666", "email": "mallory@example.com", "email_verified": True},
}


def auth(token="tok-alice"):
    return {"Authorization": "Bearer " + token}


class FakeUpstream:
    """Stands in for Mandacaru's /v1: one scan per URL, so a repeat attaches to the same scan."""

    def __init__(self):
        self.submits = []
        self.gets = []
        self.ids = {}
        self.scans = {}
        self.next_reply = None

    def submit(self, url):
        from mandacaru.src.proxy.upstream import UpstreamReply

        self.submits.append(url)
        if self.next_reply is not None:
            reply, self.next_reply = self.next_reply, None
            return reply
        scan_id = self.ids.setdefault(url, "scan-%d" % (len(self.ids) + 1))
        self.scans.setdefault(scan_id, {"scan_id": scan_id, "status": "queued", "url": url,
                                        "submitted_at": "2026-12-13T12:00:00+00:00",
                                        "result": None, "error": None})
        return UpstreamReply(202, {"scan_id": scan_id, "status": "queued", "poll_after_seconds": 5}, None)

    def get(self, scan_id):
        from mandacaru.src.proxy.upstream import UpstreamReply

        self.gets.append(scan_id)
        if self.next_reply is not None:
            reply, self.next_reply = self.next_reply, None
            return reply
        if scan_id not in self.scans:
            return UpstreamReply(404, {"detail": "not_found"}, None)
        return UpstreamReply(200, dict(self.scans[scan_id]), None)


class FakeIntegrity:
    def __init__(self):
        self.calls = []
        self.reason = None
        self.unavailable = False

    def __call__(self, token, url):
        from mandacaru.src.proxy import integrity

        self.calls.append((token, url))
        if self.unavailable:
            raise integrity.Unavailable("down")
        return self.reason


class BrokenCounter:
    def incr(self, key, ttl_s):
        from mandacaru.src.ratelimit import LimitUnavailable
        raise LimitUnavailable("redis down")

    def get(self, key):
        from mandacaru.src.ratelimit import LimitUnavailable
        raise LimitUnavailable("redis down")


@pytest.fixture
def proxy(tmp_path):
    from fastapi.testclient import TestClient

    from mandacaru.src.proxy import app as proxy_app
    from mandacaru.src.proxy import config, google_auth, store
    from mandacaru.src.ratelimit import MemoryCounter

    Session = store.make_sessionmaker("sqlite:///" + str(tmp_path / "proxy.db"))
    with Session() as db:
        for email in ("alice@example.com", "carol@example.com", "mallory@example.com"):
            store.add_entry(db, "allow", email)
        store.add_entry(db, "block", "mallory@example.com")
        db.commit()

    h = SimpleNamespace(
        Session=Session,
        settings=config.Settings(
            google_client_ids=("client-1.apps.googleusercontent.com",),
            package_name="xyz.wafflemakers.qr",
            cert_digests=("digestOne",),
            play_integrity_credentials="/run/secrets/pi.json",
            access_mode="allowlist",
        ),
        counter=MemoryCounter(),
        upstream=FakeUpstream(),
        integrity=FakeIntegrity(),
        google_down=False,
    )

    def verify(token):
        if h.google_down:
            raise google_auth.Unavailable("no keys")
        claims = TOKENS.get(token)
        if claims is None:
            raise google_auth.AuthError("bad token")
        return dict(claims)

    o = proxy_app.app.dependency_overrides
    o[proxy_app.get_settings] = lambda: h.settings
    o[proxy_app.get_sessionmaker] = lambda: h.Session
    o[proxy_app.get_counter] = lambda: h.counter
    o[proxy_app.get_upstream] = lambda: h.upstream
    o[proxy_app.get_verifier] = lambda: verify
    o[proxy_app.get_integrity] = lambda: h.integrity
    h.client = TestClient(proxy_app.app, headers={"User-Agent": UA})

    def set_settings(**changes):
        h.settings = dataclasses.replace(h.settings, **changes)
    h.set = set_settings

    def submit(url, token="tok-alice", integrity_token="it-token"):
        headers = auth(token)
        if integrity_token is not None:
            headers["X-Play-Integrity"] = integrity_token
        return h.client.post("/qr/scans", json={"url": url}, headers=headers)
    h.submit = submit
    try:
        yield h
    finally:
        o.clear()


def _owned(h, sub=None):
    from mandacaru.src.proxy import store

    with h.Session() as db:
        rows = db.query(store.OwnedScan).all()
        return [(r.sub, r.scan_id, r.url, r.finished) for r in rows if sub is None or r.sub == sub]


def test_wrong_user_agent_is_refused_but_health_is_open(proxy):
    for ua in ("okhttp/4.12", "Mozilla/5.0", "testclient"):
        r = proxy.client.get("/qr/me", headers=dict(auth(), **{"User-Agent": ua}))
        assert r.status_code == 403
        assert r.json() == {"detail": "unsupported_client"}
    r = proxy.client.post("/qr/scans", json={"url": "https://example.com/"},
                          headers=dict(auth(), **{"User-Agent": "curl/8"}))
    assert r.status_code == 403
    assert proxy.upstream.submits == []

    r = proxy.client.get("/qr/health", headers={"User-Agent": "curl/8"})
    assert r.status_code == 200
    assert r.json() == {"status": "alive"}

    assert proxy.client.get("/qr/me", headers=auth()).status_code == 200


def test_missing_or_bad_id_token_is_401(proxy):
    for headers in ({}, {"Authorization": "Bearer nope"}, {"Authorization": "Basic tok-alice"},
                    {"Authorization": "Bearer "}):
        r = proxy.client.get("/qr/me", headers=headers)
        assert r.status_code == 401, headers
        assert r.json() == {"detail": "sign_in_required"}
    r = proxy.client.post("/qr/scans", json={"url": "https://example.com/"},
                          headers={"Authorization": "Bearer nope", "X-Play-Integrity": "it"})
    assert r.status_code == 401
    assert proxy.upstream.submits == []


def test_sign_in_not_configured_or_google_unreachable_is_503(proxy):
    proxy.set(google_client_ids=())
    r = proxy.client.get("/qr/me", headers=auth())
    assert r.status_code == 503
    assert r.json() == {"detail": "sign_in_unavailable"}
    assert int(r.headers["Retry-After"]) > 0

    proxy.set(google_client_ids=("client-1.apps.googleusercontent.com",))
    proxy.google_down = True
    r = proxy.client.get("/qr/me", headers=auth())
    assert r.status_code == 503
    assert r.json() == {"detail": "sign_in_unavailable"}
    assert int(r.headers["Retry-After"]) > 0


def test_unlisted_and_blocked_users_are_403(proxy):
    for token in ("tok-bob", "tok-mallory"):
        r = proxy.client.get("/qr/me", headers=auth(token))
        assert r.status_code == 403, token
        assert r.json() == {"detail": "not_allowed"}
        r = proxy.submit("https://example.com/", token=token)
        assert r.status_code == 403
    assert proxy.upstream.submits == []
    # Someone the proxy refuses leaves no account behind: no sub, no email.
    from mandacaru.src.proxy import store
    with proxy.Session() as db:
        assert db.query(store.User).count() == 0


def test_open_mode_admits_anyone_not_blocked(proxy):
    proxy.set(access_mode="open")
    r = proxy.client.get("/qr/me", headers=auth("tok-bob"))
    assert r.status_code == 200
    assert r.json()["email"] == "bob@example.com"
    assert proxy.client.get("/qr/me", headers=auth("tok-mallory")).status_code == 403


def test_a_first_sign_in_race_retries_the_user_lookup(proxy, monkeypatch):
    from sqlalchemy.exc import IntegrityError

    from mandacaru.src.proxy import store

    real_touch = store.touch_user
    calls = []

    def racing_touch(db, sub, email, now):
        calls.append(sub)
        if len(calls) == 1:
            # Another request for the same new user inserts the row first.
            with proxy.Session() as other:
                other.add(store.User(sub=sub, email=email, first_seen=now, last_seen=now))
                other.commit()
            raise IntegrityError("INSERT INTO users", {}, Exception("UNIQUE constraint failed: users.sub"))
        return real_touch(db, sub, email, now)

    monkeypatch.setattr(store, "touch_user", racing_touch)
    r = proxy.client.get("/qr/me", headers=auth())
    assert r.status_code == 200
    assert calls == ["100", "100"]
    with proxy.Session() as db:
        assert [u.sub for u in db.query(store.User).all()] == ["100"]


def test_non_web_qr_text_is_422(proxy):
    for text in ("WIFI:S:x;;", "tel:+15551234", "mailto:a@b.c", "geo:1,2", "example.com",
                 "ftp://example.com/", "javascript:alert(1)"):
        r = proxy.submit(text)
        assert r.status_code == 422, text
        assert r.json() == {"detail": "not_a_web_link"}
    assert proxy.upstream.submits == []
    assert proxy.integrity.calls == []


def test_overlong_url_is_422(proxy):
    url = "https://example.com/" + "a" * 2029
    assert len(url) == 2049
    r = proxy.submit(url)
    assert r.status_code == 422
    assert proxy.upstream.submits == []
    assert proxy.integrity.calls == []


def test_failed_or_missing_integrity_is_403_with_reason(proxy):
    r = proxy.submit("https://example.com/", integrity_token=None)
    assert r.status_code == 403
    assert r.json() == {"detail": "integrity_failed", "reason": "missing"}

    proxy.integrity.reason = "device_integrity"
    r = proxy.submit("https://example.com/")
    assert r.status_code == 403
    assert r.json() == {"detail": "integrity_failed", "reason": "device_integrity"}
    assert proxy.upstream.submits == []
    assert _owned(proxy) == []


def test_failed_integrity_attempts_count_against_the_scan_limit(proxy):
    # A refused attempt costs a scan, so one account can't send Google a decode per request.
    proxy.set(scans_per_hour=3)
    proxy.integrity.reason = "device_integrity"
    for _ in range(3):
        assert proxy.submit("https://example.com/").status_code == 403
    assert len(proxy.integrity.calls) == 3

    r = proxy.submit("https://example.com/")
    assert r.status_code == 429
    assert r.json()["limit"] == "scans_per_hour"
    assert len(proxy.integrity.calls) == 3  # refused before the decoder was asked
    # Every attempt is counted, the rate-limited one too (docs/api-v1.md: "refused attempts count").
    assert proxy.client.get("/qr/me", headers=auth()).json()["scans_this_hour"] == 4


def test_integrity_unavailable_or_not_configured_is_503_when_enforced(proxy):
    proxy.integrity.unavailable = True
    r = proxy.submit("https://example.com/")
    assert r.status_code == 503
    assert r.json() == {"detail": "integrity_unavailable"}
    assert int(r.headers["Retry-After"]) > 0

    proxy.integrity.unavailable = False
    proxy.set(play_integrity_credentials="")
    r = proxy.submit("https://example.com/")
    assert r.status_code == 503
    assert r.json() == {"detail": "integrity_unavailable"}
    assert proxy.upstream.submits == []


def test_integrity_not_enforced_lets_the_scan_through(proxy, caplog):
    proxy.set(play_integrity_enforce=False, max_in_flight=10)
    proxy.integrity.reason = "device_integrity"
    with caplog.at_level(logging.WARNING, logger="mandacaru.src.proxy.app"):
        r = proxy.submit("https://example.com/a", integrity_token="secret-integrity-token")
    assert r.status_code == 202
    assert "device_integrity" in caplog.text
    assert "secret-integrity-token" not in caplog.text

    r = proxy.submit("https://example.com/b", integrity_token=None)
    assert r.status_code == 202

    proxy.integrity.unavailable = True
    r = proxy.submit("https://example.com/c")
    assert r.status_code == 202

    proxy.set(play_integrity_credentials="")
    r = proxy.submit("https://example.com/d")
    assert r.status_code == 202
    assert proxy.upstream.submits == ["https://example.com/a", "https://example.com/b",
                                      "https://example.com/c", "https://example.com/d"]


def test_submit_passes_through_and_records_ownership(proxy):
    from mandacaru.src.proxy.upstream import UpstreamReply

    raw = "  HTTPS://example.com/landing?x=1 \n"
    r = proxy.submit(raw)
    assert r.status_code == 202
    assert r.json() == {"scan_id": "scan-1", "status": "queued", "poll_after_seconds": 5}
    assert proxy.upstream.submits == ["HTTPS://example.com/landing?x=1"]
    # The integrity token's request hash is over the URL exactly as the app sent it.
    assert proxy.integrity.calls == [("it-token", raw)]
    assert _owned(proxy) == [("100", "scan-1", "HTTPS://example.com/landing?x=1", False)]

    # A recent result Mandacaru reuses comes back at once and isn't in flight.
    reused = {"scan_id": "scan-9", "status": "completed",
              "result": {"verdict": "safe", "score": 0.1, "reused": True}}
    proxy.upstream.next_reply = UpstreamReply(200, reused, None)
    r = proxy.submit("https://example.org/")
    assert r.status_code == 200
    assert r.json() == reused
    assert ("100", "scan-9", "https://example.org/", True) in _owned(proxy)
    assert proxy.client.get("/qr/me", headers=auth()).json()["in_flight"] == 1


def test_the_same_url_twice_is_one_owned_scan_and_counts_once_in_flight(proxy):
    first = proxy.submit("https://example.com/")
    second = proxy.submit("https://example.com/")
    assert first.status_code == second.status_code == 202
    assert first.json()["scan_id"] == second.json()["scan_id"] == "scan-1"
    assert _owned(proxy) == [("100", "scan-1", "https://example.com/", False)]
    assert proxy.client.get("/qr/me", headers=auth()).json()["in_flight"] == 1

    # Another user attaching to the same scan owns it too.
    assert proxy.submit("https://example.com/", token="tok-carol").json()["scan_id"] == "scan-1"
    assert sorted(_owned(proxy)) == [("100", "scan-1", "https://example.com/", False),
                                     ("300", "scan-1", "https://example.com/", False)]

    # In flight stays at one, so a second URL still fits under the default of two.
    assert proxy.submit("https://example.net/").status_code == 202
    assert proxy.client.get("/qr/me", headers=auth()).json()["in_flight"] == 2


def _assert_429(r, limit, most):
    assert r.status_code == 429, r.text
    body = r.json()
    assert body["detail"] == "rate_limited"
    assert body["limit"] == limit
    wait = int(r.headers["Retry-After"])
    assert 0 < wait <= most
    assert body["retry_after"] == wait


def test_per_user_hourly_daily_and_in_flight_limits_are_429(proxy):
    from mandacaru.src.ratelimit import MemoryCounter

    proxy.set(max_in_flight=1)
    assert proxy.submit("https://example.com/1").status_code == 202
    _assert_429(proxy.submit("https://example.com/2"), "max_in_flight", 60)
    assert proxy.upstream.submits == ["https://example.com/1"]
    # Every submit counts against the hour and the day, the refused one too.
    assert proxy.client.get("/qr/me", headers=auth()).json()["scans_this_hour"] == 2
    # The scan finishing frees the slot.
    proxy.upstream.scans["scan-1"]["status"] = "completed"
    assert proxy.client.get("/qr/scans/scan-1", headers=auth()).status_code == 200
    assert proxy.submit("https://example.com/2").status_code == 202

    proxy.counter = MemoryCounter()
    proxy.set(max_in_flight=100, scans_per_hour=2)
    assert proxy.submit("https://example.com/3").status_code == 202
    assert proxy.submit("https://example.com/4").status_code == 202
    _assert_429(proxy.submit("https://example.com/5"), "scans_per_hour", 3600)
    assert "https://example.com/5" not in proxy.upstream.submits
    # Limits are per user.
    assert proxy.submit("https://example.com/5", token="tok-carol").status_code == 202

    proxy.counter = MemoryCounter()
    proxy.set(scans_per_hour=100, scans_per_day=2)
    assert proxy.submit("https://example.com/6").status_code == 202
    assert proxy.submit("https://example.com/7").status_code == 202
    _assert_429(proxy.submit("https://example.com/8"), "scans_per_day", 86400)
    assert "https://example.com/8" not in proxy.upstream.submits


def test_requests_per_minute_limit(proxy):
    proxy.set(requests_per_minute=3)
    for _ in range(3):
        assert proxy.client.get("/qr/me", headers=auth()).status_code == 200
    _assert_429(proxy.client.get("/qr/me", headers=auth()), "requests_per_minute", 60)
    _assert_429(proxy.submit("https://example.com/"), "requests_per_minute", 60)
    assert proxy.upstream.submits == []
    assert proxy.client.get("/qr/me", headers=auth("tok-carol")).status_code == 200


def test_upstream_429_and_503_pass_through_with_retry_after(proxy):
    from mandacaru.src.proxy.upstream import UpstreamReply

    limited = {"detail": "rate_limited", "limit": "probes_per_hour", "retry_after": 120}
    proxy.upstream.next_reply = UpstreamReply(429, limited, 120)
    r = proxy.submit("https://example.com/")
    assert r.status_code == 429
    assert r.json() == limited
    assert r.headers["Retry-After"] == "120"

    busy = {"detail": "busy", "retry_after": 60}
    proxy.upstream.next_reply = UpstreamReply(503, busy, 60)
    r = proxy.submit("https://example.com/")
    assert r.status_code == 503
    assert r.json() == busy
    assert r.headers["Retry-After"] == "60"
    assert _owned(proxy) == []

    assert proxy.submit("https://example.com/").status_code == 202
    proxy.upstream.next_reply = UpstreamReply(429, {"detail": "rate_limited", "limit": "reads_per_minute",
                                                    "retry_after": 7}, 7)
    r = proxy.client.get("/qr/scans/scan-1", headers=auth())
    assert r.status_code == 429
    assert r.headers["Retry-After"] == "7"


def test_upstream_refusals_reach_the_app_as_fixed_codes(proxy):
    # The app only ever sees codes docs/api-v1.md lists: /v1's free text (which names the host)
    # and its other 503 details never pass through.
    from mandacaru.src.proxy.upstream import UpstreamReply

    cases = [
        (UpstreamReply(400, {"detail": "Host 10.0.0.1 is not a public address"}, None),
         400, {"detail": "host_not_allowed"}, None),
        (UpstreamReply(422, {"detail": [{"loc": ["body", "url"], "msg": "bad", "input": "x"}]}, None),
         422, {"detail": "not_a_web_link"}, None),
        (UpstreamReply(503, {"detail": "queue_unavailable"}, 30), 503, {"detail": "upstream_unavailable"}, "30"),
        (UpstreamReply(503, {"detail": "limits_unavailable"}, 30), 503, {"detail": "upstream_unavailable"}, "30"),
        (UpstreamReply(503, {"detail": "busy", "retry_after": 60, "extra": "x"}, None),
         503, {"detail": "busy", "retry_after": 30}, "30"),
        (UpstreamReply(429, {"detail": "rate_limited", "limit": "<b>odd</b>", "retry_after": 5, "note": "x"}, 5),
         429, {"detail": "rate_limited", "limit": "service", "retry_after": 5}, "5"),
    ]
    for reply, status, body, retry in cases:
        proxy.upstream.next_reply = reply
        r = proxy.submit("http://10.0.0.1/")
        assert (r.status_code, r.json()) == (status, body), reply
        assert r.headers.get("Retry-After") == retry
    assert _owned(proxy) == []


def test_upstream_down_is_503_not_500(proxy, monkeypatch):
    import requests

    from mandacaru.src.proxy.upstream import Upstream, UpstreamReply

    def refuse(self, method, url, **kwargs):
        raise requests.ConnectionError("connection refused")

    monkeypatch.setattr(requests.Session, "request", refuse)
    proxy.upstream = Upstream("http://caddy:8080", "mk_abcdefgh_secret")
    r = proxy.submit("https://example.com/")
    assert r.status_code == 503
    assert r.json() == {"detail": "upstream_unavailable"}
    assert r.headers["Retry-After"] == "30"
    assert _owned(proxy) == []

    # The proxy's own key refused upstream is not the user's sign-in failing.
    proxy.upstream = FakeUpstream()
    proxy.upstream.next_reply = UpstreamReply(401, {"detail": "invalid_key"}, None)
    r = proxy.submit("https://example.com/")
    assert r.status_code == 503
    assert r.json() == {"detail": "upstream_unavailable"}
    assert r.headers["Retry-After"] == "30"

    assert proxy.submit("https://example.com/").status_code == 202
    proxy.upstream.next_reply = UpstreamReply(503, {"detail": "upstream_unavailable"}, 30)
    r = proxy.client.get("/qr/scans/scan-1", headers=auth())
    assert r.status_code == 503
    assert r.headers["Retry-After"] == "30"


def test_redis_down_is_503_not_500(proxy):
    proxy.counter = BrokenCounter()
    for r in (proxy.client.get("/qr/me", headers=auth()), proxy.submit("https://example.com/"),
              proxy.client.get("/qr/scans/scan-1", headers=auth())):
        assert r.status_code == 503
        assert r.json() == {"detail": "limits_unavailable"}
        assert r.headers["Retry-After"] == "30"
    assert proxy.upstream.submits == []


def test_database_down_is_503_not_500(proxy, tmp_path):
    # Postgres unreachable (here: a database file in a folder that doesn't exist) is a 503 with
    # Retry-After, as a Redis outage is, so the app is told to try again instead of failing.
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    proxy.Session = sessionmaker(bind=create_engine("sqlite:///" + str(tmp_path / "missing" / "proxy.db")),
                                 expire_on_commit=False)
    for r in (proxy.client.get("/qr/me", headers=auth()), proxy.submit("https://example.com/"),
              proxy.client.get("/qr/scans/scan-1", headers=auth()),
              proxy.client.delete("/qr/me", headers=auth())):
        assert r.status_code == 503, r.text
        assert r.json() == {"detail": "database_unavailable"}
        assert r.headers["Retry-After"] == "30"
    assert proxy.upstream.submits == []


def test_poll_needs_ownership_and_marks_finished(proxy):
    assert proxy.submit("https://example.com/").json()["scan_id"] == "scan-1"

    r = proxy.client.get("/qr/scans/scan-1", headers=auth("tok-carol"))
    assert r.status_code == 404
    assert r.json() == {"detail": "not_found"}
    assert proxy.upstream.gets == []

    proxy.upstream.scans["scan-1"]["status"] = "running"
    r = proxy.client.get("/qr/scans/scan-1", headers=auth())
    assert r.status_code == 200
    assert r.json() == {"scan_id": "scan-1", "status": "running", "result": None, "error": None}
    assert _owned(proxy)[0][3] is False

    result = {"verdict": "suspicious", "score": 0.5, "final_url": "https://example.com/x",
              "redirect_count": 1, "cloaking": False, "decisive": [], "findings": ["f"],
              "scanned_at": "2026-12-13T12:01:00+00:00", "reused": False}
    proxy.upstream.scans["scan-1"].update(status="completed", result=result)
    r = proxy.client.get("/qr/scans/scan-1", headers=auth())
    assert r.status_code == 200
    assert r.json() == {"scan_id": "scan-1", "status": "completed", "result": result, "error": None}
    assert _owned(proxy) == [("100", "scan-1", "https://example.com/", True)]
    assert proxy.client.get("/qr/me", headers=auth()).json()["in_flight"] == 0

    assert proxy.submit("https://example.net/").json()["scan_id"] == "scan-2"
    proxy.upstream.scans["scan-2"].update(status="failed", error="The scan could not be completed.")
    r = proxy.client.get("/qr/scans/scan-2", headers=auth())
    assert r.json()["error"] == "The scan could not be completed."
    assert proxy.client.get("/qr/me", headers=auth()).json()["in_flight"] == 0


def test_poll_of_a_scan_retention_deleted_is_404(proxy):
    assert proxy.submit("https://example.com/").json()["scan_id"] == "scan-1"
    del proxy.upstream.scans["scan-1"]
    r = proxy.client.get("/qr/scans/scan-1", headers=auth())
    assert r.status_code == 404
    assert r.json() == {"detail": "not_found"}
    assert proxy.upstream.gets == ["scan-1"]


def test_me_and_delete_me(proxy):
    from mandacaru.src.proxy import store

    r = proxy.client.get("/qr/me", headers=auth())
    assert r.status_code == 200
    assert r.json() == {
        "email": "alice@example.com",
        "limits": {"scans_per_hour": 30, "scans_per_day": 200, "max_in_flight": 2,
                   "requests_per_minute": 60},
        "in_flight": 0, "scans_this_hour": 0, "scans_today": 0,
    }
    assert proxy.submit("https://example.com/").status_code == 202
    body = proxy.client.get("/qr/me", headers=auth()).json()
    assert (body["in_flight"], body["scans_this_hour"], body["scans_today"]) == (1, 1, 1)

    r = proxy.client.delete("/qr/me", headers=auth())
    assert r.status_code == 204
    with proxy.Session() as db:
        assert db.get(store.User, "100") is None
        assert db.query(store.OwnedScan).count() == 0
        assert ("allow", "alice@example.com") in [(e.kind, e.value) for e in store.list_entries(db)]

    r = proxy.client.get("/qr/me", headers=auth())
    assert r.status_code == 200
    assert r.json()["in_flight"] == 0
    assert proxy.client.get("/qr/scans/scan-1", headers=auth()).status_code == 404


def test_purge_once_commits_and_survives_errors(tmp_path, caplog):
    import datetime

    from mandacaru.src.proxy import app as proxy_app
    from mandacaru.src.proxy import store

    Session = store.make_sessionmaker("sqlite:///" + str(tmp_path / "proxy.db"))
    now = datetime.datetime(2026, 12, 13, 12, 0, tzinfo=datetime.timezone.utc)
    with Session() as db:
        store.own(db, "100", "old", "https://example.com/old", now - datetime.timedelta(days=31))
        store.own(db, "100", "new", "https://example.com/new", now - datetime.timedelta(days=1))
        db.commit()

    assert proxy_app.purge_once(Session, 30, now) == 1
    with Session() as db:
        assert [r.scan_id for r in db.query(store.OwnedScan).all()] == ["new"]

    def broken():
        raise RuntimeError("database gone")

    with caplog.at_level(logging.ERROR, logger="mandacaru.src.proxy.app"):
        assert proxy_app.purge_once(broken, 30, now) == 0
    assert "database gone" in caplog.text


def test_the_real_integrity_check_hashes_the_url_as_sent(monkeypatch):
    import hashlib

    from mandacaru.src.proxy import app as proxy_app
    from mandacaru.src.proxy import config, integrity

    settings = config.Settings(package_name="xyz.wafflemakers.qr", cert_digests=("digestOne",),
                               play_integrity_credentials="/run/secrets/pi.json",
                               play_integrity_max_age_s=300)
    sent = " https://example.com/a?b=1\n"
    decoded = []
    state = {"raise": None}

    def fake_decode(token, package, credentials_path):
        decoded.append((token, package, credentials_path))
        if state["raise"] is not None:
            raise state["raise"]
        return {
            "requestDetails": {"requestPackageName": "xyz.wafflemakers.qr",
                               "requestHash": hashlib.sha256(sent.encode("utf-8")).hexdigest(),
                               "timestampMillis": str(int(time.time() * 1000) - 5000)},
            "appIntegrity": {"appRecognitionVerdict": "PLAY_RECOGNIZED",
                             "packageName": "xyz.wafflemakers.qr",
                             "certificateSha256Digest": ["digestOne"]},
            "deviceIntegrity": {"deviceRecognitionVerdict": ["MEETS_DEVICE_INTEGRITY"]},
        }

    monkeypatch.setattr(integrity, "decode", fake_decode)
    check = proxy_app.get_integrity(settings)
    assert check("it-token", sent) is None
    assert decoded[-1] == ("it-token", "xyz.wafflemakers.qr", "/run/secrets/pi.json")
    assert check("it-token", sent.strip()) == "request_hash_mismatch"

    state["raise"] = integrity.Invalid("refused")
    assert check("it-token", sent) == "invalid_token"
    state["raise"] = integrity.Unavailable("down")
    with pytest.raises(integrity.Unavailable):
        check("it-token", sent)


def test_the_real_verifier_passes_every_client_id(monkeypatch):
    from mandacaru.src.proxy import app as proxy_app
    from mandacaru.src.proxy import config, google_auth

    seen = []

    def fake_verify(token, audiences):
        seen.append((token, audiences))
        return {"sub": "100", "email": "alice@example.com", "email_verified": True}

    monkeypatch.setattr(google_auth, "verify_id_token", fake_verify)
    verify = proxy_app.get_verifier(config.Settings(google_client_ids=("a", "b")))
    assert verify("id-token")["sub"] == "100"
    assert seen == [("id-token", ["a", "b"])]


def test_the_lifespan_runs_a_purge_pass_and_stops_cleanly(monkeypatch):
    from fastapi.testclient import TestClient

    from mandacaru.src.proxy import app as proxy_app

    passes = []
    monkeypatch.setattr(proxy_app, "_purge_now", lambda: passes.append(1))
    with TestClient(proxy_app.app) as client:
        assert client.get("/qr/health").status_code == 200
        deadline = time.time() + 2
        while not passes and time.time() < deadline:
            time.sleep(0.01)
    assert passes == [1]


def test_upstream_sends_the_client_key_and_times_out_in_10s(monkeypatch):
    import requests

    from mandacaru.src.proxy.upstream import Upstream, UpstreamReply

    calls = []
    answers = []

    class FakeResponse:
        def __init__(self, status, body, headers=None):
            self.status_code = status
            self._body = body
            self.headers = headers or {}

        def json(self):
            if isinstance(self._body, Exception):
                raise self._body
            return self._body

    def fake_request(self, method, url, **kwargs):
        calls.append((method, url, kwargs))
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(requests.Session, "request", fake_request)
    up = Upstream("http://caddy:8080/", "mk_abcdefgh_secret")

    answers.append(FakeResponse(202, {"scan_id": "s1", "status": "queued", "poll_after_seconds": 5}))
    assert up.submit("https://example.com/") == UpstreamReply(
        202, {"scan_id": "s1", "status": "queued", "poll_after_seconds": 5}, None)
    method, url, kwargs = calls[-1]
    assert (method, url) == ("POST", "http://caddy:8080/v1/scans")
    assert kwargs["json"] == {"url": "https://example.com/"}
    assert kwargs["headers"]["Authorization"] == "Bearer mk_abcdefgh_secret"
    assert kwargs["timeout"] == 10

    answers.append(FakeResponse(429, {"detail": "rate_limited"}, {"Retry-After": "17"}))
    assert up.get("s1") == UpstreamReply(429, {"detail": "rate_limited"}, 17)
    method, url, kwargs = calls[-1]
    assert (method, url) == ("GET", "http://caddy:8080/v1/scans/s1")
    assert kwargs["headers"]["Authorization"] == "Bearer mk_abcdefgh_secret"
    assert kwargs["timeout"] == 10

    down = UpstreamReply(503, {"detail": "upstream_unavailable"}, 30)
    answers.append(requests.Timeout("read timed out"))
    assert up.get("s1") == down
    answers.append(requests.ConnectionError("refused"))
    assert up.submit("https://example.com/") == down
    # A proxy's error page in front of a stopped API is no JSON answer from Mandacaru.
    answers.append(FakeResponse(502, ValueError("not json")))
    assert up.get("s1") == down
