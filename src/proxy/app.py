"""The QR proxy's API for the MandacaruQRScanner Android app, under `/qr`.

Every request but `GET /qr/health` must come from the app's user agent, carry a Google ID token
for an allowed user, and fit the user's requests-per-minute limit. `POST /qr/scans` also needs a
Play Integrity token whose request hash is the submitted URL, and fits the user's scans per hour,
per day and in flight; it then submits the URL to Mandacaru's `/v1` with the proxy's own client
key and records that the user owns the scan. Reads answer only for scans the user owns.

Mandacaru never learns who the app user is. Ownership rows are purged after `QR_RETENTION_DAYS`
by an hourly loop in the lifespan.

Database sessions are short: one for sign-in, one before and one after the call to Mandacaru,
so no connection is held while waiting on `/v1`. The store never commits; this module does.
"""
import asyncio
import datetime
import functools
import logging
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional

from fastapi import APIRouter, Depends, FastAPI, Header, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError, InterfaceError, OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError
from sqlalchemy.orm import sessionmaker

from .. import ratelimit
from . import google_auth, integrity, store
from .config import Settings, load_settings
from .upstream import Upstream, UpstreamReply

logger = logging.getLogger(__name__)

RETRY_S = 30
PURGE_INTERVAL_S = 3600
HOUR_S = 3600
DAY_S = 86400
MINUTE_S = 60
FINISHED = ("completed", "failed")
HEALTH_PATH = "/qr/health"

NOT_FOUND = {"detail": "not_found"}
SIGN_IN_REQUIRED = {"detail": "sign_in_required"}
UPSTREAM_UNAVAILABLE = {"detail": "upstream_unavailable"}


# Counter names, shared by the limit checks and /qr/me.
def _requests_counter(sub: str) -> str:
    return "qr:" + sub + ":req"


def _hour_counter(sub: str) -> str:
    return "qr:" + sub + ":scans_hour"


def _day_counter(sub: str) -> str:
    return "qr:" + sub + ":scans_day"


class Refusal(Exception):
    """An answer other than success: a status, a flat JSON body and an optional Retry-After."""

    def __init__(self, status: int, body: Dict[str, Any], retry_after: Optional[int] = None):
        super().__init__(body.get("detail"))
        self.status = status
        self.body = body
        self.retry_after = retry_after


def _json(status: int, body: Dict[str, Any], retry_after: Optional[int] = None) -> JSONResponse:
    headers = {"Retry-After": str(retry_after)} if retry_after is not None else None
    return JSONResponse(body, status_code=status, headers=headers)


def _rate_limited(limit: str, wait: int) -> Refusal:
    return Refusal(429, {"detail": "rate_limited", "limit": limit, "retry_after": wait}, wait)


# --- dependencies (all overridable in tests) ---

@functools.lru_cache(maxsize=1)
def get_settings() -> Settings:
    return load_settings()


@functools.lru_cache(maxsize=4)
def _sessionmaker_for(url: str) -> sessionmaker:
    return store.make_sessionmaker(url)


@functools.lru_cache(maxsize=4)
def _counter_for(url: str) -> ratelimit.RedisCounter:
    return ratelimit.RedisCounter(url)


@functools.lru_cache(maxsize=4)
def _upstream_for(base: str, key: str) -> Upstream:
    return Upstream(base, key)


def get_sessionmaker(settings: Settings = Depends(get_settings)) -> sessionmaker:
    if not settings.proxy_database_url:
        raise Refusal(503, {"detail": "not_configured"}, RETRY_S)
    return _sessionmaker_for(settings.proxy_database_url)


def get_counter(settings: Settings = Depends(get_settings)):
    if not settings.proxy_redis_url:
        raise Refusal(503, {"detail": "limits_unavailable"}, RETRY_S)
    return _counter_for(settings.proxy_redis_url)


def get_upstream(settings: Settings = Depends(get_settings)) -> Upstream:
    return _upstream_for(settings.mandacaru_api_base, settings.mandacaru_client_key)


def get_verifier(settings: Settings = Depends(get_settings)) -> Callable[[str], Dict[str, Any]]:
    """Google ID token → claims; raises `google_auth.AuthError` / `google_auth.Unavailable`."""
    audiences = list(settings.google_client_ids)

    def verify(token: str) -> Dict[str, Any]:
        return google_auth.verify_id_token(token, audiences)
    return verify


def get_integrity(settings: Settings = Depends(get_settings)) -> Callable[[str, str], Optional[str]]:
    """(integrity token, URL as sent) → None when it passes, else a reason.

    Raises `integrity.Unavailable` when Google can't decode it right now.
    """
    def check(token: str, url: str) -> Optional[str]:
        try:
            payload = integrity.decode(token, settings.package_name,
                                       settings.play_integrity_credentials)
        except integrity.Invalid:
            return "invalid_token"
        now_ms = int(store.utcnow().timestamp() * 1000)
        return integrity.check(
            payload, package=settings.package_name, cert_digests=list(settings.cert_digests),
            expected_hash=integrity.request_hash(url), now_ms=now_ms,
            max_age_ms=settings.play_integrity_max_age_s * 1000)
    return check


@dataclass(frozen=True)
class AppUser:
    sub: str
    email: Optional[str]


def _bearer(authorization: Optional[str]) -> str:
    scheme, _, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer":
        return ""
    return token.strip()


def _touch_and_check(make_session: sessionmaker, mode: str, sub: str, email: Optional[str]) -> bool:
    # Access first: someone the proxy refuses leaves no user row (sub, email) behind.
    with make_session.begin() as db:
        if not store.is_allowed(db, mode, sub, email):
            return False
        store.touch_user(db, sub, email, store.utcnow())
        return True


def _charge(counter, name: str, limit: int, window_s: int, label: str) -> None:
    wait = ratelimit.hit(counter, name, limit, window_s)
    if wait is not None:
        raise _rate_limited(label, wait)


def current_user(
    authorization: Optional[str] = Header(None),
    settings: Settings = Depends(get_settings),
    make_session: sessionmaker = Depends(get_sessionmaker),
    counter=Depends(get_counter),
    verify: Callable[[str], Dict[str, Any]] = Depends(get_verifier),
) -> AppUser:
    if not settings.google_ready:
        raise Refusal(503, {"detail": "sign_in_unavailable"}, RETRY_S)
    token = _bearer(authorization)
    if not token:
        raise Refusal(401, SIGN_IN_REQUIRED)
    try:
        claims = verify(token)
    except google_auth.AuthError:
        raise Refusal(401, SIGN_IN_REQUIRED)
    except google_auth.Unavailable:
        raise Refusal(503, {"detail": "sign_in_unavailable"}, RETRY_S)
    sub = str(claims["sub"])
    email = claims.get("email")
    try:
        allowed = _touch_and_check(make_session, settings.access_mode, sub, email)
    except IntegrityError:
        # Two first requests from a new user raced to insert the row and the other one won;
        # this transaction was rolled back, so look the user up again.
        allowed = _touch_and_check(make_session, settings.access_mode, sub, email)
    if not allowed:
        raise Refusal(403, {"detail": "not_allowed"})
    _charge(counter, _requests_counter(sub), settings.requests_per_minute, MINUTE_S,
            "requests_per_minute")
    return AppUser(sub=sub, email=email)


# --- app ---

def purge_once(make_session: Callable[[], Any], days: int,
               now: Optional[datetime.datetime] = None) -> int:
    """Delete ownership rows past the retention window; errors are logged and give 0."""
    try:
        db = make_session()
        try:
            removed = store.purge(db, now or store.utcnow(), days)
            db.commit()
            return removed
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
    except Exception:
        logger.exception("purging old scan ownership failed")
        return 0


def _purge_now() -> None:
    settings = get_settings()
    if not settings.proxy_database_url:
        return
    removed = purge_once(_sessionmaker_for(settings.proxy_database_url), settings.retention_days)
    if removed:
        logger.info("purged %d scan ownership rows older than %d days", removed,
                    settings.retention_days)


async def _purge_loop() -> None:
    while True:
        try:
            await run_in_threadpool(_purge_now)
        except Exception:
            logger.exception("purging old scan ownership failed")
        await asyncio.sleep(PURGE_INTERVAL_S)


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(_purge_loop())
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


app = FastAPI(title="Mandacaru QR proxy", lifespan=lifespan)


@app.exception_handler(Refusal)
async def _refusal(request: Request, exc: Refusal) -> JSONResponse:
    return _json(exc.status, exc.body, exc.retry_after)


@app.exception_handler(ratelimit.LimitUnavailable)
async def _limits_unavailable(request: Request, exc: ratelimit.LimitUnavailable) -> JSONResponse:
    return _json(503, {"detail": "limits_unavailable"}, RETRY_S)


# Postgres unreachable, a dropped connection or an exhausted pool: an outage the app should
# retry, as with Redis. Other database errors (a constraint, a missing table) stay 500s: bugs.
@app.exception_handler(OperationalError)
@app.exception_handler(InterfaceError)
@app.exception_handler(PoolTimeoutError)
async def _database_unavailable(request: Request, exc: Exception) -> JSONResponse:
    logger.error("Proxy database unavailable: %s", type(exc).__name__)
    return _json(503, {"detail": "database_unavailable"}, RETRY_S)


@app.middleware("http")
async def _app_user_agent_only(request: Request, call_next):
    # A noise filter, not security: anyone can send this User-Agent. It keeps crawlers and
    # stray browsers off the sign-in and limit checks; the ID token and Play Integrity are
    # what actually stand between the internet and Mandacaru.
    if not (request.method == "GET" and request.url.path == HEALTH_PATH):
        overrides = request.app.dependency_overrides
        settings = overrides.get(get_settings, get_settings)()
        if not request.headers.get("user-agent", "").startswith(settings.ua_prefix):
            return _json(403, {"detail": "unsupported_client"})
    return await call_next(request)


@app.get(HEALTH_PATH)
async def health() -> Dict[str, str]:
    return {"status": "alive"}


router = APIRouter(prefix="/qr")


class ScanRequest(BaseModel):
    url: str = Field(..., max_length=2048)


def _check_integrity(settings: Settings, check: Callable[[str, str], Optional[str]],
                     token: Optional[str], url: str) -> None:
    enforce = settings.play_integrity_enforce
    if not settings.integrity_ready:
        if enforce:
            raise Refusal(503, {"detail": "integrity_unavailable"}, RETRY_S)
        logger.warning("Play Integrity isn't configured; not enforced, so the scan goes ahead")
        return
    if not token:
        reason: Optional[str] = "missing"
    else:
        try:
            reason = check(token, url)
        except integrity.Unavailable:
            if enforce:
                raise Refusal(503, {"detail": "integrity_unavailable"}, RETRY_S)
            logger.warning("Play Integrity couldn't be reached; not enforced, so the scan goes ahead")
            return
    if reason is None:
        return
    if enforce:
        raise Refusal(403, {"detail": "integrity_failed", "reason": reason})
    logger.warning("Play Integrity check failed (%s); not enforced, so the scan goes ahead", reason)


# The /v1 limit names a relayed 429 may carry; anything else is reported as "service".
V1_LIMITS = ("submits_per_minute", "reads_per_minute", "max_in_flight", "probes_per_hour")


def _relay(reply: UpstreamReply, passed: tuple) -> JSONResponse:
    """Turn an upstream refusal the app can act on into one of the fixed bodies docs/api-v1.md
    lists for /qr; anything else is 503 upstream_unavailable. Nothing of /v1's body passes as
    text: its 400 names the host, and its other 503 details aren't the app's to act on."""
    retry = reply.retry_after if reply.retry_after is not None else RETRY_S
    if reply.status in passed:
        if reply.status == 400:
            return _json(400, {"detail": "host_not_allowed"})
        if reply.status == 422:
            return _json(422, {"detail": "not_a_web_link"})
        if reply.status == 429:
            limit = reply.body.get("limit")
            return _json(429, {"detail": "rate_limited", "limit": limit if limit in V1_LIMITS else "service",
                               "retry_after": retry}, retry)
        if reply.status == 503 and reply.body.get("detail") == "busy":
            return _json(503, {"detail": "busy", "retry_after": retry}, retry)
        if reply.status == 503:
            logger.warning("Mandacaru's /v1 is unavailable (%s)", str(reply.body.get("detail"))[:100])
            return _json(503, UPSTREAM_UNAVAILABLE, retry)
    logger.error("Mandacaru's /v1 answered %d", reply.status)
    return _json(503, UPSTREAM_UNAVAILABLE, RETRY_S)


@router.post("/scans")
def submit_scan(
    body: ScanRequest,
    user: AppUser = Depends(current_user),
    x_play_integrity: Optional[str] = Header(None),
    settings: Settings = Depends(get_settings),
    make_session: sessionmaker = Depends(get_sessionmaker),
    counter=Depends(get_counter),
    upstream: Upstream = Depends(get_upstream),
    check: Callable[[str, str], Optional[str]] = Depends(get_integrity),
):
    sent_url = body.url
    url = sent_url.strip()
    if not url.lower().startswith(("http://", "https://")):
        raise Refusal(422, {"detail": "not_a_web_link"})
    # Charged before the integrity check, so every attempt (a refused one too) costs a scan and
    # one account can't spend the project's Play Integrity decode quota at the request rate.
    _charge(counter, _hour_counter(user.sub), settings.scans_per_hour, HOUR_S, "scans_per_hour")
    _charge(counter, _day_counter(user.sub), settings.scans_per_day, DAY_S, "scans_per_day")
    _check_integrity(settings, check, x_play_integrity, sent_url)

    with make_session() as db:
        busy = store.in_flight(db, user.sub, store.utcnow())
    if busy >= settings.max_in_flight:
        raise _rate_limited("max_in_flight", RETRY_S)

    reply = upstream.submit(url)
    if reply.status not in (200, 202):
        return _relay(reply, (400, 422, 429, 503))
    scan_id = reply.body.get("scan_id")
    if not isinstance(scan_id, str) or not scan_id:
        logger.error("Mandacaru's /v1 accepted a scan without a scan_id")
        return _json(503, UPSTREAM_UNAVAILABLE, RETRY_S)
    with make_session.begin() as db:
        # A second submit that attached to a scan this user already owns adds nothing.
        store.own(db, user.sub, scan_id, url, store.utcnow())
        if reply.body.get("status") in FINISHED:
            store.mark_finished(db, user.sub, scan_id)
    return _json(reply.status, reply.body)


@router.get("/scans/{scan_id}")
def read_scan(
    scan_id: str,
    user: AppUser = Depends(current_user),
    make_session: sessionmaker = Depends(get_sessionmaker),
    upstream: Upstream = Depends(get_upstream),
):
    with make_session() as db:
        row = store.owns(db, user.sub, scan_id)
        was_finished = row is not None and row.finished
    if row is None:
        raise Refusal(404, NOT_FOUND)
    reply = upstream.get(scan_id)
    if reply.status == 404:
        raise Refusal(404, NOT_FOUND)
    if reply.status != 200:
        return _relay(reply, (429, 503))
    status = reply.body.get("status")
    if status in FINISHED and not was_finished:
        with make_session.begin() as db:
            store.mark_finished(db, user.sub, scan_id)
    return {
        "scan_id": reply.body.get("scan_id", scan_id),
        "status": status,
        "result": reply.body.get("result"),
        "error": reply.body.get("error"),
    }


@router.get("/me")
def me(
    user: AppUser = Depends(current_user),
    settings: Settings = Depends(get_settings),
    make_session: sessionmaker = Depends(get_sessionmaker),
    counter=Depends(get_counter),
):
    with make_session() as db:
        busy = store.in_flight(db, user.sub, store.utcnow())
    return {
        "email": user.email,
        "limits": {
            "scans_per_hour": settings.scans_per_hour,
            "scans_per_day": settings.scans_per_day,
            "max_in_flight": settings.max_in_flight,
            "requests_per_minute": settings.requests_per_minute,
        },
        "in_flight": busy,
        "scans_this_hour": ratelimit.peek(counter, _hour_counter(user.sub), HOUR_S),
        "scans_today": ratelimit.peek(counter, _day_counter(user.sub), DAY_S),
    }


@router.delete("/me", status_code=204)
def delete_me(
    user: AppUser = Depends(current_user),
    make_session: sessionmaker = Depends(get_sessionmaker),
) -> Response:
    with make_session.begin() as db:
        store.delete_user(db, user.sub)
    return Response(status_code=204)


app.include_router(router)
