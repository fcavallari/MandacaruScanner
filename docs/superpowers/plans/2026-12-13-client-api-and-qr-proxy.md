# Client API and QR Proxy Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give Mandacaru an authenticated, rate-limited client API (`/v1`) for URL probes, and an app-facing proxy (`/qr`) that the MandacaruQRScanner Android app calls with Google sign-in and Play Integrity.

**Architecture:** `/v1` is a new FastAPI router in the existing `api` service: per-client keys hashed in Postgres, per-client limits (Redis fixed windows plus Postgres counts), per-client scan visibility through a `client_scans` table, and reuse of recent results. The proxy is a separate FastAPI app (`src/proxy/`) in its own container, on its own Docker network with its own Redis and Postgres, and reaches Mandacaru only through Caddy's `/v1`. It verifies Google ID tokens and Play Integrity tokens, applies per-user limits, and passes the compact verdict to the app.

**Tech Stack:** Python, FastAPI, SQLAlchemy 2, Alembic, Celery, Redis (`redis` client, already installed via `celery[redis]`), Postgres 15, `google-auth` + `requests` (new), Docker Compose, Caddy 2.8.

**Spec:** `docs/superpowers/specs/2026-12-13-client-api-and-qr-proxy-design.md` (git-ignored on purpose; read it from the main checkout if a worktree lacks it, never force-add it).

## Global Constraints

- Handlers that touch the DB or broker are plain `def`; an `async def` handler does only the DNS check and runs the rest through `run_in_threadpool`.
- `/v1` URL validation is exactly `POST /scan`'s: no scheme → `https://`, explicit scheme lowercased and must be http/https, then the public-host check (400). Plus `max_length=2048` on the URL.
- `/v1` probes: profile `mobile-android`, `compare=True`. No profile field in the v1 request body.
- Verdict thresholds: `>= 0.75` malicious, `>= 0.4` suspicious, else safe (mirrors `frontend/src/lib/format.ts` `verdictOf`). Values: `safe`, `suspicious`, `malicious`, `unknown`.
- `/v1` defaults: in-flight probes 5, new probes per hour 200, submissions per minute 120, reads per minute 1200, `MAX_QUEUE_DEPTH_FOR_CLIENTS` 20, `REUSE_WINDOW_MINUTES` 30.
- Proxy beta defaults per user: 30 scans/hour, 200 scans/day, 2 in flight, 60 requests/minute.
- Key format `mk_<8-char prefix>_<secret>`; only the SHA-256 hex of the whole key is stored; compare with `hmac.compare_digest`.
- A scan another client owns answers `404`, never `403`.
- Mandacaru never stores app users' identities. The proxy stores Google `sub`, email (only for allow/block lists), first/last seen.
- Proxy ownership rows are deleted after 30 days. `DELETE /qr/me` removes the user and their ownership rows; allow/block entries survive it.
- User-agent check (`MandacaruQRScanner/` prefix) is a noise filter; say so in a code comment.
- Alembic is the source of truth; new tables and columns are written with `IF NOT EXISTS` so `create_all` at API startup and the migration agree (see `alembic/versions/0003_site_host.py`, `0004_script_store.py`).
- Tests import inside each test function (CLAUDE.md "Import path"). Run tests with `/usr/bin/python3 -m pytest <absolute path>`; run git as `git -C /Users/fioa8c/WORK/MandacaruScanner/pnakotic …`. No `cd … &&`.
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. QR text that isn't a web link (`WIFI:S:x;;`, `tel:+1…`, `mailto:`, `geo:`) → the proxy answers `422` `{"detail": "not_a_web_link"}`, never 500 (Task 11).
2. A URL longer than 2048 characters (QR codes hold ~4 KB) → `422` from `/v1` and from the proxy (Tasks 5, 11).
3. Redis down → `/v1` and the proxy answer `503` with `Retry-After`, never 500 (Tasks 4, 7, 11).
4. Mandacaru unreachable or slow from the proxy → `503` with `Retry-After` within the 10 s upstream timeout (Task 11).
5. Polling a scan that retention deleted → `/v1` `404`, the proxy `404` (Tasks 5, 11).

---

### Task 1: Shared probe helpers out of `main.py`

Pure refactor so `/v1` can reuse validation and serialisation without importing `main` (circular import).

**Files:**
- Create: `src/api/common.py`
- Modify: `src/api/main.py` (move `_SCHEME`, the body of `ScanRequest._default_https`, `_assert_public_host`, `serialize_result`)
- Test: `tests/test_api.py` (existing, unchanged)

**Interfaces:**
- Produces:
  - `common.PROBE_URL_PATTERN = r"^https?://\S"`
  - `common.normalize_probe_url(v) -> Any` (the current `_default_https` logic; non-str passes through)
  - `async common.assert_public_host(url: str) -> None` (400 `Host <h> is not a public address`)
  - `common.serialize_result(res: models.ScanResult) -> dict` (unchanged shape)
- `main.py` keeps the names `ScanRequest`, `_assert_public_host`, `serialize_result` (imported aliases), because tests monkeypatch `main._assert_public_host` and call `main.serialize_result`.

- [ ] **Step 1:** Move the code; in `main.py` use `from .common import serialize_result, assert_public_host as _assert_public_host, normalize_probe_url, PROBE_URL_PATTERN`; `ScanRequest._default_https` returns `normalize_probe_url(v)`.
- [ ] **Step 2:** Run `/usr/bin/python3 -m pytest /Users/fioa8c/WORK/MandacaruScanner/pnakotic/tests/test_api.py /Users/fioa8c/WORK/MandacaruScanner/pnakotic/tests/test_scripts_api.py -q`. Expected: all pass, same count as before the move.
- [ ] **Step 3:** Commit `refactor(api): move probe URL checks and result serialisation to common.py`.

### Task 2: `page_read` flag and the verdict function

**Files:**
- Modify: `src/scanner/engine.py` (~line 928, after `content` is read)
- Modify: `src/workers/celery_app.py` (`run_scan_worker`'s `metadata_json`, ~line 162)
- Create: `src/api/verdict.py`
- Test: `tests/test_verdict.py` (new), `tests/test_engine.py`, `tests/test_api.py`

**Interfaces:**
- Produces:
  - `result.metadata["page_read"]: bool` = `bool(content) and content_url.startswith(("http://", "https://"))` (False for Chrome's error page, a non-HTML landing, about:blank, or a failed `page.content()`).
  - `metadata_json["page_read"]` stored by `run_scan_worker` (`result.metadata.get("page_read")`).
  - `verdict.SAFE, SUSPICIOUS, MALICIOUS, UNKNOWN` (the strings), `MALICIOUS_AT = 0.75`, `SUSPICIOUS_AT = 0.4`
  - `verdict.verdict_of(status: str, score: Optional[float], metadata: Optional[dict]) -> str`
  - `verdict.compact_result(job: models.ScanJob, res: Optional[models.ScanResult], reused: bool) -> Optional[dict]`: `None` while queued/running; otherwise `{"verdict", "score", "final_url", "redirect_count", "cloaking", "decisive", "findings", "scanned_at", "reused"}`.

- [ ] **Step 1: Write the failing tests** in `tests/test_verdict.py`:

```python
def test_thresholds_match_the_dashboard():
    from mandacaru.src.api.verdict import verdict_of
    m = {"page_read": True}
    assert verdict_of("completed", 0.0, m) == "safe"
    assert verdict_of("completed", 0.39, m) == "safe"      # dashboard "Watch" reads as safe
    assert verdict_of("completed", 0.4, m) == "suspicious"
    assert verdict_of("completed", 0.749, m) == "suspicious"
    assert verdict_of("completed", 0.75, m) == "malicious"

def test_unseen_pages_and_failed_jobs_are_unknown():
    from mandacaru.src.api.verdict import verdict_of
    assert verdict_of("completed", 0.0, {"page_read": False}) == "unknown"
    assert verdict_of("completed", 0.9, {"page_read": False}) == "unknown"
    assert verdict_of("failed", None, None) == "unknown"
    assert verdict_of("completed", 0.1, {}) == "safe"  # rows from before page_read: judged by score

def test_compact_result_fields():
    # job completed, res with score 0.8, hops [http_3xx, js_location, popup_open], cloaking dict,
    # decisive ["d"], 7 findings, page_read True
    ...
    assert out["verdict"] == "malicious" and out["redirect_count"] == 2
    assert out["cloaking"] is True and out["decisive"] == ["d"] and len(out["findings"]) == 5
    assert out["reused"] is False and out["final_url"] == "https://end.example/"

def test_compact_result_is_none_until_finished_and_unknown_when_failed():
    ...  # queued → None; failed with no result row → {"verdict": "unknown", other fields None/[], "reused": ...}
```

`redirect_count` counts hops whose `mechanism` is in `scanner.models.REDIRECT_MECHANISMS`. `scanned_at` is `res.created_at` as ISO string.

- [ ] **Step 2:** Run `/usr/bin/python3 -m pytest /Users/fioa8c/WORK/MandacaruScanner/pnakotic/tests/test_verdict.py -v`. Expected: FAIL (module missing).
- [ ] **Step 3:** Implement `verdict.py`, with a comment that the thresholds mirror `format.ts` `verdictOf`.
- [ ] **Step 4:** Add `page_read` in `engine.py` and `run_scan_worker`. Add `test_page_read_is_false_for_an_unreachable_host_and_true_for_a_page` to `tests/test_engine.py`, using the `local_site` fixture for the true case and a closed port on `127.0.0.1` for the false case (browser test, skips without Chromium). Extend `test_worker_success_writes_result_and_replaces_stale_row` in `tests/test_api.py` to assert `metadata_json["page_read"]` is carried from the fake engine's metadata.
- [ ] **Step 5:** Run `/usr/bin/python3 -m pytest /Users/fioa8c/WORK/MandacaruScanner/pnakotic/tests/test_verdict.py /Users/fioa8c/WORK/MandacaruScanner/pnakotic/tests/test_api.py /Users/fioa8c/WORK/MandacaruScanner/pnakotic/tests/test_engine.py -q`. Expected: pass (browser cases may skip).
- [ ] **Step 6:** Commit `feat(api): compact verdict with an unknown state for pages the probe never read`.

### Task 3: Clients, keys and the `client_scans` table

**Files:**
- Modify: `src/database/models.py`
- Create: `alembic/versions/0005_api_clients.py`
- Create: `src/api/clients.py`
- Test: `tests/test_api_clients.py` (new), `tests/test_retention.py`

**Interfaces:**
- Produces (models, mirrored exactly by the migration):
  - `ApiClient` (`api_clients`): `id` String PK (uuid4), `name` String unique not null, `key_prefix` String unique not null, `key_hash` String not null, `created_at`, `revoked_at` nullable, and nullable Integer overrides `max_in_flight`, `probes_per_hour`, `submits_per_minute`, `reads_per_minute`.
  - `ClientScan` (`client_scans`): `id` BigInteger autoincrement PK (`with_variant(Integer, "sqlite")`, as `ScanScript`), `client_id` FK `api_clients.id` ON DELETE CASCADE (indexed), `job_id` FK `scan_jobs.id` ON DELETE CASCADE (indexed), `requested_at`, `reused` Boolean not null default false, unique `(client_id, job_id)`.
  - `ScanJob.client_id` String FK `api_clients.id` ON DELETE SET NULL, nullable, indexed; `ScanJob.client` relationship.
  - Index `ix_scan_jobs_reuse` on `scan_jobs (target_url, profile, created_at)`.
  - `clients.generate_key() -> tuple[str, str, str]` → `(key, prefix, key_hash)`; prefix `secrets.token_hex(4)`, secret `secrets.token_urlsafe(32)`.
  - `clients.hash_key(key: str) -> str` (SHA-256 hex)
  - `clients.authenticate(db, key: Optional[str]) -> Optional[ApiClient]` (None for missing, malformed, unknown, revoked or mismatched)
  - `clients.rotate_client(db, name: str) -> str` (create if missing, else replace prefix/hash and clear `revoked_at`; returns the key)
  - `clients.revoke_client(db, name: str) -> bool`, `clients.list_clients(db) -> list[dict]` (no hashes), `clients.set_limits(db, name: str, **limits: Optional[int]) -> bool`
  - CLI `python -m mandacaru.src.api.clients {create,rotate,revoke,list,set-limits} …`; `create <name>` fails (exit 1) when the name exists; `create`/`rotate` take `--key-only` (print only the key, for `deploy.sh`); `set-limits <name> --max-in-flight N --probes-per-hour N --submits-per-minute N --reads-per-minute N` (`--clear` resets to defaults). `main(argv: list[str]) -> int`.

- [ ] **Step 1: Write the failing tests** in `tests/test_api_clients.py` (use the `db` fixture pattern from `tests/test_api.py`; copy the fixture, it isn't shared):
  - `test_key_round_trip`: `rotate_client(s, "qr-proxy")` → key starts `mk_`, `authenticate(s, key).name == "qr-proxy"`, the DB row's `key_hash` doesn't contain the secret.
  - `test_bad_keys_are_refused`: `None`, `""`, `"mk_x"`, `"Bearer x"`, a key with the right prefix and a wrong secret, and a revoked client's key → `authenticate` is `None` for each.
  - `test_rotate_replaces_the_old_key`: the first key stops working.
  - `test_cli_create_refuses_an_existing_name` and `test_cli_key_only_prints_just_the_key` (capsys).
  - `test_list_never_shows_hashes`.
- [ ] **Step 2:** Run `/usr/bin/python3 -m pytest /Users/fioa8c/WORK/MandacaruScanner/pnakotic/tests/test_api_clients.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement the models, `clients.py` (its CLI opens `session.SessionLocal()` and runs `init_db()` first), and migration `0005` (revision `"0005"`, down `"0004"`; `CREATE TABLE IF NOT EXISTS`, `ADD COLUMN IF NOT EXISTS`, `CREATE INDEX IF NOT EXISTS`; downgrade drops them). Add both models to `models.__all__`.
- [ ] **Step 4:** In `tests/test_retention.py` add `test_purging_a_job_deletes_its_client_scans` (foreign keys on, as that file already does): a client, an old job and a `ClientScan` → after `retention.purge`, no `ClientScan` rows, the client remains.
- [ ] **Step 5:** Run the two test files. Expected: pass. If Docker is available, also run the migration against Postgres: `docker compose run --rm api alembic -c mandacaru/alembic.ini upgrade head`, then `downgrade 0004`, then `upgrade head`. Expected: no errors.
- [ ] **Step 6:** Commit `feat(api): client keys, client_scans and scan_jobs.client_id (Alembic 0005)`.

### Task 4: Fixed-window rate limiter

**Files:**
- Create: `src/ratelimit.py`
- Test: `tests/test_ratelimit.py`

**Interfaces:**
- Produces:
  - `class LimitUnavailable(Exception)`
  - `class MemoryCounter: incr(self, key: str, ttl_s: int) -> int`
  - `class RedisCounter(url: str): incr(self, key: str, ttl_s: int) -> int` (pipeline `INCR` + `EXPIRE key ttl_s`; any `redis.RedisError` → `LimitUnavailable`; socket timeouts 2 s)
  - `hit(counter, name: str, limit: int, window_s: int, now: Optional[float] = None) -> Optional[int]`: key `f"rl:{name}:{window_s}:{int(now // window_s)}"`, `ttl_s = 2 * window_s`; returns `None` when the count is within the limit, else retry-after seconds `max(1, window_s - int(now % window_s))`.
  - `peek(counter, name, window_s, now=None) -> int` (current count without incrementing; `MemoryCounter.get` / Redis `GET`), for usage endpoints.

- [ ] **Step 1: Write the failing tests:** `test_hit_allows_up_to_the_limit_then_reports_retry_after` (limit 3, window 60, now=120.0 → three `None`, then `60`); `test_a_new_window_starts_fresh` (now=180.0 → `None`); `test_retry_after_counts_down` (now=150.0 → 30); `test_redis_errors_become_limit_unavailable` (a `RedisCounter` pointed at `redis://127.0.0.1:1/0` raises `LimitUnavailable`).
- [ ] **Step 2:** Run `/usr/bin/python3 -m pytest /Users/fioa8c/WORK/MandacaruScanner/pnakotic/tests/test_ratelimit.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run again. Expected: PASS.
- [ ] **Step 5:** Commit `feat: fixed-window rate limiter on Redis`.

### Task 5: `/v1` router — auth, submit, read, report, isolation

**Files:**
- Create: `src/api/v1.py`
- Modify: `src/api/main.py` (`app.include_router(v1.router)`)
- Test: `tests/test_v1.py`

**Interfaces:**
- Consumes: `common.*` (Task 1), `verdict.compact_result` (Task 2), `clients.authenticate`, `ApiClient`, `ClientScan` (Task 3), `ratelimit.MemoryCounter` / `RedisCounter` (Task 4).
- Produces:
  - `router = APIRouter(prefix="/v1")`; `V1_PROFILE = "mobile-android"`.
  - `get_counter()` dependency (process-wide `RedisCounter(os.getenv("REDIS_URL", "redis://localhost:6379/0"))`); tests use `main.app.dependency_overrides[v1.get_counter] = lambda: MemoryCounter()`.
  - `require_client(authorization: Optional[str] = Header(None)) -> ApiClient` (expects `Bearer <key>`; 401 `{"detail": "invalid_key"}` otherwise).
  - `class V1ScanRequest(BaseModel)`: `url: str` (pattern `PROBE_URL_PATTERN`, `max_length=2048`, `normalize_probe_url` before), `fresh: bool = False`.
  - `POST /v1/scans` → `202 {"scan_id", "status": "queued", "poll_after_seconds": 5}`, after creating `ScanJob(profile=V1_PROFILE, kind="url", client_id=client.id, status="queued")` and a `ClientScan(reused=False)` and calling `run_scan_worker.delay(job_id, url, V1_PROFILE, None, True)`. Dispatch failure → job `failed`, `503`.
  - `GET /v1/scans/{scan_id}` → `{"scan_id", "status", "url", "submitted_at", "result": compact_result(...), "error"}`; `error` is `"The scan could not be completed."` when failed, else `null` (never the raw engine error).
  - `GET /v1/scans/{scan_id}/report` → `serialize_result(res)`; `409 {"detail": "not_finished"}` before completion.
  - Every read looks the job up through the caller's own `ClientScan`; no row → `404 {"detail": "not_found"}`.
  - DB sessions come from `session.SessionLocal()` looked up at call time (`from ..database import session as db_session`), so the existing `db` test fixture applies.

- [ ] **Step 1: Write the failing tests** in `tests/test_v1.py` (fixtures: the `db` fixture, a `client` `TestClient(main.app)` without lifespan, a `MemoryCounter` override, `monkeypatch.setattr(v1, "run_scan_worker", FakeTask)`, two clients made with `rotate_client`; use IP-literal URLs like `http://8.8.8.8/` so no DNS is needed):
  - `test_no_key_bad_key_and_revoked_key_get_401` (on `POST /v1/scans` and `GET /v1/scans/x`).
  - `test_submit_queues_a_mobile_android_compared_probe`: `202`, `sent == [(scan_id, "http://8.8.8.8/", "mobile-android", None, True)]`, the job's `client_id` is the caller's.
  - `test_submit_validates_like_post_scan`: `"8.8.8.8/x"` → queued as `https://8.8.8.8/x`; `ftp://8.8.8.8/` → 422; `"http://localhost/"` → 400; a 2049-character URL → 422.
  - `test_poll_returns_compact_verdict_when_completed` (write a `ScanResult` by hand; `result.verdict == "suspicious"` for score 0.5).
  - `test_failed_scan_reports_unknown_and_a_generic_error` (job `failed` with `error="Traceback … attacker text"` → body `error` is the generic string, `result.verdict == "unknown"`).
  - `test_another_clients_scan_and_a_dashboard_scan_are_404` (both for `GET /v1/scans/{id}` and `/report`).
  - `test_report_is_409_until_finished_then_the_full_result`.
  - `test_a_scan_deleted_by_retention_is_404`.
  - `test_dispatch_failure_marks_the_job_failed_and_answers_503`.
- [ ] **Step 2:** Run `/usr/bin/python3 -m pytest /Users/fioa8c/WORK/MandacaruScanner/pnakotic/tests/test_v1.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement. `POST /v1/scans` is `async def` only for `assert_public_host`; the DB and dispatch part runs in `run_in_threadpool`. The other handlers are plain `def`.
- [ ] **Step 4:** Run `tests/test_v1.py` and `tests/test_api.py`. Expected: pass.
- [ ] **Step 5:** Commit `feat(api): /v1 client API for URL probes with per-client visibility`.

### Task 6: `/v1` result reuse and attaching to in-flight probes

**Files:**
- Modify: `src/api/v1.py`
- Test: `tests/test_v1.py`

**Interfaces:**
- Produces: `v1.find_reusable(db, url: str, now: datetime) -> Optional[tuple[models.ScanJob, str]]` returning `(job, "completed" | "in_flight")`:
  - `completed`: a `kind="url"`, `profile="mobile-android"`, `status="completed"` job for the same `target_url` with a result created within `REUSE_WINDOW_MINUTES` (env, default 30), whose `metadata_json["variants"]` is non-empty (it was compared) and whose `verdict_of(...)` is not `unknown`; newest first. Any requester (dashboard or any client) counts.
  - `in_flight`: otherwise, a job with the same `target_url` and profile in `queued`/`running` created within `QUEUED_JOB_TIMEOUT` (60 min).
  - `fresh: true` skips both.
- On a hit, `POST /v1/scans` adds (or reuses, given the unique constraint) the caller's `ClientScan(reused=True)` and answers: completed → `200 {"scan_id", "status": "completed", "result": compact_result(..., reused=True)}`; in flight → `202 {"scan_id", "status", "poll_after_seconds": 5}`. No dispatch.

- [ ] **Step 1: Write the failing tests:**
  - `test_a_recent_compared_result_is_reused_without_a_new_probe` (a dashboard job 10 min old → `200`, `result.reused is True`, `sent == []`, the caller can now read it).
  - `test_reuse_skips_old_unknown_uncompared_and_other_profile_results` (four seeded jobs: 31 min old; `page_read: False`; `variants: []`; profile `default`; each → a new probe is queued).
  - `test_fresh_true_always_queues`.
  - `test_a_second_submit_attaches_to_the_queued_probe` (same client twice → same `scan_id`, one dispatch, one `ClientScan` row; another client → same `scan_id`, its own row with `reused=True`).
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement (lookup uses the `ix_scan_jobs_reuse` index: filter on `target_url`, `profile`, `created_at`).
- [ ] **Step 4:** Run `tests/test_v1.py`. Expected: pass.
- [ ] **Step 5:** Commit `feat(api): reuse recent /v1 results and attach to probes already running`.

### Task 7: `/v1` limits, the queue-depth guard and `/v1/usage`

**Files:**
- Modify: `src/api/v1.py`
- Test: `tests/test_v1.py`

**Interfaces:**
- Produces:
  - `v1.limits_for(client: ApiClient) -> dict[str, int]` with keys `max_in_flight`, `probes_per_hour`, `submits_per_minute`, `reads_per_minute` (column override, else env `V1_MAX_IN_FLIGHT`, `V1_PROBES_PER_HOUR`, `V1_SUBMITS_PER_MINUTE`, `V1_READS_PER_MINUTE`, else 5/200/120/1200).
  - Over a limit → `429`, header `Retry-After`, body `{"detail": "rate_limited", "limit": "<key above>", "retry_after": n}`.
  - Checks in `POST /v1/scans`, in order: `submits_per_minute` (Redis `hit`, name `v1:<client id>:submit`, window 60) before URL/DNS work; after reuse finds nothing: `max_in_flight` (count of the client's jobs `queued`/`running`; retry 30), `probes_per_hour` (count of the client's jobs created in the last hour; retry = seconds until the oldest of them is an hour old, at least 1), then the queue guard: more than `MAX_QUEUE_DEPTH_FOR_CLIENTS` (env, 20) `kind="url"` jobs `queued` overall → `503 {"detail": "busy", "retry_after": 60}` with `Retry-After: 60`. Reused results are charged only `submits_per_minute`.
  - Every `GET /v1/…` is charged `reads_per_minute` (name `v1:<client id>:read`).
  - `LimitUnavailable` anywhere → `503 {"detail": "limits_unavailable"}`, `Retry-After: 30`.
  - `GET /v1/usage` → `{"client": name, "limits": limits_for(...), "in_flight": n, "probes_last_hour": n, "submits_this_minute": n, "reads_this_minute": n}` (charged as a read).

- [ ] **Step 1: Write the failing tests:** `test_submits_per_minute_limit`; `test_in_flight_limit_counts_only_queued_and_running` (5 queued → 6th `429 max_in_flight`; complete one → accepted); `test_probes_per_hour_limit_and_retry_after`; `test_reused_results_dont_count_against_work_limits`; `test_reads_are_limited_apart_from_submits` (exhaust reads, a submit still works); `test_queue_guard_answers_503_but_still_serves_reuse`; `test_per_client_overrides_beat_defaults` (`set_limits`); `test_redis_down_is_503_not_500` (override `get_counter` with a counter whose `incr` raises `LimitUnavailable`); `test_usage_reports_limits_and_counts`.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `tests/test_v1.py`. Expected: pass.
- [ ] **Step 5:** Commit `feat(api): per-client limits and a queue guard on /v1`.

### Task 8: Show the client on dashboard probes

**Files:**
- Modify: `src/api/main.py` (`list_recent_tasks`), `frontend/src/lib/api.ts` (the task type), `frontend/src/components/ScanList.tsx`
- Test: `tests/test_api.py`

**Interfaces:**
- Produces: each `/tasks` entry gains `"client": <ApiClient.name> | null` (eager-load `ScanJob.client` with `joinedload`, keeping `/tasks` one query); `client?: string | null` in the TS task type; `ScanList` shows the name as a small meta tag next to `KindTag` when set (design tokens only, `text-faint`, 12px).

- [ ] **Step 1:** Extend `test_task_list_is_one_query_and_matches_results_shape` (or add `test_task_list_names_the_client`): a job with a `client_id` → `"client": "qr-proxy"`, a dashboard job → `None`, still one query.
- [ ] **Step 2:** Run it. Expected: FAIL.
- [ ] **Step 3:** Implement the API change and the frontend change.
- [ ] **Step 4:** Run `tests/test_api.py` and `npm run build --prefix /Users/fioa8c/WORK/MandacaruScanner/pnakotic/frontend`. Expected: tests pass, build succeeds (it's the only type check).
- [ ] **Step 5:** Commit `feat(dashboard): name the client that started a probe`.

### Task 9: Proxy settings, storage and CLI

**Files:**
- Create: `src/proxy/__init__.py`, `src/proxy/config.py`, `src/proxy/store.py`, `src/proxy/cli.py`
- Test: `tests/test_proxy_store.py`

**Interfaces:**
- Produces:
  - `config.Settings` (frozen dataclass) and `config.load_settings() -> Settings` from env: `MANDACARU_API_BASE` (default `http://api:8000`), `MANDACARU_CLIENT_KEY`, `QR_GOOGLE_CLIENT_IDS` (comma list), `QR_PACKAGE_NAME`, `QR_CERT_DIGESTS` (comma list), `PLAY_INTEGRITY_CREDENTIALS` (path to a service-account JSON), `PLAY_INTEGRITY_ENFORCE` (default true), `PLAY_INTEGRITY_MAX_AGE_S` (default 300), `QR_ACCESS_MODE` (`allowlist` default | `open`), `PROXY_DATABASE_URL`, `PROXY_REDIS_URL`, `QR_UA_PREFIX` (default `MandacaruQRScanner/`), `QR_SCANS_PER_HOUR` 30, `QR_SCANS_PER_DAY` 200, `QR_MAX_IN_FLIGHT` 2, `QR_REQUESTS_PER_MINUTE` 60, `QR_RETENTION_DAYS` 30. `Settings.google_ready` / `integrity_ready` properties (the needed values are set).
  - `store.Base` (its own declarative base, not Mandacaru's); models `User` (`sub` PK, `email`, `first_seen`, `last_seen`), `AccessEntry` (`id`, `kind` `allow|block`, `value` lowercased email or sub, `created_at`; unique `(kind, value)`), `OwnedScan` (`scan_id` + `sub` composite PK, `url`, `created_at`, `finished` bool default false).
  - `store.make_sessionmaker(url: str) -> sessionmaker` (runs `Base.metadata.create_all`; the proxy's schema is small and has no Alembic history: note this in the module docstring).
  - `store.touch_user(db, sub, email, now) -> User`, `store.is_allowed(db, mode, sub, email) -> bool` (blocked → False; `open` → True; `allowlist` → email or sub listed), `store.in_flight(db, sub, now) -> int` (unfinished rows created in the last 15 min), `store.own(db, sub, scan_id, url, now)` (insert-or-ignore), `store.owns(db, sub, scan_id) -> Optional[OwnedScan]`, `store.mark_finished(db, sub, scan_id)`, `store.delete_user(db, sub)`, `store.purge(db, now, days) -> int`.
  - CLI `python -m mandacaru.src.proxy.cli {allow,remove,block,unblock,list} [value]`, `main(argv) -> int`.

- [ ] **Step 1: Write the failing tests** (SQLite via `make_sessionmaker("sqlite:///<tmp>")`): `test_allowlist_mode_admits_only_listed_users`; `test_block_beats_allow_and_open_mode`; `test_delete_user_keeps_allow_and_block_entries`; `test_in_flight_ignores_finished_and_stale_rows`; `test_own_twice_is_one_row`; `test_purge_drops_ownership_older_than_30_days`; `test_cli_allow_list_remove`.
- [ ] **Step 2:** Run `/usr/bin/python3 -m pytest /Users/fioa8c/WORK/MandacaruScanner/pnakotic/tests/test_proxy_store.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run again. Expected: PASS.
- [ ] **Step 5:** Commit `feat(proxy): settings, user store and access lists`.

### Task 10: Google sign-in and Play Integrity checks

**Files:**
- Create: `src/proxy/google_auth.py`, `src/proxy/integrity.py`
- Modify: `requirements.txt` (add `google-auth>=2.29` and `requests>=2.31`)
- Test: `tests/test_proxy_integrity.py`

**Interfaces:**
- Produces:
  - `google_auth.AuthError(Exception)`, `google_auth.Unavailable(Exception)`
  - `google_auth.verify_id_token(token: str, audiences: list[str]) -> dict` → `{"sub", "email", "email_verified"}`; uses `google.oauth2.id_token.verify_oauth2_token(token, google.auth.transport.requests.Request(session=<shared requests.Session>), audience)` once per audience until one verifies; `ValueError` → `AuthError`; transport errors → `Unavailable`. Requires `email_verified` true.
  - `integrity.request_hash(url: str) -> str`: lowercase hex SHA-256 of `url.encode("utf-8")`, the URL exactly as the app sent it in the body.
  - `integrity.decode(token: str, package: str, credentials_path: str) -> dict`: POST `https://playintegrity.googleapis.com/v1/{package}:decodeIntegrityToken` with JSON `{"integrity_token": token}` through `google.auth.transport.requests.AuthorizedSession` (service-account credentials, scope `https://www.googleapis.com/auth/playintegrity`), timeout 10 s; returns `tokenPayloadExternal`; HTTP 400 → `integrity.Invalid`; network/5xx → `integrity.Unavailable`. Check the request and payload field names against Google's current Play Integrity reference ("Integrity verdicts") before writing this function; the tests pin the names below.
  - `integrity.check(payload: dict, *, package: str, cert_digests: list[str], expected_hash: str, now_ms: int, max_age_ms: int) -> Optional[str]`: `None` when it passes, else one reason: `wrong_package` (`requestDetails.requestPackageName` and `appIntegrity.packageName`), `request_hash_mismatch` (`requestDetails.requestHash`), `stale` (`requestDetails.timestampMillis` older than `max_age_ms` or more than 60 s in the future), `app_not_recognized` (`appIntegrity.appRecognitionVerdict != "PLAY_RECOGNIZED"`), `wrong_certificate` (no `appIntegrity.certificateSha256Digest` entry in `cert_digests`), `device_integrity` (`"MEETS_DEVICE_INTEGRITY"` not in `deviceIntegrity.deviceRecognitionVerdict`). A missing field fails with that field's reason.

- [ ] **Step 1: Write the failing tests:** `test_a_good_payload_passes`; one test per reason above, each built from the good payload with one field changed or removed; `test_request_hash_is_hex_sha256_of_the_exact_url`; `test_verify_id_token_maps_errors` (monkeypatch `id_token.verify_oauth2_token` to raise `ValueError` → `AuthError`; a `google.auth.exceptions.TransportError` → `Unavailable`; `email_verified: False` → `AuthError`; a second audience that verifies is accepted).
- [ ] **Step 2:** Run `/usr/bin/python3 -m pytest /Users/fioa8c/WORK/MandacaruScanner/pnakotic/tests/test_proxy_integrity.py -v`. Expected: FAIL.
- [ ] **Step 3:** `/usr/bin/python3 -m pip install -r /Users/fioa8c/WORK/MandacaruScanner/pnakotic/requirements.txt` (only if the new packages are missing), then implement.
- [ ] **Step 4:** Run again. Expected: PASS.
- [ ] **Step 5:** Commit `feat(proxy): verify Google ID tokens and Play Integrity verdicts`.

### Task 11: Proxy app — endpoints, upstream, per-user limits, retention

**Files:**
- Create: `src/proxy/upstream.py`, `src/proxy/app.py`
- Test: `tests/test_proxy_app.py`

**Interfaces:**
- Consumes: Tasks 4, 9, 10; the `/v1` contract from Tasks 5–7.
- Produces:
  - `upstream.Upstream(base: str, key: str)` with `submit(url: str) -> UpstreamReply` and `get(scan_id: str) -> UpstreamReply`; `UpstreamReply(status: int, body: dict, retry_after: Optional[int])`; `requests` with a 10 s timeout and `Authorization: Bearer <key>`; connection errors and timeouts → `UpstreamReply(503, {"detail": "upstream_unavailable"}, 30)`.
  - `app = FastAPI(...)` with routes under `/qr`; dependencies `get_settings`, `get_sessionmaker`, `get_counter`, `get_upstream`, `get_verifier` (wraps `google_auth.verify_id_token`), `get_integrity` (wraps `integrity.decode` + `integrity.check`), all overridable in tests.
  - Middleware: requests whose `User-Agent` doesn't start with `QR_UA_PREFIX` → `403 {"detail": "unsupported_client"}` (except `GET /qr/health`); comment that it's a noise filter, not security.
  - Auth dependency: `Authorization: Bearer <Google ID token>` → `401 {"detail": "sign_in_required"}` on any failure; Google not configured or unreachable → `503`; `touch_user`; `is_allowed` false → `403 {"detail": "not_allowed"}`; then `QR_REQUESTS_PER_MINUTE` (`hit`, name `qr:<sub>:req`).
  - `POST /qr/scans` body `{"url": str}` (`max_length=2048`): a value that doesn't start with `http://` or `https://` (case-insensitive, after strip) → `422 {"detail": "not_a_web_link"}`; then the `X-Play-Integrity` header (missing or failing → `403 {"detail": "integrity_failed", "reason": <reason>}`; `PLAY_INTEGRITY_ENFORCE=false` logs the reason and continues; decode unavailable → `503`); then `QR_SCANS_PER_HOUR` / `QR_SCANS_PER_DAY` (`hit`, windows 3600 / 86400) and `QR_MAX_IN_FLIGHT` (`store.in_flight`) → `429` with `Retry-After`; then `upstream.submit`. Upstream `429`/`503` pass through with their `Retry-After`. On `200`/`202`, `store.own(...)` (an attach to a scan the user already owns adds nothing) and return the upstream body.
  - `GET /qr/scans/{scan_id}`: not owned → `404`; `upstream.get`; when `status` is `completed` or `failed`, `mark_finished`; return `{"scan_id", "status", "result", "error"}` from upstream; upstream `404` → `404`.
  - `GET /qr/me` → `{"email", "limits": {...}, "in_flight": n, "scans_this_hour": n, "scans_today": n}`.
  - `DELETE /qr/me` → `204`, `store.delete_user`.
  - `GET /qr/health` → `{"status": "alive"}`.
  - Lifespan: an hourly loop running `store.purge(db, now, QR_RETENTION_DAYS)` in the threadpool; errors are logged, never fatal.
  - Handlers that touch the DB, Redis, Google or upstream are plain `def`.

- [ ] **Step 1: Write the failing tests** in `tests/test_proxy_app.py` with `TestClient(app)` and overrides (a fake verifier keyed by token, a fake integrity returning a reason or `None`, a fake upstream recording calls, `MemoryCounter`, SQLite sessionmaker, settings with `QR_ACCESS_MODE=allowlist` and one allowed email):
  - `test_wrong_user_agent_is_refused_but_health_is_open`.
  - `test_missing_or_bad_id_token_is_401`; `test_unlisted_and_blocked_users_are_403`; `test_open_mode_admits_anyone_not_blocked`.
  - `test_non_web_qr_text_is_422` for `WIFI:S:x;;`, `tel:+15551234`, `mailto:a@b.c`, `geo:1,2`; `test_overlong_url_is_422`.
  - `test_failed_or_missing_integrity_is_403_with_reason`; `test_integrity_not_enforced_lets_the_scan_through`.
  - `test_submit_passes_through_and_records_ownership`; `test_the_same_url_twice_is_one_owned_scan_and_counts_once_in_flight`.
  - `test_per_user_hourly_daily_and_in_flight_limits_are_429`; `test_requests_per_minute_limit`.
  - `test_upstream_429_and_503_pass_through_with_retry_after`; `test_upstream_down_is_503_not_500`; `test_redis_down_is_503_not_500`.
  - `test_poll_needs_ownership_and_marks_finished`; `test_poll_of_a_scan_retention_deleted_is_404`.
  - `test_me_and_delete_me` (after delete, the allow entry still exists and the user can sign in again).
  - `test_upstream_sends_the_client_key_and_times_out_in_10s` (unit test of `Upstream` with a monkeypatched `requests.Session.request`).
- [ ] **Step 2:** Run `/usr/bin/python3 -m pytest /Users/fioa8c/WORK/MandacaruScanner/pnakotic/tests/test_proxy_app.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run the full suite `/usr/bin/python3 -m pytest /Users/fioa8c/WORK/MandacaruScanner/pnakotic -q`. Expected: everything passes (browser and live tests may skip).
- [ ] **Step 5:** Commit `feat(proxy): app-facing /qr API with per-user limits`.

### Task 12: Deploy, routing and docs

**Files:**
- Modify: `docker-compose.yml`, `deploy/docker-compose.prod.yml`, `deploy/Caddyfile`, `deploy/deploy.sh`, `deploy/README.md`, `CLAUDE.md`
- Create: `docs/api-v1.md`, `tests/test_deploy_config.py`

**Interfaces / decisions:**
- `docker-compose.yml`: services `proxy` (same image; `command: uvicorn mandacaru.src.proxy.app:app --host 0.0.0.0 --port 8000`; `cap_drop: [ALL]`, `no-new-privileges`; env from the Task 9 settings with `MANDACARU_API_BASE: http://api:8000`, `PLAY_INTEGRITY_ENFORCE: ${PLAY_INTEGRITY_ENFORCE:-false}` for local use), `proxy-redis` (`redis:7-alpine`), `proxy-db` (`postgres:15-alpine`, own volume `proxy_postgres_data`), all three with `profiles: [qr]` so a plain `docker compose up` is unchanged.
- `deploy/docker-compose.prod.yml`: those three with `profiles: !reset []`, `restart: unless-stopped`, `networks: [proxy]` only; `proxy` gets `MANDACARU_API_BASE: http://caddy:8081`, `MANDACARU_CLIENT_KEY: ${MANDACARU_CLIENT_KEY:-}`, `PROXY_DATABASE_URL` with `${PROXY_DB_PASSWORD:?…}`, Google settings from `.env` (optional, empty means "not configured": the proxy answers 503 to scans), `PLAY_INTEGRITY_ENFORCE: "true"`, and the service-account file mounted read-only from `/root/mandacaru-play-integrity.json` when present (`PLAY_INTEGRITY_CREDENTIALS=/run/secrets/play-integrity.json`); `caddy` joins `networks: [default, proxy]`; top-level `networks: proxy: {}`; volume `proxy_postgres_data`.
- `deploy/Caddyfile`: `basic_auth` moves from the site level into the `handle_path /api/*` and dashboard `handle` blocks; new `handle /v1/*` → `reverse_proxy api:8000` and `handle /qr/*` → `reverse_proxy proxy:8000`, both without `basic_auth`; a second site block `:8081` with only `handle /v1/*` → `api:8000` and `handle { respond 404 }`. Update the header comment to describe the three kinds of access.
- `deploy/deploy.sh`: generate `PROXY_DB_PASSWORD` once like `POSTGRES_PASSWORD`; after the stack is up, if `.env` has no `MANDACARU_CLIENT_KEY=`, run `$dc exec -T api python -m mandacaru.src.api.clients rotate qr-proxy --key-only`, append the key to `.env` (`chmod 600` stays), and `$dc up -d proxy`.
- `tests/test_deploy_config.py`: parse the Caddyfile's top-level blocks with a small brace matcher and assert: `basic_auth` appears inside the `/api/*` block and the dashboard `handle {` block; it doesn't appear in the `/v1/*` or `/qr/*` blocks, nor at site level; the `:8081` block routes only `/v1/*`. Also assert the prod compose file puts `proxy`, `proxy-redis`, `proxy-db` on `proxy` only and never on `default` (load it with `yaml.safe_load` if PyYAML is installed, else skip).
- Docs: `docs/api-v1.md` (auth, each endpoint with a request/response example, verdict values, limits and `429`/`503` bodies, reuse rule, the `/qr` contract for the app team including `X-Play-Integrity` and the `requestHash` rule); a "Client API and proxy" section in `CLAUDE.md` (tables, limits, reuse, `page_read`, Caddy routing, network containment, both CLIs); `deploy/README.md` (Google Cloud project, OAuth client IDs, Play Integrity service account and where to put its file, client key creation and rotation, switching `QR_ACCESS_MODE` to `open` and raising limits at launch).

- [ ] **Step 1:** Write `tests/test_deploy_config.py`; run it. Expected: FAIL on the current Caddyfile.
- [ ] **Step 2:** Change the Caddyfile and both compose files.
- [ ] **Step 3:** Run the test. Expected: PASS. If Docker is available: `docker compose -f /Users/fioa8c/WORK/MandacaruScanner/pnakotic/docker-compose.yml -f /Users/fioa8c/WORK/MandacaruScanner/pnakotic/deploy/docker-compose.prod.yml config -q` with dummy `DOMAIN`, `POSTGRES_PASSWORD`, `BASIC_AUTH_USER`, `BASIC_AUTH_HASH`, `PROXY_DB_PASSWORD` in the environment. Expected: exit 0. And `docker run --rm -v /Users/fioa8c/WORK/MandacaruScanner/pnakotic/deploy/Caddyfile:/etc/caddy/Caddyfile:ro -e DOMAIN=example.com -e BASIC_AUTH_USER=u -e BASIC_AUTH_HASH=x caddy:2.8.4-alpine caddy validate --config /etc/caddy/Caddyfile`. Expected: `Valid configuration`.
- [ ] **Step 4:** Update `deploy.sh` and write the docs.
- [ ] **Step 5:** Run the full suite once more. Expected: pass.
- [ ] **Step 6:** Commit `feat(deploy): route /v1 and /qr past the dashboard password; proxy on its own network`.

Not in this plan: deploying to the droplet. That is an outward-facing step for the project owner to approve after review.
