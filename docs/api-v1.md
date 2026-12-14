# Mandacaru client API (`/v1`) and the QR proxy (`/qr`)

Two APIs sit outside the dashboard's shared password:

- **`/v1`** is for programs that hold a Mandacaru client key: other scanners, and the QR proxy. It runs URL probes and answers with a short verdict.
- **`/qr`** is for the MandacaruQRScanner Android app. The proxy checks the app user's Google sign-in and Play Integrity, applies per-user limits, and calls `/v1` with its own key. Mandacaru never learns who the app user is.

```
Android app --(Google ID token, Play Integrity, per-user limits)--> /qr (proxy)
proxy       --(client key, per-client limits)--------------------> /v1 (Mandacaru)
```

## `/v1`

### Keys

Every request carries `Authorization: Bearer mk_<prefix>_<secret>`. A missing, malformed, unknown or revoked key gets `401 {"detail": "invalid_key"}`, all alike. Only the SHA-256 of a key is stored. Keys are made and revoked on the server:

```bash
python -m mandacaru.src.api.clients create <name>            # prints the key once
python -m mandacaru.src.api.clients rotate <name> [--key-only]
python -m mandacaru.src.api.clients revoke <name>
python -m mandacaru.src.api.clients list                     # names, prefixes, limits; never keys
python -m mandacaru.src.api.clients set-limits <name> --max-in-flight 5 --probes-per-hour 200 \
       --submits-per-minute 120 --reads-per-minute 1200     # or --clear
```

On the droplet, run them in the api container: `$dc exec api python -m mandacaru.src.api.clients ...`.

### `POST /v1/scans`

```json
{"url": "https://example.com/promo", "fresh": false}
```

`url` is checked like the dashboard's URL probe: no scheme gets `https://`, only http and https, at most 2048 characters (422 otherwise), and a host that resolves to a non-public address is `400`. Every probe is a `mobile-android` probe, compared across all visitor profiles to catch cloaking.

- **New probe:** `202 {"scan_id": "…", "status": "queued", "poll_after_seconds": 5}`
- **Recent result reused:** `200 {"scan_id": "…", "status": "completed", "result": {…}}`
- **Same URL already being probed:** `202 {"scan_id": "<that probe>", "status": "queued"|"running", "poll_after_seconds": 5}`

Reuse: a completed, compared `mobile-android` probe of the same URL from the last 30 minutes (`REUSE_WINDOW_MINUTES`), whoever started it, answers at once when its verdict is `suspicious` or `malicious`. A `safe` result is not reused: anyone can probe a link while it is harmless and then switch it, so each request for a URL last found safe gets a probe of its own. `REUSE_SAFE_WINDOW_MINUTES` (default 0) allows reusing a safe result for that many minutes after its page was read. An `unknown` result is never reused. Otherwise a queued or running probe of the URL is shared. `"fresh": true` skips both and always starts a probe.

### `GET /v1/scans/{scan_id}`

```json
{
  "scan_id": "…",
  "status": "queued | running | completed | failed",
  "url": "https://example.com/promo",
  "submitted_at": "2026-12-13T21:04:11+00:00",
  "result": null,
  "error": null
}
```

`result` is null while the probe is queued or running. When it ends:

```json
{
  "verdict": "safe | suspicious | malicious | unknown",
  "score": 0.82,
  "final_url": "https://landing.example.net/",
  "redirect_count": 3,
  "cloaking": true,
  "decisive": ["…"],
  "findings": ["… at most 5 …"],
  "scanned_at": "2026-12-13T21:04:40+00:00",
  "reused": false
}
```

- `malicious` at score 0.75 or more, `suspicious` at 0.4 or more (the dashboard's thresholds), otherwise `safe`.
- `unknown` when the probe failed, or when the phone visit never read a page (an unreachable host, Chrome's error page, a non-HTML landing, a CDN's bot check, or a landing answered with 401, 403, 407, 418, 429, 451 or any 5xx) and nothing scored 0.4 or more. A score of 0 on a page nobody looked at is not "safe". A suspicious or worse score stands even when the page wasn't read, because other visitor profiles and the redirects before a dead landing are still evidence.
- `reused` is true when this client didn't start the probe.
- A failed probe has `"error": "The scan could not be completed."` and a result with verdict `unknown` and empty fields. The engine's own error is never sent: it may hold attacker text.

A scan ID the client didn't request, including one that exists, and a scan the 30-day retention deleted, are `404 {"detail": "not_found"}`.

### `GET /v1/scans/{scan_id}/report`

The full probe report, the same shape as the dashboard's `/api/tasks/{id}/results` (hops, findings, variants, YARA matches), except that `raw_error` is always null, the report's and each variant's: the engine's error may quote the page. `409 {"detail": "not_finished"}` while it runs, `409 {"detail": "no_report"}` for a probe that failed before it wrote a result. Artifact paths in it point at the dashboard's API, which needs the dashboard password.

### `GET /v1/usage`

```json
{"client": "qr-proxy",
 "limits": {"max_in_flight": 5, "probes_per_hour": 200, "submits_per_minute": 120, "reads_per_minute": 1200},
 "in_flight": 1, "probes_last_hour": 14, "submits_this_minute": 2, "reads_this_minute": 9}
```

### Limits

| Limit | Default | Counts |
|---|---|---|
| `submits_per_minute` | 120 | every `POST /v1/scans`, reused or not |
| `reads_per_minute` | 1200 | every GET, `/v1/usage` included |
| `max_in_flight` | 5 | the client's own queued and running probes |
| `probes_per_hour` | 200 | probes the client started in the last hour |

A reused result or a shared probe costs a submission, not a probe. A repeat of a URL last found safe is a new probe and counts against `max_in_flight` and `probes_per_hour`. Per-client overrides come from `set-limits`, defaults from `V1_<NAME>` in the API's environment, else the table.

Over a limit: `429` with a `Retry-After` header and `{"detail": "rate_limited", "limit": "<name>", "retry_after": <seconds>}`.

`503` bodies, each with `Retry-After`:

- `{"detail": "busy", "retry_after": 60}`: more than 20 URL probes are waiting (`MAX_QUEUE_DEPTH_FOR_CLIENTS`); reused results (see Reuse) are still served, but a URL last found safe needs a probe and gets `busy` too. Also when this client's other submits held its submit lock for over 5 seconds: a client's submits are checked and recorded one at a time, so simultaneous ones can't go past `max_in_flight` or `probes_per_hour`.
- `{"detail": "limits_unavailable"}`: Redis can't be reached; nothing is let through unlimited.
- `{"detail": "queue_unavailable"}`: the probe couldn't be queued.

## `/qr` (for the app team)

Every request but `GET /qr/health` needs:

- `User-Agent` starting with `MandacaruQRScanner/` (a noise filter, not security);
- `Authorization: Bearer <Google ID token>` from Google Sign-In, issued for one of the proxy's OAuth client IDs. `401 {"detail": "sign_in_required"}` without a valid one; `403 {"detail": "not_allowed"}` for an account the proxy doesn't admit (during the beta, only accounts on the allow list).

### `POST /qr/scans`

```
X-Play-Integrity: <standard-request Play Integrity token>
{"url": "<the QR code's text, exactly as decoded>"}
```

- The Play Integrity token's `requestHash` must be the lowercase hex SHA-256 of the `url` string exactly as sent in the body (UTF-8, before any trimming). The proxy requires `PLAY_RECOGNIZED` and `MEETS_DEVICE_INTEGRITY` and a token under 5 minutes old. Failures are `403 {"detail": "integrity_failed", "reason": "…"}`. A deployment can turn the check off (`PLAY_INTEGRITY_ENFORCE=false`, for a beta): the header is then optional and a failing token doesn't refuse the scan.
- Text that isn't an http or https link, or that `/v1` refuses as a URL, is `422 {"detail": "not_a_web_link"}` (the app should say the QR code isn't a web link). Over 2048 characters is a `422` with FastAPI's list-shaped `detail`; a client should accept both shapes.
- A link to a host the scanner may not visit (a private or local address, or a name that doesn't resolve to a public one) is `400 {"detail": "host_not_allowed"}`.
- Otherwise the answer is `/v1`'s, passed through: `202` with `scan_id` and `poll_after_seconds`, or `200` with a `result` when a recent probe of the URL answered at once.

Before scanning a link, the app should warn that opening a one-time link (a ticket, a payment link, a sign-in link) in the scanner can use it up.

### `GET /qr/scans/{scan_id}`

`{"scan_id", "status", "result", "error"}`, as in `/v1`. Only scans this user submitted; anything else is `404`.

### `GET /qr/me` and `DELETE /qr/me`

`GET` returns the user's email, limits (`scans_per_hour` 30, `scans_per_day` 200, `max_in_flight` 2, `requests_per_minute` 60), `in_flight`, `scans_this_hour` and `scans_today` (refused attempts count too). `DELETE` removes the user and their scan list (`204`); the probes themselves stay in Mandacaru until its 30-day retention, with no link to the user.

### Refusals

The app only ever gets the codes below; nothing of `/v1`'s own error text is passed on.

`429 {"detail": "rate_limited", "limit": "<name>", "retry_after": n}` with `Retry-After`. The `limit` is the user's own (`scans_per_hour`, `scans_per_day`, `max_in_flight`, `requests_per_minute`) or, when the proxy's shared `/v1` allowance ran out, one of `/v1`'s (`submits_per_minute`, `reads_per_minute`, `max_in_flight`, `probes_per_hour`) or `service`.

`503` with `Retry-After`:

- `sign_in_unavailable`, `integrity_unavailable`, `limits_unavailable` (the proxy's own Redis), `database_unavailable` (the proxy's own Postgres) and `not_configured`: the proxy itself can't serve the request. A `database_unavailable` on `POST /qr/scans` can come after the probe was started; sending the same URL again attaches to that probe.
- `{"detail": "busy", "retry_after": n}`: Mandacaru's probe queue is full.
- `upstream_unavailable`: Mandacaru can't be reached or can't take the probe (its own Redis, its queue or its key check failed).

`403 {"detail": "unsupported_client"}`: the `User-Agent` doesn't start with `MandacaruQRScanner/`.
