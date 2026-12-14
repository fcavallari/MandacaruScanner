# Deploying Mandacaru to a DigitalOcean droplet

One droplet runs the whole stack from `docker-compose.yml` plus `deploy/docker-compose.prod.yml`. Caddy sits in front and holds the Let's Encrypt certificate. It serves the dashboard at `/` and the API at `/api/`, both behind one shared username and password, and the client API at `/v1/` and the QR app's proxy at `/qr/`, which have logins of their own (see "Client API and QR proxy").

| Item | Choice |
|---|---|
| Droplet | `s-4vcpu-8gb` (Basic, 4 vCPU / 8 GB), Debian 13, `nyc3` |
| Backups | Weekly (about 20% of the droplet price) |
| Expected cost | $48 droplet + $9.60 weekly backups = $57.60/month (prices from `doctl compute size list`, Dec 2026) |
| Access | HTTPS open, behind a shared password (HTTP basic auth). SSH open but key-only, with fail2ban. HTTP (80) answers only the certificate check and a redirect |
| YARA | Off (empty `yara-rules/`) |

## Files

| File | What it does |
|---|---|
| `provision.sh` | Creates the tag, SSH key, firewall and droplet with `doctl`. Safe to run again. `SSH_CIDRS` narrows port 22 if you ever want to |
| `cloud-init.yaml` | First boot: Docker from Docker's apt repository, 4 GB swap, log rotation, unattended upgrades, key-only SSH, fail2ban |
| `docker-compose.prod.yml` | Adds Caddy, removes the published API and dashboard ports, reads the Postgres role, database name and password from `.env`, sets one scan at a time per worker, adds restart policies |
| `Caddyfile` | TLS; the password prompt on `/api/*` (to `api:8000` with the prefix stripped) and the dashboard; `/v1/*` to `api:8000` and `/qr/*` to `proxy:8000` without it; an internal `:8081` listener serving only `/v1/*` for the proxy |
| `deploy.sh` | Rsyncs this working tree to `/opt/mandacaru/pnakotic`, builds the images and runs `docker compose up -d --wait`, failing if the api doesn't report healthy within 180 s |
| `rsync-exclude` | Paths that are never copied, including `.git`, `.env`, `artifacts` and `node_modules` |

## First deploy

1. Authenticate `doctl` with a DigitalOcean API token. A token with an expiry is best:

   ```bash
   doctl auth init
   ```

2. Create the droplet and firewall:

   ```bash
   SSH_PUBKEY=~/.ssh/id_ed25519.pub deploy/provision.sh
   ```

3. At your DNS provider, add an `A` record from your subdomain to the IP that step 2 printed. Wait until `dig +short A <subdomain>` returns that IP.

4. Deploy:

   ```bash
   DEPLOY_HOST=root@<droplet-ip> DOMAIN=<subdomain> deploy/deploy.sh
   ```

   The first run creates `/opt/mandacaru/pnakotic/.env` on the droplet, with a random Postgres password and the bcrypt hash of a random dashboard password. Neither is ever copied back here. To read the dashboard login (user `mandacaru`):

   ```bash
   ssh root@<droplet-ip> cat /root/mandacaru-dashboard-password
   ```

   To change it, delete the `BASIC_AUTH_*` lines from `.env` on the droplet and run `deploy.sh` again.

## Updating

**The first deploy with the script store deletes old scans.** It adds the 30-day retention (`src/api/retention.py`): within an hour of the API starting, every scan older than 30 days is deleted with its results and artifact folder, and nothing brings them back. Before that deploy, take a database dump and copy the artifacts volume off the droplet, for example:

```bash
ssh root@167.71.170.239 'cd /opt/mandacaru/pnakotic && docker compose -f docker-compose.yml -f deploy/docker-compose.prod.yml exec -T db pg_dump -U mandacaru_admin mandacaru_memory' > mandacaru-before-retention.sql
ssh root@167.71.170.239 'docker run --rm -v mandacaru_artifacts_data:/a alpine tar cz -C /a .' > mandacaru-artifacts-before-retention.tgz
```

The user and database names are the `.env` defaults; check them against the droplet's `.env` first.

Run `deploy/deploy.sh` again. It deploys this checkout as it is, including uncommitted changes. When `deploy/Caddyfile` changed since Caddy last started, it restarts Caddy so the new file takes effect (a second or two without HTTPS; the certificate is kept).

Once a week, even when the code hasn't changed, deploy with `FRESH=1`. The image installs Google Chrome stable, and only a rebuild without Docker's cache picks up Chrome's security fixes; a plain deploy reuses the cached Chrome layer:

```bash
FRESH=1 DEPLOY_HOST=root@167.71.170.239 DOMAIN=mandacaru.wafflemakers.xyz deploy/deploy.sh
```

## Day to day

```bash
ssh root@<ip>
cd /opt/mandacaru/pnakotic
dc="docker compose -f docker-compose.yml -f deploy/docker-compose.prod.yml"
$dc ps                      # service status
$dc logs -f worker          # scan worker logs
docker stats --no-stream    # memory per container
```

To restrict SSH to certain addresses, run `provision.sh` again with `SSH_CIDRS="a.b.c.d/32,..."`. It updates the firewall in place. AutoProxxy can't carry SSH (it refuses port 22), so don't restrict it to Automattic's ranges.

## Client API and QR proxy

`/v1` (client keys) and `/qr` (the MandacaruQRScanner app's proxy) are served without the dashboard password; `docs/api-v1.md` describes both. The proxy runs on the `proxy` network with its own Redis and Postgres, and reaches Mandacaru only through Caddy's internal `:8081` listener, which serves `/v1` and nothing else.

`deploy.sh` does the first part on its own: it generates `PROXY_DB_PASSWORD`, creates `/root/mandacaru-proxy-secrets` (owned by uid 1001, the image's user), and, when `.env` has no `MANDACARU_CLIENT_KEY`, makes the `qr-proxy` client, writes its key to `.env` and restarts the proxy. To replace the key, delete that line from `.env` and deploy again (the old key stops working).

Until the settings below are in the droplet's `.env`, every app route answers `503`. Add them, then run `deploy.sh` again (or `$dc up -d proxy`):

1. **Google Cloud project** for the app, with the Play Integrity API enabled and linked to the app in the Play Console (App integrity).
2. **OAuth client IDs.** Sign-in tokens are checked against these, comma-separated: the Android client and, when the app asks for an ID token with a web client ID (the usual Google Sign-In setup), that web client too.

   ```
   QR_GOOGLE_CLIENT_IDS=<web-client-id>.apps.googleusercontent.com,<android-client-id>.apps.googleusercontent.com
   ```

3. **The app's identity.** The package name and the signing certificate's SHA-256 digests, URL-safe base64 exactly as Google reports them in the Play Integrity verdict (`appIntegrity.certificateSha256Digest`), comma-separated. Play App Signing's certificate is the one installed apps carry.

   ```
   QR_PACKAGE_NAME=<package>
   QR_CERT_DIGESTS=<digest>
   ```

4. **Play Integrity service account.** In the same Google Cloud project, a service account with no roles beyond what the Play Integrity API needs, and a JSON key for it. Copy the key to the droplet, readable by the proxy only, and name it in `.env`:

   ```bash
   scp key.json root@<ip>:/root/mandacaru-proxy-secrets/play-integrity.json
   ssh root@<ip> 'chown 1001:1001 /root/mandacaru-proxy-secrets/play-integrity.json && chmod 400 /root/mandacaru-proxy-secrets/play-integrity.json'
   ```

   ```
   PLAY_INTEGRITY_CREDENTIALS=/run/proxy-secrets/play-integrity.json
   ```

   Play Integrity is enforced on the droplet by default: without these, scans answer `503 integrity_unavailable`. For a beta that can't use Play Integrity yet, `PLAY_INTEGRITY_ENFORCE=false` in `.env` turns it off: scans go ahead without a token (or with one that fails) and the proxy logs a warning for each. Google sign-in, the allow list and the per-user limits still apply. Remove the line, or set it to `true`, before the public launch; then every scan needs a valid token again.

5. **Beta testers.** The proxy starts in allow-list mode. Add each tester's Google account:

   ```bash
   $dc exec proxy python -m mandacaru.src.proxy.cli allow tester@example.com
   $dc exec proxy python -m mandacaru.src.proxy.cli list
   ```

   `block` shuts an account out in any mode; `remove` and `unblock` undo.

**At public launch:** set `QR_ACCESS_MODE=open` (anyone signed in who isn't blocked), and raise the limits that the launch traffic needs: per user `QR_SCANS_PER_HOUR` (30), `QR_SCANS_PER_DAY` (200), `QR_MAX_IN_FLIGHT` (2), `QR_REQUESTS_PER_MINUTE` (60) in `.env`; and the proxy's own client limits in Mandacaru with `$dc exec api python -m mandacaru.src.api.clients set-limits qr-proxy ...`. Two scan workers run one probe each; more users need more workers before higher limits help. A safe result isn't reused, so every scan of a clean QR code is a probe of its own (`REUSE_SAFE_WINDOW_MINUTES` in the api's environment trades some of that back; see `docs/api-v1.md`, Reuse).

Other scanners get their own key: `$dc exec api python -m mandacaru.src.api.clients create <name>`, which prints it once.

## Notes

- **Memory.** Each scan worker (2 replicas) runs one scan at a time, and `site-worker` runs one survey at a time. That is up to 18 Chrome contexts in parallel. If `docker stats` shows memory staying near the limit, scale `worker` to 1 replica.
- **Moving the checkout on the droplet.** The database volume keeps its name when `REMOTE_DIR` changes, but `.env` (the Postgres password and the dashboard login) stays in the old folder. Copy it to the new folder first; `deploy.sh` refuses to run without it while the volume exists.
- **Stacks from before the package rename.** The droplet's Compose project has always been `mandacaru`, so its volumes keep their names; main's "Upgrading a stack from before the package rename" steps (for project `pnakotic`) don't apply here. Its database was created as `pnakotic_admin` / `pnakotic_memory`, and Postgres ignores a new role or database name on an existing volume, so `deploy.sh` adds `POSTGRES_USER=pnakotic_admin` and `POSTGRES_DB=pnakotic_memory` to a `.env` that has no `POSTGRES_USER` line (one written by the earlier script). A new droplet gets `mandacaru_admin` / `mandacaru_memory`. Celery task names changed too (`pnakotic.*` to `mandacaru.*`), so a job still queued when the renamed code first starts is dropped and later marked failed by the sweeper; let the queue empty before that deploy.
- **Disk.** Screenshots pile up in the `mandacaru_artifacts_data` volume, and nothing deletes them.
- **API from scripts.** Pass the dashboard login: `curl -u mandacaru:<password> https://<subdomain>/api/tasks`. `/api/docs` loads, but its "try it out" calls go to `/` instead of `/api/`.
- **Chrome sandbox.** The droplet runs Debian 13, not Ubuntu 24.04, because Ubuntu's AppArmor restriction on unprivileged user namespaces stops Chrome's sandbox from working inside containers.
