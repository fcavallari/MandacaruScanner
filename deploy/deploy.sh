#!/usr/bin/env bash
# Copy this checkout to the droplet and (re)start the stack.
#
#   DEPLOY_HOST=root@203.0.113.5 DOMAIN=mandacaru.example.com deploy/deploy.sh
#
# FRESH=1 rebuilds the images without Docker's cache, which is what picks up a new
# Google Chrome stable (a plain rebuild reuses the cached Chrome layer). Do that weekly.
#
# What is deployed is this working tree as it is now (uncommitted changes included),
# minus the paths in deploy/rsync-exclude. The droplet's .env (Postgres password) is
# created there on the first run and never copied back or overwritten.
set -euo pipefail

: "${DEPLOY_HOST:?ssh target, e.g. root@203.0.113.5}"
: "${DOMAIN:?public hostname, e.g. mandacaru.example.com}"
REMOTE_DIR="${REMOTE_DIR:-/opt/mandacaru/pnakotic}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

echo "== waiting for first-boot setup on $DEPLOY_HOST"
ssh "$DEPLOY_HOST" 'for i in $(seq 1 60); do [ -f /var/lib/mandacaru-ready ] && exit 0; sleep 5; done; echo "first-boot setup not finished, or a step failed (see /var/log/cloud-init-output.log):" >&2; cloud-init status --long >&2 || true; exit 1'

echo "== checking DNS: $DOMAIN"
host_ip="$(ssh -G "$DEPLOY_HOST" | awk '$1=="hostname"{print $2}')"
# Ask the zone's own nameserver: a resolver that saw NXDOMAIN before the record existed
# keeps that answer for the zone's negative TTL (an hour at Namecheap). The zone is the
# nearest name, DOMAIN itself included (an apex), that has NS records; the walk stops
# at two labels so it never asks a TLD server.
zone="$DOMAIN"
zone_ns=""
while :; do
  zone_ns="$(dig +noall +answer NS "$zone" @1.1.1.1 2>/dev/null | awk '$4=="NS"{print $5; exit}' || true)"
  [ -n "$zone_ns" ] && break
  case "$zone" in *.*.*) zone="${zone#*.}" ;; *) break ;; esac
done
ns_ip=""
[ -n "$zone_ns" ] && ns_ip="$(dig +short A "$zone_ns" @1.1.1.1 2>/dev/null | head -n1 || true)"
if [ -n "$ns_ip" ]; then
  dns_ip="$(dig +short +norecurse A "$DOMAIN" @"$ns_ip" 2>/dev/null | tail -n1 || true)"
else
  # No authoritative server found: fall back to a recursive answer.
  dns_ip="$(dig +short A "$DOMAIN" @1.1.1.1 2>/dev/null | tail -n1 || true)"
fi
if [ -z "$host_ip" ] || [ "$dns_ip" != "$host_ip" ]; then
  echo "$DOMAIN resolves to '${dns_ip}', droplet is '${host_ip}'." >&2
  echo "Fix the A record first: Caddy would fail the certificate check and hit Let's Encrypt rate limits." >&2
  exit 1
fi

echo "== syncing code to $REMOTE_DIR"
rsync -az --delete --exclude-from "$ROOT/deploy/rsync-exclude" "$ROOT/" "$DEPLOY_HOST:$REMOTE_DIR/"

echo "== starting stack"
ssh -T "$DEPLOY_HOST" DOMAIN="$DOMAIN" REMOTE_DIR="$REMOTE_DIR" FRESH="${FRESH:-}" JSDECODER_REF="${JSDECODER_REF:-}" bash -s <<'EOF'
# One brace group, so bash reads the whole script before running any of it. bash -s reads its
# script from stdin, which the commands below share: `docker compose exec` reads stdin, and
# outside a group it swallowed the rest of the script and bash exited 0 (2026-12-14: the run
# that made the proxy's key skipped the Caddy restart, the image prune and the final ps).
{
set -euo pipefail
cd "$REMOTE_DIR"
mkdir -p yara-rules
umask 077
# The Postgres volume is named after the pinned project (mandacaru), not this folder,
# so it outlives a new REMOTE_DIR, while .env lives in the folder. A fresh .env here
# would hold a new password the existing database doesn't know (Postgres only applies
# POSTGRES_PASSWORD when it creates the data directory), and the api would fail to log in.
if [ ! -f .env ] && docker volume inspect mandacaru_postgres_data >/dev/null 2>&1; then
  echo "The database volume mandacaru_postgres_data exists, but $REMOTE_DIR/.env does not." >&2
  echo "Copy the .env from the folder the stack last ran from into $REMOTE_DIR, then deploy again." >&2
  exit 1
fi
if [ ! -f .env ]; then
  printf 'POSTGRES_USER=mandacaru_admin\nPOSTGRES_DB=mandacaru_memory\nPOSTGRES_PASSWORD=%s\nDOMAIN=%s\n' "$(openssl rand -hex 24)" "$DOMAIN" > .env
else
  # A .env without POSTGRES_USER was written before the package rename, when the prod
  # override hardcoded pnakotic_admin / pnakotic_memory, so that is what its database
  # was created with. Keep those names; Postgres ignores new ones on an existing volume.
  if ! grep -q '^POSTGRES_USER=' .env; then
    printf 'POSTGRES_USER=pnakotic_admin\nPOSTGRES_DB=pnakotic_memory\n' >> .env
    echo "== .env: kept the database's pre-rename role and name (pnakotic_admin, pnakotic_memory)"
  fi
  if grep -q '^DOMAIN=' .env; then
    sed -i "s/^DOMAIN=.*/DOMAIN=$DOMAIN/" .env
  else
    echo "DOMAIN=$DOMAIN" >> .env
  fi
fi
# Dashboard password: generated here once. The plaintext stays in a root-only file on
# the droplet (read it with: ssh <host> cat /root/mandacaru-dashboard-password); .env
# gets only the bcrypt hash, single-quoted so compose doesn't expand its "$" signs.
if ! grep -q '^BASIC_AUTH_HASH=' .env; then
  pw="$(openssl rand -base64 18 | tr -d '/+=')"
  printf 'user: mandacaru\npassword: %s\n' "$pw" > /root/mandacaru-dashboard-password
  hash="$(docker run --rm caddy:2.8.4-alpine caddy hash-password --plaintext "$pw")"
  printf "BASIC_AUTH_USER=mandacaru\nBASIC_AUTH_HASH='%s'\n" "$hash" >> .env
  echo "Dashboard login created: ssh in and read /root/mandacaru-dashboard-password"
fi
# The QR proxy's own Postgres password, generated once like POSTGRES_PASSWORD.
if ! grep -q '^PROXY_DB_PASSWORD=' .env; then
  printf 'PROXY_DB_PASSWORD=%s\n' "$(openssl rand -hex 24)" >> .env
fi
# Where the Play Integrity service account's key goes (deploy/README.md, "QR proxy"). The
# proxy runs as uid 1001 and mounts this folder read-only.
install -d -m 700 -o 1001 -g 1001 /root/mandacaru-proxy-secrets
dc="docker compose -f docker-compose.yml -f deploy/docker-compose.prod.yml"
# JSDECODER_REF=<full commit> builds another JSDecoder commit than the Dockerfile's pin.
build_args=""
if [ -n "${JSDECODER_REF:-}" ]; then
  build_args="--build-arg JSDECODER_REF=$JSDECODER_REF"
fi
if [ -n "$FRESH" ]; then
  $dc build --pull --no-cache $build_args
else
  $dc build $build_args
fi
# Built above so the wait below times only startup. --wait fails the deploy when the
# api never reports healthy (it has the only app healthcheck; db has its own) or a
# container exits, instead of printing Done over a crash loop. A worker that restarts
# in a loop can still look running here.
if ! $dc up -d --remove-orphans --wait --wait-timeout 180; then
  $dc ps
  echo "The stack did not come up healthy. Logs: $dc logs --tail 100 api" >&2
  exit 1
fi
# The QR proxy's client key for /v1: made once, kept only in .env (and as a hash in the
# database). To replace it: delete the MANDACARU_CLIENT_KEY line and deploy again, which
# rotates the key, so the old one stops working.
if ! grep -q '^MANDACARU_CLIENT_KEY=' .env; then
  key="$($dc exec -T api python -m mandacaru.src.api.clients rotate qr-proxy --key-only | tr -d '\r\n' || true)"
  case "$key" in
    mk_*) printf 'MANDACARU_CLIENT_KEY=%s\n' "$key" >> .env
          $dc up -d proxy
          echo "== QR proxy: client key created" ;;
    *) echo "Couldn't create the QR proxy's client key; it answers 503 until it has one." >&2 ;;
  esac
fi
# The Caddyfile is bind-mounted as a single file. rsync replaces a changed file (new
# inode), so the running Caddy keeps reading the old one, and `up` doesn't recreate it
# for a content change. Restart it when the file differs from the one it last started
# with; certificates persist in the caddy_data volume. The checksum lives outside
# REMOTE_DIR because rsync --delete would remove it there.
caddy_sum="$(sha256sum deploy/Caddyfile | cut -d' ' -f1)"
if [ "$caddy_sum" != "$(cat /var/lib/mandacaru-caddyfile.sha256 2>/dev/null || true)" ]; then
  echo "== Caddyfile changed: restarting caddy"
  $dc restart caddy
  echo "$caddy_sum" > /var/lib/mandacaru-caddyfile.sha256
fi
docker image prune -f >/dev/null
$dc ps
}
EOF

echo
echo "Done: https://$DOMAIN"
