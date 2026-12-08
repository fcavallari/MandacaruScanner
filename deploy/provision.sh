#!/usr/bin/env bash
# Create the Mandacaru droplet and its firewall on DigitalOcean with doctl.
#
#   SSH_PUBKEY=~/.ssh/id_ed25519.pub deploy/provision.sh
#
# Needs `doctl auth init` done first. Idempotent: an existing tag, key, firewall or
# droplet with the same name is reused, not duplicated.
#
# Firewall: 80 and 443 from anywhere (the dashboard and API sit behind Caddy's password,
# and Let's Encrypt validates on 80). 22 from SSH_CIDRS, default anywhere: login is by
# key only and fail2ban bans repeated failures. The firewall is attached to a tag and
# created before the droplet, so the droplet is never reachable without it.
set -euo pipefail

SSH_CIDRS="${SSH_CIDRS:-0.0.0.0/0,::/0}"
: "${SSH_PUBKEY:?path to the public key to install, e.g. ~/.ssh/id_ed25519.pub}"
NAME="${NAME:-mandacaru}"
TAG="${TAG:-mandacaru}"
REGION="${REGION:-nyc3}"
SIZE="${SIZE:-s-4vcpu-8gb}"
IMAGE="${IMAGE:-debian-13-x64}"
HERE="$(cd "$(dirname "$0")" && pwd)"

command -v doctl >/dev/null || { echo "doctl not installed (brew install doctl)" >&2; exit 1; }
doctl account get >/dev/null || { echo "doctl not authenticated: run doctl auth init" >&2; exit 1; }

# Firewall address list: address:a,address:b,...
addrs=""
IFS=',' read -ra cidrs <<<"$SSH_CIDRS"
for c in "${cidrs[@]}"; do
  c="$(echo "$c" | tr -d '[:space:]')"
  [ -n "$c" ] && addrs+="${addrs:+,}address:$c"
done
[ -n "$addrs" ] || { echo "SSH_CIDRS is empty" >&2; exit 1; }

echo "== tag $TAG"
doctl compute tag create "$TAG" >/dev/null

echo "== ssh key"
fp="$(ssh-keygen -E md5 -lf "$SSH_PUBKEY" | awk '{print $2}' | sed 's/^MD5://')"
if ! doctl compute ssh-key list --format FingerPrint --no-header | grep -qx "$fp"; then
  doctl compute ssh-key import "$NAME-deploy" --public-key-file "$SSH_PUBKEY" >/dev/null
fi
echo "   $fp"

world="address:0.0.0.0/0,address:::/0"
inbound="protocol:tcp,ports:22,$addrs protocol:tcp,ports:80,$world protocol:tcp,ports:443,$world protocol:udp,ports:443,$world"
outbound="protocol:tcp,ports:all,address:0.0.0.0/0,address:::/0 protocol:udp,ports:all,address:0.0.0.0/0,address:::/0 protocol:icmp,address:0.0.0.0/0,address:::/0"

echo "== firewall $NAME-fw"
fw_id="$(doctl compute firewall list --format ID,Name --no-header | awk -v n="$NAME-fw" '$2==n{print $1}')"
if [ -z "$fw_id" ]; then
  doctl compute firewall create --name "$NAME-fw" --tag-names "$TAG" \
    --inbound-rules "$inbound" --outbound-rules "$outbound" >/dev/null
else
  doctl compute firewall update "$fw_id" --name "$NAME-fw" --tag-names "$TAG" \
    --inbound-rules "$inbound" --outbound-rules "$outbound" >/dev/null
fi

echo "== droplet $NAME ($SIZE, $REGION, $IMAGE, weekly backups)"
if doctl compute droplet list --format Name --no-header | grep -qx "$NAME"; then
  echo "   already exists, not touching it"
else
  doctl compute droplet create "$NAME" \
    --region "$REGION" --size "$SIZE" --image "$IMAGE" \
    --ssh-keys "$fp" --tag-names "$TAG" \
    --enable-backups --backup-policy-plan weekly --backup-policy-weekday SUN --backup-policy-hour 4 \
    --enable-monitoring \
    --user-data-file "$HERE/cloud-init.yaml" \
    --wait >/dev/null
fi

ip="$(doctl compute droplet list --format Name,PublicIPv4 --no-header | awk -v n="$NAME" '$1==n{print $2}')"
echo
echo "Droplet IP: $ip"
echo "Next: point your DNS A record at $ip, wait for cloud-init, then run deploy/deploy.sh."
