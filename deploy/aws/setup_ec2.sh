#!/usr/bin/env bash
# Set up SENTINEL on ONE Ubuntu 24.04 machine (AWS EC2 or Lightsail): Docker Compose runs the tested image, Caddy terminates TLS.
# Run as root from the repository checkout, inside tmux (the build outlasts a browser terminal's idle timeout):
#   sudo deploy/aws/setup_ec2.sh --domain sentinel.example.com [--data-device /dev/nvme1n1]
# Options:
#   --domain D        the public name (required unless --no-tls). Becomes SENTINEL_ALLOWED_ORIGINS=https://D.
#   --data-device X   an empty, unmounted, whole extra disk for the event log and identity file. Formatted ONLY if it has no
#                     filesystem; mounted at /var/lib/sentinel via /etc/fstab (by UUID). Without it they live on the root disk.
#   --no-tls          skip Caddy (for a local trial: the UI is then only on http://127.0.0.1:8080 of this machine).
#   --skip-apt        do not install packages (they must already be present).
#   --build-timeout S stop the image build after S seconds (default 3600). apt is limited to 15 minutes, Caddy's wait to 2.
#   --skip-build      do not build: use an image tagged sentinel:local that is already on this machine (built or loaded elsewhere).
# Safe to re-run: an existing .env, compose override, identity file, event log, filesystem or fstab entry is never overwritten
# (only FORWARDED_ALLOW_IPS in .env is set on every run, to the pinned network's gateway).
# See docs/DEPLOY_AWS.md for the AWS account and console steps around this script.
set -euo pipefail

# Overridable only so the test suite can run the script against stand-in system commands in a temporary directory.
DATA_DIR="${SENTINEL_SETUP_DATA_DIR:-/var/lib/sentinel}"
TOKENS_FILE="${SENTINEL_SETUP_TOKENS_FILE:-/root/sentinel-initial-tokens.txt}"
FSTAB="${SENTINEL_SETUP_FSTAB:-/etc/fstab}"
CADDYFILE="${SENTINEL_SETUP_CADDYFILE:-/etc/caddy/Caddyfile}"
DATA_SUB="$DATA_DIR/data"               # what the container gets: it exists ONLY on the data disk, so an unmounted disk stops the
                                        # start (bind create_host_path: false) instead of silently starting a fresh log elsewhere
CONTAINER_UID=10001                     # the image's non-root user (Dockerfile)
NET_SUBNET=172.30.255.0/24              # pinned compose network, so the reverse proxy's address is known and stable
NET_GATEWAY=172.30.255.1                # Caddy's connections reach the container from here (Docker relays published ports)
NET_NAME=sentinel_default

DOMAIN="" DATA_DEVICE="" TLS=1 APT=1 BUILD_TIMEOUT=3600 BUILD=1
die() { echo "setup: ERROR: $*" >&2; exit 1; }
warn() { echo "setup: warning: $*"; }
say() { echo "== $*"; }
# /health body -> its "status" (ok | degraded | unavailable; "unknown" for anything else) and its "reasons" codes, comma separated
health_status() { local s; s="$(sed -n 's/.*"status": *"\([a-z]*\)".*/\1/p' <<<"$1" | head -n 1)"; echo "${s:-unknown}"; }
health_reasons() { sed -n 's/.*"reasons": *\[\([^]]*\)\].*/\1/p' <<<"$1" | head -n 1 | tr -d '" ' | sed 's/,/, /g'; }
# never -f: an "unavailable" hub answers 503 WITH the body that says why
health_body() { curl -sS -m 5 http://127.0.0.1:8080/health 2>/dev/null || true; }
need_value() { [ $# -ge 2 ] && [ -n "$2" ] && [[ "$2" != --* ]] || die "$1 needs a value"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --domain) need_value "$@"; DOMAIN="$2"; shift 2;;
    --data-device) need_value "$@"; DATA_DEVICE="$2"; shift 2;;
    --no-tls) TLS=0; shift;;
    --skip-apt) APT=0; shift;;
    --build-timeout) need_value "$@"; BUILD_TIMEOUT="$2"; shift 2;;
    --skip-build) BUILD=0; shift;;
    -h|--help) sed -n 2,15p "$0"; exit 0;;
    *) die "unknown option $1 (see --help)";;
  esac
done

if [ "$TLS" -eq 1 ]; then
  [ -n "$DOMAIN" ] || die "--domain is required (or --no-tls for a local trial)"
  [[ "$DOMAIN" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] && [[ "$DOMAIN" == *.* ]] || die "--domain '$DOMAIN' is not a host name"
fi
[[ "$BUILD_TIMEOUT" =~ ^[1-9][0-9]*$ ]] || die "--build-timeout needs a number of seconds"
[ -f docker-compose.yml ] && [ -f .env.example ] || die "run from the repository root (docker-compose.yml not found here)"
[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"

# --- 1. packages ---------------------------------------------------------------------------------------------------------
if [ "$APT" -eq 1 ]; then
  say "installing packages"
  export DEBIAN_FRONTEND=noninteractive
  timeout 900 apt-get update -q || die "apt-get update failed or took over 15 minutes"
  pkgs=(docker.io docker-compose-v2 curl openssl)
  [ "$TLS" -eq 1 ] && pkgs+=(caddy)
  timeout 900 apt-get install -y -q "${pkgs[@]}" || die "package install failed or took over 15 minutes"
  systemctl enable --now docker
fi
for c in docker curl openssl; do command -v "$c" >/dev/null || die "$c is not installed"; done
docker compose version >/dev/null 2>&1 || die "the docker compose plugin is not installed"
[ "$TLS" -eq 0 ] || command -v caddy >/dev/null || die "caddy is not installed"

# --- 2. data disk --------------------------------------------------------------------------------------------------------
mkdir -p "$DATA_DIR"
if [ -n "$DATA_DEVICE" ]; then
  dev="$(readlink -f "$DATA_DEVICE")"                       # /dev/disk/by-uuid/... and other links name their real device
  [ -b "$dev" ] || die "$DATA_DEVICE is not a block device (see lsblk)"
  [ "$(lsblk -dno TYPE "$dev")" = disk ] || die "$DATA_DEVICE is a $(lsblk -dno TYPE "$dev"), not a whole disk: pass the extra disk itself (lsblk)"
  # the disk and everything on it must be unmounted, except an earlier run's mount at our own directory
  [ -z "$(lsblk -nro NAME "$dev" | tail -n +2)" ] || die "$DATA_DEVICE has partitions: refusing to use it (pass an empty disk)"
  mounts="$(findmnt -rn -o TARGET --source "$dev" || true)"      # exit 1 = mounted nowhere
  while IFS= read -r mp; do
    [ -z "$mp" ] || [ "$mp" = "$DATA_DIR" ] || die "$DATA_DEVICE is mounted at $mp: that is not the empty data disk"
  done <<< "$mounts"
  fstype="$(blkid -o value -s TYPE "$dev" || true)"
  if [ -z "$fstype" ]; then
    say "formatting $DATA_DEVICE (it had no filesystem)"
    mkfs.ext4 -q -L sentinel-data "$dev"
    fstype=ext4
  else
    say "$DATA_DEVICE already has a $fstype filesystem: keeping it"
  fi
  uuid="$(blkid -o value -s UUID "$dev" || true)"
  [ -n "$uuid" ] || die "could not read the UUID of $DATA_DEVICE"
  # one fstab entry per mount point and per disk; never a second, conflicting one
  other_mp="$(awk -v u="UUID=$uuid" '$1==u {print $2}' "$FSTAB" | head -1)"
  [ -z "$other_mp" ] || [ "$other_mp" = "$DATA_DIR" ] || die "$FSTAB already mounts this disk at $other_mp"
  other_src="$(awk -v d="$DATA_DIR" '$2==d && $1 !~ /^#/ {print $1}' "$FSTAB" | head -1)"
  [ -z "$other_src" ] || [ "$other_src" = "UUID=$uuid" ] || die "$FSTAB already mounts $other_src at $DATA_DIR: a different disk; fix $FSTAB by hand"
  if ! mountpoint -q "$DATA_DIR"; then
    [ -z "$(ls -A "$DATA_DIR")" ] || die "$DATA_DIR is not empty and not a mount point: mounting over it would hide that data (move it away first)"
    mount -t "$fstype" "UUID=$uuid" "$DATA_DIR"
  fi
  # written only after a successful mount; x-systemd.before: mounted before Docker starts the container at boot
  [ -n "$other_src" ] || [ -z "$(tail -c1 "$FSTAB")" ] || echo >> "$FSTAB"     # never glue onto a last line without a newline
  [ -n "$other_src" ] || echo "UUID=$uuid $DATA_DIR $fstype defaults,nofail,x-systemd.before=docker.service 0 2" >> "$FSTAB"
elif ! mountpoint -q "$DATA_DIR" && awk -v d="$DATA_DIR" '$1 !~ /^#/ && $2==d {f=1} END {exit !f}' "$FSTAB"; then
  die "$FSTAB lists a data disk for $DATA_DIR but it is not mounted: run 'mount -a' (check lsblk), then re-run. Starting without it would create an empty audit log on the root disk"
elif ! mountpoint -q "$DATA_DIR"; then
  echo "setup: note: no --data-device; the event log lives on the root disk ($DATA_DIR). Back up the root volume."
fi
mkdir -p "$DATA_SUB"
chown "$CONTAINER_UID:$CONTAINER_UID" "$DATA_SUB"
chmod 700 "$DATA_SUB"

# --- 3. .env -------------------------------------------------------------------------------------------------------------
set_env() {   # set_env FILE KEY VALUE: replace the KEY= line (commented or not) or append it. Values: hex, an origin, an address.
  local f="$1" k="$2" v="$3"
  if grep -qE "^#? ?$k=" "$f"; then sed -i -E "s|^#? ?$k=.*|$k=$v|" "$f"; else echo "$k=$v" >> "$f"; fi
}
get_env() { sed -n -E "s/^$1=(.*)$/\1/p" .env | tail -1; }

origin="https://$DOMAIN"; [ "$TLS" -eq 1 ] || origin="http://127.0.0.1:8080"
if [ ! -f .env ]; then
  say "creating .env with fresh secrets"
  old_umask="$(umask)"; umask 077
  admin="$(openssl rand -hex 24)" || die "openssl failed to generate a secret"
  agent="$(openssl rand -hex 24)" || die "openssl failed to generate a secret"
  logkey="$(openssl rand -hex 24)" || die "openssl failed to generate a secret"
  [ ${#admin} -eq 48 ] && [ ${#agent} -eq 48 ] && [ ${#logkey} -eq 48 ] || die "openssl did not produce the secrets"
  tmp="$(mktemp .env.XXXXXX)"                                # built aside and moved into place: never a half-written .env
  trap 'rm -f "$tmp"' EXIT
  cp .env.example "$tmp"
  set_env "$tmp" SENTINEL_BOOTSTRAP_ADMIN_TOKEN "$admin"
  set_env "$tmp" SENTINEL_BOOTSTRAP_AGENT_TOKEN "$agent"
  set_env "$tmp" SENTINEL_LOG_KEY "$logkey"
  set_env "$tmp" SENTINEL_ALLOWED_ORIGINS "$origin"
  printf '%s\n' "SENTINEL secrets created $(date -u +%FT%TZ). Store ALL THREE in a password manager, then delete this file." \
    "(They also stay in $(pwd)/.env on this machine, which the container needs.)" \
    "admin token (operator \"admin\": sign in to the Inbox): $admin" \
    "agent token (agent \"agent\": SENTINEL_AGENT_TOKEN for a proxy): $agent" \
    "event log key (SENTINEL_LOG_KEY: needed to verify the audit log if this machine is lost): $logkey" > "$TOKENS_FILE"
  mv "$tmp" .env
  trap - EXIT
  umask "$old_umask"
else
  say ".env exists: keeping its secrets"
  [ -n "$(get_env SENTINEL_BOOTSTRAP_ADMIN_TOKEN)" ] || [ -n "$(get_env SENTINEL_IDENTITY_FILE)" ] \
    || die ".env has no SENTINEL_BOOTSTRAP_ADMIN_TOKEN: it looks half-written; move it away and re-run"
  [ "$(get_env SENTINEL_ALLOWED_ORIGINS)" = "$origin" ] || warn ".env has SENTINEL_ALLOWED_ORIGINS=$(get_env SENTINEL_ALLOWED_ORIGINS), expected $origin (browsers from other origins are refused)"
fi
chmod 600 .env
# Caddy (on the host) reaches the container through Docker's gateway of the pinned network, not from 127.0.0.1: trust exactly that
# address for X-Forwarded-For, so the sign-in throttle sees each real client instead of one shared address.
set_env .env FORWARDED_ALLOW_IPS "$NET_GATEWAY"

# --- 4. compose override: data on the data disk, pinned network ---------------------------------------------------------
if [ ! -f docker-compose.override.yml ]; then
  say "writing docker-compose.override.yml"
  cat > docker-compose.override.yml <<EOF
# Written by deploy/aws/setup_ec2.sh. The event log + identity file live in $DATA_SUB (on the data disk: snapshot it). The
# directory must exist: if the disk is not mounted, the container does not start (instead of starting an empty log elsewhere).
# The pinned network keeps FORWARDED_ALLOW_IPS=$NET_GATEWAY (where Caddy's connections arrive from) correct.
services:
  sentinel:
    volumes:
      - type: bind
        source: $DATA_SUB
        target: /var/lib/sentinel
        bind:
          create_host_path: false
networks:
  default:
    ipam:
      config:
        - subnet: $NET_SUBNET
EOF
else
  say "docker-compose.override.yml exists: keeping it"
fi
existing_subnet="$(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' "$NET_NAME" 2>/dev/null || true)"
[ -z "$existing_subnet" ] || [ "$existing_subnet" = "$NET_SUBNET" ] \
  || die "the Docker network $NET_NAME exists with subnet $existing_subnet (from an earlier start without this setup): run 'docker compose down', then re-run. An earlier identity file and event log stay in the Docker volume sentinel_sentinel-data; copy them into $DATA_SUB first if you need them"

# --- 5. build and start --------------------------------------------------------------------------------------------------
if [ "$BUILD" -eq 1 ]; then
  say "building the image (its tests run inside the build: allow 15-30+ minutes; stopped after ${BUILD_TIMEOUT}s)"
  rc=0; timeout "$BUILD_TIMEOUT" docker compose build || rc=$?
  [ "$rc" -eq 0 ] || { [ "$rc" -eq 124 ] && die "the build took longer than ${BUILD_TIMEOUT}s: re-run (finished layers are cached) or pass a larger --build-timeout"; die "the build failed (exit $rc; output above). A '429 Too Many Requests' from Docker Hub: wait a few minutes and re-run"; }
else
  docker image inspect sentinel:local >/dev/null 2>&1 || die "--skip-build: no image sentinel:local on this machine"
  say "using the existing image sentinel:local (not rebuilt)"
fi
say "starting it"
timeout 300 docker compose up -d --no-build || die "the container did not start (output above)"
say "waiting for the container to report healthy"
cid="$(docker compose ps -q sentinel)"
[ -n "$cid" ] || die "no sentinel container after 'docker compose up'"
st=unknown
for _ in $(seq 1 150); do
  st="$(docker inspect -f '{{.State.Health.Status}}' "$cid" 2>/dev/null || echo unknown)"
  restarts="$(docker inspect -f '{{.RestartCount}}' "$cid" 2>/dev/null || echo 0)"
  [ "$st" = healthy ] && break
  if [ "$st" = unhealthy ] || [ "${restarts:-0}" -gt 0 ] || [ "$(docker inspect -f '{{.State.Running}}' "$cid" 2>/dev/null || echo false)" != true ]; then
    docker compose logs --tail 30 sentinel || true
    why=""; body="$(health_body)"
    [ -z "$body" ] || why="; /health says $(health_status "$body") ($(health_reasons "$body")): see docs/RUNNING.md, Troubleshooting"
    die "the container is $st (restarts: ${restarts:-0})$why; its log is above"
  fi
  sleep 2
done
[ "$st" = healthy ] || { docker compose logs --tail 30 sentinel || true; die "the container did not become healthy in 5 minutes (log above)"; }
health="$(health_body)"
[ -n "$health" ] || die "/health did not answer on 127.0.0.1:8080"
echo "   /health: $health"
hs="$(health_status "$health")"; hr="$(health_reasons "$health")"
echo "   /health status: $hs${hr:+ ($hr)}"
case "$hs" in
  ok) ;;
  degraded) warn "/health is degraded ($hr): the hub serves, but not as configured (docs/RUNNING.md, Troubleshooting)";;
  *) die "/health says $hs (${hr:-no reasons}): no proxy session can be accepted; see docs/RUNNING.md, Troubleshooting";;
esac
case "$health" in *'"monitor":"action_sim"'*|*'"monitor": "action_sim"'*) ;; *) warn "the monitor is not action_sim (the model may not have loaded): auto-approvals are off";; esac

gw="$(docker network inspect -f '{{range .IPAM.Config}}{{.Gateway}}{{end}}' "$NET_NAME" 2>/dev/null || true)"
[ "$gw" = "$NET_GATEWAY" ] || die "the container's network gateway is '${gw:-unknown}', expected $NET_GATEWAY (check docker-compose.override.yml)"
# prove the trust works: a request through the published port with a forwarded address must be logged under that address
probe=203.0.113.77
since="$(date -u +%FT%TZ)"
curl -fsS -m 5 -o /dev/null -H "X-Forwarded-For: $probe" http://127.0.0.1:8080/health || true
sleep 1
recent="$(docker compose logs --since "$since" sentinel 2>&1 || true)"
if [[ "$recent" == *"$probe"* ]]; then
  echo "   forwarded client addresses are trusted from $NET_GATEWAY (checked)"
else
  warn "could not confirm X-Forwarded-For handling from the access log; test the sign-in lockout by hand (docs/DEPLOY_AWS.md)"
fi

# --- 6. Caddy ------------------------------------------------------------------------------------------------------------
if [ "$TLS" -eq 1 ]; then
  say "configuring Caddy for $DOMAIN"
  new_caddy="# Written by SENTINEL deploy/aws/setup_ec2.sh. Caddy gets and renews the Let's Encrypt certificate (needs ports 80 and 443 open).
$DOMAIN {
	encode gzip
	reverse_proxy 127.0.0.1:8080
}"
  if [ -f "$CADDYFILE" ] && [ "$(cat "$CADDYFILE")" = "$new_caddy" ]; then
    echo "   Caddyfile unchanged (not reloading: a reload closes the open WebSocket connections)"
    changed=0
  else
    [ -f "$CADDYFILE" ] && ! grep -q 'setup_ec2.sh' "$CADDYFILE" && cp "$CADDYFILE" "$CADDYFILE.bak.$(date +%s)"
    mkdir -p "$(dirname "$CADDYFILE")"
    printf '%s\n' "$new_caddy" > "$CADDYFILE"
    changed=1
  fi
  caddy validate --config "$CADDYFILE" --adapter caddyfile >/dev/null 2>&1 || die "Caddy rejected $CADDYFILE"
  tok="$(curl -fsS -m 2 -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' 2>/dev/null || true)"
  myip="$(curl -fsS -m 2 -H "X-aws-ec2-metadata-token: $tok" http://169.254.169.254/latest/meta-data/public-ipv4 2>/dev/null || true)"
  dnsip="$(getent ahostsv4 "$DOMAIN" 2>/dev/null | awk 'NR==1{print $1}' || true)"
  if [ -z "$dnsip" ]; then
    warn "$DOMAIN does not resolve yet. Add the DNS A record (to ${myip:-the public address of this machine}); Caddy retries the certificate by itself"
  elif [ -n "$myip" ] && [ "$dnsip" != "$myip" ]; then
    warn "$DOMAIN resolves to $dnsip, but this machine is $myip: fix the DNS A record; Caddy retries the certificate by itself"
  fi
  systemctl enable caddy >/dev/null 2>&1 || true
  if [ "$changed" -eq 1 ]; then systemctl reload caddy 2>/dev/null || systemctl restart caddy; fi
  systemctl is-active --quiet caddy || systemctl start caddy
  say "waiting up to 2 minutes for https://$DOMAIN/health (certificate issuance)"
  ok=0
  for _ in $(seq 1 24); do curl -fsS -m 5 -o /dev/null "https://$DOMAIN/health" 2>/dev/null && { ok=1; break; }; sleep 5; done
  if [ "$ok" -eq 1 ]; then echo "   https://$DOMAIN is up"
  else warn "https://$DOMAIN/health is not answering yet: check DNS, the firewall (80 and 443 open) and: journalctl -u caddy -n 50"; fi
fi

say "done"
url="https://$DOMAIN"; [ "$TLS" -eq 1 ] || url="http://127.0.0.1:8080 (this machine only)"
if [ -f "$TOKENS_FILE" ]; then tokens="$TOKENS_FILE (copy all three to a password manager, then delete the file)"; else tokens="unchanged (in your password manager)"; fi
cat <<EOF
Open $url, click Sign in, paste the admin token.
Secrets: $tokens
Next: docs/DEPLOY_AWS.md, "After the script" (users, agents, backups, updates).
EOF
