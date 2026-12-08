#!/usr/bin/env bash
# Smoke test of the deployment images working together (Podman, no host networking):
#   zonegen image builds zones → Knot loads them → zonegen reloads Knot via the shared socket →
#   ACME hook publishes a TXT record → knot-exporter serves metrics → Caddy serves 204 with CORS.
# Containers run with the same restrictions as their Quadlet units, and the units must generate
# valid systemd services.
#
#   podman build -t localhost/pq-zonegen -f deploy/Containerfile .
#   tests/stack_smoke.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DATA="$ROOT/.e2e/stack"
NET=pq-smoke
SUB=10.89.78
KNOT_IP=$SUB.10
SITE=pq.example
ZONEGEN=localhost/pq-zonegen
KNOT=$(sed -n 's/^Image=//p' "$ROOT/deploy/quadlet/pq-knot.container")
CADDY=$(sed -n 's/^Image=//p' "$ROOT/deploy/quadlet/pq-caddy.container")
ALLOY=$(sed -n 's/^Image=//p' "$ROOT/deploy/quadlet/pq-alloy.container")
PODMAN=quay.io/podman/stable:v5.4@sha256:52536d900c9e7e7cc924bb737eb8c570eeaa3c50f6a3b0b563eb0ec9c48807e4

cleanup() {
  podman rm -f pq-smoke-knot pq-smoke-exporter pq-smoke-caddy pq-smoke-alloy >/dev/null 2>&1 || true
  podman volume rm -f pq-smoke-run pq-smoke-alloy >/dev/null 2>&1 || true
}
[ "${KEEP:-}" = 1 ] || trap cleanup EXIT
cleanup
rm -rf "$DATA"; mkdir -p "$DATA"
podman network exists $NET || podman network create --subnet $SUB.0/24 $NET >/dev/null
podman volume create pq-smoke-run >/dev/null

zonegen() {
  podman run --rm --network $NET -v "$DATA:/data:Z" -v pq-smoke-run:/rundir \
    -e SITE=$SITE -e NS_NAME=ns-pq.example -e TARGET_IPV4=$SUB.20 -e KNOT_LISTEN=0.0.0.0@53 \
    -e KNOT_ADDR=$KNOT_IP -e ALLOW_NEW_PARENT_KEYS=1 ${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"} "$ZONEGEN" "$@"
}
EXTRA_ENV=()
q() {  # query Knot from inside the network
  podman run --rm --network $NET --entrypoint kdig "$KNOT" @$KNOT_IP +norec "$@"
}
step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*"; exit 1; }
ok() { echo "ok: $*"; }
# wait_for <description> <command...>: retry the command for up to 30 s
wait_for() {
  local what=$1; shift
  for _ in $(seq 30); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done
  fail "$what"
}
soa_serial() { q t.$SITE SOA +short | awk '{print $3}'; }

step "zonegen build (first run, no Knot yet)"
zonegen build --no-reload | grep -v '^keys:'

step "Knot starts on the generated config"
podman run -d --name pq-smoke-knot --network $NET --ip $KNOT_IP --read-only --security-opt no-new-privileges \
  -v "$DATA/knot:/data/knot:ro,Z" -v pq-smoke-run:/rundir "$KNOT" knotd -c /data/knot/knot.conf >/dev/null
wait_for "Knot answers for t.$SITE" test -n "$(soa_serial)"
if podman logs pq-smoke-knot 2>&1 | grep -iE 'error|failed'; then fail "Knot logged errors"; fi
LOADED=$(podman logs pq-smoke-knot 2>&1 | grep 'loaded, serial' | grep -o '\[[^]]*\]' | sort -u | wc -l | tr -d ' ')
[ "$LOADED" -eq 6 ] || fail "Knot loaded $LOADED zones, expected 6"
SERIAL1=$(soa_serial)
ok "6 zones loaded, serial $SERIAL1"
[ "$(podman top pq-smoke-knot user | tail -1 | tr -d ' ')" = knot ] || fail "knotd isn't running as the knot user"
ok "knotd runs as the knot user"
ANY_SIZE=$(q +notcp +dnssec +bufsize=1232 ok-rsa-big.t.$SITE ANY | sed -n 's/^;; Received \([0-9]*\) B.*/\1/p')
[ "${ANY_SIZE:-99999}" -le 1232 ] || fail "ANY over UDP gave ${ANY_SIZE:-no} bytes"
ok "ANY over UDP: $ANY_SIZE bytes (Knot answers ANY minimally)"

step "zonegen build again: reloads Knot through the shared control socket"
sleep 1  # the serial is the build time in seconds
zonegen build | grep -E 'wrote|diff' || true
serial_advanced() { [ "$(soa_serial)" -gt "$SERIAL1" ]; }
wait_for "serial advances after reload" serial_advanced
ok "serial $SERIAL1 -> $(soa_serial)"

step "ACME hook publishes a signed TXT record in a broken zone"
EXTRA_ENV=(-e "CERTBOT_DOMAIN=*.bad-mldsa.t.$SITE" -e CERTBOT_VALIDATION=smoke-token-1)
zonegen acme-hook add >/dev/null  # returns once Knot serves the record
ANSWER=$(q +dnssec +tcp _acme-challenge.bad-mldsa.t.$SITE TXT)
grep -q '"smoke-token-1"' <<<"$ANSWER" || fail "TXT not published"
awk '$4=="RRSIG" && $5=="TXT" && $6==18 {found=1} END {exit !found}' <<<"$ANSWER" || fail "TXT has no ML-DSA signature"
ok "TXT published with an alg-18 RRSIG"
zonegen acme-hook del >/dev/null  # returns once Knot has dropped the record
EXTRA_ENV=()
if grep -q smoke-token-1 < <(q _acme-challenge.bad-mldsa.t.$SITE TXT +short); then fail "TXT not removed"; fi
ok "TXT removed again"

step "knot-exporter metrics"
podman run -d --name pq-smoke-exporter --network $NET -v pq-smoke-run:/rundir \
  --user knot --cap-drop all --read-only --security-opt no-new-privileges --entrypoint knot-exporter "$ZONEGEN" \
  --knot-socket-path /rundir/knot.sock --web-listen-addr 0.0.0.0 --web-listen-port 9433 >/dev/null
metrics() {
  podman exec pq-smoke-exporter python -c "
import sys, urllib.request
body = urllib.request.urlopen('http://127.0.0.1:9433/metrics').read().decode()
stats = [l for l in body.splitlines() if l.startswith('knot_') and 'bad-mldsa' in l]
print(len(stats), 'per-zone samples for bad-mldsa')
sys.exit(0 if stats else 1)
"
}
wait_for "knot-exporter serves per-zone (mod-stats) metrics" metrics
ok "$(metrics)"

step "Caddy serves 204 + CORS with the certificate files"
mkdir -p "$DATA/letsencrypt/live/pq" "$DATA/letsencrypt/archive"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=smoke" \
  -addext "subjectAltName=DNS:*.ok-ecdsa.t.$SITE,DNS:*.bad-mldsa.t.$SITE" \
  -keyout "$DATA/letsencrypt/live/pq/privkey.pem" -out "$DATA/letsencrypt/live/pq/fullchain.pem" 2>/dev/null
podman run -d --name pq-smoke-caddy --network $NET --ip $SUB.20 -e SITE=$SITE \
  --read-only --tmpfs /config --tmpfs /data --security-opt no-new-privileges \
  --cap-drop all --cap-add NET_BIND_SERVICE -v "$ROOT/deploy/Caddyfile:/etc/caddy/Caddyfile:ro,Z" \
  -v "$DATA/letsencrypt/live:/certs/live:ro,Z" -v "$DATA/letsencrypt/archive:/certs/archive:ro,Z" "$CADDY" >/dev/null
fetch() {
  podman run --rm --network $NET --add-host "abc123.ok-ecdsa.t.$SITE:$SUB.20" "$CADDY" \
    wget -S --no-check-certificate -O /dev/null "https://abc123.ok-ecdsa.t.$SITE/" 2>&1
}
caddy_up() { fetch | grep 'HTTP/' >/dev/null; }  # not -q: an early exit breaks the pipe
wait_for "Caddy answers over HTTPS" caddy_up
HEADERS=$(fetch || true)
grep -q 'HTTP/1.1 204' <<<"$HEADERS" || fail "expected 204, got: $(echo "$HEADERS" | grep HTTP/)"
grep -qi 'Access-Control-Allow-Origin: \*' <<<"$HEADERS" || fail "no CORS header"
ok "204 with Access-Control-Allow-Origin: *"
grep -q '^caddy_' < <(podman exec pq-smoke-caddy wget -qO- http://127.0.0.1:9180/metrics) || fail "no Caddy metrics on 127.0.0.1:9180"
ok "Caddy metrics on 127.0.0.1:9180"
if podman run --rm --network $NET "$CADDY" wget -qO- -T 3 --header 'Host: 127.0.0.1' "http://$SUB.20:9180/metrics" >/dev/null 2>&1; then
  fail "Caddy metrics are reachable from outside the container"
fi
ok "Caddy metrics not reachable from outside"
if podman exec pq-smoke-caddy wget -qO- http://127.0.0.1:2019/config/ >/dev/null 2>&1; then fail "Caddy admin API is reachable"; fi
ok "Caddy admin API is off"

step "Alloy runs unprivileged"
podman volume create pq-smoke-alloy >/dev/null
podman run -d --name pq-smoke-alloy --network $NET --user 65534 --read-only --cap-drop all \
  --security-opt no-new-privileges -e GRAFANA_PROM_URL=http://127.0.0.1:1/push -e GRAFANA_PROM_USER=x -e GRAFANA_PROM_TOKEN=x \
  -v "$ROOT/deploy/alloy/config.alloy:/etc/alloy/config.alloy:ro,Z" -v /proc:/host/proc:ro -v /sys:/host/sys:ro \
  -v pq-smoke-alloy:/var/lib/alloy:U "$ALLOY" \
  run --storage.path=/var/lib/alloy --server.http.listen-addr=127.0.0.1:12345 /etc/alloy/config.alloy >/dev/null
sleep 10
[ "$(podman inspect -f '{{.State.Running}}' pq-smoke-alloy)" = true ] || fail "Alloy exited: $(podman logs pq-smoke-alloy 2>&1 | tail -5)"
if podman logs pq-smoke-alloy 2>&1 | grep -i 'permission denied'; then fail "Alloy hit a permission error"; fi
ok "Alloy running as uid 65534"

step "Quadlet units generate valid systemd services"
QUADLET=$(podman run --rm -v "$ROOT/deploy/quadlet:/etc/containers/systemd:ro,Z" "$PODMAN" \
  /usr/libexec/podman/quadlet -dryrun 2>&1) || fail "quadlet: $QUADLET"
for unit in pq-zonegen-build pq-zonegen-init pq-zonegen pq-certs pq-knot pq-caddy pq-knot-exporter pq-alloy; do
  grep -q "^---$unit.service---" <<<"$QUADLET" || fail "no $unit.service generated"
done
ok "all 8 services generated"

printf '\nSTACK SMOKE TEST PASSED\n'
