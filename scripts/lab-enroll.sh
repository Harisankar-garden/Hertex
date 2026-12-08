#!/usr/bin/env bash
#
# lab-enroll.sh — print a one-line Hertex Agent install command for the
# locally running docker-compose stack.
#
# It detects the host's LAN address, waits for the admin API, issues a
# single-use enrollment token, packs everything into a join code, and prints
# the exact command to run inside the Windows VM.
#
# Usage:
#   ./scripts/lab-enroll.sh                 # auto-detect the host IP
#   HOST_IP=192.168.1.50 ./scripts/lab-enroll.sh
#   ADMIN_URL=http://localhost:8080 ./scripts/lab-enroll.sh
#
# Requires: bash, curl, python3, and a running `docker compose up -d` stack.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ADMIN_URL="${ADMIN_URL:-http://localhost:8080}"
TTL_SECONDS="${TTL_SECONDS:-900}"

die() { echo "error: $*" >&2; exit 1; }

command -v curl >/dev/null 2>&1 || die "curl is required"
command -v python3 >/dev/null 2>&1 || die "python3 is required"

detect_host_ip() {
  if [[ -n "${HOST_IP:-}" ]]; then
    printf '%s' "$HOST_IP"
    return
  fi
  local ip=""
  if command -v ip >/dev/null 2>&1; then
    ip="$(ip route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}')"
  fi
  if [[ -z "$ip" ]] && command -v hostname >/dev/null 2>&1; then
    ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  fi
  [[ -n "$ip" ]] || die "could not detect the host IP; pass HOST_IP=<address>"
  printf '%s' "$ip"
}

wait_for_admin() {
  local attempt
  for attempt in $(seq 1 30); do
    if curl -fsS --max-time 2 "$ADMIN_URL/healthz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  die "admin API is not healthy at $ADMIN_URL — run 'docker compose up -d' first"
}

HOST_IP="$(detect_host_ip)"
# The compose stack serves plaintext gRPC, so the lab command uses http:// and
# the installer's /ALLOWINSECURE=1 grid. Production uses https:// + mTLS.
SERVER="${SERVER:-http://${HOST_IP}:50051}"
INSECURE=0
[[ "$SERVER" == http://* ]] && INSECURE=1

wait_for_admin

JTI="$(python3 -c 'import uuid; print(uuid.uuid4())')"
response="$(curl -fsS -X POST "$ADMIN_URL/v1/admin/tokens" \
  -H 'Content-Type: application/json' \
  -d "{\"jti\":\"$JTI\",\"ttl_seconds\":$TTL_SECONDS}")"

read -r ORG_ID JTI EXPIRES < <(python3 - "$response" <<'PY'
import json, sys
token = json.loads(sys.argv[1])
print(token["org_id"], token["jti"], token.get("expires_at", ""))
PY
)

[[ -n "${ORG_ID:-}" ]] || die "admin API did not return an org_id"
[[ -n "${JTI:-}" ]] || die "admin API did not return a jti"

CODE="$(python3 - "$ORG_ID" "$JTI" "$SERVER" "$EXPIRES" <<'PY'
import base64, json, sys
org, jti, server, expires = sys.argv[1:5]
payload = {"o": org, "j": jti, "s": server}
if expires:
    payload["e"] = expires
if server.startswith("http://"):
    payload["i"] = True
raw = json.dumps(payload, separators=(",", ":")).encode()
print("HRTX1." + base64.urlsafe_b64encode(raw).decode().rstrip("="))
PY
)"

echo
echo "Hertex lab enrollment"
echo "  admin API : $ADMIN_URL"
echo "  server    : $SERVER"
echo "  org       : $ORG_ID"
echo "  expires   : ${EXPIRES:-unknown}"
echo
echo "Run this as Administrator in the Windows VM (one line):"
echo
printf 'HertexAgentSetup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SERVER=%s /CODE=%s' "$SERVER" "$CODE"
if [[ "$INSECURE" == "1" ]]; then
  printf ' /ALLOWINSECURE=1'
fi
echo
echo
echo "If port 50051 is closed, open it on this host:"
echo "  sudo ufw allow 50051/tcp"
echo
echo "The token is single-use and expires in ${TTL_SECONDS}s. Re-run this script for a new code."
