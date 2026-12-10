#!/usr/bin/env bash
# Prepares and starts the production-shaped Hertex stack.
#
#   sudo bash deploy/server-setup.sh --domain hertex.example.com
#
# Generates (once, under deploy/secrets/, which is git-ignored):
#   * PostgreSQL and application-role passwords (.env.prod)
#   * a local TLS CA plus control-plane and Envoy certificates
#   * the gateway assertion key pair
#   * the JWT HS256 secret and the Envoy/authz proxy secret
#   * the 32-byte DEK master key
#   * deploy/envoy/envoy.prod.yaml with the proxy secret substituted
#
# Then runs docker compose with docker-compose.prod.yml.
#
# For a public domain, edit deploy/Caddyfile to use ACME instead of
# `tls internal` and point DNS at this host. The stack itself never publishes
# PostgreSQL or the admin API; only 80/443 (Caddy) and 50051 (device gRPC/TLS)
# are exposed.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
secrets_dir="$repo_root/deploy/secrets"
tls_dir="$secrets_dir/tls"
env_file="$repo_root/.env.prod"

domain="localhost"
force=0
start=1

usage() {
  cat <<'EOF'
Usage: deploy/server-setup.sh [--domain NAME] [--force] [--no-start]

  --domain NAME  public DNS name for the console (default: localhost).
  --force        regenerate every secret and certificate (rotates them).
  --no-start     write the files but do not run docker compose.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) domain="${2:?--domain needs a value}"; shift 2 ;;
    --force) force=1; shift ;;
    --no-start) start=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

for tool in openssl docker; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "error: '$tool' is required." >&2
    exit 1
  fi
done

if ! docker compose version >/dev/null 2>&1; then
  echo "error: docker compose v2 is required (the 'docker-compose' v1 binary is not supported)." >&2
  exit 1
fi

random_hex() { openssl rand -hex "${1:-32}"; }

mkdir -p "$secrets_dir" "$tls_dir"
chmod 700 "$secrets_dir"

if [[ -f "$env_file" && "$force" -ne 1 ]]; then
  echo "==> reusing $env_file (pass --force to rotate secrets)"
else
  echo "==> generating $env_file"
  umask 077
  cat > "$env_file" <<EOF
POSTGRES_PASSWORD=$(random_hex 32)
APP_DB_PASSWORD=$(random_hex 32)
HERTEX_DOMAIN=$domain
HERTEX_JWT_ISSUER=hertex
HERTEX_JWT_AUDIENCE=hertex-admin
EOF
  chmod 600 "$env_file"
fi

generate_tls() {
  local common_name="$1"
  local key="$2"
  local crt="$3"
  local san="$4"

  openssl req -newkey ec -pkeyopt ec_paramgen_curve:secp256r1 -nodes \
    -keyout "$key" -out "$tls_dir/$common_name.csr" \
    -subj "/CN=$common_name" >/dev/null 2>&1

  local ext="$tls_dir/$common_name.ext"
  cat > "$ext" <<EOF
subjectAltName=$san
extendedKeyUsage=serverAuth
keyUsage=digitalSignature,keyEncipherment
EOF

  openssl x509 -req -in "$tls_dir/$common_name.csr" \
    -CA "$tls_dir/ca.crt" -CAkey "$tls_dir/ca.key" -CAcreateserial \
    -out "$crt" -days 825 -sha256 -extfile "$ext" >/dev/null 2>&1

  rm -f "$tls_dir/$common_name.csr" "$ext"
}

if [[ ! -f "$tls_dir/ca.crt" || "$force" -eq 1 ]]; then
  echo "==> generating the local TLS CA and certificates"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes \
    -keyout "$tls_dir/ca.key" -out "$tls_dir/ca.crt" \
    -days 3650 -subj "/CN=Hertex Local CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1

  san="DNS:$domain,DNS:localhost,DNS:control-plane,IP:127.0.0.1"
  generate_tls control-plane "$tls_dir/server.key" "$tls_dir/server.crt" "$san"
  generate_tls envoy "$tls_dir/gateway.key" "$tls_dir/gateway.crt" \
    "DNS:$domain,DNS:envoy,DNS:localhost,IP:127.0.0.1"

  # The portal pins the CA that signed the Envoy admin listener.
  cp "$tls_dir/ca.crt" "$tls_dir/gateway-ca.pem"
  chmod 600 "$tls_dir/server.key" "$tls_dir/gateway.key" "$tls_dir/ca.key"
fi

if [[ ! -f "$secrets_dir/dek-master-key" || "$force" -eq 1 ]]; then
  echo "==> generating the DEK master key, assertion key and shared secrets"
  openssl rand -out "$secrets_dir/dek-master-key" 32

  openssl genpkey -algorithm ED25519 \
    -out "$secrets_dir/assertion-private.pem" >/dev/null 2>&1
  openssl pkey -in "$secrets_dir/assertion-private.pem" \
    -pubout -out "$secrets_dir/assertion-public.pem" >/dev/null 2>&1

  random_hex 48 > "$secrets_dir/jwt-hs256-secret"
  random_hex 32 > "$secrets_dir/proxy-secret"
fi

chmod 600 "$secrets_dir"/* 2>/dev/null || true
chmod 600 "$secrets_dir"/tls/* 2>/dev/null || true

# Envoy has no environment-variable substitution, so render the one deployment
# secret into a generated copy of the checked-in config. The device listener
# trusts the control-plane CA that the software PKI writes into the keys
# volume.
proxy_secret="$(cat "$secrets_dir/proxy-secret")"
sed \
  -e "s|replace-with-a-deployment-secret|$proxy_secret|g" \
  -e "s|/etc/envoy/certs/device-ca.crt|/app/keys/root-ca.crt|g" \
  "$repo_root/deploy/envoy/envoy.yaml" > "$repo_root/deploy/envoy/envoy.prod.yaml"
chmod 600 "$repo_root/deploy/envoy/envoy.prod.yaml"

if [[ ! -d "$repo_root/dist/windows" ]]; then
  echo "warning: dist/windows is missing; run 'make agent-publish' before devices download the installer." >&2
fi

if [[ "$start" -eq 0 ]]; then
  echo "==> wrote $env_file and deploy/secrets; not starting the stack (--no-start)"
  exit 0
fi

echo "==> building and starting the production stack"
cd "$repo_root"
docker compose --env-file "$env_file" -f docker-compose.prod.yml up -d --build

echo
echo "Hertex is starting at https://$domain"
echo "  logs:   docker compose --env-file .env.prod -f docker-compose.prod.yml logs -f"
echo "  stop:   docker compose --env-file .env.prod -f docker-compose.prod.yml down"
echo "  health: docker compose --env-file .env.prod -f docker-compose.prod.yml ps"
echo
echo "Caddy uses its local CA for 'tls internal'. Install"
echo "deploy/secrets/tls/ca.crt on clients, or switch deploy/Caddyfile to ACME"
echo "for a public domain. The device join code carries the same CA."
