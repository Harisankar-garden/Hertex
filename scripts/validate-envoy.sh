#!/usr/bin/env bash
# Validate deploy/envoy/envoy.yaml with the Envoy container image.
#
# Throwaway certificates are generated under .tmp/envoy-validate (inside the
# repository, so rootless/snap Docker can access the bind mount) and removed on
# exit. This validates schema and file loading only; it does not start Envoy.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="${ROOT}/.tmp/envoy-validate"
IMAGE="${ENVOY_IMAGE:-envoyproxy/envoy:v1.30-latest}"

if ! command -v docker >/dev/null 2>&1; then
  echo "docker is not installed; skipping Envoy validation" >&2
  exit 0
fi
if ! command -v openssl >/dev/null 2>&1; then
  echo "openssl is not installed; skipping Envoy validation" >&2
  exit 0
fi

cleanup() {
  rm -rf "${TMP}"
}
trap cleanup EXIT

rm -rf "${TMP}"
mkdir -p "${TMP}/certs"

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "${TMP}/certs/gateway.key" \
  -out "${TMP}/certs/gateway.crt" \
  -days 1 -subj "/CN=localhost" >/dev/null 2>&1
cp "${TMP}/certs/gateway.crt" "${TMP}/certs/device-ca.crt"
cp "${ROOT}/deploy/envoy/envoy.yaml" "${TMP}/envoy.yaml"

# The Envoy image may run as a non-root user; make the throwaway material
# readable for the validation container only.
chmod -R a+rX "${TMP}"

docker run --rm -v "${TMP}:/etc/envoy" "${IMAGE}" \
  --mode validate -c /etc/envoy/envoy.yaml
