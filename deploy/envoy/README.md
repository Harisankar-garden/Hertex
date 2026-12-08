# Envoy API gateway

This directory contains the Envoy listener configuration for the API gateway
AuthN/AuthZ split (`Project Core.md` §4.1.A).

| Listener | Port | Route | Authentication | Identity injected |
| :--- | :--- | :--- | :--- | :--- |
| `device_mtls` | `8443` | `/v1/device/*` | mTLS client certificate | `x-gateway-assertion` (Ed25519) |
| `admin_oidc` | `8444` | `/v1/admin/*` | OIDC/SAML JWT | `x-gateway-assertion` (Ed25519) |

Both listeners enforce **TLS 1.3 only**, call the authz service over HTTP
`ext_authz`, and fail closed if the authz service is unavailable
(`failure_mode_allow: false`).

The authz service verifies the certificate chain or JWT, enforces admin RBAC,
strips every client-supplied identity header, and mints a short-lived assertion:

```json
{
  "iss": "endpoint-gateway",
  "aud": "endpoint-control-plane",
  "sub": "device:<id>",
  "org_id": "<uuid>",
  "device_id": "<id>",
  "cert_serial": "<hex>",
  "cell_id": "cell-1",
  "role": "admin",
  "route": "device",
  "iat": 1767225600,
  "exp": 1767225660
}
```

Downstream services must verify the assertion (`gateway.Middleware.AssertionAuth`)
instead of trusting `X-Org-Id` / `X-Device-Id`.

## Files

- `envoy.yaml` — the gateway configuration.
- Certificates are mounted at `/etc/envoy/certs/`:
  - `gateway.crt` / `gateway.key` — the public TLS certificate for both listeners.
  - `device-ca.crt` — the CA bundle that signs device client certificates.

## Running the authz service

Build or run `control-plane/cmd/authz`:

```bash
cd control-plane
go run ./cmd/authz \
  -listen :9191 \
  -assertion-key-file /run/secrets/assertion.key \
  -create-assertion-key \
  -device-ca-dir /etc/authz/device-cas \
  -jwt-jwks-url https://idp.example.com/.well-known/jwks.json \
  -jwt-issuer https://idp.example.com \
  -jwt-audience endpoint-admin \
  -cell-id cell-1 \
  -trust-xfcc \
  -proxy-secret-file /run/secrets/proxy-secret
```

- `-device-ca-dir` contains one `<org-uuid>.pem` bundle per organisation. The
  gateway reads the org from the certificate, then verifies the chain against
  that org's CA only, so a certificate from org A cannot claim org B. Use
  `-device-ca-file` instead only for single-tenant/self-hosted deployments.
- `-create-assertion-key` is for first-run/development only. In production,
  mount a PKCS#8 Ed25519 key and omit the flag.
- `-trust-xfcc` is required behind Envoy because the authz service does not
  terminate the device TLS connection itself. The proxy secret prevents a
  direct caller from forging `X-Forwarded-Client-Cert`.
- `-jwt-jwks-url` is the recommended production mode: the gateway fetches the
  provider's JWKS over HTTPS, selects the signing key by the token's `kid`, and
  refreshes on rotation. `-jwt-rs256-public-key-file` pins a single key for
  providers that publish one. `-jwt-hs256-secret-file` is supported for local
  deployments only. Configure exactly one of the three. HS256 secrets must be
  at least 32 bytes.
- Without a device CA the device route denies every request; without a JWT
  verifier the admin route denies every request (fail closed).

## Running Envoy

```bash
docker run --rm \
  -p 8443:8443 -p 8444:8444 \
  -v "$PWD/deploy/envoy:/etc/envoy" \
  envoyproxy/envoy:v1.30-latest \
  -c /etc/envoy/envoy.yaml
```

The clusters resolve `authz-service`, `control-plane`, and `admin-api` via DNS.
Override those names for your compose/Kubernetes deployment. `admin-api` is a
placeholder until the admin REST API chunk lands.

## Validating the configuration

```bash
make envoy-validate
```

This creates throwaway certificates in `.tmp/envoy-validate/` and runs
`envoy --mode validate` in Docker.

## Security notes and current limitations

- **Header trust:** the route-level `request_headers_to_remove` list removes
  `X-Org-Id`, `X-Device-Id`, `X-Gateway-Assertion`, `X-Auth-*`, and
  `X-Forwarded-*`. The authz service also strips them before forwarding in
  proxy mode. Only the signed assertion is a trust anchor.
- **XFCC:** Envoy uses `forward_client_cert_details: SANITIZE_SET`, so it
  rebuilds `X-Forwarded-Client-Cert` from the verified peer certificate. The
  authz service only accepts XFCC when `-trust-xfcc` is set and the request
  carries the configured proxy secret.
- **TLS 1.3 cipher suites:** Envoy/BoringSSL does not expose TLS 1.3 suite
  selection through `tls_params.cipher_suites` (that field is for TLS 1.2 and
  below; TLS 1.3 names are rejected). TLS 1.3-only is enforced, and BoringSSL
  negotiates AES-256-GCM and ChaCha20, plus AES-128-GCM. If a compliance profile
  requires pinning exactly `TLS_AES_256_GCM_SHA384` and
  `TLS_CHACHA20_POLY1305_SHA256`, terminate TLS at a proxy that exposes
  `SSL_CTX_set_ciphersuites`, or build a custom Envoy/BoringSSL.
- **Revocation:** the Go gateway exposes a `RevocationChecker` interface and
  fails closed on lookup errors. The `cmd/authz` binary does not wire a Redis/CRL
  backend yet; short-lived (7-day) device certificates and Envoy chain
  validation are the current control. Tracked for CHUNK-4.1.
- **Proxy secret:** replace `replace-with-a-deployment-secret` in
  `envoy.yaml` from a secret manager. Do not commit the real value.
- **Authz transport:** the example uses plaintext HTTP inside the DMZ. The
  `cmd/authz` binary supports `-tls-cert`, `-tls-key`, and `-tls-ca`; add a
  `transport_socket` to the `authz_service` cluster before exposing it beyond a
  private network.
- **Admin backend:** RBAC covers `viewer`, `operator`, and `admin`; `DELETE` on
  `/v1/admin/audit` is always denied because the audit log is append-only.
