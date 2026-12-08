# Security Policy

## Reporting a vulnerability

Please do **not** open a public issue for a security problem. Report it
privately to the maintainer (Harisankar) with:

- the affected component (control plane, gateway/authz, admin portal, agent),
- a description and, if possible, a reproduction,
- the impact you believe it has.

You will get an acknowledgement and a fix timeline. Please give a reasonable
window to ship a fix before public disclosure.

## Supported versions

This is a pre-1.0 project under active development. Only the `main` branch is
supported. Security fixes are not back-ported to old commits.

## Security model (what is enforced)

| Control | Where |
|---|---|
| Multi-tenant isolation via PostgreSQL `FORCE ROW LEVEL SECURITY` + `app.current_org_id` | `migrations/0001`, `0003`, `go test ./internal/rlsfuzz` |
| In-process RLS isolation fuzz (10,000 requests, 0 cross-org) | `make rls-fuzz` |
| Device identity via mTLS URI SAN `org:<uuid>` / `device:<id>` | `internal/auth`, `internal/grpc` |
| Admin identity via OIDC Authorization Code + PKCE, then a gateway-signed Ed25519 assertion | `internal/gateway`, `internal/auth`, `cmd/authz` |
| Per-organisation DEK envelope encryption (AES-256-GCM, `org_id` as AAD) | `internal/envelope` |
| DEK wrapping in AWS KMS with an `org_id` encryption context | `internal/envelope/awskms.go` |
| NN-signed Merkle roots anchored to S3 Object Lock (COMPLIANCE) + SIEM mirror | `internal/anchor`, `internal/audit` |
| Append-only audit table (triggers reject UPDATE/DELETE/TRUNCATE) | `migrations`, `internal/db` |
| WDAC agent allow-set so the agent cannot lock itself out | `Agent.Core/Enforcement/AppControlAllowSet*` |

## Development-only features that must never reach production

These flags/options are intentionally available for local development and the
container stack. Combining them weakens the security model:

| Flag | Effect | Production requirement |
|---|---|---|
| `-allow-insecure` (server) | disables device mTLS and trusts `x-org-id`/`x-device-id` metadata | never set |
| `-allow-superuser` (server, admin) | lets the control plane run as a superuser/BYPASSRLS DB role | use a non-superuser login role that inherits `endpoint_control_plane` |
| `-allow-ephemeral-kms` (server) | generates an in-memory DEK master key | provide `DEK_MASTER_KEY` or `-kms-backend=aws` |
| `-dev-insecure` (admin) | trusts a fixed org/role instead of the gateway assertion | never set; run behind the OIDC gateway |
| `-pki-backend=software` | mock software HSM | wire a real PKI/HSM backend |
| `-anchor-sink=none` | no external WORM anchoring (the default) | set `-anchor-sink=s3` with an Object Lock bucket |

The `docker-compose.yml` stack enables several of these and uses trivial
credentials; it is for **local evaluation only**.

## Secrets

- Never commit credentials, tokens, private keys, or `.env` files. `.gitignore`
  covers the common cases and `git ls-files` should never show them.
- The container stack's passwords and keys are deliberately non-secret and
  scoped to a local Docker network.
- If a token or key is ever committed or pasted into a chat, rotate it
  immediately.

## Dependency and toolchain vulnerabilities

Run the scanners yourself:

```sh
make vulncheck                 # Go: govulncheck over ./control-plane
cd admin-portal && npm audit --omit=dev
cd endpoint-agent && dotnet list package --vulnerable --include-transitive
```

Current status (checked 2026-12-08 with govulncheck v1.0.0):

- **No application-level findings** — the Go report contains no vulnerability
  whose fix is in this repository's own code. The findings are in the Go
  standard library and two transitive modules.
- **Standard library:** this machine builds with Go 1.18.1, which is EOL. The
  Docker images build with Go 1.27 (`ARG GO_VERSION=1.27` in
  `control-plane/Dockerfile`), so deployed binaries use a current stdlib.
  Building the host toolchain with Go >= 1.27.4 clears the remaining
  `net/http`/`crypto/x509` advisories.
- **Transitive modules:** `github.com/klauspost/compress@v1.15.9`
  (`GO-2026-6865`) and `golang.org/x/net@v0.21.0` (`GO-2026-6617`) are pinned
  by `control-plane/go.mod` at `go 1.18`. Their fixed versions require a newer
  Go directive. To clear them, upgrade the toolchain and module together:

  ```sh
  # with Go >= 1.27 installed
  cd control-plane
  go mod edit -go=1.27
  go get github.com/klauspost/compress@v1.20.2 golang.org/x/net@v0.60.0
  go mod tidy
  make verify
  ```

  This is deliberately left as a separate, verified upgrade so it does not
  destabilise the tree immediately before Windows VM testing.

## Not yet proven on real hardware

The Windows enforcement paths (WFP network block, USB disable/write-protect,
WDAC install/audit/rollback, TPM activation, installer/watchdog service
behaviour, Authenticode signing, Event Log registration) are implemented and
unit-tested but have not been executed on a real Windows VM. Do not treat the
enforcement claims as production-proven until `deploy/windows/README.md` §7 has
been run on a real host.
