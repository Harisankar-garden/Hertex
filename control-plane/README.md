# Control Plane (CHUNK-0.4 + CHUNK-1.1 + CHUNK-1.2 + CHUNK-1.3)

Go control plane for the multi-tenant endpoint security platform. This chunk
delivers the core vertical slice:

- Device gRPC service: bootstrap enrollment, policy distribution, audit ingestion.
- mTLS identity extraction (`org:<uuid>` / `device:<id>` URI SANs) with a
  certificate-derived `org_id` and `device_id`.
- API gateway AuthN/AuthZ split: mTLS device route, OIDC JWT admin route,
  spoofed-header stripping, admin RBAC, and a Gateway-signed Ed25519 assertion.
- PostgreSQL `FORCE ROW LEVEL SECURITY` transactions using a
  transaction-local `app.current_org_id` GUC.
- Device enrollment tokens (single-use, or reusable and revocable fleet keys), CSR-bound device certificates (7-day TTL).
- Canonical policy compiler, Ed25519 signing through the PKI interface, and
  AES-256-GCM per-org DEK envelope encryption at rest.
- Append-only audit table (least-privilege grants plus a trigger that rejects
  `UPDATE`/`DELETE`/`TRUNCATE`).

## Components

| Path | Purpose |
| --- | --- |
| `cmd/server` | gRPC server wiring, TLS 1.3, migrations, shutdown |
| `cmd/authz` | Envoy HTTP ext_authz service for the device and admin routes |
| `cmd/admin` | Admin API server: org provisioning and enrollment-token issuance |
| `internal/auth` | mTLS peer extraction and gRPC interceptors |
| `internal/gateway` | Device/admin AuthN, RBAC, header stripping, Ed25519 assertions |
| `internal/tpm` | Simulated TPM MakeCredential / ActivateCredential attestation |
| `internal/connmgr` | Connection Manager hub + client-side persistent stream with jittered reconnect |
| `internal/eventbus` | Per-org event bus: in-memory `Bus` and Kafka `KafkaBus` behind one `Broker` contract |
| `internal/merkle` | SHA-256 binary Merkle tree with inclusion proofs |
| `internal/db` | PostgreSQL access, RLS transactions, tenant-scoped queries |
| `internal/enrollment` | Token + CSR validation and certificate issuance |
| `internal/policy` | Canonical policy compile/sign/encrypt/distribute |
| `internal/envelope` | Pluggable KMS wrapper + per-org DEK manager |
| `internal/audit` | Append-only audit ingestion + Merkle anchoring |
| `internal/grpc` | DeviceService handlers and error mapping |
| `internal/rlsfuzz` | Multi-org RLS regression/fuzz harness (CHUNK-1.1) |
| `../deploy/envoy` | Envoy listeners, TLS 1.3, ext_authz, header stripping |
| `migrations` | `0001_init_rls.sql`, `0002_control_plane_core.sql`, `0003_rls_hardening.sql`, `0004_merkle_anchors.sql`, `0005_assignment_scope_and_anchor_grants.sql` |

## Requirements

- Go 1.18+
- PostgreSQL 14+ (uses `gen_random_uuid()` and `FORCE ROW LEVEL SECURITY`)
- A non-superuser application role. Superusers and roles with `BYPASSRLS`
  bypass RLS, so the server refuses to start with one unless
  `-allow-superuser` is passed for local development.

## Local setup

```bash
createdb endpoint_security

# Apply migrations as an admin/owner role.
cd control-plane
go run ./cmd/server -migrate \
  -db-host 127.0.0.1 -db-port 5432 -db-user postgres -db-password postgres \
  -db-name endpoint_security -migrations-dir ./migrations

# Create a login role that inherits the migration-created app role.
psql -d endpoint_security <<'SQL'
CREATE ROLE endpoint_app LOGIN PASSWORD 'change-me';
GRANT endpoint_control_plane TO endpoint_app;
SQL
```

The migration creates `endpoint_control_plane` (NOLOGIN) and grants it the
minimum table privileges. Use a login role that inherits it in production.

Generate a 32-byte DEK master key (base64/hex/raw) and pass it through the
environment:

```bash
export DEK_MASTER_KEY="$(head -c 32 /dev/urandom | base64)"
```

For local development only, `-allow-ephemeral-kms` generates an in-memory key
(encrypted policies become unrecoverable after restart).

Start the server with device mTLS:

```bash
go run ./cmd/server \
  -db-user endpoint_app -db-password change-me -db-name endpoint_security \
  -tls-cert server.crt -tls-key server.key -tls-ca org-intermediate-ca.crt \
  -hsm-key-dir ./keys
```

For a throwaway local server without TLS (never in production):

```bash
go run ./cmd/server -allow-superuser -allow-insecure -allow-ephemeral-kms
```

With `-allow-insecure`, non-enrollment RPCs may identify themselves with
`x-org-id` / `x-device-id` request metadata because there is no client
certificate to derive identity from. These headers are spoofable and the flag
must never be enabled outside local development.

### AWS KMS for DEK wrapping

By default the 32-byte DEK master key stays in the process (`envelope.LocalKMS`),
which suits a single-tenant self-hosted deployment. For SaaS, set
`-kms-backend=aws` so AWS KMS wraps and unwraps every per-org DEK and the master
key never leaves the HSM-backed service:

```bash
go run ./cmd/server \
  -kms-backend=aws -kms-key-id=alias/esp-org-deks -kms-region=us-east-1 \
  -db-user endpoint_app -db-password change-me -db-name endpoint_security \
  -tls-cert server.crt -tls-key server.key -tls-ca org-intermediate-ca.crt
```

| Flag | Meaning |
| --- | --- |
| `-kms-backend` | `local` (default) or `aws` |
| `-kms-key-id` | KMS key id, ARN, or alias; required with `aws` |
| `-kms-region` | Region; empty falls back to `AWS_REGION` |
| `-kms-endpoint` | Endpoint override for a compatible server or emulator |
| `-kms-access-key`, `-kms-secret-key`, `-kms-session-token` | Optional static credentials; empty uses the AWS default chain (IRSA, task role, instance profile) |
| `-kms-timeout` | Timeout for one wrap/unwrap call (default 10s) |

The KMS key must be a symmetric `ENCRYPT_DECRYPT` key. Every request carries the
encryption context `org_id`, so a wrapped DEK copied into another
organisation's row is refused by KMS; the wrapper also version-tags its blobs so
a `LocalKMS` value is never sent to KMS. `GetUpdateManifest`/policy payloads
are unchanged — only the DEK wrapping moves to the service.

LocalStack Community's KMS is enough for the integration tests:

```bash
docker run -d --name localstack -p 4566:4566 -e SERVICES=kms localstack/localstack:3.8

TEST_KMS_ENDPOINT=http://127.0.0.1:4566 \
TEST_KMS_ACCESS_KEY=test TEST_KMS_SECRET_KEY=test \
make kms-integration
```

### External WORM anchoring and SIEM export

By default `-anchor-sink=none`: signed Merkle roots are persisted to PostgreSQL
but not exported, and the server logs a warning at startup. To make the
tamper-evident claim externally verifiable, point the sink at an S3 bucket that
was **created with Object Lock enabled** (versioning is required and is enabled
with Object Lock; it cannot be turned on afterwards):

```bash
go run ./cmd/server \
  -anchor-sink s3 -s3-bucket my-audit-anchors -s3-region eu-west-1 \
  -s3-retention-days 365 \
  -siem-url https://siem.example.com/ingest -siem-format cef
```

Anchors are written with `COMPLIANCE` retention, so neither the operator nor a
stolen credential can shorten the lock or delete a version before the retain
date. The sink sends `Content-MD5` (S3 requires a checksum on Object Lock
writes) and pre-checks the sequence slot, because a second `PutObject` at the
same key would create a new version and shadow the anchored one rather than
being refused. A bucket without Object Lock is rejected with
`ErrObjectLockDisabled`; the control plane never creates the bucket.

| Flag | Default | Meaning |
|---|---|---|
| `-anchor-sink` | `none` | `none` or `s3` |
| `-s3-bucket` | — | Bucket with Object Lock enabled (required for `s3`) |
| `-s3-region` | `AWS_REGION` / `us-east-1` | Bucket region |
| `-s3-endpoint` | — | Endpoint override for MinIO/Ceph/VersityGW |
| `-s3-prefix` | — | Prefix added to every object key |
| `-s3-access-key`, `-s3-secret-key` | — | Static credentials; empty uses the AWS default chain |
| `-s3-path-style` | `false` | Path-style addressing (S3-compatible servers) |
| `-s3-retention-days` | `365` | COMPLIANCE retain period |
| `-siem-url` | — | Collector URL; empty disables SIEM export |
| `-siem-token` | — | Optional bearer token |
| `-siem-format` | `cef` | `cef` or `json` (NDJSON) |
| `-siem-timeout` | `10s` | Per-request timeout |

The SIEM mirror is best-effort and runs **after** the PostgreSQL commit: a
collector outage is logged, never returned to the agent, and a replayed event
is not exported twice.

The Object Lock tests need a server that actually enforces retention. LocalStack
Community and Adobe S3Mock store the headers but do not enforce them; VersityGW
does:

```bash
docker run -d --name vgw -p 10000:10000 \
  -e ROOT_ACCESS_KEY=test -e ROOT_SECRET_KEY=test \
  -v /tmp/vgw:/data -v /tmp/vers:/vers versity/versitygw:latest \
  --port :10000 posix --versioning-dir /vers /data

TEST_S3_ENDPOINT=http://127.0.0.1:10000 make s3-integration
```

### Event bus (Kafka)

`internal/eventbus` defines the `Broker` contract: `CreateTopic`, `Publish` and
`Subscribe`, all scoped to the caller's authenticated organisation. Two
implementations ship:

- `NewBus()` — the in-memory log used by the chaos/scale harness and
  single-process deployments.
- `NewKafkaBus(KafkaConfig{...})` — the production adapter
  (`github.com/segmentio/kafka-go`).

Both enforce the same rules. A topic belongs to one organisation, a caller can
only publish to or subscribe from its own topics, and `Publish` overwrites any
`OrgID` supplied in the event with the authenticated caller. The Kafka adapter
also embeds the org in the physical topic name,
`<prefix>.<org-id>.<logical-topic>`, so a bug in the ACL still cannot expose
another tenant's records. Topics are never auto-created: `CreateTopic` is the
only way in, and it waits for the partition leader before returning. `Publish`
retries the transient metadata/leader errors that a fresh topic can produce.
Each `Subscribe` gets its own consumer group and starts at the latest offset, so
subscribers fan out (all see each event) rather than load-balancing, matching
the in-memory bus.

A single-node Redpanda broker is enough for the integration tests:

```bash
docker run -d --name redpanda -p 9092:9092 redpandadata/redpanda:v24.2.7 \
  redpanda start --overprovisioned --smp 1 --memory 512M \
  --reserve-memory 0M --node-id 0 --check=false \
  --kafka-addr PLAINTEXT://0.0.0.0:9092 \
  --advertise-kafka-addr PLAINTEXT://127.0.0.1:9092

TEST_KAFKA_BROKERS=127.0.0.1:9092 make kafka-integration
```

The tests create per-run topics (unique prefix), so they leave no state that
can make a later run pass or fail spuriously. Producer retries are
at-least-once; consumers deduplicate on `EventID`.

## Provisioning an org and enrollment token

There is no admin API in this chunk (CHUNK-1.2 adds the gateway/admin routes).
Provision data with a tenant-scoped transaction:

```sql
-- org_id and jti must be fresh UUID/ULID values generated by your tooling.
BEGIN;
SELECT set_config('app.current_org_id', :'org_id', true);
INSERT INTO app.organizations (id, name) VALUES (:'org_id', 'Acme Corp');
COMMIT;

BEGIN;
SELECT set_config('app.current_org_id', :'org_id', true);
-- Single-use token:
INSERT INTO app.enrollment_tokens (org_id, jti, device_id_hint, expires_at)
VALUES (:'org_id', :'jti', 'laptop-001', now() + interval '30 minutes');
-- Fleet key for a group (reusable, optional max_uses):
INSERT INTO app.enrollment_tokens
    (org_id, jti, group_id, reusable, max_uses, expires_at)
VALUES (:'org_id', :'fleet_jti', 'finance-workstations', true, 50,
        now() + interval '7 days');
COMMIT;
```

A fleet key must not set `device_id_hint`: every PC that redeems it would
otherwise enroll as the same device. Reusable keys are revoked by setting
`revoked_at`, and the device lookup for console progress reads
`metadata->>'enrollment_jti'`.

The device sends the `jti`, its `org_id`, and a TPM-resident CSR to
`DeviceService.Enroll`. The server consumes the token atomically, issues a
certificate bound to the CSR public key, and stamps the org/device identity into
the certificate SANs.

Policies are stored but must be assigned before `StreamPolicies` returns them:

```sql
BEGIN;
SELECT set_config('app.current_org_id', :'org_id', true);
INSERT INTO app.policy_assignments (org_id, policy_id, device_id)
SELECT :'org_id', p.id, NULL
FROM app.policies p
WHERE p.org_id = :'org_id' AND p.policy_id = 'baseline'
ORDER BY p.version_epoch DESC
LIMIT 1;
COMMIT;
```

## Verification

```bash
cd contracts/proto/go && go build ./...
cd control-plane/pki && go test ./...
cd control-plane && go vet ./... && go test ./...
make gateway-test     # gateway authz tests with -race
make envoy-validate   # Envoy config validation in Docker
```

PostgreSQL integration tests are skipped unless both URLs are provided:

```bash
cd control-plane
TEST_ADMIN_DATABASE_URL='postgres://postgres@127.0.0.1:5432/endpoint_security_test?sslmode=disable' \
TEST_DATABASE_URL='postgres://endpoint_cp_test:endpoint_cp_test@127.0.0.1:5432/endpoint_security_test?sslmode=disable' \
TEST_MIGRATIONS_DIR="$PWD/migrations" \
go test ./internal/db -run Integration -v
```

The integration suite verifies RLS isolation (including no-context queries and
cross-org writes), enrollment token replay/cross-org rejection, CSR key binding,
policy encryption at rest, cross-org policy reads, and audit immutability.

### RLS hardening and fuzz harness (CHUNK-1.1)

Migration `0003_rls_hardening.sql` removes the remaining ways a pooled
connection or malformed session setting could weaken tenant isolation:

- `REVOKE ALL ON SCHEMA app FROM PUBLIC` plus an explicit `USAGE` grant, and
  `CREATE` on `public` revoked so unqualified objects cannot be shadowed.
- The database pins `search_path = public, app` (with `pg_catalog` implicitly
  first) and `row_security = on` for every login, because role-level settings
  alone do not apply to login roles that merely inherit
  `endpoint_control_plane`. A role-level override therefore cannot disable RLS
  or shadow catalog functions.
- New sessions default to an empty `app.current_org_id`; tenant context is only
  ever set with `set_config(..., is_local => true)` inside a transaction.
- Policies resolve the context through `app.current_org_uuid()`, so an absent or
  malformed org id matches zero rows instead of raising a cast error.
- `app.rls_enforcement_gaps()` reports any table in the `app` schema that is not
  fully protected by RLS; the harness fails if the result is non-empty.

Run the 100-organisation / 10,000-request harness with:

```bash
make rls-fuzz   # or: go test ./internal/db -run TestIntegrationRLSFuzz -v
```

It seeds devices, policies, assignments, certificates, audit events and
enrollment tokens per organisation, then mixes tenant-scoped reads, cross-org
reads/inserts/updates/deletes, `org_id` rewrites, no-context pool probes and
malformed-context probes. Any cross-org row, cross-org mutation, leaked
`app.current_org_id` or unexpected error fails the gate. Scale it locally with
`RLS_FUZZ_ORGS`, `RLS_FUZZ_REQUESTS`, `RLS_FUZZ_WORKERS` and `RLS_FUZZ_SEED`.

## Security boundaries / deferred work

### API gateway AuthN/AuthZ split (CHUNK-1.2)

`internal/gateway` and `cmd/authz` implement the gateway trust boundary:

- `DeviceAuth` resolves the tenant's CA with `DeviceCAStore` (falling back to
  the global `DeviceCAs` bundle for single-tenant deployments), verifies the
  client certificate chain, requires the `ClientAuth` EKU, extracts
  `org:<uuid>` / `device:<id>` URI SANs, optionally checks revocation (errors
  fail closed), and mints a short-lived Ed25519 assertion.
- `AdminAuth` verifies HS256/RS256 JWTs with a pinned algorithm, issuer,
  audience, and `exp`/`nbf`, then applies RBAC: viewer read-only, operator
  create/update, admin full control; `DELETE /v1/admin/audit` is always denied.
- Both paths strip `X-Org-Id`, `X-Device-Id`, `X-Gateway-Assertion`, `X-Auth-*`,
  and `X-Forwarded-*` before forwarding. Downstream services verify the assertion
  with `AssertionAuth` instead of trusting headers.
- Envoy `X-Forwarded-Client-Cert` is only accepted when `-trust-xfcc` is set and
  the request carries the configured proxy secret; Envoy rebuilds XFCC with
  `SANITIZE_SET`.
- `deploy/envoy/envoy.yaml` defines the two TLS 1.3 listeners and ext_authz
  wiring. See `deploy/envoy/README.md` for certificate mounts, flags, and
  limitations.

The CHUNK-1.2 gate is covered by `make gateway-test`:

- valid device certificate -> 200 + verifiable assertion;
- spoofed `X-Org-Id` is absent downstream while the assertion carries the
  certificate-derived org;
- missing, untrusted, expired, or revoked certificate -> 403;
- invalid/expired/algorithm-confused JWT -> 401;
- viewer writes -> 403; `DELETE /v1/admin/audit` -> 403.

- PKI: only the software mock HSM is wired in this chunk. Cloud KMS/HSM
  adapters implement the same `pki.PKIInterface`.
- KMS: `envelope.LocalKMS` is a 32-byte AES-GCM wrapper for self-hosted/dev;
  `-kms-backend=aws` uses AWS KMS (`envelope.AWSKMS`) for SaaS. A PKCS#11/HSM
  `KeyWrapper` remains to be wired.
- The Connection Manager keeps `StreamPolicies` open and pushes newly assigned
  bundles to the connected device. The WORM/SIEM `AnchorSink` is now wired:
  `-anchor-sink=s3` writes COMPLIANCE-locked objects and `-siem-url` mirrors
  events. Both default to off so a deployment without configured storage does
  not claim to be WORM-backed.
- Gateway RBAC covers viewer/operator/admin. The admin portal, hierarchical
  device-group RBAC, and per-org rate limiting are CHUNK-3.2; the `admin_api`
  Envoy cluster is a placeholder until the admin REST API lands.
- Device certificate revocation is an interface (`gateway.RevocationChecker`)
  with fail-closed errors, but `cmd/authz` does not wire Redis/CRL yet. Short
  lived (7-day) certificates and Envoy chain validation are the current control;
  full CRL/OCSP is CHUNK-4.1.
- Envoy/BoringSSL enforces TLS 1.3-only but does not expose TLS 1.3 cipher-suite
  selection. BoringSSL negotiates AES-256-GCM, ChaCha20, and AES-128-GCM. If a
  compliance profile requires pinning only `TLS_AES_256_GCM_SHA384` and
  `TLS_CHACHA20_POLY1305_SHA256`, terminate TLS at a proxy that exposes
  `SSL_CTX_set_ciphersuites`.
- HS256 JWT verification is for local deployments. Production OIDC should use
  RS256 with a JWKS-rotated public key; JWKS fetching/caching is deferred.
- RLS is an application-integrity boundary, not a defense against a malicious
  holder of the app DB credential: any role that can execute SQL can set
  `app.current_org_id`. Protect the app credential and never expose raw SQL or
  a generic query endpoint to tenants.


### TPM attestation + admin token issuance (CHUNK-1.3)

`internal/tpm` provides simulated TPM 2.0 `MakeCredential` / `ActivateCredential`
attestation. `internal/enrollment` optionally requires TPM residency: when a
`tpm.Attestor` is configured (via `NewServiceWithTPM` or `WithTPMAttestor`) and
the enrollment request carries `ak_public_key`, the control plane mints a
challenge and verifies the device can activate it before issuing a certificate.

- `internal/tpm/simulator.go` — one simulated TPM chip; holds per-device EK seeds
  and single-use credential nonces.
- `internal/tpm/attestation.go` — `Attestor` interface (`Challenge`/`Verify`) and
  `TPMAttestor` wrapping the simulator.
- `cmd/admin` — admin API server for organisation provisioning (`POST
  /v1/admin/orgs`), enrollment-token issuance (`POST
  /v1/admin/enrollment-tokens`, with `/tokens` as an alias), token status and
  revocation (`GET`/`DELETE /v1/admin/enrollment-tokens/{jti}`), and the
  join-code material endpoint (`GET /v1/admin/enrollment-config`), authenticated
  by the gateway's Ed25519 assertion and gated to the admin role.
- `internal/enrollment` — `NewServiceWithTPM` / `WithTPMAttestor` enable TPM
  attestation; without it, enrollment behaves as in CHUNK-0.4.

The CHUNK-1.3 gate is covered by `make tpm-test` and `make admin-test`:

- valid EK + AK public key -> enrollment succeeds;
- missing EK (key not TPM-resident) -> 403 denied;
- missing `ak_public_key` with TPM required -> 400 invalid request;
- replayed enrollment token -> 409/401 denied.


### Policy engine extensions: targeting & device assignment (CHUNK-1.4)

`internal/policy` is extended with device-assignment management and
device-group targeting:

- `Service.AssignPolicy` / `Service.UnassignPolicy` / `Service.ListAssignments`
  manage `app.policy_assignments` rows. A `nil` device_id means org-wide;
  `device_group` further scopes to devices tagged with that group label.
  `priority` orders assignments (lower wins).
- `Service.GetAssigned` accepts a `deviceGroup` parameter and returns only the
  highest epoch per policy_id that applies to the device, ordered by priority.
  Device group is matched against the assignment's `device_group` or the
  device's `metadata->>'group'` tag.
- `db.Tx` gains `AssignPolicy`, `UnassignPolicy`, `ListAssignments`
  implementations backed by the `app.policy_assignments` table (RLS-protected).

The CHUNK-1.4 gate is covered by `make policy-test`:

- v1 → v2 device-group targeting: a lower-priority group-targeted policy
  supersedes an org-wide policy for matching devices;
- signature verification passes on stored bundles;
- tampered signatures are rejected with `ErrSignatureInvalid`;
- assign/list/unassign round-trips work; unassign of missing rows returns
  `ErrNotFound`.


### Connection Manager + Merkle audit anchoring (CHUNK-1.5)

**Connection Manager** (`internal/connmgr`):
- `Hub` tracks active gRPC policy push streams per org/device and fans out new
  bundles to connected devices in near real time.
- `ConnectionManager` (device side) maintains a persistent stream with jittered
  reconnect (0–30s) and token-bucket rate limiting per `org_id`.
- `DeviceServer.StreamPolicies` registers a push channel per device so new
  bundles are pushed immediately after the current set is sent.

**Merkle audit anchoring** (`internal/audit`):
- `merkle` package implements a SHA-256 binary Merkle tree with inclusion
  proofs (leaf duplication for odd counts).
- `AnchorService` wraps audit ingestion, accumulates per-org event hashes, and
  exports a signed Merkle root every 5 minutes or every 1,000 events (Project
  Core §4.1.C).
- `db.Tx.InsertAnchor` persists anchors to the new `app.anchors` table
  (migration `0004_merkle_anchors.sql`), RLS-protected per org. Migration
  `0005_assignment_scope_and_anchor_grants.sql` adds the application-role
  `INSERT` grant and a null-normalized unique scope for assignment upserts.
- `cmd/server` wires `AnchorService` around audit ingestion and signs each root
  with the organisation's Ed25519 policy-signing key. A failed export/persist
  restores the pending leaves for a later retry, and does not consume an anchor
  sequence number.
- The real sink is `internal/anchor/s3.go` (S3 Object Lock) and the SIEM
  exporter is `internal/anchor/siem.go`; `make s3-integration` exercises both
  Object Lock tests against a real server. See "External WORM anchoring and
  SIEM export" above.
- `POST /v1/admin/tokens` and `POST /v1/admin/orgs` remain the admin API
  (CHUNK-1.3); `DELETE /v1/admin/audit` explicitly returns `403`.

The CHUNK-1.5 gate is covered by `make connmgr-test`, `make merkle-test`, and
`make anchor-test`:

- connection manager: connect → connected state, jittered reconnect after
  dial failure, rate-limiter refill, hub register/notify/unregister.
- Merkle tree: single-leaf root = leaf, odd-leaf duplication, proof verify
  (valid/invalid leaf and index), empty tree error.
- audit anchor: events accumulate, forced anchor after maxEvents, signed root
  exported to sink + persisted to DB, `AnchorNow` forces immediate anchor.

