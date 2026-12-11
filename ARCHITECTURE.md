# Architecture map

A guided tour of the Hertex repository: what each
component does, how the pieces connect, and which commands prove they work.

```
                       ┌───────────────────────────┐
   Admin browser ─────►│  admin-portal (React SPA) │
                       └─────────────┬─────────────┘
                                     │  HTTPS + Bearer JWT
                       ┌─────────────▼─────────────┐
                       │  Envoy gateway (mTLS/JWT) │  deploy/envoy
                       │  + cmd/authz ext_authz    │
                       └──────┬──────────────┬─────┘
              x-gateway-      │              │  mTLS (device cert)
              assertion       │              │
                    ┌─────────▼──────┐   ┌───▼──────────────────┐
                    │  cmd/admin     │   │  cmd/server (gRPC)   │
                    │  admin API     │   │  DeviceService       │
                    └────────┬───────┘   └───┬──────────────────┘
                             │               │
                    ┌────────▼───────────────▼────────┐
                    │  internal/{inventory,policy,    │
                    │  enrollment,audit,devicegroup,  │
                    │  rbac,revocation,...}           │
                    └────────────────┬────────────────┘
                                     │  RLS-scoped transactions
                    ┌────────────────▼────────────────┐
                    │  PostgreSQL (migrations 0001-11) │
                    └─────────────────────────────────┘

   Windows endpoint ──► Agent.Service.exe ──mTLS──► cmd/server
                        (TPM identity, enrollment, policy stream)
```

## The simplified product surface

The platform has exactly two applications:

| Application | Where it runs | What the user sees |
|---|---|---|
| **Admin console** (`admin-portal`) | Browser on the admin's PC | Overview, Devices & Groups, Policies (3 tabs), and the Audit Log, plus a per-PC live report. |
| **Windows agent** (`endpoint-agent`) | Service on each managed PC | Applies the policy the control plane sends and reports what it blocked. |

The enterprise layers stay exactly as they were (gateway, TPM identity,
multi-tenancy, PostgreSQL RLS, Merkle anchoring); they only sit behind a
smaller surface.

### Console screen architecture

| Screen | Route | What it does |
|---|---|---|
| Overview | `/` | Four clickable KPI cards (online, expiring certificates, blocked attempts 24h, unrestricted), a 65/35 split with the live security feed and the quick-actions/expiring-certificates column. |
| Devices & Groups | `/devices` | 240px group tree next to the device table (Device, Presence, Group, Protection, Platform, Certificate, Last seen). |
| Device detail | `/devices/:deviceId` | 65/35 split: the plain-language report and live blocked attempts, plus the enforcement switch, per-PC allow list, and certificate facts. |
| Policies | `/policies` | Shared scope bar (organisation default or device group) over three tabs: Applications, External devices, Restricted domains. |
| Audit Log | `/audit` | Merkle anchor banner, search, severity pills, and a 450px slide-over inspector with the tamper-evidence fields. |

The shell is a fixed sidebar with four workflow sections (Overview, Devices &
Groups, Policies, Audit Log) and a sticky top bar; the content area reserves
80px (`pt-20`) so titles, scope bars and actions never slide under the bar.
The old standalone groups page now redirects to `/devices`.

### Policy scopes

`app.policy_rule_sets` is keyed by `(org_id, scope)`. The scope is either
`global` (the organisation default) or a device-group id. A group scope with
no document of its own inherits the global document — the API reports that
with `inherited: true` and the console shows "inherits global default" in the
scope bar. Saving a group document makes it independent.

### Policy model (default-deny domains)

```
  admin-portal                 control-plane                    endpoint
  ┌────────────────┐   PUT    ┌─────────────────────┐  compile  ┌──────────┐
  │ Policy rules   │ ───────► │ app.policy_rule_sets│ ───────► │ signed   │
  │ Applications   │          │ (revision counter)  │          │ bundle   │
  │ External devs  │          │ app.device_policy_  │          │ WFP/WDAC │
  │ Domains        │          │       overrides     │          │ USB      │
  └────────────────┘          │ app.violations      │ ◄─────── │ reports  │
                              └─────────────────────┘  report  └──────────┘
```

- **Domains are default-deny.** A domain is reachable only when an explicit
  allow rule matches it; everything else is blocked.
- **One search resolves a whole service.** The built-in catalogue turns
  `whatsapp` into `whatsapp.com`, `web.whatsapp.com`, `whatsapp.net`, … and
  "Allow all" / "Block all" applies to the whole group at once.
- **Per-PC assignment.** Each endpoint can carry domain overrides that differ
  from the organisation rule set.
- **Administrator PCs are exempt.** The "Unrestricted mode" switch on a device
  marks it exempt; the compiled bundle for that endpoint carries
  `exempt: true` and the agent skips enforcement, so an admin can never be
  locked out of their own machine.

### Admin API additions

| Endpoint | Method | Permission | Purpose |
|---|---|---|---|
| `/v1/admin/policy-rules` | GET / PUT | `policies:view` / `policies:create` | Read and save the rule document for one `?scope=` (`global` or a group id). |
| `/v1/admin/domain-catalog` | GET | `policies:view` | Search the service catalogue (`?q=whatsapp`), resolved against `?scope=`. |
| `/v1/admin/devices/{id}/report` | GET | `devices:view` | Live per-PC report. |
| `/v1/admin/devices/{id}/policy` | PUT | `devices:manage` | Exemption flag and domain overrides. |
| `/v1/admin/violations` | GET | `devices:view` | Blocked attempts and their totals. |
| `/v1/admin/audit` | GET | `audit:view` | Audit events (newest first) with the newest Merkle anchor. `DELETE` is always refused: the trail is append-only. |
| `/v1/admin/groups` | GET / POST | `devices:view` / `devices:manage` | List the group tree; create a group (its id is also a policy scope). |
| `/v1/admin/enrollment-tokens` | POST | `tokens:manage` | Issue a single-use token or a reusable fleet key (`group_id`, `reusable`, `max_uses`). `/tokens` remains an alias. |
| `/v1/admin/enrollment-tokens/{jti}` | GET / DELETE | `devices:view` / `tokens:manage` | Poll enrollment progress (status, uses, enrolled device) or revoke the key. |
| `/v1/admin/enrollment-config` | GET | `devices:view` | Return the org policy-signing public key and control-plane CA (plus warnings) that a join code must carry. |
| `/downloads/HertexAgentSetup.exe` | GET | public | Newest versioned installer, served from `-downloads-dir`. |

## Repository layout

| Path | Contents |
|---|---|
| `contracts/proto/device.proto` | **Locked** canonical protobuf contract (v1.0). |
| `contracts/proto/go/` | Generated Go message + gRPC stubs (module `contracts.proto`). |
| `contracts/proto/csharp/` | Generated C# stubs (not yet referenced by the agent build). |
| `contracts/openapi/admin.yaml` | **Locked** admin API contract. |
| `control-plane/` | Go control plane: gRPC server, admin API, gateway authorizer, migrations. |
| `endpoint-agent/` | .NET 8 Windows agent solution. |
| `admin-portal/` | React 18 + TypeScript admin console. |
| `deploy/` | Envoy config, Helm chart, Terraform, Windows installer, DR runbook. |
| `deploy/docker/` | Development seed SQL for the container stack. |
| `docker-compose.yml` | Local evaluation stack: PostgreSQL, control plane, admin API, and portal. |
| `docker-compose.prod.yml` | Hardened self-hosted stack: non-superuser DB role, device mTLS, gateway assertions, Caddy TLS. |
| `scripts/` | Contract generation, tool install, verification, Windows publish. |
| `adr/` | Architecture decision records. |
| `STATE_HANDOFF.md` | Short current baton (under 4 KB; CI-enforced). |
| `docs/archive/HANDOFF_HISTORY.md` | Chunk-by-chunk implementation log and locked-artifact hashes. |

## Control plane (`control-plane/`)

Three binaries, all under `cmd/`:

| Binary | Listen | Purpose |
|---|---|---|
| `cmd/server` | `:50051` (gRPC) | `DeviceService`: enrollment, policy streaming, audit ingestion. |
| `cmd/admin` | `:8080` (HTTP) | Admin API: orgs, tokens, audit, and the read-only inventory that powers the portal. |
| `cmd/authz` | `:9191` (HTTP) | Envoy `ext_authz`: mTLS/JWT split, header stripping, signed gateway assertion. |

### Internal packages

| Package | Responsibility |
|---|---|
| `db` | PostgreSQL access; `WithOrgTx` is the only tenant-scoped entry point (RLS). |
| `inventory` | Read model joining policies, devices, groups, and the RBAC matrix for the admin portal. |
| `policy` | Canonical policy document, Ed25519 signing, epoch assignment, device/group targeting. |
| `rules` | The editable rule document: applications, external devices, default-deny domains, service catalogue, agent projection. |
| `enrollment` | CSR-bound enrollment; single-use tokens or reusable, revocable fleet keys; TPM attestation hook. |
| `tpm` | TPM 2.0 MakeCredential/ActivateCredential attestor + simulator. |
| `pki` | CA interface with a software HSM mock (production: AWS KMS / PKCS#11). |
| `envelope` | Per-organisation DEK envelope encryption for policy plaintext. |
| `audit` | Append-only audit ingestion with Merkle batching. |
| `merkle` | SHA-256 binary Merkle tree + inclusion proofs. |
| `anchor` | External WORM anchoring of Merkle roots (S3 Object Lock, COMPLIANCE retention) and CEF/NDJSON SIEM export. |
| `revocation` | Delta CRL and OCSP stapling for offline validation. |
| `devicegroup` | Hierarchical device groups for policy targeting (persisted in `app.device_groups`, RLS-protected). |
| `rbac` | Custom roles and fine-grained permissions (`PermViewDevices`, ...). |
| `gateway` | JWT verification, assertion signing/verification, spoofed-header stripping. |
| `auth` | mTLS identity extraction for the gRPC server. |
| `grpc` | `DeviceService` handlers; records presence heartbeats on `StreamPolicies`. |
| `connmgr` | Per-org/device push fan-out, jittered reconnect, token-bucket rate limiting. |
| `eventbus` | Per-org topic isolation for the event pipeline; in-memory and Kafka implementations behind one `Broker` contract. |
| `alerting` | Alert deduplication and correlation. |
| `breakglass` | Dual-approval break-glass workflow. |
| `scim` | SCIM 2.0 user/group provisioning. |
| `gitops` | Policy-as-code synchronization from Git. |
| `scaletest`, `chaos`, `rlsfuzz` | Multi-tenant isolation, chaos/soak, and RLS fuzz harnesses. |

### Database

Migrations live in `control-plane/migrations/` and are applied by `cmd/server`
(goose) at startup:

| Migration | Adds |
|---|---|
| `0001_init_rls.sql` | Base schema + row-level security. |
| `0002_control_plane_core.sql` | Enrollment tokens, DEK columns, policy epoch sequence, append-only audit. |
| `0003_rls_hardening.sql` | Fail-closed tenant context, pinned `search_path`, `app.rls_enforcement_gaps()`. |
| `0004_merkle_anchors.sql` | Merkle root/anchor tables. |
| `0005_assignment_scope_and_anchor_grants.sql` | Assignment scoping + anchor grants. |
| `0006_simplified_policy.sql` | Editable rule sets, per-device exemptions/overrides, violation records. |
| `0007_scoped_policy_rules.sql` | Scope column on `app.policy_rule_sets` (primary key `(org_id, scope)`). |

## Data flows

**Enrollment.** `Agent.Service.exe` generates a non-exportable TPM key, builds a
CSR, and calls `DeviceService.Enroll` with a single-use JTI. The server validates
the token, optionally runs TPM attestation, and issues an org-scoped mTLS
certificate. The agent then opens `StreamPolicies`; each heartbeat updates
`last_seen_at`, which the portal renders as presence.

**Policy.** Admins create/sign policies through the policy service. Devices
receive the highest epoch per policy assigned to them or their group. Signature
verification happens on the agent before enforcement.

**Admin read path.** The SPA sends a Bearer JWT through Envoy. `cmd/authz`
verifies the JWT, strips spoofed identity headers, and signs a short-lived
Ed25519 assertion. `cmd/admin` verifies that assertion, checks the caller's
permission with `rbac.Check`, and serves inventory data scoped by `WithOrgTx`.

## Endpoint agent (`endpoint-agent/`)

| Project | Output | Purpose |
|---|---|---|
| `Contracts` | library | Generated protobuf/gRPC types from the locked contract. |
| `Agent.Core` | library | TPM abstraction, enrollment, policy stream, mTLS transport, cache, IPC, enforcement adapters. |
| `Agent.Service` | `Agent.Service.exe` | Windows service host (`Microsoft.Extensions.Hosting` + `AddWindowsService`): enroll, stream policies, renew certificates. |
| `Agent.UI` | `Agent.UI.exe` | User-session tray host (Windows Forms notification-area icon): polls the agent service over the local named pipe and shows the endpoint's protection state. |
| `Agent.Watchdog` | `Agent.Watchdog.exe` | Independent watchdog service host: supervises `HertexAgent` through SCM, watches the agent heartbeat, and verifies the installed binaries against the hashes the publisher pinned. |
| `Agent.Tests` | test project | 481 TPM simulator, enrollment, stream, cache, IPC, enforcement, integrity, and renewal tests. |

Configuration for the service comes from `appsettings.json` (`Agent` section)
with `ENDPOINT_*` environment overrides. See
[`deploy/windows/README.md`](deploy/windows/README.md) for packaging and
installation.

## Admin portal (`admin-portal/`)

- React 18 + TypeScript + Vite + Tailwind; dark/light theme with CSS tokens.
- `src/api/client.ts` — typed fetch wrapper, token storage, `ApiError`.
- `src/api/admin.ts` + `types.ts` — one function per admin endpoint.
- `src/auth/AuthProvider.tsx` — session restore, sign-in/out, `can()` checks.
- `src/hooks/` — `useAsyncData` (loading/error/refresh) and `useTheme`.
- `src/lib/rules.ts` — domain normalisation, slugging, and rule-set edits shared by the policy tabs and the device report.
- `src/components/layout/` — `AppShell` (sticky top bar, `pt-20` content area, mobile drawer) and `Sidebar` (four workflow sections, copyable organisation UUID).
- `src/components/ui/` — `Modal`, `Drawer`, `Toggle`/`SegmentedControl`, `RelativeTime`/`CopyButton`, `Badge`.
- `src/components/EnrollDeviceModal.tsx` — group + OS picker, one-line command, live waiting status.
- `src/pages/` — Overview, Devices, Device detail, Policies (3 tabs), Audit, Login, 404.

The dev server proxies `/v1/admin` to `VITE_API_PROXY` (default
`http://localhost:8080`). `mock-server.mjs` provides fixture data for UI work
without PostgreSQL; tokens `admin`, `operator`, and `viewer` map to roles.

## Deployment (`deploy/`)

| Path | Purpose |
|---|---|
| `envoy/` | Two TLS 1.3 listeners, ext_authz, header stripping. |
| `helm/` | Kubernetes chart for the control plane. |
| `terraform/` | Managed PostgreSQL, KMS, object-lock bucket. |
| `windows/` | Inno Setup installer, install/uninstall PowerShell, packaging docs. |
| `docker/` | Seed SQL for the local container stack. |
| `DR_RUNBOOK.md` | Backup/restore, RTO/RPO, failover procedure. |

### Container stack (`docker-compose.yml`)

For local evaluation, `docker compose up --build` builds and runs:

| Service | Build / image | Purpose |
|---|---|---|
| `postgres` | `postgres:15-alpine` | Database. |
| `migrate` | `control-plane/Dockerfile` | One-shot goose migrations. |
| `seed` | `postgres:15-alpine` | Inserts the demo organisation. |
| `control-plane` | `control-plane/Dockerfile` | gRPC `cmd/server` on `:50051`. |
| `admin-api` | `control-plane/Dockerfile` (entrypoint `admin`) | HTTP admin API on `:8080`. |
| `admin-portal` | `admin-portal/Dockerfile` | Built SPA served by Nginx on `:3000`; proxies `/v1/admin`. |

`control-plane/Dockerfile` is a multi-stage build: it compiles `server`, `admin`
and `authz` with a current Go toolchain and runs them on Alpine (so the
binaries get a patched standard library even though `go.mod` still declares
`go 1.18`). The build context is the repository root because the Go module has
local `replace` directives for `pkix` and the generated contracts.

The stack is **not** a production deployment: it uses the PostgreSQL
superuser, disables device mTLS, generates an ephemeral DEK key, and runs the
admin API with `-dev-insecure`. See `SECURITY.md`.

### Production-shaped stack (`docker-compose.prod.yml`)

For a self-hosted deployment, `deploy/server-setup.sh --domain <name>` writes
git-ignored secrets and starts `docker-compose.prod.yml`:

| Service | Purpose |
|---|---|
| `migrate` / `app-role` | One-shot migrations, then creates `hertex_app` (login, `IN ROLE endpoint_control_plane`) so the app never runs as a superuser. |
| `control-plane` | gRPC with TLS 1.3 + device client certs; file-backed DEK master key. |
| `authz` | Envoy ext_authz with `-trust-xfcc`, the gateway proxy secret, and the assertion key. |
| `admin-api` | Signed assertions only (`-assertion-public-key-file`); no `-dev-insecure`. |
| `envoy` | Device (mTLS) and admin (OIDC JWT) listeners, rendered from `deploy/envoy/envoy.yaml`. |
| `portal` | Nginx serving the SPA and proxying `/v1/` to Envoy over pinned TLS. |
| `caddy` | Public HTTPS (`tls internal` by default; switch to ACME for a public DNS name). |

AWS KMS (`-kms-backend=aws`), Kafka, S3 Object Lock and the SIEM exporter are
configured by flags/values; the Helm chart under `deploy/helm` is the
Kubernetes equivalent and now includes portal and Envoy Deployments with
readiness/liveness probes.

## Verification gates

```sh
make verify          # Go vet+tests, contract build, C# build, 481 .NET tests, lint
make gateway-test    # ext_authz + gateway middleware (-race)
make admin-test      # admin API routes, assertions, RBAC, inventory
make integration     # PostgreSQL integration tests (needs TEST_*_DATABASE_URL)
make rls-fuzz        # 100 orgs × 10,000 requests RLS fuzz harness
make agent-publish   # self-contained win-x64 payload + zip
```

The locked contract hashes and the per-chunk history are in
[`docs/archive/HANDOFF_HISTORY.md`](docs/archive/HANDOFF_HISTORY.md); the
current baton is [`STATE_HANDOFF.md`](STATE_HANDOFF.md).

## Known stubs and next steps

- The "save → compile → sign → stream" pipeline **is** wired: `PUT
  /v1/admin/policy-rules` validates and stores the rule document and bumps the
  organisation's policy revision, the device recompiles it on its next stream
  connection through `rules.Document.CompileForDevice`, and the result is
  signed with the organisation's Ed25519 key before it is delivered.
- **The violations feed is real.** The audit ingestion service projects every enforcement event (`domain.blocked`, `application.blocked`, `usb.storage_detected`) onto `app.violations` in the same transaction as the audit record, so the overview's violations feed, the `violations_24h` statistic and the device-detail violation list are populated. The event type decides the kind, the `action` metadata decides whether the attempt was actually blocked, and the `policy_id` metadata names the policy responsible.
- The device-group hierarchy is persistent: it lives in the RLS-protected
  `app.device_groups` table, with a self-referencing parent key that makes a
  cross-organisation parent impossible, so the tree survives a control-plane
  restart instead of starting empty.
- Policy targeting is hierarchical. `GetAssignedPolicies` resolves the
  device's group (the explicit scope or `metadata->>'group'`) against a
  recursive ancestor CTE, so a policy assigned to a parent group reaches every
  descendant, while a sibling's policy does not. `CompiledForDevice` walks the
  same chain from the device's group to the root and takes the nearest rule
  set before falling back to `global`. An empty group matches only org-wide
  assignments, so it is not a wildcard.
- `Agent.UI` is a real tray host: it runs in the signed-in user's session with zero privileges, asks the service for its status over a local named pipe, and shows the result. The service answers on a user pipe (open to every authenticated user, read-only commands only) and a separate admin pipe whose DACL admits only SYSTEM and BUILTIN\Administrators, with the caller's token checked before a privileged command runs.
- `Agent.Watchdog` supervises `HertexAgent` through SCM and watches it
  independently: the service writes a heartbeat every 5 seconds, and the
  watchdog treats a stale heartbeat as a tamper signal. The publisher pins the
  SHA-256 and size of the three shipped binaries in `agent-integrity.json`; the
  installer refuses a payload that does not match it, and the watchdog
  re-verifies the installed files every 5 minutes and reports
  `BinaryModified` / `BinaryMissing` / `BinarySizeMismatch` / `BinaryUnreadable`
  / `IntegrityCheckFailed` to the Application event log. This is an integrity
  baseline, not a signature: per-file hashes inside the signed release manifest
  that the control plane serves are not implemented yet.
- Production adapters behind interfaces that remain mocks/simulators:
  PKCS#11/HSM and the OIDC/WebAuthn IdP. The Kafka event bus, S3 Object Lock,
  the external SIEM exporter, and the envelope DEK wrapper (AWS KMS via
  `-kms-backend=aws`) are real.
- The application-control policy is generated with a mandatory allow-set (the
  Microsoft signers, the agent's install directory and the directories its
  runtime is loaded from), so an enforced policy can never block the agent that
  installed it. A policy whose deny rules would override that set is refused
  rather than installed.
- The Windows agent selects `WindowsTpmProvider` when a TPM 2.0 is present and
  falls back to `SimulatedTpmProvider` with a loud warning otherwise; the real
  TPM path still needs a TPM-equipped VM.
