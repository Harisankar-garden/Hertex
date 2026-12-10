# STATE_HANDOFF

- **Last Completed Chunk:** CHUNK-4.4 (Final Chaos, Fuzzing & Soak Gate) — roadmap complete
- **Completed By Role:** ROLE-RED
- **Latest Work:** Post-roadmap — Windows packaging + watchdog service host (Phase 7.1/7.2/7.5, VM-verification pending), signed agent auto-update channel (Phase 7.3), release code signing (Phase 7.4, VM-verification pending), portal OIDC Authorization Code + PKCE login with unit tests, OIDC JWKS key discovery/rotation in the gateway, policy distribution (Phase 6.2: compile rules + overrides into the streamed bundle), identity hardening (Phase 4: hardware TPM selection/fallback), agent enforcement + audit reporting, certificate lifecycle (Phase 5), Hertex console refresh, enterprise console redesign, admin API extensions. **Phase 2A (Windows Filtering Platform outbound enforcement), Phase 2B (removable-storage enforcement), Phase 2C (WDAC application control), Phase 2C.0 (publisher / hash / audit-only rules end to end) and Phase 3.8 (enforcement events projected onto the violations feed) are implemented and unit-tested on Linux.**
- **Next Active Chunk:** Phases 2A, 2B and 2C are implemented. Everything that is left is Windows/hardware-gated: the real WFP / WDAC / USB enforcement paths, Phase 3.3's proof that a real block produces `usb.storage_detected` and `application.blocked`, Phase 4.5 on a TPM-equipped VM, and the Phase 8.5 Windows-VM end-to-end run.
- **Assigned Role for Next Chunk:** unassigned

## Productionisation: Container Stack, Dependency Scan, Repository Cleanup

This chunk closed the non-Windows, non-hardware work needed before the project
is handed to a Windows VM.

- **Container stack:** `docker-compose.yml` now brings up PostgreSQL 15, a
  one-shot migration job, a demo-organisation seed, the gRPC control plane, the
  admin HTTP API, and the built portal behind Nginx. `control-plane/Dockerfile`
  is a multi-stage build from the repository root (required by the module's
  local `replace` directives) that compiles `server`, `admin` and `authz` with a
  current Go toolchain and runs them on Alpine. `admin-portal/Dockerfile` builds
  the Vite bundle and serves it with an `nginx.conf` that proxies `/v1/admin`
  to the API. Verified with `docker compose up --build` plus HTTP checks for
  `/healthz`, `/v1/admin/session`, the portal, and the portal→API proxy.
- **Admin API local mode:** `cmd/admin` gained `-dev-insecure`, `-dev-org-id`
  and `-dev-role`, mirroring the server's `-allow-insecure`. It refuses to
  combine with `-assertion-public-key-file` and logs a warning at startup. A
  unit test covers both the 503 (no verifier, no dev mode) and the 200 (dev
  mode) paths. This is what lets the container stack show real data without the
  OIDC/Envoy gateway.
- **Dependency scan:** `make vulncheck` runs Go `govulncheck`, `npm audit`, and
  the NuGet vulnerable-package scan. Fixed: `react-router-dom` upgraded to
  7.18.7 (0 production advisories) and `SQLitePCLRaw.bundle_e_sqlite3` pinned to
  2.1.14 (0 vulnerable NuGet packages). The remaining Go findings are in the Go
  1.18 host standard library and two modules pinned by `go.mod`; the container
  build uses Go 1.27, and `SECURITY.md` documents the separate toolchain bump
  needed to clear the host findings.
- **Repository hygiene:** removed the broken root `Dockerfile`, the unused
  env-var-based `control-plane/scripts/` entrypoints, `dev.log`, `mock.log` and
  `run.txt`; `.gitignore` now covers `run.txt`, `nohup.out`, `*.out`, `*.pid`
  and the agent heartbeat/integrity files. Added `LICENSE` (MIT) and
  `SECURITY.md`. `README.md`, `ARCHITECTURE.md` and `you-know.md` were refreshed
  with the container instructions, the current 434-test count, and the
  dependency-scan status.
- **Still gated on Windows hardware:** the full Phase 8.5 sweep (install →
  enroll → policy → real block → audit row → revoke), the real WFP/USB/WDAC
  paths, TPM 4.5, installer/service/Event Log/signing checks, and the tray/UI
  behaviour. PKCS#11/HSM and a real WebAuthn IdP remain vendor-dependent.

## Hertex Rebrand and One-Step Enrollment

The product and endpoint service were rebranded from the generic "Endpoint
Security Platform / Endpoint Security Agent" names to **Hertex** and the
**Hertex Agent**.

- **User-visible identifiers:** SCM services `HertexAgent` and
  `HertexAgentWatchdog`; install directory `C:\Program Files\Hertex Agent`;
  Event Log sources `HertexAgent` / `HertexAgentWatchdog`; policy directory
  `%ProgramData%\HertexAgent`; installer `HertexAgentSetup-<ver>-win-x64.exe`;
  payload `HertexAgent-<ver>-win-x64.zip`; WFP sub-layer, WDAC policy name and
  tray strings all read "Hertex Agent".
- **Internal identifiers unchanged on purpose:** Go module `control-plane`,
  database `endpoint_security`, assemblies `Agent.Service.exe` /
  `Agent.Watchdog.exe` / `Agent.UI.exe`, and named-pipe prefixes. Renaming them
  would break upgrades for no user benefit.
- **Environment variables:** `HERTEX_*` is preferred; legacy `ENDPOINT_*` names
  are still read, and `HERTEX_*` wins when both are present
  (`AgentOptions.ApplyEnvironment`, plus `HERTEX_IPC_PIPE_ID`).
- **One-step enrollment:** the console issues a join code
  `HRTX1.<base64url(JSON)>` containing organisation, JTI, control-plane address,
  expiry and the optional policy-signing public key. The installer accepts
  `/SERVER=<ip>` + `/CODE=<join-code>`, infers `https://` and `:50051`, and
  decodes the rest (`install-agent.ps1 -Server / -Code`). The old
  `/CPADDRESS` + `/ORGID` + `/JTI` form still works.
- **Lab bootstrap:** `make lab-enroll` (or `scripts/lab-enroll.sh` /
  `scripts/lab-enroll.ps1`) detects the host IP, waits for the admin API,
  issues a token and prints the exact Windows command.
- **Tests:** `joinCode.test.ts` covers the browser encoder; three
  `AgentOptionsEnvironmentTests` cover the `HERTEX_*` / legacy precedence.
  Current counts: 434 .NET tests, 58 portal tests.

## Phase 6.2: Policy Distribution from the Editable Rules

The rules an administrator edits now actually reach the endpoint.

- **Compiled bundle:** `policy.Service.CompiledForDevice(orgID, deviceID)` loads
  the rule set for the device's group (falling back to `global`), loads the
  device's `exempt` flag and domain overrides, projects them with
  `rules.CompileForDevice`, signs the canonical document, and returns a
  `policy.Bundle`. The bundle uses the synthetic id `device-rules`.
- **Agent-shaped rules:** `rules.CompileForDevice` now returns the same
  `domains` / `applications` / `external_devices` / `exempt` shape the agent
  already decodes (`PolicyBundleDecoder`), with per-device overrides merged in
  (including adding a rule for an unlisted domain). Exempt devices receive the
  flag and no rules.
- **Monotonic version:** migration `0009_policy_revisions.sql` adds
  `app.policy_revisions`. Every rule save and device-policy save bumps the org
  revision; the delivered `version_epoch` is `revision + 1`, so the agent's TPM
  anti-rollback accepts the new bundle. This also covers override-only edits,
  which previously had no epoch of their own.
- **gRPC delivery:** `StreamPolicies` sends the compiled bundle on connect when
  it is newer than the client's `last_version_epoch`, then re-checks every 30s
  and resends when the revision advances. The admin API and gRPC server are
  separate processes, so polling closes the loop without a cross-process bus.
  Transient database errors are logged and retried rather than dropping the
  stream.
- **Tests:** compiled overrides/exemption, signature validity, group-scope
  inheritance, unknown device, `CompileForDevice` shape (including a new
  unlisted-domain override), and a stream test that receives a second bundle
  when the revision advances. `go test ./...` and `golangci-lint` pass.

## Phase 4.4: OIDC JWKS Verification

The gateway no longer needs a pre-shared or statically pinned admin key.

- **JWKS resolver:** `gateway.JWKSResolver` fetches the provider's key set over
  HTTPS (plain HTTP only for loopback test providers), caps the document at
  1 MiB, accepts only RSA signing keys of at least 2048 bits, and rejects
  duplicate `kid` values.
- **Key selection and rotation:** tokens are verified with the RSA key named by
  the JWT header `kid` (a missing `kid` is rejected). The cache is valid for
  15 minutes; an unknown `kid` triggers one refresh after a 1-minute cooldown,
  so rotation is picked up without a restart while invented ids cannot force a
  fetch per request. A provider outage fails closed.
- **Algorithm confusion:** the verifier still pins the algorithm to RS256 for
  JWKS mode, so an `alg: HS256` token is rejected before any key lookup.
- **Wiring:** `cmd/authz` gains `-jwt-jwks-url`; HS256, static RS256 and JWKS
  are mutually exclusive. The cache is primed at startup with a 10s timeout so
  a bad URL fails fast instead of rejecting the first login.
- **Tests:** key selection, rotation, unknown-kid rate limiting, missing `kid`,
  HS256 confusion, unreachable provider, weak/empty/duplicate/malformed key
  sets, URL scheme and credential rejection, and expired-cache refresh.

## Phase 4: Hardware TPM Selection and Fallback

The agent no longer hard-codes the simulator.

- **Selection:** `TpmProviderFactory.Create` reads `Agent:UseHardwareTpm`
  (`ENDPOINT_USE_HARDWARE_TPM`), defaulting to on-Windows = true. On Windows it
  probes TBS (`TbsTpmClient.IsTpmAvailable`, which never throws) before creating
  `WindowsTpmProvider`.
- **Fallback:** when the flag is off, the host is not Windows, no TPM 2.0 is
  detected, or provider construction throws, the factory returns
  `SimulatedTpmProvider` and a `FallbackReason`. `AgentWorker` logs the chosen
  backend at startup and warns loudly on fallback so a hardware-identity
  regression is visible in the service log.
- **Tests:** `TpmProviderFactoryTests` cover the disabled path, non-Windows
  fallback, available hardware, missing TPM, throwing factory, and disposal.
  Suite is **132 passing**.
- **Remaining:** 4.5 (exercise the real `WindowsTpmProvider` on a TPM-equipped
  VM) still needs Windows hardware.

## Phase 5: Device Certificate Lifecycle (renewal, persistence, 48h alert)

The 7-day device certificate is no longer a cliff.

- **Admin recovery token:** `POST /v1/admin/devices/{device_id}/renew-token`
  requires `devices:manage`, verifies the device exists, and issues a
  15-minute single-use JTI plus installer command. This is only for a device
  whose certificate already expired or was lost; it is not part of normal
  renewal.
- **Renewal RPC:** `DeviceService.RenewCertificate` (already present) is
  authenticated by the existing mTLS certificate and requires the CSR to use
  the same public key. The old device row keeps its identity; only serial and
  certificate fields move.
- **Agent (`Agent.Core/Certificates/`)**
  - `CertificateStore` persists the public certificate atomically; the private
    key stays in the TPM. Default path:
    `%ProgramData%\HertexAgent\device-cert.pem`, override with
    `Agent:CertificatePath` / `ENDPOINT_CERTIFICATE_PATH`.
  - `CertificateRenewalClient` builds a CSR with the stored TPM key and calls
    `RenewCertificate`, returning the new certificate PEM.
  - `CertificateRenewalMonitor` still triggers at 70% of lifetime. The callback
    now persists the new cert, re-binds it with `ITpmProvider.AttachCertificate`,
    updates `AgentTransportOptions.ClientCertificate`, restarts the policy
    stream (`PolicyStreamClient.RestartAsync`) and rebuilds the audit channel
    (`GrpcAuditSink.UpdateClientCertificate`).
  - A restart loads the stored certificate and skips enrollment. If a
    configured JTI is present but the stored cert does not match the TPM key
    (simulator restart), the agent deletes it and re-enrolls.
  - `AttachCertificate` is implemented for `SimulatedTpmProvider` (in-process
    ECDsa) and `WindowsNcryptTpmKeyStore` (`CngKey` + `ECDsaCng`). The Windows
    path still needs a TPM-equipped VM to verify.
- **Audit:** `certificate.renewed` (info) and `certificate.renewal_failed`
  (critical) are emitted with operator-readable summaries; the control plane
  ranks the failure as critical even without metadata.
- **Console:** `DeviceView.certificate_expiry_urgent` (48h) and
  `StatsView.urgent_certificates` are new fields. The device table shows red
  `Renew · <date>` inside 48h; the overview KPI switches to danger and reads
  "renew within 48 hours".
- **Verification:** `go build/vet/test`, `tsc -b --noEmit`, `npm run build`,
  `golangci-lint`, `make contracts-lint` pass; .NET suite is **126 passing**.

## Console Refresh: Hertex Brand, Single Top Nav, Dark-Only Theme

The admin portal is now branded **Hertex**. The organisation UUID is no longer
shown anywhere in the console.

- **One top navigation bar**, no sidebar: Overview, USB Approvals (with a
  pending-count badge), Devices, Policies, Audit Log. Below `md` the items move
  to their own horizontally scrollable row.
- **Dark-only theme.** The theme toggle and `useTheme` wiring were removed;
  `main.tsx` always adds `dark` and sets `color-scheme: dark`, so cards and the
  shell can no longer disagree about the palette.
- **Sign-in no longer offers a role picker.** `signIn(token)` stores the bearer
  token and `GET /v1/admin/session` resolves the role and permissions. A
  cancelled restore (including StrictMode's double effect) no longer clears the
  loading state and flashes the login screen. While the session is restored,
  the console shows a branded **Hertex** header and responsive content skeleton
  instead of a bare spinner.
- **Overview** is a compact fleet strip (online endpoints, pending USB
  approvals, expiring certificates, blocked attempts) plus a recent-activity
  feed and a "Needs attention" rail. The large KPI cards and quick-actions card
  are gone.
- **USB Approvals** uses one table (Storage Device, Serial Number, Detected On,
  Applies To, Status, Actions) with short status badges, a scope/access editor
  modal, and a mobile card list. Per-rule toggles use the shared `subpanel`
  surface.
- **Short viewports**: the shell is `100vh`/`100dvh` with `min-h-0` on the
  scroll container, so the content pane scrolls instead of collapsing.
- **Verification:** `npm run lint` (tsc) and `npm run build` pass. Pages were
  checked at 373×635 via DOM metrics (no horizontal overflow, main pane
  scrollable). The Vite dev server can return sporadic 502s through the remote
  browser tunnel; use `vite preview` on the built bundle when that happens.

## Post-Roadmap: Enterprise Console Redesign (4 screens, scoped policies, audit inspector)

### Product shape

- **Four workflow screens** behind a 4-item sidebar (Overview, Devices & Groups,
  Policies, Audit Log). The old dashboard/groups pages were deleted; `/groups`
  redirects to `/devices`.
- **Scoped policies**: `app.policy_rule_sets` is keyed by `(org_id, scope)`;
  `scope` is `global` (organisation default) or a device-group id. A group with
  no document of its own inherits the global one (`inherited: true`).
- **Default-deny domains, admin-PC exemption and per-PC overrides** are
  unchanged from the previous chunk.
- **Audit trail is readable**: `GET /v1/admin/audit` returns the events (with
  severity, summary, actor, policy, event hash, previous hash) plus the newest
  Merkle anchor. `DELETE` stays refused (403) for every role.

### Admin portal (React 18 + TypeScript + Vite + Tailwind)

- `admin-portal/src/components/layout/{AppShell,Sidebar}.tsx` — sticky top bar
  with an 80px (`pt-20`) content offset (fixes the header-overlap bug), mobile
  drawer, four-item sidebar, organisation UUID footer with 1-click copy.
- `admin-portal/src/components/ui/{Modal,Drawer,Toggle,RelativeTime,Badge}.tsx`
  — new primitives (450px slide-over drawer, segmented control, relative
  timestamps with exact-time tooltips, semantic badge tones).
- `admin-portal/src/pages/{OverviewPage,DevicesPage,DeviceDetailPage,PoliciesPage,AuditPage}.tsx`
  — the redesigned screens (KPI cards, group tree, device report with the
  Enforced/Unrestricted confirmation modal, shared scope bar over three tabs,
  audit list + inspector drawer).
- `admin-portal/src/components/EnrollDeviceModal.tsx` — group + OS picker,
  one-line enrollment command with copy, live waiting-for-agent status.
- `admin-portal/src/lib/rules.ts` — shared domain normalisation / rule edits.
- `admin-portal/src/api/{admin,types}.ts` — scoped `fetchPolicyRules` /
  `savePolicyRules` / `searchDomains`, `fetchAudit`, `createEnrollmentToken`,
  `createGroup`.
- `admin-portal/mock-server.mjs` — scoped rule sets, audit events + anchor,
  `POST /groups`, `POST /tokens` with `command` and `expires_at`.

### Control plane

- `control-plane/migrations/0007_scoped_policy_rules.sql` — `scope` column,
  primary key `(org_id, scope)`, scope CHECK.
- `control-plane/internal/db/{tx,models}.go` — `GetPolicyRuleSet(ctx, org, scope)`,
  `UpsertPolicyRuleSet` (conflict on `(org_id, scope)`), `ListAuditEvents`
  (LAG for the previous hash), `LatestAnchor`.
- `control-plane/internal/inventory/{rules,audit}.go` — scope-aware
  `PolicyRules` / `SavePolicyRules` / `DomainCatalog`, `CreateGroup`, and the
  audit read model with severity/summary derivation.
- `control-plane/cmd/admin/{main,policy_handlers}.go` — `?scope=` on
  `/policy-rules` and `/domain-catalog`, `GET /v1/admin/audit`,
  `POST /v1/admin/groups`, token response with `command` + `expires_at`.
- `contracts/openapi/admin.yaml` — documents the scope parameters, the audit
  response, `POST /groups`, and the token payload.

### Still open (Windows-only work)

- The rule set is stored and projected, but "save → compile → sign → assign →
  stream" is not wired into `cmd/admin` yet, so a saved rule set does not yet
  reach a device automatically.
- Violations are stored in `app.violations`, but the Windows agent does not
  report them yet; the agent-side reporter and the native WFP/WDAC/USB
  enforcement that produces them are the remaining work.

## Post-Roadmap: Simplified Product (2 apps, 3 policy tabs, default-deny domains)

### Product shape

- **Two applications**: admin console (React SPA in the browser) and Windows agent
  (`.NET 8` service on each managed PC). The enterprise layers (gateway, TPM
  identity, multi-tenancy, PostgreSQL RLS, Merkle anchoring) are unchanged.
- **Policy editing** is three tabs: Applications, External devices, Restricted
  domains. Toggles, "Allow all" / "Block all", and a removable allow-list chip
  per rule.
- **Domains are default-deny**: only explicitly allowed domains are reachable.
- **Service search**: typing `whatsapp` resolves every related domain
  (`whatsapp.com`, `web.whatsapp.com`, `whatsapp.net`, …) and one click
  allows or blocks the whole group.
- **Per-PC assignment**: `app.device_policy_overrides.domain_overrides` stores
  per-device domain rules; the effective list is the org allow-list merged with
  the device overrides.
- **Admin PCs are exempt**: the "Unrestricted mode" switch on a device sets
  `exempt`, and the compiled agent projection (`rules.CompileForDevice`) marks
  the bundle `exempt: true` so the agent skips enforcement.

### Admin portal (React 18 + TypeScript + Vite + Tailwind)

- `admin-portal/src/pages/PoliciesPage.tsx` — rewritten as the three-tab
  policy editor (applications / external devices / restricted domains) with a
  debounced catalogue search, per-service allow/block, an allow-list, dirty
  tracking, discard/save, and role-aware edit permissions.
- `admin-portal/src/pages/DeviceDetailPage.tsx` — new per-PC report: live
  presence, protection state, human-readable summary, blocked attempts,
  unrestricted-mode switch, per-PC domain allow-list.
- `admin-portal/src/pages/DevicesPage.tsx` — device rows link to the report and
  show enforced/unrestricted and violation badges.
- `admin-portal/src/pages/DashboardPage.tsx` — adds the policy-violation tile
  and clickable device ids.
- `admin-portal/src/api/{admin,types}.ts` — `fetchPolicyRules`, `savePolicyRules`,
  `searchDomains`, `fetchViolations`, `fetchDeviceReport`, `saveDevicePolicy`.
- `admin-portal/mock-server.mjs` — fixture catalogue, rule set, per-device
  exemptions/overrides, violations, and the new endpoints so the UI works
  without PostgreSQL.

### Control plane

- `control-plane/internal/rules/rules.go` — the editable rule document:
  application / external-device / domain rules, domain normalisation, default-deny
  resolution, the built-in service catalogue, per-device effective domains, and
  the agent-facing projection (`CompileForDevice`).
- `control-plane/migrations/0006_simplified_policy.sql` — `app.policy_rule_sets`,
  `app.device_policy_overrides`, `app.violations` (all RLS-isolated).
- `control-plane/internal/db/{tx,models}.go` — `GetPolicyRuleSet`,
  `UpsertPolicyRuleSet`, `GetDevicePolicy`, `UpsertDevicePolicy`,
  `ListViolations`, `ListDeviceProtection`, `ViolationCounts`, `GetDevice`.
- `control-plane/internal/inventory/rules.go` — `PolicyRules`, `SavePolicyRules`,
  `DomainCatalog`, `DevicePolicy`, `SaveDevicePolicy`, `Violations`, `DeviceReport`.
- `control-plane/cmd/admin/policy_handlers.go` — `GET|PUT /v1/admin/policy-rules`,
  `GET /v1/admin/domain-catalog`, `GET /v1/admin/violations`,
  `GET /v1/admin/devices/{id}/report`, `PUT /v1/admin/devices/{id}/policy`.
- `control-plane/cmd/admin/main.go` — `withAssertionPerm` allows per-method
  permissions (view to read, create/manage to write).
- `contracts/openapi/admin.yaml` — documents the new endpoints and schemas.

### Still open (Windows-only work)

- The rule set is stored and projected, but "save → compile → sign → assign →
  stream" is not wired into `cmd/admin` yet, so a saved rule set does not yet
  reach a device automatically.
- Violations are stored in `app.violations`, but the Windows agent does not
  report them yet; the agent-side reporter and the native WFP/WDAC/USB
  enforcement that produces them are the remaining work.

## Post-Roadmap: Admin Portal v2, Inventory Read Model, Windows Packaging

### Admin portal (React 18 + TypeScript + Vite + Tailwind)

Rebuilt from a single-file skeleton into a production-style console:

- `admin-portal/src/api/{client,admin,types}.ts` — typed fetch wrapper, token storage, one function per admin endpoint.
- `admin-portal/src/auth/AuthProvider.tsx` — session restore, sign-in/out, `can(permission)` checks.
- `admin-portal/src/hooks/{useAsyncData,useTheme}.ts` — request lifecycle and dark/light theme.
- `admin-portal/src/components/{layout,ui}/` — app shell, sidebar, topbar, cards, badges, stat cards.
- `admin-portal/src/pages/` — dashboard, policies, devices, groups, audit, login, 404.
- `admin-portal/mock-server.mjs` — fixture API for UI work without PostgreSQL (`admin` / `operator` / `viewer` tokens).
- `npm run build` passes (`tsc -b && vite build`).

### Inventory read model + admin API

- `control-plane/internal/inventory/` — new package joining PostgreSQL (RLS-scoped), the device-group hierarchy, and the RBAC matrix; 11 tests.
- `control-plane/cmd/admin/main.go` — `GET /v1/admin/{session,stats,policies,policies/{id},devices,groups}`; authorization now uses `rbac.Check(role, permission)` instead of role equality.
- `control-plane/internal/db/{db,tx,models}.go` — `ListPolicies`, `ListDevices`, `TouchDevice`; `Device.LastSeenAt` plus presence/group/platform helpers.
- `control-plane/internal/grpc/server.go` — `StreamPolicies` records heartbeats through `PresenceRecorder` (wired in `cmd/server`).
- `contracts/openapi/admin.yaml` — documents all new endpoints and schemas.

### Windows packaging (`deploy/windows/`, `scripts/publish-windows.*`)

- `Agent.Service` is now a real Windows service host (`Microsoft.Extensions.Hosting` + `AddWindowsService`, `AgentWorker`, `AgentOptions`).
- `Properties/PublishProfiles/win-x64.pubxml` in all three executables: self-contained, single-file, win-x64, compression on, trimming off.
- `scripts/publish-windows.sh` (`make agent-publish`) builds `dist/windows/app/` + a versioned zip from any OS.
- `deploy/windows/install-agent.ps1` registers `HertexAgent` with SCM, writes `appsettings.json`, configures recovery, starts the service; `uninstall-agent.ps1` reverses it.
- `deploy/windows/EndpointAgent.iss` — Inno Setup 6 script producing a one-click `HertexAgentSetup-<ver>-win-x64.exe`; supports `/CPADDRESS /ORGID /JTI /KEYNAME /SERVERCA /ALLOWINSECURE /NOSTART`.
- `deploy/windows/README.md` + `README.txt` — build, install, silent-deploy, troubleshoot, limitations.
- `ARCHITECTURE.md` — component map and data flows.

### Verification

- `make verify` — Go vet/tests, contract build, C# build, 82 .NET tests, golangci-lint: all pass.
- `make agent-publish` — win-x64 single-file payload (~41 MB service) + SHA-256-stamped zip.
- Portal pages verified in-browser against the mock API with zero console errors.

## Phase 7.3: Signed Auto-Update Channel

The control plane can now publish one agent release, and an enrolled agent can
verify it without any new bootstrap secret.

- **Contract:** `contracts/proto/device.proto` adds `GetUpdateManifest`.
  `UpdateManifest.payload` is the canonical signed JSON document; the outer
  fields are a convenience copy and are never authoritative on the agent.
- **Publisher:** `control-plane/internal/update` loads and validates a JSON
  manifest (`version` semver, HTTPS download URL with no embedded credentials,
  64-hex sha256, bounded size/notes, release timestamp), builds the canonical
  document (including `org_id`), and signs it with the organisation policy key.
  `-update-manifest-file` wires it into `cmd/server`; empty keeps the channel
  disabled (`NotFound`).
- **gRPC:** `DeviceServer.GetUpdateManifest` authenticates the device, takes the
  org from the verified context (never the request), and returns the signed
  payload plus its Ed25519 signature and key id.
- **Agent:** `Agent.Core.Updates` adds `SemanticVersion` (SemVer precedence,
  accepts four-component assembly versions), `UpdateManifestVerifier` (Ed25519
  verification, org binding, signed/unsigned field parity), and
  `UpdateChecker` (up-to-date vs update-available, no-channel, unreachable,
  invalid). `AgentWorker` checks on startup and every 6 hours and logs the
  outcome; it does not download or replace binaries.
- **Tests:** Go manifest validation/signing determinism/disabled-channel and
  gRPC auth/status mapping; .NET semver ordering, signature/tamper/org/parity,
  and update-availability decisions.

## Portal: OIDC Authorization Code + PKCE

- `admin-portal/src/auth/oidc.ts` implements discovery, state + nonce, S256
  PKCE, pending-request storage with expiry and single-use consumption, token
  exchange, and nonce checking. Endpoints must be HTTPS (loopback HTTP only in
  development).
- `LoginPage` starts the redirect flow when `VITE_OIDC_AUTHORITY` +
  `VITE_OIDC_CLIENT_ID` are set and keeps the manual bearer-token form as an
  explicit development fallback.
- `OidcCallbackPage` (route `/auth/callback`) completes the exchange, signs in
  through the normal session path, and returns to the dashboard. Completion is
  cached to survive React StrictMode's double effect.
- The gateway still owns JWT verification against the provider JWKS
  (`-jwt-jwks-url`); the browser never validates signatures.

## Phase 6.2 Hardening Tests

`control-plane/internal/policy/compiled_hardening_test.go` pins the delivery
contract: byte-identical payloads and deterministic signatures for identical
inputs, `version_epoch = revision + 1` across revisions, a revision bump
producing a fresh payload, signatures rejecting tampering and cross-device
substitution, starter defaults before any edit, invalid overrides being dropped,
and override iteration order not leaking into the bundle.

## Phase 7.1/7.2/7.5: Windows Packaging, Watchdog, and Event Log

- **Payload:** `scripts/publish-windows.{sh,ps1}` now publish all three
  executables into `dist/windows/app` (`Agent.Service.exe`, `Agent.Watchdog.exe`,
  `Agent.UI.exe`) instead of hiding the latter two in `extras/`.
- **Installer:** `deploy/windows/EndpointAgent.iss` lists all three binaries and
  the scripts/config explicitly, adds a Start Menu entry for the UI, and keeps
  the silent-install parameters.
- **Watchdog service:** `Agent.Watchdog` is now a real
  `Microsoft.Extensions.Hosting` host with `AddWindowsService` (service name
  `HertexAgentWatchdog`). A `WatchdogWorker` queries
  `HertexAgent` through `ServiceController` every 30 seconds and asks
  SCM to start it if stopped or start-pending. On non-Windows it idles so the
  solution still builds/tests on Linux.
- **Installer registration:** both services get SCM recovery
  (restart 5s/15s, failure command at 60s, `failureflag 1`) plus a Base64
  `-EncodedCommand` that starts the peer, and the watchdog depends on the main
  service. `Agent.UI.exe` ships and is now a real tray host (see "Agent.UI tray
  host and local IPC" below).
- **Event Log:** the installer registers `HertexAgent` and
  `HertexAgentWatchdog` in the Application log idempotently
  (`New-EventLog`, `eventcreate.exe` fallback); the uninstaller removes both.
- **Verification:** `bash -n scripts/publish-windows.sh`, a real
  `AGENT_VERSION=0.1.0 bash scripts/publish-windows.sh --no-zip` payload build,
  and `dotnet build` pass on Linux. SCM registration, recovery, Event Log, and
  service startup still require the Windows VM checklist in
  `deploy/windows/README.md` §7 — the tasks are marked `[W]`, not done.

## Phase 2C.0: Publisher, Hash and Audit-Only Rules End to End

The application-control attributes an administrator can now type in the console
actually reach the endpoint.

- **Rule document:** `control-plane/internal/rules/rules.go` adds `publisher`,
  `product`, `file_name` and `hash` to an application rule and a document-level
  `audit_only` flag. Signing attributes are only valid on *allowed* rules —
  WDAC is an allow-list, so a blocked rule that carries a publisher or hash is
  rejected rather than silently downgraded to a weaker process-name rule.
- **Storage:** migration `0010_app_control_attributes.sql` adds the columns
  and the `audit_only` flag to `app.policy_rule_sets`.
- **Compilation:** `policy.Service.CompiledForDevice` projects the attributes
  into the signed bundle, so the agent receives them with the rest of the
  rules.
- **Agent:** `PolicyBundleDecoder` decodes them into
  `AppControlPolicy.AllowedPublishers` / `AllowedHashes` / `AuditOnly`.
  The canonical publisher rule string is
  `publisher=<name>[;product=<p>][;file=<f>]`; hashes are bare lowercase
  64-character hex.
- **Console:** `admin-portal/src/pages/PoliciesPage.tsx` gained publisher and
  hash inputs, an audit-only toggle, and sends `audit_only` in the payload.
- **Tests:** Go rule-validation tests and 10 new .NET decoder tests.

## Phase 2A: Windows Filtering Platform Outbound Enforcement

The agent now enforces the network policy for real on Windows.

- **Shape:** `Enforcement/WindowsWfpAdapter.cs` splits the work into a pure
  `WfpFilterPlanner` and an `IWfpEngine` interface; `Enforcement/WfpNative.cs`
  holds the P/Invoke into `fwpuclnt.dll` behind `NativeWfpEngine`. The split
  is what makes the ordering, the lockout guard and the rollback testable on
  Linux.
- **Ordering:** WFP evaluates filters (and sub-layers) from the **highest**
  weight to the lowest and stops at the first terminating action. The planner
  emits the always-allow control-plane and loopback permits at weight 15, the
  policy permits at 10 and the default deny at 1, all as `FWP_UINT8`. The
  default-deny filters carry **no** conditions: a WFP filter without
  conditions matches every packet at its layer, whereas an address condition
  only matches the addresses its mask selects.
- **Address byte order:** `FWP_V4_ADDR_AND_MASK` stores the IPv4 address in
  host order (the dotted-quad read as an ordinary integer). `IPAddress`
  returns network-order bytes, so `NativeWfpEngine.ToHostOrderV4` reads them
  big-endian; reading them with `BitConverter` would byte-swap every filter.
- **Freeing engine memory:** `FwpmFreeMemory0` has the signature
  `void FwpmFreeMemory0(void **p)`. The interop declares the pointer by
  reference so WFP frees the returned structure; passing the pointer by value
  would make it free an address read from the structure's first bytes.
- **Fail closed:** an allow rule whose destination does not resolve aborts the
  whole plan (`WfpPlanningException`) instead of silently disappearing, and
  the previous policy stays in force. CIDR destinations and literal addresses
  are handled without DNS.
- **Transactional:** every apply replaces the agent's sub-layer inside one
  transaction, so a stale filter from an earlier policy or from a crash can
  never survive. `Rollback` deletes the sub-layer and is idempotent.
- **Interop is pinned:** `WfpInteropTests` asserts the x64 layouts of
  `FWPM_FILTER0` (200 bytes), `FWPM_FILTER_CONDITION0` (40),
  `FWPM_SUBLAYER0` (72), `FWPM_SESSION0` (72) and `FWP_V6_ADDR_AND_MASK`
  (17), plus the layer, condition, action and error constants, against the
  Windows SDK headers. The ALE layers use `FWPM_CONDITION_IP_REMOTE_ADDRESS`;
  the `_V4` / `_V6` variants belong to the RPC endpoint mapper layer and are
  rejected at this layer.
- **Selection (2A.6):** `EnforcementAdapterFactory` picks the real adapter on
  Windows and the simulator elsewhere. There is deliberately **no** silent
  fallback on Windows: if WFP cannot be opened the policy is rejected,
  because failing open is worse than failing loudly.
- **Events (3.3):** the network adapter reports blocked domains through
  `IEnforcementEventSink`; `AgentWorker` bridges it to the offline audit
  queue through `AuditEnforcementEventSink`, so `domain.blocked` reaches the
  console's Audit Log. The simulated adapter emits the same event, so the
  path is exercised on every platform.
- **Remaining:** the real `FwpmEngineOpen0` path and the end-to-end block
  need a Windows VM (Phase 8.5).

## Phase 2B: Windows Removable-Storage Enforcement

The agent now enforces the removable-storage policy for real on Windows.

- **Shape:** `Enforcement/WindowsUsbAdapter.cs` splits the work into a pure
  `UsbPolicyPlanner` and an `IUsbEnforcementEngine` interface;
  `Enforcement/UsbNative.cs` holds the P/Invoke into `setupapi.dll`,
  `cfgmgr32.dll`, `kernel32.dll` and `advapi32.dll` behind
  `NativeUsbEngine`. The split is what makes the allow/deny decision, the
  removable-media guard, the transactional apply and the rollback testable on
  Linux.
- **Allow list:** a device is allowed when its USB vendor/product id
  (`xxxx:yyyy`, case-insensitive, normalised to lower case) **or** its serial
  number appears in the allow list. `BlockAll` blocks every other device;
  `WriteProtect` makes the allowed devices read-only. A blocked device is
  never also write-protected.
- **Fail closed:** a malformed vendor/product id is refused in `DryRun`
  (`UsbPlanningException`) instead of being ignored, because silently
  dropping an allow-list entry would widen the policy without telling
  anybody.
- **The system disk is never touched:** the native layer only reports devices
  the storage stack calls removable or that sit on the USB bus, and the
  adapter refuses to act on anything else.
- **Mechanisms:** blocking disables the disk's device node
  (`CM_Disable_DevNode` with `CM_DISABLE_PERSIST`); write protection sets
  `DISK_ATTRIBUTE_READ_ONLY` through `IOCTL_DISK_SET_DISK_ATTRIBUTES` on
  `\\.\PhysicalDriveN`. `IOCTL_DISK_SET_PROTECTION` is WDK-only and was not
  used; the disk-attribute API is in the public SDK.
- **Transactional:** a new policy is applied on top of a full rollback of the
  previous one, so a policy change never leaves a device blocked by the
  policy it replaced. A failure mid-apply restores the devices that were
  already changed. `Rollback` restores exactly the state each device had
  before the agent touched it, is idempotent, and is safe when `Apply` never
  ran.
- **Survives a restart:** both kinds of change are recorded under
  `HKLM\SOFTWARE\EndpointSecurity\UsbPolicy` (`BlockedDevices` and
  `WriteProtectedDevices`, both `REG_MULTI_SZ`), so a restart of the service
  can still undo a persistent disable.
- **Interop is pinned:** `UsbInteropTests` recomputes the control codes from
  the `CTL_CODE` macro and asserts the `SP_DEVINFO_DATA`, `DEVPROPKEY`,
  `STORAGE_DEVICE_NUMBER`, `STORAGE_DEVICE_DESCRIPTOR`,
  `STORAGE_PROPERTY_QUERY`, `GET_DISK_ATTRIBUTES` and `SET_DISK_ATTRIBUTES`
  layouts against the Windows SDK headers, plus the
  `GUID_DEVCLASS_DISKDRIVE`, `CM_PROB_DISABLED` and `CM_DISABLE_PERSIST`
  values.
- **Remaining:** the real `CM_Disable_DevNode` / `IOCTL_DISK_SET_DISK_ATTRIBUTES`
  paths, the persistence across a reboot, and the end-to-end block need a
  Windows VM (Phase 8.5).

## Phase 2C: Windows Defender Application Control

The agent now installs a real WDAC policy on Windows.

- **Shape:** `Enforcement/WindowsAppControlAdapter.cs` splits the work into a
  pure `AppControlPolicyPlanner` and an `IAppControlEngine` interface;
  `Enforcement/AppControlNative.cs` holds the `CiTool.exe` /
  `ConvertFrom-CIPolicy` driver behind `NativeAppControlEngine`. The native
  layer shells out rather than calling `winnt.h`, so there are no structure
  layouts to pin; `AppControlNativeTests` pins the constants instead.
- **Deterministic output:** the same policy always produces byte-identical CI
  policy XML. The publisher rules are parsed strictly
  (`publisher=<name>[;product=<p>][;file=<f>]`), the hashes must be bare
  lower-case 64-character SHA-256 values, and every rule list is sorted and
  de-duplicated.
- **Allow-list semantics:** WDAC is an allow-list, so an enabled policy
  without a single allow rule is refused, and a publisher/hash rule on a
  *blocked* application is refused too — signing attributes are only valid on
  allowed applications.
- **Audit mode:** `AuditOnly` swaps the policy option for `Enabled:Audit
  Mode`. The `application.blocked` event is only raised in enforcing mode: in
  audit mode nothing is blocked, so reporting a block would be a false audit
  record (ADR-002, item 2C.3).
- **Transactional:** the policy that is in force is captured before the new one
  is installed and is put back when the install fails, so the endpoint is
  never left with a half-installed policy that could block the agent itself.
  `Rollback` restores the captured policy and is idempotent. A policy that
  switches application control off (or an exempt endpoint) removes the
  installed policy instead of failing, because there is nothing to enforce and
  therefore nothing to fail open about.
- **Selection:** `EnforcementAdapterFactory` picks the real adapter on
  Windows and the simulator elsewhere. There is deliberately **no** silent
  fallback on Windows.
- **Remaining:** the real CI-policy XML schema, the `ConvertFrom-CIPolicy`
  invocation, the policy signing path, the `CiTool.exe` command-line
  contract, the enforcement semantics, and the rollback on real hardware need
  a Windows VM (Phase 8.5).
- **Mandatory allow-set (ADR-002): implemented.** `AppControlAllowSet` is
  injected into every generated policy, and a policy whose deny rules would
  override it is refused. See the dedicated section below.

## Phase 3.8: Enforcement Events Projected Onto Violations

The console's violations feed, the `violations_24h` statistic and the
per-device violation list used to be permanently empty: the agent reported
enforcement through `SubmitAudit`, which landed in the audit table, but
nothing ever wrote `app.violations`.

- **Where:** `control-plane/internal/audit/violations.go` holds the
  projection; `audit.Service.Submit` performs it **inside the same
  transaction** as the audit insert. A violation can therefore never exist
  without the audit entry that justifies it — the console can never show an
  enforcement action that the tamper-evident log does not contain.
- **What decides the row:**
  - the **event type** decides the kind — `domain.blocked` → `domain`,
    `application.blocked` → `application`, `usb.storage_detected` →
    `external_device`;
  - the **`action` metadata** decides whether a row exists at all. A storage
    device the policy merely *permits* is a detection, not a violation, and
    must not be counted as one. The agent sends `allowed` in that case;
  - the **`policy_id` metadata** names the policy that made the decision, so
    the console can point an administrator at the rule that needs changing.
- **Agent side:** `PolicyDocument` now carries the bundle's policy id, the
  adapters put it on every enforcement event, and `AuditEvent` gained `Action`
  and `PolicyId` properties that travel in the metadata object. The audit
  metadata already carried `severity` / `summary` / `target` /
  `serial_number`, so no wire-format change was needed.
- **Shared vocabulary:** the event types and the action names live in one leaf
  package, `control-plane/internal/eventtypes`. The agent, the control plane
  and the console cannot drift apart, and `internal/inventory` no longer
  repeats the `usb.storage_detected` literal.
- **Idempotency:** the violation id is the agent's event id, and
  `UNIQUE (org_id, violation_id)` plus `ON CONFLICT DO NOTHING` means a
  replayed event cannot create a second row. A duplicate audit event skips
  the projection entirely.
- **Failure handling:** a violation-insert failure rolls the audit record
  back too and the submission fails, so the agent retries the event. Delivery
  is at-least-once and the event id is the identity of the record, so a retry
  cannot duplicate anything. The agent's bounded queue drops its oldest entry
  under pressure, so a permanently rejected event cannot wedge the pipeline.
- **Verified:** 11 unit tests in `internal/audit`, 10 agent tests, and a
  PostgreSQL integration test (`TestIntegrationViolationProjection`) that
  proves the whole path — submit → `ListViolations` → `ViolationCounts` →
  replay does not duplicate → no cross-tenant leak. `make integration` and
  `make rls-fuzz` pass against PostgreSQL 14.

## Phase 2C Allow-Set: The Agent Cannot Lock Itself Out

Application control is an allow-list: only the applications the policy allows
may run. A policy that forgot the operating system, the agent or its runtime
would therefore lock the machine up — and the agent is the very process that
installs the policy, so a lockout is not recoverable from inside the
endpoint. ADR-002 made the allow-set mandatory; it is now implemented.

- **Shape:** `Enforcement/AppControlAllowSet.cs` holds the set;
  `AppControlPolicyPlanner.Build` injects it into every policy it builds.
  A generated policy therefore **cannot lack it** — the requirement is
  satisfied by construction rather than by a check a caller could forget.
- **The three parts ADR-002 asks for:**
  - the **Microsoft signers** (`Microsoft Windows`, `Microsoft Corporation`,
    `Microsoft .NET`) so Windows itself keeps running. The list is a closed
    set of real publisher names, not a wildcard: an allow-list that accepted
    any Microsoft-signed binary would also accept the Microsoft-signed
    installers that are a common way to sidestep an application allow-list;
  - the **agent's install directory** — `C:\Program Files\Endpoint Security
    Agent` by default, resolved from the running process in production. The
    agent is signed with the organisation's own certificate (Phase 7.4), not
    with a Microsoft one, so no publisher rule can stand in for the path rule;
  - the **directories the agent's runtime is loaded from**. The agent
    publishes as a self-contained single file with
    `IncludeNativeLibrariesForSelfExtract`, so it executes native code from
    the temporary directory; a framework-dependent deployment needs the shared
    runtime instead. Both are covered.
- **Deny rules cannot override the set.** A deny rule wins over an allow rule
  in a CI policy, so a deny that covers the agent, its runtime or Windows
  would lock the machine up even with the allow-set present. Such a policy is
  refused in `DryRun` and in `Apply` rather than installed — including a deny
  that names `Agent.Service.exe` without a path.
- **Audit mode gets the set too.** Nothing is blocked there, but the audit log
  would otherwise be full of noise about the agent's own binaries.
- **The plan reports what it injected** (`RequiredPublisherRules` and
  `RequiredAllowedPaths`), so a test can tell the mandatory rules from the
  policy's own.
- **Verified:** 20 new tests in `Agent.Tests/AppControlAllowSetTests.cs` plus
  3 adapter tests — the injection, the determinism with the set merged in, the
  refusal of a deny on the agent's directory, on the agent's executable by
  name, on the runtime directory and on a parent directory, and the fact that
  a deny rule that does not touch the agent is still accepted.
- **Still needs the Windows VM:** that the generated XML is accepted by
  `ConvertFrom-CIPolicy`, that the injected path rules really do cover the
  extracted runtime on a real machine, and the WinRE recovery procedure.

## Agent.UI Tray Host and Local IPC

`Agent.UI` used to be a console skeleton: the installer shipped it and put a
Start Menu shortcut on it, and it did nothing. It is now a real tray host, and
the local named pipes are the whole IPC surface between the service (SYSTEM,
session 0) and the UI (medium integrity, user session).

- **Protocol (`Agent.Core/Ipc/IpcPipeProtocol.cs`):** a 4-byte little-endian
  length prefix plus a UTF-8 JSON body. The prefix lets a reader reject an
  implausible frame *before* allocating for it, so a broken or hostile local
  peer cannot make the agent allocate unbounded memory. The frame limit is
  64 KiB; the existing per-message payload limit (4 KiB) still applies.
- **Server (`Agent.Core/Ipc/IpcPipeHost.cs`):** two pipes.
  - `endpoint_user_endpointagent` — every authenticated user may connect; the
    request layer only answers read-only status commands (plus approval
    requests, which are not enabled in this build).
  - `endpoint_admin_endpointagent` — **Windows only**. The DACL admits only
    SYSTEM and BUILTIN\Administrators, and the caller's token is inspected
    inside `NamedPipeServerStream.RunAsClient` (`WindowsPrincipal` +
    `WindowsIdentity`) before a privileged command runs. Elsewhere the pipe is
    **not offered** rather than handed to every local user, because the Unix
    named pipe has no per-SID ACL.
  - The pipe id is fixed per installation (`IpcPipeNames.DefaultPipeId`) and can
    be overridden with `ENDPOINT_IPC_PIPE_ID`, so a second agent instance can
    run next to the installed one.
  - A failed exchange (garbage frame, disconnected peer) is reported and the
    host goes back to waiting; it never takes the pipe down.
- **Client (`Agent.Core/Ipc/IpcPipeClient.cs`):** bounded by a timeout, one
  retry (the service recycles the pipe instance after every request, so a
  connection can break between the connect and the first read), and it checks
  that the response carries the request id it sent.
- **Status (`Agent.Core/Ipc/AgentStatus.cs`):** the service reports the org,
  the device, the agent version, whether it is enrolled and connected, the
  policy state and version, the last policy sync, the active enforcement
  adapters and the queued audit events. The rules that turn that into the
  tray's tooltip live next to it (`AgentStatusSummary`), so they are unit
  tested without a UI: healthy / attention / error, and a tooltip that fits
  Windows' 63-character limit.
- **Service wiring:** `Agent.Service/AgentRuntimeState.cs` is the thread-safe
  state the worker writes and the IPC host reads; `Agent.Service/IpcHostService.cs`
  hosts the pipes. The worker keeps the state current (identity on start,
  enrolled after enrollment, connected on every policy-stream state change,
  policy state and active adapters after every bundle, queued audit events from
  the audit queue) and registers a "sync now" handler that re-opens the policy
  stream.
- **The UI (`Agent.UI/`):** a Windows Forms `WinExe` (`net8.0-windows`,
  `UseWindowsForms`). `EnableWindowsTargeting` lets the Linux CI job compile
  it; the Windows CI job builds and tests it for real. It shows a
  notification-area icon, polls the user pipe every 15 seconds, renders the
  state (shield / warning / error icon plus a tooltip), opens a read-only
  detail window, and can ask for a policy sync over the admin pipe. A named
  mutex keeps a second copy from fighting the first one over the notification
  area. `--describe` still prints the wiring: the process attaches to the
  launching console (`AttachConsole`) so a GUI-subsystem executable can answer
  a command-line query.
- **The UI has no privileges and no enforcement role.** It reads state and
  sends requests; the service decides. The admin pipe's DACL and token check
  are what stop an unprivileged user from running a privileged command.
- **Verified:** 24 new .NET tests. The IPC tests use **real named pipes** —
  .NET maps them onto Unix domain sockets on Linux, so the end-to-end exchange
  (connect → request → response → access-control refusal → recovery after a
  garbage frame) runs in the ordinary test gate. The Windows CI job exercises
  the admin pipe and its token check.
- **Still needs the Windows VM:** that the tray icon appears at logon and
  renders, that the DACL behaves as intended for a non-administrator, and the
  **per-user startup entry** (the UI currently starts from the Start Menu
  shortcut only — a per-user Run key or logon task is still missing).

## Phase 7.3: Watchdog Tamper / Binary-Hash Monitoring

The watchdog supervised process liveness and nothing else. It now watches three
things and writes every problem to the Application event log under the
`HertexAgentWatchdog` source.

- **Heartbeat (`Agent.Core/Watchdog/AgentHeartbeat.cs`):** `Agent.Service`
  writes `agent-heartbeat.json` next to the binaries every 5 seconds, with an
  atomic write (a temporary file that is moved into place), so the watchdog
  never reads half a heartbeat. A service that is alive but has stopped
  writing its heartbeat is wedged, not healthy — the watchdog reports
  `HeartbeatTimeout`. The writer is its own hosted service
  (`Agent.Service/AgentHeartbeatService.cs`), not part of `AgentWorker`, so it
  starts with the host **before** enrollment: a service that hangs while
  enrolling shows up as a stale heartbeat instead of as no heartbeat at all. A
  heartbeat failure is logged and never stops policy enforcement.
- **Pinned hashes (`Agent.Core/Watchdog/AgentIntegrity.cs`):** the publisher
  writes `agent-integrity.json` — the SHA-256 and the size of
  `Agent.Service.exe`, `Agent.Watchdog.exe`, and `Agent.UI.exe`.
  `scripts/publish-windows.sh` and `scripts/publish-windows.ps1` write it;
  `appsettings.json` is deliberately **not** pinned (it is meant to be edited).
  The reader rejects unknown fields, a wrong version, a duplicate name, a
  malformed hash, and any name that is not a plain file name (no directory, no
  traversal), so a manifest cannot make the verifier read outside the install
  directory.
- **The verifier (`Agent.Core/Watchdog/BinaryIntegrityVerifier.cs`):** compares
  each pinned file with the file on disk and reports `Missing`,
  `SizeMismatch`, `Modified`, or `Unreadable`. A missing or unreadable file is
  *not* proof of tampering — a legitimate update can hold an executable open
  for a moment — so `Unreadable` is a finding but not a tamper verdict.
- **The target (`Agent.Watchdog/ServiceWatchdogTarget.cs`):** reads the SCM
  service state, the heartbeat file and the integrity manifest. A missing or
  malformed manifest is a finding (`ManifestUnusable` → `IntegrityCheckFailed`),
  never "everything is fine". The watchdog only ever *reads*; it never
  inspects or mutates the agent's configuration, so a compromise of the main
  service cannot use it to gain privileges.
- **The monitor (`Agent.Core/Watchdog/WatchdogMonitor.cs`):** liveness and
  heartbeat every 5 seconds, the integrity check every 5 minutes (hashing the
  binaries is expensive). A finding is reported once and again only after it
  has cleared, so a persistent problem does not fill the event log with the
  same line every few seconds. The liveness and heartbeat alerts follow the
  same rule.
- **A deleted heartbeat file is reported too** (`TamperType.HeartbeatMissing`):
  removing the file must not be a way to silence the check. A service that has
  never written one is only reported after a 30-second grace period
  (`WatchdogMonitor.MissingHeartbeatGrace`), so a freshly installed agent that
  is still enrolling does not produce a false alarm.
- **Install-time check (`deploy/windows/install-agent.ps1`):** the payload is
  verified against the same manifest **before** anything is copied into Program
  Files, so a corrupt or tampered payload is refused instead of being
  installed with a bad baseline. `deploy/windows/EndpointAgent.iss` ships the
  manifest alongside the binaries.
- **Signing rewrites the executables**, so `deploy/windows/sign-release.ps1`
  re-pins the manifest after signing, and `scripts/publish-windows.sh --repack`
  re-pins it too (that is the mode used after signing in place). Without this
  the watchdog would report every installed binary as tampered.
- **Verified:** 39 new .NET tests (manifest schema, verifier, heartbeat,
  monitor behaviour, and the exact JSON shape the publisher writes) plus
  `make agent-publish`, which produced `agent-integrity.json` whose hashes and
  sizes were checked against the published binaries. The Windows CI job now
  runs the real publisher and checks the manifest against the shipped files.
  On Linux the two new PowerShell functions were exercised against a fixture
  payload (extracted with the PowerShell parser, so the script's Windows guard
  was not bypassed): `Test-PayloadIntegrity` accepts a matching payload and
  refuses a tampered or incomplete one, and `Update-IntegrityManifest` re-pins
  the hashes after a simulated signing pass.
- **What this does not prove:** the manifest is an integrity baseline, not a
  signature. An attacker who can write to the install directory can replace the
  manifest as well. Per-file hashes inside the signed release manifest that the
  control plane serves are still to be done.
- **Still needs the Windows VM:** that replacing a pinned binary produces a
  `BinaryModified` alert, that the alert is not repeated every check, and that
  a missing manifest produces `IntegrityCheckFailed`. The checklist is
  `deploy/windows/README.md` §7.3.

## Persistent Device-Group Store

The device-group hierarchy — the tree the console draws and a scoped policy
refers to — used to live in the control plane's memory
(`devicegroup.NewStore()`). A restart, a redeploy or a second replica wiped
it, so a fresh control plane showed an empty group tree and every scoped
policy looked broken. The hierarchy is now a tenant-scoped table.

- **Table (`control-plane/migrations/0011_device_groups.sql`):**
  `app.device_groups` with `org_id`, `group_id`, `name`, `parent_group_id`, and
  timestamps. `group_id` is the external identifier the admin API exposes and
  the policy scope refers to; it is unique per organisation. RLS is enabled
  **and** forced, with the standard per-org policy
  (`org_id = app.current_org_uuid()`), so the row is invisible to another
  organisation even to a query that names it explicitly.
- **The tree is a self-reference:** `FOREIGN KEY (org_id, parent_group_id)
  REFERENCES app.device_groups (org_id, group_id)`. Because the key includes
  `org_id`, a group can never be attached to a parent in another tenant's
  tree — the database refuses it, not the application. A `CHECK` constraint
  refuses a group that is its own parent. Deleting a group that still has
  children is refused as well (`NO ACTION`), so a subtree can never be
  orphaned.
- **Access layer (`control-plane/internal/db/device_groups.go`):** four
  `db.Tx` methods — `CreateDeviceGroup`, `GetDeviceGroup`,
  `ListDeviceGroups`, `DeleteDeviceGroup`. The PostgreSQL error codes are
  translated into the store layer's domain errors: a unique violation is
  `ErrConflict`, a foreign-key violation is `ErrNotFound`, a check violation
  is `ErrInvalidArgument`.
- **Service (`control-plane/internal/devicegroup`):** `Store` (the in-memory
  type) became a `Service` over the same `WithOrgTx` surface the rest of the
  control plane uses. The semantics are unchanged: `Create` refuses a
  duplicate and an unknown parent, `Delete` refuses a group with children,
  `Descendants`/`Ancestors` are the same BFS and walk as before. The tree
  helpers (`Descendants`, `Ancestors`, `Depth`) are now pure functions over
  the hierarchy, so they are unit-testable without a database.
- **Production path:** `cmd/admin/main.go` builds `devicegroup.NewService(database)`
  and hands it to `inventory.NewService`. The in-memory store is gone; there is
  no second code path that can silently lose the tree.
- **Identifier normalisation:** `inventory.CreateGroup` lower-cases and trims
  both the group id **and** the parent id, and validates the same
  `[a-z0-9_-]` alphabet for both, because the parent refers to another
  group's stored id.
- **Verified:** 17 unit tests in `internal/devicegroup`, 4 new ones in
  `internal/inventory`, 2 new admin-API tests in `cmd/admin`, plus 3
  PostgreSQL integration tests
  (`TestIntegrationDeviceGroupsPersistAcrossRestart`,
  `TestIntegrationDeviceGroupsRLSIsolation`,
  `TestIntegrationDeviceGroupsDeleteSemantics`) that prove the tree comes back
  from a **new connection and a new service instance** after a restart, that a
  group from another organisation is not found and cannot be used as a parent,
  and that the delete rules hold.
- **The admin API now answers 400 for an invalid identifier.** The handler
  mapped only "duplicate" (409) and "unknown parent" (400); an identifier with
  an unsupported character fell through to the default branch and produced a
  **500**, which the OpenAPI contract does not allow (`400: Invalid identifier
  or unknown parent`). `devicegroup.ErrInvalid` is now mapped to 400.
- **The RLS fuzz harness now covers the new table:** `app.device_groups` was
  added to the harness's seed, to the per-organisation read checks, to the
  cross-organisation read sweep, and to the no-context pool probe, so a future
  change that weakens the table's isolation fails `make rls-fuzz`.
- **Targeting now resolves through the tree:** see "Hierarchical Policy
  Targeting" below. The persistence work above is what makes that resolution
  possible, since the ancestor chain comes from the database.

## Hierarchical Policy Targeting

A device group is a tree, but a policy scope used to be matched as a raw
label: assigning a policy to `engineering` did not reach a device in
`eng-laptops`. The tree existed only for the console; targeting ignored it.
Both delivery paths now resolve the ancestor chain.

- **Stored policy assignments (`control-plane/internal/db/tx.go`,
  `GetAssignedPolicies`):** the device's group is the explicit scope argument
  when given, otherwise `metadata->>'group'`. A recursive CTE walks
  `app.device_groups` from that group to the root, and a group-scoped
  assignment matches when its `device_group` is anywhere on that path. A
  device-specific assignment still matches only that device, and an org-wide
  assignment (`device_group IS NULL`) still matches every device.
- **Empty group is no longer a wildcard.** The old predicate `($5 = '' OR
  a.device_group = $5 ...)` pulled every group-scoped policy into an
  ungrouped device's result. An empty group now matches only org-wide
  assignments, which is the correct targeting rule and closes a leak where a
  device could receive a policy scoped to an unrelated group.
- **Editable rule sets (`control-plane/internal/policy/policy.go`,
  `CompiledForDevice`):** the scope candidates are tried in order — the
  device's own group, each ancestor, then `global` — and the nearest existing
  `app.policy_rule_sets` row wins. A leaf group with no document of its own
  therefore inherits its parent's document instead of jumping straight to the
  org default.
- **Access layer (`control-plane/internal/db/device_groups.go`,
  `GetDeviceGroupAncestors`):** the chain comes from a bounded recursive CTE
  (`depth < 64`) and is returned nearest-first. An unknown group resolves to
  an empty list, so a legacy metadata label still matches an assignment scoped
  to that same label, and the rule-set resolver falls back to `global`.
- **Why the cycle bound:** the schema prevents a group from being its own
  parent and only lets a group be created with an existing parent, which makes
  the tree acyclic in practice. The depth bound and nearest-occurrence
  de-duplication make a corrupt cycle terminate anyway.
- **Verified:** 2 new unit tests in `internal/policy`
  (`TestServiceGetAssignedCascadesThroughGroupHierarchy`,
  `TestCompiledForDevice_InheritsAncestorRuleSet`) plus 2 PostgreSQL
  integration tests
  (`TestIntegrationPolicyTargetingCascadesThroughGroups`,
  `TestIntegrationCompiledPolicyInheritsAncestorRuleSet`) covering the leaf
  inheriting its parent, a sibling not receiving the other branch's policy,
  and an ungrouped device receiving only the org-wide assignment.
- **What this does not change:** dynamic group membership (a device moving
  between groups from agent telemetry) is still deferred; the device's group
  is whatever its metadata says or the caller passes.

## Phase 7.4: Release Code Signing

- **Script:** `deploy/windows/sign-release.ps1` signs every payload artifact
  matching `-Include` and, optionally, the built installer, with a SHA-256
  digest (`/fd SHA256`) and an RFC 3161 timestamp (`/tr`, `/td SHA256`). It
  then verifies each artifact with `signtool verify /pa /v`, cross-checks
  `Get-AuthenticodeSignature` for the signer and the timestamper, prints a
  summary table, and fails the run if any artifact is left unsigned or fails
  verification — so a broken signing step cannot produce a published release.
- **Certificate:** either a PFX file (`-CertificatePath`) or a thumbprint in
  the `CurrentUser` / `LocalMachine` `My` store (`-CertificateThumbprint`); the
  two are mutually exclusive. The PFX password is masked in every printed
  command line and is never logged. A missing password is an **error** unless
  `-AllowPasswordPrompt` is given: `signtool` would otherwise prompt, and an
  unattended CI run would hang on the prompt instead of failing.
- **Archive ordering:** `scripts/publish-windows.sh` gains `--repack`, which
  rebuilds the `.zip` and its `.sha256` from an existing payload directory
  without publishing again. The publish step creates the archive while it
  publishes, so the archive it produces holds the *unsigned* binaries; signing
  in place and re-packing is what puts the signed binaries into the shipped
  archive.
- **Verification:** the three PowerShell scripts parse cleanly under pwsh
  7.4.6, and `--repack` was exercised on Linux against a fixture payload. The
  real `signtool.exe`, a real certificate and a real timestamp service still
  need a Windows release machine — the task is marked `[W]`.

## Real Anchor Sink (S3 Object Lock) and SIEM Export

Merkle roots were computed but never left the control plane: `AnchorService`
wrote the signed root to PostgreSQL and handed it to `NoopSink`. The
tamper-evident claim therefore depended entirely on the same database it was
supposed to corroborate. Signed roots can now be written to S3 Object Lock, and
audit events can be mirrored to an external SIEM.

- **Sink (`control-plane/internal/anchor/s3.go`):** every anchor is a JSON
  document at `<prefix>/<org-id>/<20-digit-seq>.json`, written with
  `x-amz-object-lock-mode: COMPLIANCE` and an explicit retain-until date. The
  default retention is one year (`-s3-retention-days`). Compliance mode is
  deliberate: governance mode can be shortened or bypassed with a permission.
- **Content-MD5 is required.** S3 rejects a `PutObject` that carries Object
  Lock parameters without a checksum. The sink sends the base64 MD5 of the
  exact document bytes. VersityGW caught this omission during integration
  testing; the unit tests now assert the header.
- **A second write must be refused by the sink, not the server.** Enabling
  Object Lock makes the bucket versioned, and S3 accepts a second `PutObject`
  at the same key as a *new version*; the locked version survives, but the
  new one becomes current and would shadow it. The sink therefore reads the
  slot first: the same root is a successful retry (and does not write again),
  a different root is `ErrAnchorExists`, and only an absent slot is written.
  The anchor service serialises writers per organisation, so a retry is the
  only legitimate second write. A later writer could still race the pre-check;
  conditional `If-None-Match: *` writes need an SDK newer than this project's
  Go 1.18 toolchain.
- **A bucket without Object Lock is refused.** If the server says the bucket
  has no Object Lock configuration, the sink returns `ErrObjectLockDisabled`
  instead of storing a plain, mutable object. The check accepts both the AWS
  wording ("Object Lock Configuration") and the no-space variant used by some
  S3-compatible servers. A WORM claim that is not enforced is worse than none.
- **Construction (`control-plane/internal/anchor/s3_client.go`):** the AWS SDK
  v2 client uses static credentials when given, otherwise the default chain
  (environment, shared config, instance metadata). S3-compatible endpoints use
  a custom endpoint resolver and `UsePathStyle`.
- **Bridge (`control-plane/internal/anchor/sink.go`):** `Sink` adapts the
  `WORMSink` interface to `audit.AnchorSink` without the anchor package
  importing the audit package for the bridge. `-anchor-sink=none` returns
  `NoopSink` and logs a warning at startup; that is still the default, because
  there is no bucket to write to until an operator configures one.
- **SIEM (`control-plane/internal/anchor/siem.go`, `internal/audit/siem.go`):**
  `-siem-url` enables an HTTPS POST per inserted audit event, encoded as CEF
  (`-siem-format=cef`, the default) or NDJSON. A bearer token is optional.
  Export happens **after** the PostgreSQL insert commits and is best-effort: a
  collector failure is logged and never fails the audit write. Replayed events
  are not exported twice. The device id is emitted as the vendor extension key
  `deviceId` (escaped like the other extension values); it is deliberately not
  written to CEF's `src`, which is the source-address field.
- **Sequence-number regression:** a failed anchor export used to consume a
  sequence number, leaving a permanent hole in the trail. `rollbackSeq` now
  rolls the counter back only when no later anchor has taken a higher one;
  two regression tests cover the failed-export and concurrent cases.
- **Verified:** 44 Go tests (sink, wire-level `httptest`, SIEM encoding and
  failure handling, audit integration, sequence rollback, server flag wiring)
  plus two opt-in tests against a real Object Lock server:
  `TestIntegrationS3ObjectLock` (write, read back, HEAD shows COMPLIANCE and a
  retain-until date, a different root is refused, a same-root retry succeeds
  without a second version, deleting the version is refused) and
  `TestIntegrationS3BucketWithoutObjectLockIsRefused`.
- **Real-server note:** LocalStack Community 3.8 and Adobe S3Mock store the
  object-lock headers but do **not** enforce retention (LocalStack accepts the
  overwrite; S3Mock has no object versions), so neither can prove WORM.
  VersityGW v1.11.0 (`versity/versitygw`) does enforce it and is the tested
  server. Real AWS S3 needs credentials and the same test.
- **What this does not prove:** IAM policy around the bucket (the sink's
  credentials must be able to write but not delete versions), cross-region
  replication, or that a production KMS protects the bucket. Those are
  deployment concerns, documented in `control-plane/README.md`.

## Kafka Event Bus

The event bus was an in-memory struct used only by the chaos/scale harness, so
a restart lost events and a second replica could not see them. There is now a
`eventbus.Broker` contract with two implementations: the existing in-memory
`Bus` and a Kafka adapter.

- **Contract (`control-plane/internal/eventbus/eventbus.go`):**
  `CreateTopic(ctx, orgID, topic) error`, `Publish(ctx, callerOrgID, event)
  error`, and `Subscribe(ctx, callerOrgID, topic) (<-chan Event, error)`. The
  in-memory `CreateTopic` gained the context/error pair so both implementations
  satisfy the same interface; `ReadLog` remains an in-memory diagnostic and is
  not part of the contract.
- **Isolation, twice:** the `TopicACL` refuses a caller that does not own the
  logical topic (the existing behaviour), and the physical Kafka topic is
  `<prefix>.<org-id>.<logical-topic>`. The second boundary means even an ACL
  bug cannot mix tenants, and it lets different organisations use the same
  logical name on separate topics.
- **Explicit creation:** writers set `AllowAutoTopicCreation=false`, so a typo
  cannot create an unowned topic. `CreateTopic` creates the partition and then
  waits (up to 5s) for a partition with an elected leader, because Redpanda and
  Kafka acknowledge creation before the metadata is produceable everywhere.
- **Publish:** the event is JSON-encoded (payload included), keyed by
  `EventID`, and written with `RequireAll`. Transient metadata/leader errors
  are retried for up to 5s with exponential backoff. The supplied `OrgID` is
  always overwritten with the authenticated caller.
- **Subscribe:** one consumer group per subscription, starting at the latest
  offset, so two subscribers fan out (both see each event) instead of
  load-balancing. A subscription sees events published after it starts, which
  matches the in-memory bus; there is no history replay.
- **Error mapping:** `UnknownTopicOrPartition` becomes `ErrTopicNotFound`;
  broker topic/group authorization failures become `ErrAccessDenied`. Invalid
  org or topic names return `ErrInvalidTopic` before any network call.
- **Verified:** 10 unit tests (configuration, name validation, physical
  naming, ownership conflicts, error mapping, unique subscription groups) and
  two integration tests against Redpanda v24.2.7
  (`TestIntegrationKafkaPublishSubscribe`, `TestIntegrationKafkaFanOut`),
  stable across `-count=3`. Run them with `TEST_KAFKA_BROKERS=... make
  kafka-integration`.
- **What this does not do yet:** nothing in `cmd/server` constructs a
  `KafkaBus`; the only current users are the chaos/scale harness, which still
  uses the in-memory bus. The adapter is ready for the event pipeline, but
  wiring a consumer/producer into the device flow is a separate change.
- **ACLs are per process.** The logical-topic owner map is not shared across
  replicas. The physical topic name is the isolation guarantee that survives
  multiple processes; broker-level ACLs should still be provisioned in
  production as defense in depth.
- **Delivery is at-least-once.** A publish can be retried after the broker
  committed it (for example after a timeout), so consumers must deduplicate on
  `EventID`.

## AWS KMS Envelope Adapter

`envelope.LocalKMS` keeps the DEK master key in the process, which is fine for
a single-tenant self-hosted deployment but not for SaaS: a copy of the database
plus the process environment would expose every organisation's DEK. The
`-kms-backend=aws` path moves wrapping to AWS KMS.

- **Adapter (`control-plane/internal/envelope/awskms.go`):**
  `AWSKMS` implements `envelope.KeyWrapper` over `service/kms` v1.20.0 (which
  pairs with the existing `aws-sdk-go-v2` v1.17.3 and `smithy-go` v1.13.5, so
  the Go 1.18 toolchain is unchanged). `Wrap` calls KMS `Encrypt` with the
  configured key and an `org_id` encryption context; `Unwrap` calls `Decrypt`
  with the same context and requires a 32-byte result.
- **The context is the tenant binding.** AWS refuses a `Decrypt` whose
  encryption context differs, so a wrapped DEK copied from one organisation's
  `organizations.dek` row into another's cannot be unwrapped. This mirrors the
  AAD that `LocalKMS` already uses.
- **Version tag:** KMS blobs are prefixed with byte `2`, distinct from
  `LocalKMS`'s byte `1`. A local blob is therefore rejected before it is sent
  to KMS, and a mismatched wrapper produces a clear error rather than a
  cryptographic failure.
- **Credentials:** `-kms-access-key/-kms-secret-key/-kms-session-token` are
  optional; without them the AWS default chain (IRSA, task role, instance
  profile) is used. `-kms-endpoint` supports a compatible server or emulator.
  `-kms-timeout` (default 10s) bounds one call.
- **Wiring (`cmd/server/main.go`):** `-kms-backend` is `local` by default, so
  existing deployments are unchanged; `aws` requires `-kms-key-id` and logs the
  selected key. `Config.validate` rejects an unknown backend. The local path
  still supports `DEK_MASTER_KEY`, `-dek-master-key-file`, and
  `-allow-ephemeral-kms`.
- **Verified:** 6 unit tests (config validation, round-trip, encryption-context
  isolation, foreign/truncated ciphertext, invalid DEK, Manager end-to-end) and
  2 integration tests against LocalStack Community KMS 3.8
  (`TestIntegrationAWSKMSWrapUnwrap`,
  `TestIntegrationAWSKMSManagerRoundTrip`), run with
  `TEST_KMS_ENDPOINT=http://127.0.0.1:4566 make kms-integration`.
- **What is not done:** a PKCS#11/HSM `KeyWrapper` and the `pki` cloud-KMS
  backend are still unimplemented (tracked under item 7). There is no automatic
  DEK re-wrap on key rotation; an operator rotating the KMS key must keep the
  old key available to unwrap existing DEKs or run a re-wrap job.

## Locked Contracts & Artifacts (Do Not Break)

- `contracts/proto/device.proto` — v1.1 (sha256: `e98a138f538ceca7ea4d3f5a7931a629ea8963cfe0a3c159cb505e8f097222c2`)
- `contracts/openapi/admin.yaml` — v1.0 (sha256: `d0f5f1c57a1fe8c15516ce2329ada7ec13e0f9c14b2334c6aa68456a0646cb7d`)
- `contracts/proto/go/device.pb.go` — canonical Go message stubs (package `device`; module `contracts.proto`)
- `contracts/proto/go/device_grpc.pb.go` — canonical Go gRPC stubs (protoc-gen-go-grpc v1.3.0, compatible with grpc-go v1.50)
- `contracts/proto/csharp/Device.cs` — C# stubs (not yet referenced by `endpoint-agent/Contracts`)
- `control-plane/pki/interface.go` — PKI interface abstraction
- `control-plane/pki/mock.go` — software mock HSM (testing/self-hosted only); now stamps server-controlled org/device URI SANs
- `control-plane/migrations/0001_init_rls.sql` — base schema + RLS (sha256: `ab9ccc797ad2a7c4ac7d9c5817143e6e04bc6a3f93c2ece060e62987438fa6f2`)
- `control-plane/migrations/0002_control_plane_core.sql` — enrollment tokens, DEK columns, policy epoch sequence, RLS hardening, append-only audit (sha256: `4bd329270541e3d6c772dbc99b7a60a479ac5c13cf7a84bb6101797633f56ba8`)
- `control-plane/migrations/0003_rls_hardening.sql` — fail-closed context resolution, database-scoped session hardening, empty default tenant context, `app.rls_enforcement_gaps()` (sha256: `606345b8e4c93cfd163a94c2a7948aad8f99a964d8d62b0dbaaf5c81c051c714`)
- `control-plane/internal/db` — `WithOrgTx(ctx, orgID, fn func(Tx) error)` is the only tenant-scoped DB entry point; every query must run through `db.Tx`
- `control-plane/internal/envelope` — `KeyWrapper` / `DEKStore` interfaces; `LocalKMS` is dev/self-hosted only
- `control-plane/internal/policy` — canonical document + `Signer` interface; signature covers plaintext, DB stores DEK ciphertext
- DB role `endpoint_control_plane` — NOLOGIN group role created by migration 0002; grant it to the deployment's login role
- `control-plane/internal/rlsfuzz` — CHUNK-1.1 multi-org RLS harness (`Config`, `Run`, `EnforcementGaps`); treat its `Stats.OK()` as a release gate

## Files Created / Modified in Last Chunk

### RLS hardening (migration)

- `control-plane/migrations/0003_rls_hardening.sql` — new migration: revokes PUBLIC schema creation; pins `search_path = public, app` (pg_catalog implicitly first) and `row_security = on` at database scope plus role scope; sets an empty database-level `app.current_org_id` default; adds `app.current_org_uuid()` (malformed context resolves to NULL instead of raising a cast error); recreates all seven RLS policies with `WITH CHECK`; adds `app.rls_enforcement_gaps()` for catalog-level regression checks

### RLS fuzz/regression harness

- `control-plane/internal/rlsfuzz/harness.go` — seeds 100 orgs x devices/policies/assignments/certs/audit/tokens, then runs 10,000 mixed requests: own-org reads, explicit cross-org reads, cross-org insert/update/delete, `org_id` rewrites, `db.Tx` domain reads, no-context pool probes, and malformed-context probes; reports cross-org reads/writes, context leaks, and unexpected errors
- `control-plane/internal/db/rls_fuzz_test.go` — `TestIntegrationRLSFuzz` (defaults 100 orgs / 10,000 requests, env-overridable via `RLS_FUZZ_ORGS`, `RLS_FUZZ_DEVICES_PER_ORG`, `RLS_FUZZ_REQUESTS`, `RLS_FUZZ_WORKERS`, `RLS_FUZZ_SEED`) and `TestIntegrationRLSHardening` (asserts zero RLS gaps, non-bypass role, pinned role settings, empty DB default, and fail-closed malformed context)

### Build / CI / docs

- `Makefile` — new `rls-fuzz` target; `integration` now uses `-count=1`; help text updated
- `.github/workflows/ci.yml` — PostgreSQL job now runs the fuzz harness at 100 orgs / 10,000 requests
- `control-plane/README.md` — documents migration 0003, the harness workload, and the `make rls-fuzz` gate

### TPM attestation + admin token issuance (CHUNK-1.3)

- `control-plane/internal/tpm/simulator.go` — simulated TPM chip; holds per-device EK seeds and single-use credential nonces; `MakeCredential`/`ActivateCredential`
- `control-plane/internal/tpm/attestation.go` — `Attestor` interface (`Challenge`/`Verify`) and `TPMAttestor`
- `control-plane/internal/tpm/attestation_test.go` — round trip, wrong device, nonce replay, wrong secret, missing EK
- `control-plane/internal/enrollment/enrollment.go` — `tpmAttestor` field, `WithTPMAttestor`/`NewServiceWithTPM`, TPM challenge+verify before certificate issuance
- `control-plane/internal/enrollment/enrollment_test.go` — TPM success, no-EK denial, missing ak_public_key denial, replayed token denial
- `control-plane/cmd/admin/main.go` — admin HTTP API: `POST /v1/admin/orgs`, `POST /v1/admin/tokens`, assertion-authenticated, admin-role gated
- `control-plane/cmd/admin/main_test.go` — route, missing assertion, wrong role, health checks
- `control-plane/cmd/authz/main.go` — ext_authz HTTP service (from CHUNK-1.2, extended with per-org `DeviceCAStore` and `-device-ca-dir`)
- `deploy/envoy/envoy.yaml` — two TLS 1.3 listeners, ext_authz, header stripping (from CHUNK-1.2)
- `deploy/envoy/README.md` — certificate mounts, flags, limitations (from CHUNK-1.2)
- `Makefile` — `gateway-test`, `authz-build`, `admin-build`, `admin-test`, `tpm-test`, `envoy-validate` targets
- `.github/workflows/ci.yml` — gateway, TPM, and admin test jobs; Envoy validation job
- `control-plane/README.md` — documents CHUNK-1.2 gateway and CHUNK-1.3 TPM/admin API

### Policy engine extensions: targeting & device assignment (CHUNK-1.4)

- `control-plane/internal/db/models.go` — `PolicyAssignment` model (device_id, device_group, priority)
- `control-plane/internal/db/tx.go` — `AssignPolicy`, `UnassignPolicy`, `ListAssignments` on `sqlTx`; `GetAssignedPolicies` takes `deviceGroup` param
- `control-plane/internal/policy/policy.go` — `Service.AssignPolicy`/`UnassignPolicy`/`ListAssignments`; `GetAssigned` takes `deviceGroup`, returns highest epoch per policy_id ordered by priority
- `control-plane/internal/policy/policy_test.go` — assign/list/unassign round-trips, v1→v2 device-group targeting, tampered signature rejection
- `control-plane/internal/grpc/server.go` — `PolicyService.GetAssigned` takes `deviceGroup`; `StreamPolicies` passes empty group
- `control-plane/internal/grpc/server_test.go` — `fakePolicy.GetAssigned` updated for new signature
- `control-plane/internal/db/integration_test.go` — `GetAssigned` calls updated for new signature
- `control-plane/internal/rlsfuzz/harness.go` — `GetAssignedPolicies` call updated for new signature
- `control-plane/internal/db/models.go` — `PolicyAssignment` struct
- `Makefile` — `policy-test` target
- `.github/workflows/ci.yml` — policy engine test job (race detector)
- `control-plane/README.md` — documents CHUNK-1.4 targeting & device assignment

### Connection Manager + Merkle audit anchoring (CHUNK-1.5)

- `control-plane/internal/connmgr/connmgr.go` — `Hub` (org/device push fan-out), `ConnectionManager` (jittered reconnect, token-bucket rate limit)
- `control-plane/internal/connmgr/connmgr_test.go` — connect state, jittered reconnect, rate limiter, hub register/notify/unregister
- `control-plane/internal/merkle/merkle.go` — SHA-256 binary Merkle tree, leaf duplication, inclusion proofs, Verify
- `control-plane/internal/merkle/merkle_test.go` — single leaf, deterministic root, odd leaf count, proof verify, empty tree, sorted leaves
- `control-plane/internal/audit/anchor.go` — `AnchorService` wraps ingestion, accumulates per-org hashes, exports signed root every 5 min / 1000 events
- `control-plane/internal/audit/anchor_test.go` — accumulate+anchor, AnchorNow, no-pending error, VerifyRoot, Stop
- `control-plane/migrations/0004_merkle_anchors.sql` — `app.anchors` table (org_id, seq, root, signature), RLS, unique (org_id, seq)
- `control-plane/internal/db/tx.go` — `InsertAnchor` on `sqlTx`
- `control-plane/internal/grpc/server.go` — `DeviceServer` takes `*connmgr.Hub`; `StreamPolicies` registers push channel; `PushBundle` fan-out
- `control-plane/internal/grpc/server_test.go` — `NewDeviceServer` calls pass hub
- `control-plane/internal/grpc/transport_test.go` — `NewDeviceServer` call passes hub
- `control-plane/cmd/server/main.go` — creates `connHub` and passes to `NewDeviceServer`
- `Makefile` — `connmgr-test`, `merkle-test`, `anchor-test` targets
- `.github/workflows/ci.yml` — connmgr, merkle test jobs (race detector)
- `control-plane/README.md` — documents CHUNK-1.5 Connection Manager + Merkle anchoring

## Verification Gate Output

- `cd contracts/proto/go && go build ./...` — PASS
- `cd control-plane/pki && go test ./...` — PASS
- `cd control-plane && go vet ./... && go test ./...` — PASS (all packages; `internal/rlsfuzz` has no unit tests of its own)
- `cd control-plane && ../.bin/golangci-lint run ./...` — PASS (no findings)
- `make verify` — PASS (contracts, PKI, control-plane, .NET contracts 0 warnings, golangci-lint)
- `make gateway-test` — PASS (gateway + authz with -race)
- `make tpm-test` — PASS (TPM MakeCredential/ActivateCredential)
- `make admin-test` — PASS (admin API assertion auth + RBAC)
- `make policy-test` — PASS (policy engine with -race)
- `make connmgr-test` — PASS (connection manager with -race)
- `make merkle-test` — PASS (Merkle tree with -race)
- `make anchor-test` — PASS (audit anchoring with -race)
- `make envoy-validate` — PASS (Envoy config validates in Docker)
- PostgreSQL integration (`postgres:14` in Docker, non-superuser role `endpoint_cp_test`):
  - `go test ./internal/db -run Integration -v -count=1` — PASS (12/12: CHUNK-0.4 suite + the 3 device-group tests + fuzz + hardening + simplified-policy + violation-projection)
  - `TestIntegrationRLSFuzz` — PASS: `requests=10000 own_reads=1034 domain_reads=1035 pool_probes=1051 cross_org_reads=0 cross_org_writes=0 context_leaks=0 errors=0` (orgs=100, devices/org=3, workers=8, seed=1)
  - `TestIntegrationRLSHardening` — PASS: 0 enforcement gaps, role cannot bypass RLS, login role actually receives `search_path`/`row_security=on`, empty DB default, malformed context returns 0 rows without error
  - `goose.Down` → `goose.Up` round-trip for `0003` — PASS (policies restored before helper drop; DB/role settings reset; goose bookkeeping stays in `public`)
- S3 Object Lock integration (`versity/versitygw` v1.11.0, posix backend, port 10000):
  - `TEST_S3_ENDPOINT=http://127.0.0.1:10000 make s3-integration` — PASS (both tests)
  - `TestIntegrationS3ObjectLock` — PASS: COMPLIANCE mode and retain-until visible on HEAD, different root refused with `ErrAnchorExists`, same-root retry succeeds without a second version, deleting the locked version refused with `AccessDenied`
  - `TestIntegrationS3BucketWithoutObjectLockIsRefused` — PASS (`ErrObjectLockDisabled`)
- Kafka event bus integration (`redpandadata/redpanda:v24.2.7`, single node, port 9092):
  - `TEST_KAFKA_BROKERS=127.0.0.1:9092 make kafka-integration` — PASS (both tests)
  - `TestIntegrationKafkaPublishSubscribe` — PASS: create idempotency, cross-org create/publish/subscribe refused, payload/timestamp round-trip, spoofed `OrgID` overwritten
  - `TestIntegrationKafkaFanOut` — PASS: two subscriptions on one topic both receive the event
  - `-count=3` — PASS (stable)
- AWS KMS envelope integration (`localstack/localstack:3.8`, Community, port 4566, `SERVICES=kms`):
  - `TEST_KMS_ENDPOINT=http://127.0.0.1:4566 make kms-integration` — PASS (both tests)
  - `TestIntegrationAWSKMSWrapUnwrap` — PASS: version tag, round-trip, ciphertext does not contain the DEK, wrong-organisation decrypt refused by the encryption context
  - `TestIntegrationAWSKMSManagerRoundTrip` — PASS: envelope Encrypt/Decrypt and a second manager recovering the persisted DEK through KMS

## Open Blockers / Watchouts for Next Agent

- **WFP cannot be made absolute.** WFP stops evaluating filters as soon as a terminating action matches. A terminating *permit* that another provider installs in a sub-layer with a lower weight therefore wins over the agent's default deny. The agent's sub-layer weight (`0x1000`) is chosen so a more restrictive rule from another provider still applies, but the converse cannot be prevented from inside the agent.
- **The ALE layers only accept the unsuffixed remote-address condition.** `FWPM_CONDITION_IP_REMOTE_ADDRESS` is the condition for `FWPM_LAYER_ALE_AUTH_CONNECT_V4` / `_V6`; the `_V4` / `_V6` variants belong to the RPC endpoint mapper layer and are rejected there.
- **A WFP filter with no conditions matches every packet at its layer.** This is how the default deny is expressed. An address *condition* only matches the addresses its mask selects, so `0.0.0.0` with an all-ones mask would match nothing useful.
- **The USB adapter never touches the system disk.** The native layer only reports devices the storage stack calls removable or that sit on the USB bus, and the adapter refuses to act on anything else. Do not relax either guard.
- **`IOCTL_DISK_SET_PROTECTION` is WDK-only** and its `DISK_PROTECT` layout could not be confirmed from an authoritative header. The adapter uses `IOCTL_DISK_SET_DISK_ATTRIBUTES` with `DISK_ATTRIBUTE_READ_ONLY` instead, which is in the public SDK.
- **A persistent USB block survives a reboot**, so the agent records what it changed under `HKLM\SOFTWARE\EndpointSecurity\UsbPolicy`. If that record is lost, the device stays disabled until somebody re-enables it in Device Manager.
- **The USB serial number comes from the storage descriptor**, with the USB device node's instance-id suffix as the fallback. Windows generates a "5&1a2b3c4d&0&2" style suffix for devices that report no serial, and that value is deliberately never matched against the allow list.
- **The violations feed is no longer empty.** The audit ingestion service projects every enforcement event onto `app.violations` in the same transaction as the audit record (Phase 3.8). The event type decides the kind, the new `action` metadata decides whether a row exists at all, and the new `policy_id` metadata names the policy responsible.
- **The "save → compile → sign → stream" pipeline is wired.** `PUT /v1/admin/policy-rules` validates and stores the rule document and bumps the org policy revision; the device recompiles it on its next stream connection through `rules.Document.CompileForDevice`, and the result is signed with the org's Ed25519 key before delivery. Earlier notes claiming this was still open are stale.
- **The locked contract hashes match.** `contracts/openapi/admin.yaml` and `contracts/proto/device.proto` both hash to the values recorded above.
- **The WDAC policy XML is not valid WDAC (confirmed 2026-12-08).** The generator emits a `CIPolicy`/`PolicyRules`/`RuleCollection` document under `http://schemas.microsoft.com/PolicyDesigner/2020/10/CI`. The only schema `ConvertFrom-CIPolicy`/`CiTool` accept is `SiPolicy` under `urn:schemas-microsoft-com:sipolicy` (`%windir%\schemas\CodeIntegrity\cipolicy.xsd`); both the namespace and the document shape are wrong. A rewrite is blocked on signer data: `AppControlAllowSet` carries publisher *names* only, but a valid `<Signer>` needs a `CertRoot` (TBS hash) plus `CertPublisher`. Do not change the namespace by itself — that would claim `sipolicy` while the body is still invalid.
- **WDAC policy signing uses the wrong signature type (confirmed 2026-12-08).** `SignPolicy` calls `Set-AuthenticodeSignature`, which produces a PE Authenticode signature. WDAC `.cip` files are signed as PKCS#7/CMS with content-type OID `1.3.6.1.4.1.311.79.1` (for example `signtool sign /p7 . /p7co 1.3.6.1.4.1.311.79.1 /fd sha256 <file>`). The current call fails on a non-PE `.cip`, so `ApplyPolicy` throws before `CiTool` is reached — a loud failure, not a silent misconfiguration. Fix signing together with the `SiPolicy` rewrite.
- **WDAC needs the agent's own allow-set before it can enforce.** ADR-002 requires the agent path/runtime to be allowed explicitly; that set is not part of the control-plane policy, so a real deployment has to add it before switching enforcement on. **Implemented** — the planner injects `AppControlAllowSet` into every generated policy and refuses a policy whose deny rules would override it. See the Phase 2C allow-set section.
- **`application.blocked` is only raised in enforcing mode.** In `Enabled:Audit Mode` nothing is blocked, so reporting a block would be a false audit record.

- **Migrations now require DB ownership privileges.** `0003` runs `ALTER DATABASE ... SET search_path/row_security/app.current_org_id` and `ALTER ROLE endpoint_control_plane ...`; the migration role must own the database or be a superuser. Existing pooled connections opened before the migration keep their old state until reconnect — restart/redeploy the control plane after migrating.
- **Database-scoped `search_path = public, app`.** It applies to every login on the database, including the migration role; `pg_catalog` is implicitly first, and goose bookkeeping stays in `public`. Do not put a writable schema ahead of `public`/`app`.
- **Fuzz scale defaults are CI-sized.** 100 orgs / 10,000 requests takes ~20s locally. Use `RLS_FUZZ_*` env vars for larger runs; `CHUNK-3.3` expands this to the 100-org scale suite.
- **RLS is still an application-integrity boundary, not a defense against a compromised app credential.** Any role that can execute SQL can set `app.current_org_id`; protect DB credentials and never expose raw SQL.
- **KMS/HSM are only partly production-backed.** The envelope DEK wrapper now has a real AWS KMS implementation (`-kms-backend=aws`), but `pki.MockSoftwareHSM` is still the only `PKIInterface`, and a PKCS#11/HSM `KeyWrapper` is not wired. The PKI backend flags `cloud-kms`/`hsm` remain rejected. Tracked under item 7 / CHUNK-4.3.
- **TPM attestation is simulated only.** `internal/tpm` is a software simulator; real TPM 2.0 via TBS/NCrypt on Windows is CHUNK-2.1. The enrollment path accepts TPM attestation when a `tpm.Attestor` is configured; without it, CHUNK-0.4 behavior applies.
- **Admin API has no OIDC integration yet, by design.** `cmd/admin` trusts the gateway's Ed25519 assertion; OIDC/JWT verification lives in the gateway (`cmd/authz`), which now supports HS256, a static RS256 key, or a provider JWKS endpoint (`-jwt-jwks-url`). The portal now performs Authorization Code + PKCE and sends the resulting bearer token; the manual-token form remains a development fallback only.
- **Connection Manager and Merkle anchoring (CHUNK-1.5) are implemented.** `StreamPolicies` keeps the stream open and registers a push channel; `AnchorService` exports signed Merkle roots. External WORM/SIEM anchoring is now wired: `-anchor-sink=s3` writes to Object Lock and `-siem-url` mirrors events. The defaults remain `none`/empty, so a deployment that has not configured storage does not pretend to be WORM-backed. See "Real Anchor Sink" above.
- **Object Lock buckets must be created with Object Lock enabled.** It cannot be turned on for an existing bucket, and it requires versioning. The control plane never creates the bucket; provisioning it is the operator's job. The sink refuses to write to a bucket without Object Lock rather than storing a mutable anchor.
- **Do not "fix" the sink by removing the read-before-write check.** Object Lock protects versions, not keys: a plain second `PutObject` succeeds and changes which version `GetObject` returns. The pre-check is what keeps a different root from shadowing the anchored one. Conditional writes (`If-None-Match: *`) would close the remaining race but require a newer AWS SDK than Go 1.18 can build.
- **The watchdog's tamper monitoring is a baseline, not a signature.** The pinned hashes in `agent-integrity.json` detect corruption and post-install replacement of the shipped binaries, and the installer refuses a payload that does not match them. They do not defend against an attacker who can write to the install directory, because such an attacker can replace the manifest as well. Per-file hashes inside the signed release manifest that the control plane serves are still to be done. Also: signing rewrites the executables, so the manifest has to be re-pinned after signing (`sign-release.ps1` and `publish-windows.sh --repack` both do it) — otherwise the watchdog would report every installed binary as tampered.
- **Connection Manager client-side implementation is in Go only.** The Windows agent (C#/.NET) side of the persistent stream is CHUNK-2.2.
- **Merkle tree uses leaf duplication for odd counts.** This is a valid Merkle construction but differs from some canonical specs; proofs are self-consistent within this implementation.
- **Device-group targeting is hierarchical.** `GetAssignedPolicies` resolves the device's group (explicit scope or `metadata->>'group'`) against a recursive ancestor CTE, and `CompiledForDevice` walks the same chain to the nearest rule set before `global`. A parent-group policy now reaches its subtree; an empty group matches only org-wide assignments. Dynamic group membership (a device moving from telemetry) is still deferred to CHUNK-3.2.
- **PostgreSQL 14+ and a non-superuser role are required.** The server refuses superuser/BYPASSRLS roles by default; `-allow-superuser` is local-development only. RLS is bypassed by superusers even with `FORCE ROW LEVEL SECURITY`.
- **DEK master key must be supplied** via `DEK_MASTER_KEY` or `-dek-master-key-file`; `-allow-ephemeral-kms` is dev-only and loses data on restart.
- **DEK cache invalidation:** `envelope.Manager` caches unwrapped DEKs per process; key rotation/crypto-shredding invalidation is not implemented yet.
- **`-allow-insecure` trusts `x-org-id`/`x-device-id` metadata** (spoofable) and exists only to make local demos possible without certificates. Never enable it in a deployed environment.
- **C# stubs:** `contracts/proto/csharp/Device.cs` exists and `endpoint-agent/Contracts/device.proto` has been synced to the canonical schema, but the `.cs` file is not yet included in `Contracts.csproj` (CHUNK-2.1).

## Security hardening pass (2026-12-08)

- **Loopback is always permitted at the control-plane tier.** `127.0.0.0/8` and `::1/128` get permit filters at weight 15, so local IPC and health probes never depend on a policy rule.
- **WFP ordering corrected.** Microsoft's [filter arbitration](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration) evaluates filters (and sub-layers) from the **highest** weight to the lowest. The previous code said "ascending" and put the default deny at `65000`, so on a real endpoint the deny would have matched before every permit and locked the agent off the control plane. The tiers are now `ControlPlane 15 > Policy 10 > Deny 1`, written as `FWP_UINT8` (the planner works in 1-255; WFP treats weight 0 as "auto"). Tests updated to assert descending order.
- **`FWPM_SUBLAYER0.Flags` is `UINT32`, not `UINT16`.** The native `Marshal.SizeOf`/`OffsetOf` tests still pin the x64 layout.
- **`FwpmFreeMemory0` takes the address of the pointer.** The SDK signature is `void FwpmFreeMemory0(void **p)`. The interop had declared a bare `IntPtr` and passed the returned structure pointer, so WFP read the structure's first eight bytes (the `GUID` of the sub-layer key) as a pointer to free. `SubLayerExists` now passes `ref subLayer`, and a reflection test pins the ABI.
- **IPv4 filter addresses are host order.** `FWP_V4_ADDR_AND_MASK` stores the dotted-quad as an ordinary integer (`10.0.0.1` = `0x0A000001`). `BuildCondition` used `BitConverter.ToUInt32` on network-order bytes, which byte-swaps every literal/CIDR filter on little-endian Windows; `ToHostOrderV4` reads big-endian and is unit-tested.
- **Helper processes cannot deadlock or hang.** `ProcessRunner` drains stdout/stderr concurrently (`ReadToEndAsync`), waits with a 2-minute deadline, and kills the process tree on expiry. Covered by tests for large-output deadlock, timeout, argument quoting and environment passing.
- **PowerShell script text is constant.** `ConvertFrom-CIPolicy` and `Set-AuthenticodeSignature` receive paths/thumbprints through per-process environment variables, so no value is concatenated into script. The thumbprint is also validated as 40/64 hex characters.
- **mTLS pins the configured CA.** `MtlsChannelFactory` uses `X509ChainTrustMode.CustomRootTrust`; a certificate that is system-trusted but not pinned is rejected, and a hostname mismatch is fatal. `DangerousAcceptAnyServerCertificateValidator` is gone from the production path (`AllowInsecure` remains a dev-only escape hatch). Revocation is configurable via `ServerCertificateRevocationMode` (default `NoCheck` for offline endpoints).
- **`make verify` now includes `agent-build-win`**, a Release `win-x64` build of `Agent.Core` (the Windows P/Invoke surface), per the rule that no `endpoint-agent/` change ships without the shipped-RID compile.
- **TPM is already compliant** with the "persisted, non-exportable" requirement: `WindowsNcryptTpmKeyStore` uses `NCryptCreatePersistedKey` against `Microsoft Platform Crypto Provider` with `MachineKeyFlag` and `Export Policy = 0`.
- **TPM command buffers are managed.** `TbsTpmClient` and `WindowsNcryptTpmKeyStore` pin `byte[]` with `GCHandle` and zero it with `CryptographicOperations.ZeroMemory`; there is no `AllocHGlobal`/`FreeHGlobal` left in the TPM path.
- **WDAC timestamping is air-gap configurable.** `HERTEX_WDAC_TIMESTAMP_SERVER` overrides the default; setting it to an empty string omits `-TimestampServer`, so signing does not wait on an unreachable endpoint.
- **The contract pipeline now passes.** `endpoint-agent/Contracts/device.proto` had drifted from the canonical proto; it is byte-identical again. `make contracts-validate` runs the full `scripts/validate-contracts.sh` (parity, idempotent regeneration, buf, Go/C# builds, OpenAPI).

## One-Step Agent Onboarding (2026-12-08)

### Problem

The one-line install still made the operator retype the control-plane address,
the join code did not carry the org policy-signing key (so a non-lab agent left
`TryCreateValidator` with no key), the console guessed that an enrolled device
was the machine with the same hostname, and every PC needed a fresh 15-minute
token. The software PKI also kept the Ed25519 policy key only in memory, so a
control-plane restart silently changed the key every endpoint was pinned to.

### Design

- **Join code (`HRTX1.<base64url(JSON)>`)** — payload keys `o/j/s/e/k/c/f/i`.
  `k` is the org Ed25519 policy-signing public key, `c` the control-plane CA PEM
  and `f` the hex SHA-256 of one certificate in `c`. The installer verifies `f`
  before the CA becomes the pin, and PowerShell 5.1 does not use the .NET 5+
  `ImportFromPem` API.
- **Fleet / group keys** — `app.enrollment_tokens` gains `group_id`, `reusable`,
  `max_uses`, `uses`, `revoked_at`, `last_used_at`. One atomic `UPDATE ...
  RETURNING` enforces existence, expiry, revocation, single-use and the
  `max_uses` bound, so two racing enrollments cannot both consume the last use.
  The token's `group_id` is written into `app.devices.metadata` under `"group"`,
  so a fleet device inherits the group's policy immediately.
- **Persisted policy key** — `pki.LoadOrCreatePolicySigningKey` stores PKCS#8
  Ed25519 at `policy-<org>.key` (0600) using a temp file + hard-link
  compare-and-swap; the mock HSM and the admin API share it through
  `-hsm-key-dir` / `-policy-key-dir`.
- **Admin API** — `POST /v1/admin/enrollment-tokens` accepts `group_id`,
  `reusable`, `max_uses`, `ttl_seconds`; `GET`/`DELETE
  /v1/admin/enrollment-tokens/{jti}` reports status/uses/enrolled device and
  revokes; `GET /v1/admin/enrollment-config` returns `policy_public_key`,
  `server_ca_pem`, `server_ca_fingerprint` and actionable warnings when a path
  is unconfigured; `GET /downloads/HertexAgentSetup.exe` serves the newest
  versioned installer from `-downloads-dir`. The old `/tokens` route remains an
  alias.
- **Console** — `EnrollDeviceModal` detects
  `VITE_GRPC_PUBLIC_ADDR`/`window.location.hostname`, embeds `k/c/f`, selects a
  target group, switches between single-use and fleet, shows a single-line
  `curl.exe` command (and a PowerShell variant), polls by `jti` until the device
  appears, and can revoke the key.
- **Installer** — Inno asks for one "Paste Join Code (HRTX1...)" page with a
  base64url/JSON pre-check; `/CODE=` pre-fills and skips it. `install-agent.ps1`
  parses `k/c/f`, verifies the CA fingerprint, writes
  `control-plane-ca.pem` and configures `ServerCaPath`.

### Verification

- `go build ./...`, `go vet ./...`, `go test ./...` — PASS.
- PostgreSQL integration (`esp-pg-int`, port 55432, non-superuser role):
  `make integration` — PASS, including the new
  `TestIntegrationFleetTokenEnrolsGroupAndHonoursMaxUses` (group metadata,
  two enrollments up to `max_uses`, exhaustion, revoke, progress lookup).
- Portal: `npx tsc -b --noEmit` — PASS; `npm test -- --run` — 59 tests PASS.
- `make verify`, `make contracts-lint`, `make rls-fuzz` — see the gate output
  recorded with the commit. Contract files were not changed.

### Watchouts

- `MockSoftwareHSM.Initialize` still regenerates the root CA (and the per-org
  intermediate is not reloaded) on every process start (pre-existing). Join
  codes carry the CA current at issue time; the compose lab uses `http://` so it
  does not pin. Production uses a real PKI.
- The CA in a join code lengthens the command; a large multi-certificate bundle
  can approach the Windows command-line limit. Keep bundles small.
- `-control-plane-ca-file` must point at the file the gRPC server writes
  (`/app/keys/root-ca.crt` in compose). If the admin API is queried before the
  server's first start, `/enrollment-config` returns a warning instead of a CA.
- Windows wizard, fingerprint verification, `/VERYSILENT` and service
  registration remain unproven on real hardware: `deploy/windows/README.md` §7.

## Windows Runtime + Lifecycle Hardening (2026-12-09)

This chunk fixes defects that only appear on a real Windows host, and closes the
upgrade/uninstall lifecycle and the Helm deployment gap. It does not change any
locked contract.

### Windows runtime

- **WFP sub-layer read** — the interop declaration was `FwpmSubLayerByKey0`,
  which does not exist in `fwpuclnt.dll`; the first policy apply would throw
  `EntryPointNotFoundException`. It is now `FwpmSubLayerGetByKey0` (with an
  `EntryPoint` pin) and a test asserts the export name.
- **DNS permit** — the planner now installs four always-allow filters (IPv4/IPv6
  × UDP/TCP, remote port 53) at the control-plane weight. A later policy update
  resolves new names while the previous default deny is still installed; without
  this permit that resolution is blocked and the update fails closed forever.
- **mTLS client certificate** — on Windows the PEM pair is re-imported through a
  PKCS#12 buffer before it is handed to `SocketsHttpHandler`. `CreateFromPem`
  produces an ephemeral key that SChannel rejects; the round trip gives it a
  usable handle. Linux/macOS keep the original certificate.
- **TPM key store** — `NCryptCreatePersistedKey` now takes `pszKeyName`; the old
  signature shifted every argument by one. Provider handles are freed with
  `NCryptFreeObject`; there is no `NCryptFreeStorageProvider` export, so the old
  release path threw from a finalizer.

### Lifecycle

- `IEnforcementAdapter.Cleanup()` and `EnforcementAdapterFactory.CleanupSession`
  tear down WFP (sub-layer by key), WDAC (the agent's own product policy) and USB
  (the persisted blocked/read-only records). `Agent.Service.exe --cleanup` runs
  it; the PowerShell and Inno uninstallers stop the watchdog first, then call
  `--cleanup`, then delete the registrations.
- `install-agent.ps1` verifies the payload against the publisher manifest *before*
  it stops the old services, so a bad upgrade cannot uninstall a working agent.
  It then stops/removes the old registrations before copying, which fixes the
  locked-binary upgrade failure.
- Inno: `CloseApplications=yes`, services stopped and the tray killed in
  `PrepareToInstall`, Startup shortcut added, and the uninstaller closes the tray
  before `uninstall-agent.ps1` runs.

### Deployment / console

- Helm `deployment.yaml` now passes the real CLI flags (the Go binaries do not
  read `DB_*` env vars) with credentials from a Secret; `admin-deployment.yaml`
  and `authz-deployment.yaml` plus a `services.yaml` are added. `pki.backend`
  was `software-hsm` (rejected by `cmd/server`); it is now `software`. The chart
  fails rendering if `admin.policyKeyDir` is set without a shared
  `pki.softwareHSM.existingClaim`, because the admin API would otherwise sign
  join codes with a key the server never wrote.
- `POST /v1/admin/enrollment-tokens` returns `policy_signing_public_key` so the
  console can embed it in the join code in one round trip; the modal uses it and
  falls back to `/enrollment-config` for older servers.

### Verification

- `make verify` — PASS (455 .NET tests, contracts build, win-x64 Release build,
  `golangci-lint`).
- `make admin-test`, `make contracts-lint` — PASS.
- Portal `npx tsc -b --noEmit`, `npm test -- --run` (59 tests) — PASS.
- Helm templates: YAML structure validated after stripping template directives
  (Helm is not installed on this host).

### Watchouts

- Still needs a real Windows VM: the upgrade/uninstall flow, `--cleanup`
  teardown, the PKCS#12 client-cert handshake, the TPM key path and the WFP DNS
  permit. Checklist: `deploy/windows/README.md` §7.
- WDAC `SiPolicy`/XSD rewrite and CMS signing remain blocked on real signer
  data; only the concrete WFP/CNG/mTLS defects were fixed.
- The chart's default `replicaCount` is 1 for the software PKI backend (two pods
  would generate different CAs); raise it only with a shared ReadWriteMany claim.
