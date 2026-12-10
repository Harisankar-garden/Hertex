# you-know.md — What This Project Is, What It Does, What Is Done, What Is Next

> Written 2026-12-02, last verified 2026-12-08. Every claim below was checked
> against the code in this repository, not copied from a plan document. Where
> something is implemented but **not proven on real hardware**, it says so
> explicitly.

---

## 1. What is this project?

**Hertex** is a multi-tenant, zero-trust endpoint security and management
product. It controls what happens on every Windows PC in an organisation from a
single web console.

> **Naming (2026-12-08):** the product is **Hertex**, the console is the
> **Hertex console**, and the endpoint service is the **Hertex Agent**
> (SCM services `HertexAgent` / `HertexAgentWatchdog`). Internal identifiers
> that users never see — the Go module `control-plane`, the
> `endpoint_security` database, the assembly names — stay as-is so upgrades do
> not churn. Legacy `ENDPOINT_*` environment variables are still accepted;
> `HERTEX_*` wins when both are set.

Think of it as four connected pieces:

| Piece | Stack | Job |
|---|---|---|
| **Control plane** | Go, PostgreSQL, gRPC, Envoy | The brain. Owns tenants, devices, policy, identity, audit. |
| **Hertex console** | React 18 + TypeScript + Vite + Tailwind | The face. What an administrator actually touches. |
| **Hertex Agent** | .NET 8 (service + watchdog + UI) | The enforcement arm. Lives on every PC, blocks what it is told to block. |
| **Gateway / AuthZ** | Envoy + Go `ext_authz` | The front door. Decides who may call what, per tenant. |

**The product promise in one sentence:** an administrator signs into the console,
writes one policy ("block WhatsApp, allow only approved USB sticks, do not let
unapproved executables run"), and every enrolled PC immediately enforces it —
and every attempt to break the policy shows up in a tamper-evident audit log.

### The three "features" in product language

1. **Network control (default-deny).** Domains are blocked unless explicitly
   allowed. Searching `whatsapp` shows every related domain and sub-domain, and
   one click allows or blocks the whole group. Each PC can carry its own
   overrides. The control plane's own endpoints are always-allowed first, so
   you can never lock yourself out of your own fleet.
2. **Removable-storage control.** USB devices are allowed by vendor/product id
   (`xxxx:yyyy`) **or** by serial number. Everything else is blocked; allowed
   devices can be forced read-only. The system disk can never be touched.
3. **Application control.** An allow-list of applications, optionally narrowed by
   publisher, product, filename or SHA-256 hash, enforced with **Windows
   Defender Application Control (WDAC)** — chosen over AppLocker in
   `adr/ADR-002-application-control.md`. Can run in audit-only mode first.

---

## 2. Full capability list

### 2.1 Identity, tenancy and access control

| Capability | Where | State |
|---|---|---|
| Multi-tenant isolation via PostgreSQL `FORCE ROW LEVEL SECURITY` + `app.current_org_id` GUC | `control-plane/migrations/0001_init_rls.sql`, `0003_rls_hardening.sql` | Done |
| mTLS device identity (URI SAN `org:<uuid>` / `device:<id>`) | `internal/auth` | Done |
| OIDC Authorization Code + PKCE admin login | `admin-portal/src/auth/oidc.ts` | Done |
| OIDC JWKS key discovery + rotation in the gateway | `internal/gateway` | Done |
| Gateway-signed Ed25519 assertion for admin API calls | `internal/gateway` | Done |
| Spoofed-header stripping at the gateway | `internal/gateway` | Done |
| RBAC with 3 roles × 12 fine-grained permissions | `internal/rbac` | Done |
| Single-use and reusable fleet enrollment tokens, CSR-bound device certificates, automatic group assignment | `internal/enrollment`, migration `0012` | Done |
| TPM 2.0 MakeCredential / ActivateCredential attestation (control-plane side) | `internal/tpm` | Done |
| Windows TPM provider with automatic simulated fallback | `endpoint-agent/Agent.Core/Tpm/` | Done (VM proof pending) |
| SCIM 2.0 user + group provisioning | `internal/scim` | Done |
| Dual-approval break-glass (2 × WebAuthn) | `internal/breakglass` | Done |
| Delta CRL + OCSP stapling for offline revocation | `internal/revocation` | Done |
| WebAuthn IdP (real) | — | **Simulator** |

### 2.2 Policy lifecycle

| Capability | Where | State |
|---|---|---|
| Canonical policy compiler + Ed25519 signing | `internal/policy`, `internal/rules` | Done |
| Save → compile → sign → assign → stream pipeline (wired end to end) | `cmd/admin/policy_handlers.go` → `internal/policy` → `StreamPolicies` | Done |
| Per-device scoping: global default vs device group, with inheritance | `rules.Document.CompileForDevice` | Done |
| Per-device `Exempt` (unrestricted) flag | `CompileForDevice`, `AgentWorker` | Done |
| Per-device domain overrides | `CompileForDevice` | Done |
| Policy epochs + anti-rollback (old epoch rejected) | `Agent.Core/Policy` | Done |
| Signed agent-release manifest (auto-update channel) | `internal/update` | Done |
| GitOps policy-as-code sync + validator + history | `internal/gitops` | Done |
| Document-level `audit_only` mode | `internal/rules`, migration `0010` | Done |
| Publisher / product / filename / SHA-256 rule attributes | `internal/rules`, migration `0010` | Done |
| Domain catalog with group/sub-domain expansion | `internal/inventory`, `/v1/admin/domain-catalog` | Done |

### 2.3 Enforcement (the Windows agent)

| Capability | Mechanism | State |
|---|---|---|
| Outbound network default-deny | Windows Filtering Platform (`fwpuclnt.dll`) | Done, VM proof pending |
| Control-plane lockout guard (always-allow injected first, lowest WFP weight) | `WindowsWfpAdapter` | Done |
| USB device block | `CM_Disable_DevNode(CM_DISABLE_PERSIST)` on the disk device node | Done, VM proof pending |
| USB write protection | `IOCTL_DISK_SET_DISK_ATTRIBUTES` + `DISK_ATTRIBUTE_READ_ONLY` | Done, VM proof pending |
| System-disk safety guard (only removable / USB-bus devices are ever touched) | `WindowsUsbAdapter` | Done |
| Persistent USB block survives reboot (recorded under `HKLM\SOFTWARE\EndpointSecurity\UsbPolicy`) | `UsbNative.cs` | Done, VM proof pending |
| Application allow-list enforcement | WDAC via `CiTool.exe` / `ConvertFrom-CIPolicy` | Done, VM proof pending |
| Mandatory allow-set: the agent can never lock itself out (Microsoft signers + agent path + runtime), and a deny that would override it is refused | `AppControlAllowSet` | Done |
| Audit-only application mode (`Enabled:Audit Mode`) | `WindowsAppControlAdapter` | Done, VM proof pending |
| Transactional apply + rollback on every adapter | `ApplyEngine` | Done |
| No silent fallback to simulator on Windows (fail loud, not open) | `EnforcementAdapterFactory` | Done |
| Deterministic CI-policy XML (sorted, de-duplicated, byte-identical) | `AppControlPolicyPlanner` | Done |
| Interop layouts pinned against Windows SDK headers (WFP + USB) | `WfpInteropTests`, `UsbInteropTests` | Done |

### 2.4 Audit, reporting and forensics

| Capability | Where | State |
|---|---|---|
| Append-only audit table (DB trigger rejects UPDATE/DELETE/TRUNCATE) | `internal/db`, migrations | Done |
| SHA-256 Merkle tree + proofs + verification | `internal/merkle` | Done |
| External WORM anchoring (S3 Object Lock) + SIEM export (CEF/JSON) + verify | `internal/anchor`, `internal/audit/siem.go` | Done (opt in with `-anchor-sink=s3`; default stays `none` so a misconfigured deployment cannot silently claim WORM) |
| Agent audit client: offline SQLite buffer, at-least-once, bounded batches | `Agent.Core/Queue`, `Agent.Core/Audit` | Done |
| Backpressure: capped queue, drop-oldest with counter | `EventQueue` | Done |
| Operator context in events (`severity`, `summary`, `target`, `serial_number`) via `metadata_json` | proto + control plane | Done |
| Enforcement events: `domain.blocked`, `usb.storage_detected`, `application.blocked` | `IEnforcementEventSink` | Done (real-block proof pending) |
| Alert deduplication + correlation | `internal/alerting` | Done |
| `app.violations` feed for the console overview / device detail | `internal/db.InsertViolation` | **Done (3.8)** — the audit service projects enforcement events onto it |

### 2.5 Console (admin portal)

| Capability | Screen | State |
|---|---|---|
| Overview: fleet KPIs, live security feed, quick actions | `OverviewPage.tsx` | Done |
| Devices & Groups: group tree + device table | `DevicesPage.tsx` | Done (the tree is persisted, not in-memory) |
| Per-device plain-language report + enforcement switch | `DeviceDetailPage.tsx` | Done |
| Policies: Applications / External devices / Restricted domains, scoped to global or a group | `PoliciesPage.tsx` | Done |
| USB Approvals workflow | `UsbApprovalsPage.tsx` | Done |
| Audit Log: tamper-evident chain + slide-over inspector | `AuditPage.tsx` | Done |
| OIDC login page + callback page | `LoginPage.tsx`, `OidcCallbackPage.tsx` | Done |
| Mock API for UI work without PostgreSQL/Go/OIDC | `admin-portal/mock-server.mjs` | Done |
| Production build (`tsc -b`, Vite build) | — | Done, 51 tests passing |

### 2.6 Platform, operations and resilience

| Capability | Where | State |
|---|---|---|
| Per-org event bus with topic ACL isolation | `internal/eventbus` | Done — in-memory `Bus` for tests/single-process, Kafka `KafkaBus` for production (`TEST_KAFKA_BROKERS`) |
| Policy push connection hub with fan-out + jitter | `internal/connmgr` | Done |
| Per-org AES-256-GCM envelope encryption at rest | `internal/envelope` | Done |
| RLS fuzz / regression harness | `internal/rlsfuzz`, `make rls-fuzz` | Done |
| Persistent device-group hierarchy (RLS-protected, survives a restart) | `internal/devicegroup`, migration `0011` | Done |
| Hierarchical policy targeting (a parent-group policy/rule set reaches the subtree) | `internal/db`, `internal/policy` | Done — assignments and rule sets resolve through the ancestor chain |
| Chaos / fuzz / soak gate | `internal/chaos`, `internal/scaletest` | Done |
| Envoy gateway config | `deploy/envoy/envoy.yaml` | Done |
| Helm chart | `deploy/helm/endpoint-security` | Done |
| Terraform skeleton | `deploy/terraform/main.tf` | Done |
| DR runbook | `deploy/DR_RUNBOOK.md` | Done |
| Windows installer (Inno Setup) + uninstaller + install script | `deploy/windows/` | Done, VM proof pending |
| User-session tray UI (notification-area icon) reporting the endpoint's state | `endpoint-agent/Agent.UI`, `Agent.Core/Ipc` | Done, VM proof pending |
| Watchdog as a separate Windows SCM service supervising the agent | `endpoint-agent/Agent.Watchdog` | Done, VM proof pending |
| Watchdog tamper / binary-hash monitoring (heartbeat + pinned hashes + alerts) | `endpoint-agent/Agent.Core/Watchdog`, `scripts/publish-windows.*` | Done, VM proof pending |
| Release code signing (`signtool`, SHA-256, RFC 3161 timestamp, `/pa` verify) | `deploy/windows/sign-release.ps1` | Done, VM proof pending |
| Windows Event Log source registration | `deploy/windows/install-agent.ps1` | Done, VM proof pending |
| CI: Go + .NET + portal build, plus a `windows-latest` agent job | `.github/workflows` | Done |
| External KMS/HSM | `internal/envelope/awskms.go` | AWS KMS done; PKCS#11/HSM remains |
| Local container stack (Postgres + control plane + admin API + portal) | `docker-compose.yml`, `control-plane/Dockerfile`, `admin-portal/Dockerfile` | Done — `docker compose up --build` verified end to end |
| Admin API local mode (`-dev-insecure`) mirrors the server's `-allow-insecure` | `cmd/admin/main.go` | Done — refuses to combine with real assertion auth and logs a warning |
| S3 Object Lock as the real WORM sink | `internal/anchor/s3.go` | Done — COMPLIANCE retention, content-MD5, read-before-write; verified against VersityGW's Object Lock implementation |
| External SIEM export (CEF / NDJSON over HTTPS) | `internal/anchor/siem.go`, `internal/audit/siem.go` | Done — best-effort mirror after PostgreSQL commit, never fails the audit write |

---

## 3. Delivery status table

### 3.1 Done and verified on this machine

| # | Item | Evidence | Commit |
|---|---|---|---|
| 1 | Policy actually applies (signature verify, dry-run, commit, rollback, exempt, lockout guard) | 16+ unit tests | Phase 1 |
| 2 | WFP network adapter with planner/engine split, SDK-pinned interop | 22 WFP tests | `320ed16` |
| 3 | USB removable-storage adapter with system-disk guard, persistence, rollback | 64 USB tests | `b8b8043` |
| 4 | WDAC application-control adapter with deterministic XML, audit mode, rollback | 47 WDAC tests | `4aaf95f` |
| 5 | Factory selects real adapters on Windows, simulators elsewhere, no silent fallback | 6 factory tests | `6b9860e` |
| 6 | Publisher / hash / audit-only rules end to end (control plane → DB → bundle → agent) | Go + .NET tests | `7f9a28c` |
| 7 | Policy distribution compiles per-device scope + overrides into the bundle | Go tests | `c3a1516` |
| 8 | Signed auto-update channel (manifest publish + agent verify) | Go + .NET tests | `9a50fdb` |
| 9 | OIDC Authorization Code + PKCE login | 58 portal tests | `3dfc0ce`, `0b9c1b6` |
| 10 | OIDC JWKS key discovery + rotation in the gateway | Go tests | Phase 4.4 |
| 11 | Windows packaging + watchdog service host + Event Log registration | builds pass | `23fd868` |
| 12 | Release code signing script | `pwsh` parse check | `3df251f` |
| 13 | Windows CI job + test-safety fix (tests never touch the real firewall) | CI config | `34838c6` |
| 14 | ADR-002: WDAC over AppLocker | `adr/ADR-002-application-control.md` | `db37c20` |
| 15 | **3.8 — enforcement events projected onto `app.violations`** so the overview feed, the `violations_24h` stat and the device-detail list are real | 11 Go unit tests + 10 agent tests + a PostgreSQL integration test | `882db20` |
| 16 | **WDAC agent allow-set** — the agent can no longer lock itself out | 20 allow-set tests + 3 adapter tests | `781d78d` |
| 17 | **Agent.UI tray host + named-pipe client** — the user-session UI is a real notification-area icon that reports the endpoint's state over the agent's local named pipes | 24 new .NET tests (real named pipes, end to end) | this branch |
| 18 | **Watchdog tamper / binary-hash monitoring** — the service writes a heartbeat, the publisher pins the shipped binaries' hashes, the installer refuses a payload that does not match, and the watchdog re-verifies the installed files every 5 minutes | 39 new .NET tests (integrity manifest, verifier, heartbeat, monitor) | this branch |
| 19 | **Real `AnchorSink` + SIEM exporter** — signed Merkle roots go to S3 Object Lock with COMPLIANCE retention, and audit events are mirrored to a SIEM as CEF or NDJSON; the sink pre-checks the slot, sends Content-MD5, and refuses a different root at an existing sequence | 44 Go unit tests (13 sink, 5 wire-level httptest, 10 SIEM, 6 audit SIEM, 2 sequence-rollback regression, 8 server wiring) plus 2 opt-in tests against a real Object Lock server (`make s3-integration`) | `fff0ec6` |
| 20 | **Kafka event-bus adapter** — `Broker` contract, per-org topic namespace (`<prefix>.<org-id>.<topic>`), explicit topic creation with leader-visibility wait, retrying publish, and fan-out subscriptions; the in-memory bus keeps the same ACL contract | 10 unit tests + 2 opt-in tests against a real broker (`make kafka-integration`) | this branch |
| 21 | **Hierarchical policy targeting** — a stored policy assigned to a parent group reaches every descendant, and `CompiledForDevice` inherits the nearest ancestor rule set instead of skipping to the org default; an empty group now matches only org-wide assignments | 2 unit tests + 2 PostgreSQL integration tests (`make integration`) | this branch |
| 22 | **AWS KMS envelope adapter** — `-kms-backend=aws` wraps every per-org DEK with a symmetric KMS key; the `org_id` encryption context binds a blob to its tenant, and the wrapped form is version-tagged so a local blob is never sent to KMS | 6 unit tests + 2 opt-in tests against a real KMS API (`make kms-integration`, LocalStack) | this branch |
| 23 | **Working container stack** — `docker compose up --build` brings up PostgreSQL, migrations, the demo seed, the gRPC control plane, the admin HTTP API, and the Nginx-served portal; `/v1/admin` is proxied from the portal to the API | `docker compose build`/`up` verified; `curl` checks for `/healthz`, `/v1/admin/session`, and the portal proxy all return 200 | this branch |
| 24 | **Dependency vulnerability scan** — `make vulncheck` runs govulncheck, `npm audit`, and NuGet; the portal and NuGet findings were fixed (react-router 7.18.7, SQLitePCLRaw 2.1.14) | 0 production npm advisories, 0 vulnerable NuGet packages; Go findings documented as host-toolchain/module-pin items | this branch |
| 25 | **One-step onboarding** — the console's Enroll dialog issues single-use or reusable/revocable fleet keys, embeds the policy key + control-plane CA in `HRTX1`, detects the server address, assigns the target group, and polls the token until the device connects; the admin API serves `/downloads/HertexAgentSetup.exe`; the Inno wizard asks for one join code and skips the page for `/CODE=` | Go unit + PostgreSQL integration tests (fleet max-uses/revocation/group metadata), 59 portal tests, Inno/PowerShell 5.1-compatible parsing | this branch |
| 26 | **Windows runtime + lifecycle hardening** — corrected WFP/CNG entry points (`FwpmSubLayerGetByKey0`, `NCryptCreatePersistedKey` key name, `NCryptFreeObject`), always-allow DNS permits so a policy update can still resolve, Windows PKCS#12 client-cert re-import for SChannel, `Agent.Service.exe --cleanup` teardown (WFP/WDAC/USB) wired into the Inno and PowerShell uninstallers, integrity check before an in-place upgrade stops services, and a Helm chart that passes the binaries' real CLI flags with admin/authz Deployments | 6 new interop/planner/cleanup/mTLS .NET tests (455 total), Helm YAML structure check, `make verify` / `make admin-test` / `make contracts-lint` | this branch |
| 27 | **Endpoint identity + installer/cache hardening** — device id resolved from the certificate URI SAN `device:<id>` (then CN, then DNS, matching `internal/auth`); NCrypt signatures corrected (`NCryptFinalizeKey(key, flags)`, 8-argument `NCryptExportKey`); installer drops the Start Menu uninstall shortcut and restricts `appsettings.json`, the pinned CA and `%ProgramData%\HertexAgent` to SYSTEM/Administrators with locale-safe SIDs; `deploy/windows/build-installer.ps1` publishes + compiles with ISCC; allowed domains expand to TCP 80/443 + UDP 443; USB control only touches `USBSTOR\` mass storage and never the system volume's disks; the signed policy bundle is cached with a machine-scope DPAPI key and re-applied at startup after a signature check | 481 .NET tests (identity, NCrypt reflection, USB classifier, cache signature round-trip, cached-apply), `dotnet build`, installer/PowerShell parse | this branch |
| 28 | **Production deployment assets** — `docker-compose.prod.yml` (non-superuser app role, TLS device gRPC, signed assertions only, file-backed DEK key, Caddy HTTPS), `deploy/server-setup.sh` (secrets + local CA + rendered Envoy config), `deploy/docker/create-app-role.sql`, portal `nginx.prod.conf` with security headers, and Helm portal + Envoy Deployments/Services/ConfigMap with probes | compose/YAML structure, `bash -n`, `nginx -t` shape review, Helm values/templates reviewed (no cluster in this environment) | this branch |

### 3.2 Implemented but **not proven on real Windows hardware** (needs a Windows VM)

| # | Item | What is unproven |
|---|---|---|
| 15 | 2A.5 WFP dry-run + real block | `FwpmEngineOpen0`, real filter install, real block, real `domain.blocked` event |
| 16 | 2B.2/2B.3/2B.5 USB block / write-protect / rollback | `CM_Disable_DevNode`, `IOCTL_DISK_SET_DISK_ATTRIBUTES`, reboot persistence |
| 17 | 2C.2/2C.3/2C.4 WDAC install / audit mode / rollback | CI-policy XML schema, `ConvertFrom-CIPolicy`, policy signing, `CiTool` CLI contract |
| 18 | 3.3 prove a *real* block emits the event | real block → event → console Audit Log on a real PC |
| 19 | 4.5 `WindowsTpmProvider` | needs a TPM-equipped VM |
| 20 | 7.1 / 7.2 installer + watchdog SCM behaviour | install, **in-place upgrade (locked binaries, service stop/restart)**, **uninstall `--cleanup` teardown of WFP/WDAC/USB**, recovery, peer-start, service startup |
| 21 | 7.4 code signing | real `signtool.exe`, real certificate, real TSA, `/pa` trust chain |
| 22 | 7.5 Event Log source registration | `New-EventLog` / `eventcreate.exe` fallback on a real box |
| 23 | 8.5 full end-to-end on a Windows VM | install → enroll → policy → block → audit row → revoke |
| 24 | 7.3 watchdog tamper alert on a real box | replacing a pinned binary must produce a `BinaryModified` alert in the Application event log |
| 25 | Device identity from the certificate SAN | enrollment must produce a cert whose URI SAN `device:<id>` matches the enrolled id, and the running service must report that id to the stream/audit on a real Windows service account |
| 26 | Offline policy cache | DPAPI machine-scope key creation/readback across a reboot, and re-apply of the cached policy while the control plane is unreachable |
| 27 | Installer ACLs | `icacls` on `%ProgramData%\HertexAgent`, `appsettings.json` and `control-plane-ca.pem` under a non-English Windows locale |

### 3.3 Open product gaps — **not** Windows-gated, closable right now

| # | Item | Impact | Effort |
|---|---|---|---|
| 24 | ~~**Agent.UI is a skeleton**~~ | **Closed** — the tray host and the named-pipe client are implemented and unit-tested. | — |
| 25 | ~~**Tamper / binary-hash monitoring**~~ | **Closed** — the heartbeat, the pinned hashes, the install-time check and the watchdog's re-verification are implemented and unit-tested. What remains is the signed-manifest version (cryptographic, not a baseline). | — |
| 26 | **Production adapters are simulators** | PKCS#11/HSM and the WebAuthn IdP remain. AWS KMS (item 7, partial), the Kafka event bus (item 5), S3 Object Lock WORM and the external SIEM exporter are now real. | Large |
| 27 | ~~**`devicegroup.NewStore()` is in-memory**~~ | **Closed** — the hierarchy lives in `app.device_groups`, an RLS-protected table with a self-referencing parent key, so the group tree survives a control-plane restart. | — |
| 28 | ~~**`AnchorSink` defaults to `NoopSink`**~~ | **Closed** — `-anchor-sink=s3` writes roots to an Object Lock bucket with COMPLIANCE retention; the default remains `none`, because claiming WORM without a configured bucket would be a lie. | — |
| 29 | ~~**A parent-group policy does not cascade**~~ | **Closed** — `GetAssignedPolicies` and `CompiledForDevice` resolve the device's group against the ancestor chain, so a policy or rule set authored on a parent reaches its subtree. | — |
| 30 | **True `include_subdomains` enforcement** | WFP filters match resolved addresses, not DNS names. The decoder carries the flag and permits every allowed domain on TCP 80/443 + UDP 443, but a host that resolves to an address already permitted for another name is not distinguishable. A DNS-aware enforcer (proxy/callout) is the correct fix. | Large |
| 31 | **Portal OIDC tokens live in `sessionStorage`** | A successful XSS can read the token. The audit plan calls for a backend-for-frontend that sets an HttpOnly, SameSite cookie and keeps the token server-side. | Medium |
| 32 | **`agent-integrity.json` is an unsigned baseline** | The watchdog detects accidental or naive replacement but not a signer who can update the manifest. Sign it with the release key and verify the signature. | Medium |

### 3.4 Out of scope / rejected

| Item | Decision |
|---|---|
| AppLocker as the primary application-control mechanism | Rejected in ADR-002; WDAC chosen |
| Bloom filters for revocation | Rejected — false positives; Delta CRL + OCSP stapling instead |
| `IOCTL_DISK_SET_PROTECTION` for USB write protection | Not used — WDK-only and unverifiable; `IOCTL_DISK_SET_DISK_ATTRIBUTES` used instead |
| Silent fallback to the simulator on Windows | Rejected — failing open is worse than failing loudly |

---

## 4. What I am going to do next (ordered)

| Order | Task | Why it is next | Gate |
|---|---|---|---|
| 1 | ~~**Agent.UI tray host + named-pipe client.**~~ **Done** — the UI is a real notification-area icon; the service answers on a user pipe and a Windows-only admin pipe. | The installer already ships it and creates a Start Menu shortcut; it currently does nothing. | .NET tests + Windows-latest CI build |
| 2 | ~~**Watchdog tamper / binary-hash monitoring.**~~ **Done** — the agent writes a heartbeat, the publisher pins the shipped binaries' hashes, the installer refuses a payload that does not match, and the watchdog re-verifies the installed files every 5 minutes and alerts on a mismatch. | The watchdog exists but only supervises liveness; tamper detection is a named security control. | .NET tests on Linux + VM checklist |
| 3 | ~~**Persistent device-group store.**~~ **Done** — the group hierarchy lives in the RLS-protected `app.device_groups` table, so it survives a control-plane restart; a group can only be attached to a parent in the same organisation. | Groups are empty on a fresh control plane, which makes scoped policy look broken in the console. | Go tests + `make integration` |
| 4 | ~~**Wire the real `AnchorSink`** (S3 Object Lock) and the SIEM exporter instead of `NoopSink`.~~ **Done** — `-anchor-sink=s3` writes COMPLIANCE-locked objects; `-siem-url` mirrors events as CEF/NDJSON. | Makes the tamper-evident claim externally verifiable. | Go tests + `make s3-integration` against a real Object Lock server |
| 5 | ~~**Production event bus (Kafka/Pulsar)** behind the existing `eventbus` interface.~~ **Done** — `eventbus.Broker` has an in-memory and a Kafka implementation; per-org isolation is enforced by the ACL and by the physical topic name. | Last of the big simulator→production swaps. | Go tests + `make kafka-integration` against a real broker |
| 6 | **Windows VM verification sweep** — items 15–27 above, in one scripted pass, with an evidence log. | Every Windows-dependent item is blocked on the same thing: one Windows host. | The checklist in `deploy/windows/README.md` §7 |
| 7 | **Real KMS/HSM and WebAuthn IdP adapters.** **AWS KMS is done** (`-kms-backend=aws`, `make kms-integration`); PKCS#11/HSM and the WebAuthn IdP remain, and `pki.NewMockSoftwareHSM` is still the CA issuer. | Remaining simulator→production swaps. | Vendor-dependent |
| 8 | **DNS-aware wildcard enforcement** for `include_subdomains`, instead of permitting resolved addresses only. | The current WFP design can only match addresses; the flag is propagated but cannot distinguish subdomains. | New DNS proxy/callout design |
| 9 | **BFF HttpOnly session cookie** and a **signed `agent-integrity.json`**. | Both are token/integrity hardening items from the post-update audit. | Portal + release pipeline |

> **Already done since this list was written:** item "3.8 — project the
> enforcement audit events onto `app.violations`" (the console's violations
> feed, the `violations_24h` statistic and the device-detail violation list
> were permanently empty before it), the **WDAC agent allow-set**, without
> which the application control could not be switched on safely, item 1 above
> — the **Agent.UI tray host** — item 2 above — the **watchdog's tamper and
> binary-hash monitoring** — item 3 above — the **persistent device-group
> store** — item 4 above — the **real S3 Object Lock anchor sink and SIEM
> exporter** — item 5 above — the **Kafka event bus** — **hierarchical
> policy targeting** (a parent-group policy or rule set now cascades) — and
> the **AWS KMS envelope adapter** (item 7, partial).

---

## 5. How to check any of this yourself

```sh
make verify            # Go build/vet/test + .NET build/test + win-x64 build + lint
make contracts-lint    # OpenAPI + Protobuf validity
make contracts-validate # full pipeline: sync check, regen idempotency, lint, builds
make vulncheck         # govulncheck + npm audit + NuGet advisories
make integration       # PostgreSQL integration tests
make s3-integration    # S3 Object Lock tests (TEST_S3_ENDPOINT required)
make kafka-integration # event-bus tests (TEST_KAFKA_BROKERS required)
make kms-integration   # AWS KMS envelope tests (TEST_KMS_ENDPOINT required)
make rls-fuzz          # row-level-security isolation fuzz
make gateway-test      # Envoy / ext_authz tests
make admin-test        # admin API tests
make agent-publish     # self-contained win-x64 payload

docker compose up --build   # full local stack: http://localhost:3000

cd admin-portal && npx tsc -b --noEmit && npm run build && npm test -- --run
```

Current numbers: **455 .NET tests passing**, **59 portal tests passing**, all Go
packages green, contracts valid, lint clean. `make verify` also builds
`Agent.Core` for `win-x64` in Release so the Windows P/Invoke surface is
compiled for the shipped runtime on every gate. The WFP interop tests pin the
SDK struct layouts, the `FwpmFreeMemory0` pointer ABI and the
`FwpmSubLayerGetByKey0` entry point; the CNG tests pin the TPM key-store
signatures. The PostgreSQL integration suite
(`make integration`) and the RLS fuzz gate (`make rls-fuzz`) also pass against
a real PostgreSQL 14. `npm audit --omit=dev` and the NuGet vulnerable-package
scan are clean; the Go scan reports only host-toolchain / pinned-module issues
(see `SECURITY.md`).

---

## 6. Read these next

| File | What it tells you |
|---|---|
| `README.md` | How to run everything (including `docker compose up --build`) |
| `SECURITY.md` | Security model, development-only flags, reporting, vulnerability status |
| `ARCHITECTURE.md` | Component map, known stubs |
| `Project Core.md` | Canonical problem statement and threat model |
| `AGENT_TODO.md` | The agent-side tracker, phase by phase |
| `STATE_HANDOFF.md` | Short current baton (under 4 KB) |
| `docs/archive/HANDOFF_HISTORY.md` | Chunk history, locked contract hashes, engineering watchouts |
| `adr/ADR-002-application-control.md` | Why WDAC and not AppLocker |
| `deploy/windows/README.md` §7 | The Windows VM verification checklist |
| `deploy/DR_RUNBOOK.md` | Disaster recovery procedure |
