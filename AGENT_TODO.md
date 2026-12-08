# Endpoint Agent — TODO

Goal: turn the agent from **"enrolls and receives policy"** into **"actually enforces policy, reports violations, and stays enrolled"**.

Status legend: `[ ]` not started · `[~]` in progress · `[x]` done · `[W]` needs a Windows machine to verify · `[!]` blocked

---

## Phase 0 — Baseline (done)

- [x] Confirm agent test suite passes: `dotnet test endpoint-agent/EndpointAgent.sln` → **82 passed**
- [x] Confirm control plane builds: `cd control-plane && go build ./... && go vet ./...`
- [x] Confirm admin portal typechecks: `cd admin-portal && npx tsc -b --noEmit`
- [x] Document the real-vs-skeleton gap (enforcement not wired, no WFP/WDAC, no audit upload)

---

## Phase 1 — Make received policy actually apply (highest value, testable here)

Files: `endpoint-agent/Agent.Service/AgentWorker.cs`, `endpoint-agent/Agent.Core/Enforcement/*`

- [x] 1.1 Add `PolicyBundleDecoder`: verify `ed25519_signature`, then decode `payload` into `PolicyDocument`
- [x] 1.2 Wire `ApplyEngine` into the `onBundle` callback in `AgentWorker`
- [x] 1.3 Log every outcome: `Committed` / `DryRunFailed` / `RolledBack` with failed adapter + error
- [x] 1.4 Respect `PolicyDocument.ControlPlaneEndpoints`: always-allow them before network rules
- [x] 1.5 Honour the per-device `Exempt` flag → skip all adapters, log "unrestricted"
- [x] 1.6 On apply failure keep the previous good policy (do not blank the machine)
- [x] 1.7 Unit test: valid bundle applies; bad signature rejected; dry-run failure leaves state untouched
- [x] 1.8 Unit test: `RolledBack` path restores the prior `PolicyDocument`

Acceptance: a bundle pushed from the control plane reaches `ApplyEngine.Apply`, and the outcome is visible in the event log.

**Done.** New files: `Policy/PolicyBundleDecoder.cs`, `Policy/PolicySigningKey.cs`,
`Policy/PolicyApplier.cs`, `Enforcement/EnforcementAdapterFactory.cs`.
Signature verification reuses the existing `PolicyValidator` (Ed25519 + TPM
anti-rollback). The epoch advances only after a successful commit. The agent now
refuses to start (exit 78) without a signing key unless `AllowInsecure` is set.
16 new tests; suite is 98 passing.

---

## Phase 2 — Real enforcement adapters (Windows-only verification)

Interface already exists: `endpoint-agent/Agent.Core/Enforcement/IEnforcementAdapter.cs`

### 2A Network (WFP)
- [x] 2A.1 `WindowsWfpAdapter` via P/Invoke: `FwpmEngineOpen0`, `FwpmSubLayerAdd0`, `FwpmFilterAdd0`
- [x] 2A.2 Default-deny outbound; allow only `PolicyDocument.NetworkRules`
- [x] 2A.3 Inject control-plane always-allow filters **first** (lockout guard)
- [x] 2A.4 `Rollback` removes the sublayer + all filters idempotently
- [x] 2A.5 `DryRun` validates the WFP engine opens and the sublayer exists `[W]`
- [x] 2A.6 Select adapter by OS: Windows → real, otherwise simulated

**Done (2A.1–2A.6), pending Windows-VM verification.** New files:
`Enforcement/WindowsWfpAdapter.cs` (planner + adapter + `IWfpEngine`),
`Enforcement/WfpNative.cs` (P/Invoke into `fwpuclnt.dll`),
`Agent.Tests/WindowsWfpAdapterTests.cs`.

The adapter is split so the security-relevant logic is testable on Linux: a
pure `WfpFilterPlanner` turns a policy into an ordered filter plan, and the
`IWfpEngine` interface isolates every operating-system call. The planner
emits the control-plane permits at the lowest weights, the policy permits
next and the default deny highest, because WFP evaluates filters in ascending
weight and the first terminating action wins. The default-deny filters carry
**no** conditions — a WFP filter without conditions matches every packet at
its layer, whereas an address condition only matches the addresses its mask
selects. An allow rule whose destination does not resolve aborts the whole
plan (`WfpPlanningException`) instead of silently disappearing, and the
previous policy stays in force. Every apply replaces the agent's sub-layer
inside one transaction, so a stale filter from an earlier policy or a crash
can never survive; `Rollback` deletes the sub-layer and is idempotent.

The interop layer is pinned by `WfpInteropTests`: the x64 layouts of
`FWPM_FILTER0` (200 bytes), `FWPM_FILTER_CONDITION0` (40), `FWPM_SUBLAYER0`
(72), `FWPM_SESSION0` (72), `FWP_V6_ADDR_AND_MASK` (17) and the layer,
condition and action constants are asserted against the Windows SDK headers,
so a marshalling mistake fails the Linux build instead of a customer's
endpoint. The ALE layers use `FWPM_CONDITION_IP_REMOTE_ADDRESS` (the `_V4`
and `_V6` variants belong to the RPC endpoint mapper layer).

2A.5 is implemented and unit-tested against a fake engine, but the real
`FwpmEngineOpen0` path and the end-to-end block still need a Windows VM
(Phase 8.5). 2A.6 is live: the factory selects the real adapter on Windows
and the simulator elsewhere. There is deliberately **no** silent fallback to
the simulator on Windows — if WFP cannot be opened the policy is rejected,
because failing open is worse than failing loudly.

### 2B USB / removable storage
- [x] 2B.1 `WindowsUsbAdapter`: map `UsbPolicy.AllowedVidPid` + approved serials → allow list
- [x] 2B.2 `BlockAll` → deny mount via mount-manager policy / `IOCTL_STORAGE_*` `[W]`
- [x] 2B.3 `WriteProtect` → mount read-only `[W]`
- [x] 2B.4 Emit `usb.storage_detected` when an unknown drive appears (feeds Phase 3)
- [x] 2B.5 `Rollback` restores the previous mount policy

**Done (2B.1–2B.5), pending Windows-VM verification.** New files:
`Enforcement/WindowsUsbAdapter.cs` (planner + adapter + `IUsbEnforcementEngine`),
`Enforcement/UsbNative.cs` (P/Invoke into `setupapi.dll`, `cfgmgr32.dll`,
`kernel32.dll`, `advapi32.dll`),
`Agent.Tests/WindowsUsbAdapterTests.cs`.

The adapter is split the same way as the WFP one: a pure `UsbPolicyPlanner`
turns the policy into a decision per device, and `IUsbEnforcementEngine`
isolates every operating-system call. A device is allowed when its USB
vendor/product id (`xxxx:yyyy`, case-insensitive, normalised) **or** its serial
number is on the allow list; `BlockAll` blocks every other device and
`WriteProtect` makes the allowed ones read-only. A malformed vendor/product id
is refused in `DryRun` instead of being ignored, because silently dropping an
allow-list entry would widen the policy.

The native layer never reports a fixed disk — only devices the storage stack
calls removable or that sit on the USB bus — and the adapter refuses to act on
anything else, so the system disk can never be blocked. Blocking disables the
disk's device node (`CM_Disable_DevNode` with `CM_DISABLE_PERSIST`); write
protection sets `DISK_ATTRIBUTE_READ_ONLY` through `IOCTL_DISK_SET_DISK_ATTRIBUTES`.
Both changes are recorded under
`HKLM\SOFTWARE\EndpointSecurity\UsbPolicy` so a restart of the service can
still undo them, and `Rollback` restores exactly the state each device had
before the agent touched it (idempotent, and safe when `Apply` never ran). A
new policy is applied on top of a full rollback of the previous one, so a
policy change never leaves a device blocked by the policy it replaced.

`UsbInteropTests` pins the control codes against the `CTL_CODE` macro, the
`SP_DEVINFO_DATA`, `DEVPROPKEY`, `STORAGE_DEVICE_NUMBER`,
`STORAGE_DEVICE_DESCRIPTOR`, `STORAGE_PROPERTY_QUERY`, `GET_DISK_ATTRIBUTES`
and `SET_DISK_ATTRIBUTES` layouts against the Windows SDK headers, and the
`GUID_DEVCLASS_DISKDRIVE` / `CM_PROB_DISABLED` / `CM_DISABLE_PERSIST` values.
The real `CM_Disable_DevNode` and `IOCTL_DISK_SET_DISK_ATTRIBUTES` paths, the
persistence across a reboot, and the end-to-end block still need a Windows VM
(Phase 8.5).

### 2C Application control
- [x] 2C.1 Decide: WDAC (`CiTool`) vs AppLocker — documented in `adr/ADR-002-application-control.md` (WDAC chosen; AppLocker rejected as primary). Implementation and Windows-VM verification remain pending for 2C.2–2C.4.
- [x] 2C.0 Carry publisher/hash/audit-mode rules end to end — the rule document now has `publisher`/`product`/`file_name`/`hash` on an application rule plus a document-level `audit_only`; the control plane validates them, stores them (migration `0010_app_control_attributes.sql`), compiles them into the signed bundle, and the agent decodes them into `AppControlPolicy.AllowedPublishers`/`AllowedHashes`/`AuditOnly`. The portal can enter a publisher/hash and switch audit mode.
- [x] 2C.2 Generate/apply a WDAC policy from `AllowedPublishers` / `AllowedHashes` `[W]`
- [x] 2C.3 `AuditOnly` → log-only mode (no blocking) `[W]`
- [x] 2C.4 `Rollback` restores the prior WDAC policy `[W]`

**Done (2C.2–2C.4), pending Windows-VM verification.** New files:
`Enforcement/WindowsAppControlAdapter.cs` (publisher-rule parser, pure CI-policy
planner, `IAppControlEngine`), `Enforcement/AppControlNative.cs`
(`CiTool.exe`/`ConvertFrom-CIPolicy` driver), `Agent.Tests/WindowsAppControlAdapterTests.cs`.

`AppControlPolicyPlanner` turns the policy into a deterministic CI policy XML:
the publisher rules are parsed strictly
(`publisher=<name>[;product=<p>][;file=<f>]`), the hashes must be bare
lower-case 64-character SHA-256 values, the allow collection is sorted and
de-duplicated, and the same policy always produces byte-identical XML. Because
WDAC is an allow-list, an enabled policy without a single allow rule is
refused, and a publisher/hash rule on a *blocked* application is refused too —
signing attributes are only valid on allowed applications.

`AuditOnly` swaps the policy option for `Enabled:Audit Mode`. The
`application.blocked` event is only raised in enforcing mode: in audit mode
nothing is blocked, so reporting a block would be a false audit record
(ADR-002, item 2C.3). The policy that is in force is captured before the new
one is installed and is put back when the install fails, so the endpoint is
never left with a half-installed policy that could block the agent itself;
`Rollback` restores the captured policy and is idempotent. A policy that
switches application control off (or an exempt endpoint) removes the installed
policy instead of failing, because there is nothing to enforce and therefore
nothing to fail open about.

The native layer drives `CiTool.exe` and the `ConvertFrom-CIPolicy` cmdlet
rather than `winnt.h` entry points, so there are no structure layouts to pin;
`AppControlNativeTests` pins the constants instead. The real CI-policy XML
schema, the `ConvertFrom-CIPolicy` invocation, the policy signing path, the
`CiTool.exe` command-line contract, the enforcement semantics, and the
rollback on real hardware still need a Windows VM (Phase 8.5).

**The mandatory agent allow-set (ADR-002) is implemented**
(`AppControlAllowSet`). Application control is an allow-list, so a policy
without the operating system, the agent or its runtime would lock the machine
up — and the agent is the process that installs the policy, so a lockout is
not recoverable from inside the endpoint. The planner now **injects** the
allow-set into every policy it builds, so a generated policy can never lack
it, and it **refuses** any policy whose deny rules would override it.

The set has the three parts ADR-002 asks for:

- the Microsoft signers (`Microsoft Windows`, `Microsoft Corporation`,
  `Microsoft .NET`) so Windows itself keeps running;
- the agent's install directory — `C:\Program Files\Endpoint Security Agent`
  by default, resolved from the running process in production — because the
  agent is signed with the organisation's own certificate (Phase 7.4), not
  with a Microsoft one, so no publisher rule can stand in for the path rule;
- the directories the agent's runtime is loaded from. The agent publishes as a
  self-contained single file with `IncludeNativeLibrariesForSelfExtract`, so it
  executes native code from the temporary directory; a framework-dependent
  deployment needs the shared runtime instead.

A deny rule wins over an allow rule in a CI policy, so a deny that covers the
agent, its runtime or Windows would lock the machine up even with the allow-set
present. Such a policy is refused in `DryRun` and in `Apply` rather than
installed — including a deny that names `Agent.Service.exe` without a path.
The plan now also reports which rules were injected (`RequiredPublisherRules`
and `RequiredAllowedPaths`) so a test can tell the mandatory rules from the
policy's own.

The allow-set is injected in audit mode too: nothing is blocked there, but the
audit log would otherwise be full of noise about the agent's own binaries.

Both adapters are now selected by `EnforcementAdapterFactory`: the real
adapter on Windows, the simulator everywhere else. There is deliberately **no**
silent fallback to the simulator on Windows.

Acceptance: on a Windows test VM, a blocked domain/app/USB is actually blocked, and the control plane stays reachable.

---

## Phase 3 — Violation reporting (fills the Audit Log with real data)

Files: `endpoint-agent/Agent.Core/Queue/EventQueue.cs`, `Agent.Core/Ipc/*`, control-plane `internal/audit`

- [x] 3.1 Implement `SubmitAudit` / `StreamAudit` client calls (proto already defined)
- [x] 3.2 Wire `EventQueue` into the service with offline buffering + retry
- [~] 3.3 Emit events: `domain.blocked`, `application.blocked`, `usb.storage_detected`
- [x] 3.4 Reuse the portal's existing `usb.*` event types so the Audit Log renders them
- [x] 3.5 Backpressure: cap queue size, drop oldest with a counter
- [x] 3.6 Test: queue survives a control-plane outage and drains on reconnect
- [x] 3.7 Carry operator context (`severity`, `summary`, `target`, `serial_number`) in a new `metadata_json` proto field so the Audit Log shows real text, not just the event type
- [x] 3.8 Project the agent's enforcement audit events onto `app.violations` — **not Windows-gated**

**Done:** new `Agent.Core/Audit/` (`AuditEvent`, `AuditEvents`, `IAuditSink`,
`AuditClient`, `GrpcAuditSink`). The service now emits `agent.enrolled`,
`policy.applied`, `policy.rejected`, `policy.exempt` and `policy.apply_failed`,
buffers them in SQLite, and delivers at-least-once in the background with
bounded batches. `EventQueue` is now lock-guarded because the policy-stream
callback and the flush loop share one SQLite connection. `AuditEvent` in the
proto gained `metadata_json`; the control plane validates it (JSON object,
≤8 KiB) and stores it in the record's metadata column, so the console renders
the agent's summary/severity/serial instead of a title-cased event type.
`severityFor` now ranks `policy.apply_failed` as critical and
`policy.rejected`/`policy.exempt` as warning. 18 new tests; suite is 116
passing.

**Remaining for 3.3:** the factories for `usb.storage_detected`,
`domain.blocked` and `application.blocked` exist and are tested, and all three
call sites are now live. `EnforcementAdapterFactory` passes an
`IEnforcementEventSink` to every real adapter and `AgentWorker` bridges it to
the offline audit queue through `AuditEnforcementEventSink`, so a blocked
domain, a detected storage device, and a blocked application all reach the
console's Audit Log. The simulated network adapter emits the same
`domain.blocked` event, so that path is exercised on every platform. What
still needs a Windows VM (Phase 8.5) is the proof that a real block produces
the event on a real endpoint.

**Open for 3.8 (not Windows-gated):** the agent reports enforcement through
the audit stream, which lands in the audit table and renders in the console's
Audit Log. Nothing writes `app.violations`, so the overview's violations feed,
the `violations_24h` statistic, and the device-detail violation list stay
empty in a real deployment — `InsertViolation` is currently only called from
integration tests. This needs a server-side projection from the audit events
onto violations (or a separate `SubmitViolation` call from the agent). It is
the one gap in Phase 3 that can be closed and verified on Linux.

**Done (3.8).** The audit ingestion service now projects every enforcement
event onto `app.violations` in the **same transaction** as the audit record,
so a violation can never exist without the audit entry that justifies it. The
projection is driven by three things the agent now sends:

- the event type (`domain.blocked`, `application.blocked`,
  `usb.storage_detected`) decides the violation **kind**
  (`domain` / `application` / `external_device`),
- the new `action` metadata field (`blocked` / `allowed`) decides whether a
  row is created at all — a storage device the policy merely *permits* is a
  detection, not a violation, and must not be counted as one,
- the new `policy_id` metadata field names the policy that made the decision,
  so the console can point an administrator at the rule that needs changing.

The agent side: `PolicyDocument` carries the bundle's policy id, the
adapters put it on every enforcement event, and `AuditEvent` gained `Action`
and `PolicyId` properties that travel in the metadata. The shared event-type
and action vocabulary now lives in one leaf package,
`control-plane/internal/eventtypes`, so the agent, the server and the console
cannot drift apart.

Idempotency is unchanged and now covers the projection: the violation id is
the agent's event id, and `UNIQUE (org_id, violation_id)` plus
`ON CONFLICT DO NOTHING` means a replayed event cannot create a second row.
A duplicate audit event skips the projection entirely.

**Verified:** 11 new unit tests in `internal/audit` (kind mapping, action
gating, missing target, malformed metadata, duplicate suppression, failure
propagation), 10 new agent tests, and a PostgreSQL integration test
(`TestIntegrationViolationProjection`) that proves the whole path: an
enforcement event submitted through `audit.Service.Submit` appears in
`ListViolations`, is counted by `ViolationCounts`, survives a replay without
duplicating, and does not leak across tenants. `make integration` and
`make rls-fuzz` pass against a real PostgreSQL 14.

Acceptance: plugging in an unknown USB stick makes a row appear in the console's Audit Log within ~60s.

---

## Phase 4 — Identity hardening

- [x] 4.1 Select `WindowsTpmProvider` on Windows; keep `SimulatedTpmProvider` for Linux/dev
- [x] 4.2 Feature flag: `Agent:UseHardwareTpm` (default `true` on Windows)
- [x] 4.3 Fall back to simulator with a loud warning when no TPM 2.0 is present
- [x] 4.4 Verify admin OIDC JWTs against a provider JWKS endpoint (key discovery + rotation)
- [ ] 4.5 Test the `WindowsTpmProvider` path on a TPM-equipped VM `[W]`

**Done (4.1–4.4).** `TpmProviderFactory` chooses the provider at startup:
`Agent:UseHardwareTpm` (or `ENDPOINT_USE_HARDWARE_TPM`) defaults to true on
Windows and false elsewhere. On Windows the factory probes TBS
(`TbsTpmClient.IsTpmAvailable`) before constructing `WindowsTpmProvider`; when
the flag is off, the host is not Windows, no TPM 2.0 is detected, or
initialisation throws, it returns `SimulatedTpmProvider` with a fallback reason.
`AgentWorker` logs the selected backend and warns loudly on fallback. The TPM
probe never throws. Tests cover selection, fallback reasons, and disposal
(suite is 132 passing). 4.5 still needs a TPM-equipped VM.

**Done (4.4).** The gateway can now verify admin JWTs against an OIDC
provider's JWKS endpoint (`-jwt-jwks-url`) instead of a static key.
`gateway.JWKSResolver` caches RS256 signing keys, selects them by `kid`,
refreshes on rotation (rate-limited so invented kids cannot force fetches),
enforces >= 2048-bit keys, rejects plain HTTP except on loopback, caps the
document size, and fails closed when the provider is unreachable. `authz`
primes the cache at startup so a bad URL fails fast. HS256/static-RS256 remain
available and the three modes are mutually exclusive.

---

## Phase 5 — Certificate renewal (currently a 7-day cliff)

Problem: device cert TTL is 7 days, renewal needs a fresh token, nothing issues one.

- [x] 5.1 Add `POST /v1/admin/devices/{id}/renew-token` (admin RBAC `devices:manage`)
- [x] 5.2 Add a gRPC `RenewCertificate` RPC authenticated by the existing device mTLS cert
- [x] 5.3 `CertificateRenewalMonitor` callback → call renew, persist new cert, hot-swap the channel
- [x] 5.4 Alert in the console when a cert is within 48h of expiry
- [x] 5.5 Test: renewal at 70% lifetime keeps the same device identity

**Done.** The gRPC `RenewCertificate` RPC already existed; this phase closes the
loop around it.

- **Admin API:** `POST /v1/admin/devices/{device_id}/renew-token` (manage
  permission) verifies the device exists, then issues a 15-minute single-use
  recovery token and installer command. Healthy agents do not need it.
- **Agent:** `CertificateStore` persists the issued certificate under
  `%ProgramData%\EndpointSecurityAgent\device-cert.pem` (or `Agent:CertificatePath`)
  so a restart no longer needs a consumed token. `CertificateRenewalClient`
  signs a CSR with the same TPM key and calls `RenewCertificate`; the callback
  persists the new cert, re-binds it to the TPM key (`ITpmProvider.AttachCertificate`),
  hot-swaps both gRPC channels, and emits `certificate.renewed` /
  `certificate.renewal_failed`. Failed binds fall back to token re-enrollment
  when a JTI is configured (simulator restarts).
- **Transport:** `AgentTransportOptions.ClientCertificate` carries the
  TPM-bound cert; the stream and audit sink rebuild their channels on renewal.
- **Console:** devices expose `certificate_expiry_urgent` (48h) alongside the
  existing 7-day flag; the list shows red `Renew · …`, the overview KPI switches
  to danger and says "renew within 48 hours".
- **Tests:** renewal keeps the device ID/enrollment time, rejects a different
  key/unknown device, revokes on DB failure, plus agent tests for the store,
  TPM binding, CSR contents, and failed renewal (126 passing).

---

## Phase 6 — Console / contract correctness

- [x] 6.1 Fix `EnrollDeviceModal` — replace the fake `endpoint-agent enroll …` command with real installer/env-var instructions
- [x] 6.2 Wire `rules.CompileForDevice` into policy distribution so per-device `Exempt` + domain overrides actually reach the agent
- [x] 6.3 Top-nav labels to spec: `dashboard` · `USB Approvals` · `Devices` · `Policies` · `Audit Log` (desktop already correct; mobile abbreviates by design)
- [x] 6.4 Verify Go↔TS `USBDevice` JSON field parity (Go `inventory.USBDeviceView` and TS `USBDevice` both expose the same 14 fields: `id`, `serial_number`, `vendor`, `model`, `capacity`, `label`, `access_mode`, `scope`, `scope_target`, `status`, `detected_device_id`, `detected_at`, `decided_at`, `decided_by`)
- [x] 6.5 Confirm audit insert accepts empty `DeviceID` → SQL `NULL device_id` (verified in `db.InsertAuditEvent`: empty id skips the device lookup and inserts `NULL`)

---

## Phase 7 — Packaging & operations

- [W] 7.1 Ship `Agent.UI` + `Agent.Watchdog` in the installer — publish script, Inno payload, and copy/registration now include all three exes; awaiting Windows VM verification
- [W] 7.2 Register the watchdog as a separate SCM service with mutual restart — `Agent.Watchdog` is now a real Windows service host supervising `EndpointSecurityAgent`; installer registers `EndpointSecurityAgentWatchdog` with recovery + peer-start; awaiting Windows VM verification
- [x] 7.3 Auto-update channel (signed manifest + version check) — `GetUpdateManifest` serves a canonical JSON release manifest signed with the org policy key; `-update-manifest-file` loads/validates it; the agent verifies the Ed25519 signature, checks org binding and outer-field parity, and compares semver against the running assembly version every 6h
- [W] 7.4 Sign the installer + binaries (`signtool`) — `deploy/windows/sign-release.ps1` signs every payload artifact and the installer with SHA-256 + an RFC 3161 timestamp, verifies each one with `signtool verify /pa /v`, cross-checks `Get-AuthenticodeSignature`, and fails the run if anything is left unsigned or unverified; the PFX password is never printed. Awaiting Windows VM verification against a real certificate and timestamp service
- [W] 7.5 Windows Event Log source registration in the installer — installer registers/removes `EndpointSecurityAgent` and `EndpointSecurityAgentWatchdog` idempotently; awaiting Windows VM verification

**The tray host and its named-pipe client are implemented** (`Agent.UI` +
`Agent.Core/Ipc/`). The UI used to be a console skeleton; it is now a
Windows Forms `WinExe` that runs at medium integrity in the user's session,
shows a notification-area icon, and reports the endpoint's protection state.

The service (SYSTEM, session 0) and the UI (medium integrity, user session)
have no other channel to each other, so the local named pipes are the whole
IPC surface:

- the **user pipe** (`endpoint_user_endpointagent`) is open to every
  authenticated user and answers read-only status commands only;
- the **admin pipe** (`endpoint_admin_endpointagent`) is Windows-only. Its DACL
  admits only SYSTEM and BUILTIN\Administrators, and the caller's token is
  checked (`RunAsClient` + `WindowsPrincipal`) before a privileged command
  runs. Elsewhere the pipe is not offered rather than handed to every local
  user.

The wire format is a 4-byte little-endian length prefix plus a UTF-8 JSON
body, with a hard frame-size limit so a broken peer cannot make the agent
allocate unbounded memory. The client has a bounded timeout and one retry,
because the service recycles the pipe instance after every request.

Acceptance: the tray icon appears at logon and shows the endpoint's state;
stopping the service turns it into the error icon and it recovers by itself.
Still open: the **per-user startup entry** (the UI currently starts from the
Start Menu shortcut only).

### Watchdog tamper / binary-hash monitoring — implemented

The watchdog no longer only watches process liveness:

- **`Agent.Service` writes a heartbeat** (`agent-heartbeat.json`, next to the
  binaries) every 5 seconds, with an atomic write so the watchdog never reads
  half a heartbeat. A service that is alive but has stopped writing its
  heartbeat is wedged, and the watchdog reports it as `HeartbeatTimeout`. The
  writer is its own hosted service, so it starts with the host, before
  enrollment.
- **The publisher pins the shipped binaries.** `scripts/publish-windows.sh` and
  `scripts/publish-windows.ps1` write `agent-integrity.json` with the SHA-256
  and size of `Agent.Service.exe`, `Agent.Watchdog.exe`, and `Agent.UI.exe`.
  `deploy/windows/sign-release.ps1` re-pins it after signing, because signing
  rewrites the executables.
- **`install-agent.ps1` verifies the payload before copying anything** into
  Program Files, so a corrupt or tampered payload is refused instead of being
  installed with a bad baseline.
- **The watchdog re-verifies the installed files every 5 minutes** and reports
  `BinaryModified`, `BinaryMissing`, `BinarySizeMismatch`, `BinaryUnreadable`,
  and `IntegrityCheckFailed` to the Application event log. A missing or
  malformed manifest is a finding, never "everything is fine". A finding is
  reported once and again only after it has cleared, so the log does not fill
  with the same line. The liveness and heartbeat alerts follow the same rule.
- **A deleted heartbeat file is reported too** (`HeartbeatMissing`): removing
  the file must not be a way to silence the check. A service that has never
  written one is only reported after a 30-second grace period, so a freshly
  installed agent that is still enrolling does not produce a false alarm.

What this does **not** prove: the manifest is an integrity baseline, not a
signature. An attacker who can write to the install directory can replace the
manifest as well. Per-file hashes inside the signed release manifest that the
control plane serves are still to be done.

Acceptance: replacing a pinned binary produces a `BinaryModified` alert within
5 minutes and the alert is not repeated every check. The .NET side is covered
by the ordinary test suite; the alert path needs the Windows VM.

---

## Phase 8 — Verification gate

- [x] 8.1 `dotnet test endpoint-agent/EndpointAgent.sln` (431 passing, 2026-12-05)
- [x] 8.2 `cd control-plane && go build ./... && go vet ./... && go test ./...` (passing via `make verify`)
- [x] 8.3 `cd admin-portal && npx tsc -b --noEmit && npm run build` (passing, 2026-11-30)
- [x] 8.4 `make contracts-lint` (OpenAPI + Protobuf valid, 2026-11-30)
- [ ] 8.5 End-to-end on a Windows VM: install → enroll → receive policy → block → audit row appears
- [x] 8.6 Commit with a clear message; keep `safe/eb5cb41` and `backup/worktree-nov30` intact

---

## Recommended order

1. **Phase 1** — small, testable here, unlocks everything else — **done**
2. **Phase 3.1–3.3** — makes the console look alive with real events — **done**
3. **Phase 2A** — the actual "block the machine" feature — **done**
4. **Phase 5** — stops devices silently dropping off after a week — **done**
5. **Phase 6** — cheap correctness wins — **done**
6. **Phase 2B/2C, 4, 7** — Windows-dependent, larger effort (2B and 2C are
   implemented and unit-tested; both still need the Windows VM)
7. **Phase 3.8** — violations projection — **done** (the one Phase 3 item that
   needed no Windows host)
8. **Done:** the real `AnchorSink` (S3 Object Lock, COMPLIANCE retention) and
   the SIEM exporter (`-anchor-sink=s3`, `-siem-url`), verified against a real
   Object Lock server with `make s3-integration`.
9. **Next:** the Windows VM verification sweep, then the remaining
   PKCS#11/HSM + WebAuthn adapters. See `you-know.md` §4 for the ordered list
   with the reason for each. (The WDAC agent allow-set, the `Agent.UI` tray
   host, the watchdog's tamper / binary-hash monitoring, the persistent
   device-group store, the anchor/SIEM wiring, the Kafka event bus,
   hierarchical policy targeting, and the AWS KMS envelope adapter are done.)

## Notes / gotchas

- The mock server (`admin-portal/mock-server.mjs`) is REST-only — it **cannot** enroll an agent. Agent work needs the Go control plane + PostgreSQL.
- `AgentWorker` selects its TPM provider through `TpmProviderFactory.Create(UseHardwareTpmOrDefault)`: the hardware-backed `WindowsTpmProvider` on Windows when a TPM 2.0 is present, `SimulatedTpmProvider` otherwise. The fallback is logged loudly; 4.5 still needs a TPM-equipped VM.
- `ApplyEngine` is wired into the service and `EnforcementAdapterFactory` picks the real adapters on Windows (WFP for the network; USB and WDAC behind the same native-behind-interface pattern). The adapters still fall back to the simulator on non-Windows hosts.
- `CompileForDevice` is wired into `policy.Service.CompiledForDevice` and delivered by `StreamPolicies`; persisted `db.Policy` assignments still exist but are no longer the delivery path.
- Working directory path contains spaces — quote it in every command.
