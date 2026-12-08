# Multi-Agent Chunked Implementation Workflow (`agent_workflow.md`)

**Purpose:** Model-agnostic, stateless execution & handoff protocol designed for **~100k-token model switches** (e.g., Gemini ↔ Claude ↔ Qwen ↔ Hermes).  
**Core Rule:** Never paste chat history when switching models. Each model reads **only** `project_core.md`, this `agent_workflow.md`, the current `STATE_HANDOFF.md`, and the specific files listed in the active chunk.

---

## 1. The 3-File Context Anchor (How 100k-Token Model Switching Works)

To keep working context under **~15k tokens at boot** (leaving ~85k+ tokens for deep coding and debugging), all agents exchange data strictly through **three repository-root files** plus **locked interface contracts**:

1. **`project_core.md`** *(Static Truth)* — Architecture, security rules, threat model, and acceptance gates.
2. **`agent_workflow.md`** *(Execution Map)* — This file: chunk definitions, role assignments, and verification gates.
3. **`STATE_HANDOFF.md`** *(Mutable Baton)* — Overwritten at the end of every chunk by the outgoing agent. Contains *only* the current state, locked contracts, file paths modified, and the exact next chunk ID.

### Context Budget Rule
- **Target per Chunk:** 15k–45k tokens total (boot + code + tests).
- **Hard Stop Trigger:** If an agent session approaches **75k–85k tokens** or finishes a chunk's Verification Gate, it **MUST** stop, write `STATE_HANDOFF.md`, and yield to a fresh model session.

---

## 2. Standard `STATE_HANDOFF.md` Exchange Schema

Every agent **must** end its chunk by updating `STATE_HANDOFF.md` using this exact structure:

```markdown
# STATE_HANDOFF

- **Last Completed Chunk:** CHUNK-X.Y (Title)
- **Completed By Role:** ROLE-XX (Model Name / Session Date)
- **Next Active Chunk:** CHUNK-A.B (Title)
- **Assigned Role for Next Chunk:** ROLE-YY

## Locked Contracts & Artifacts (Do Not Break)
- `contracts/proto/device.proto` — v1.0 (sha256: <hash>)
- `contracts/openapi/admin.yaml` — v1.0
- DB Migration Applied: `migrations/0001_init_rls.sql`

## Files Created / Modified in Last Chunk
- `path/to/file1.go` — Brief 1-line summary
- `path/to/file1_test.go` — Unit tests passing

## Verification Gate Output
- Command: `go test ./...` (or `dotnet test`)
- Result: PASS (42/42 tests, 0 warnings)

## Open Blockers / Watchouts for Next Agent
- None (or exact 1-2 line constraint)
```

---

## 3. Cold-Start Boot Prompt (Copy-Paste on Every Model Switch)

When you switch to a new model (after 100k tokens or between chunks), open a fresh chat and paste **only** this prompt alongside `project_core.md`, `agent_workflow.md`, and `STATE_HANDOFF.md`:

```text
You are assuming the character role specified under "Assigned Role for Next Chunk" in `STATE_HANDOFF.md`.
Read `project_core.md` (for architectural rules & security constraints), `agent_workflow.md` (for your chunk's exact scope and verification gate), and `STATE_HANDOFF.md` (for the current state and locked contracts).
Do NOT ask for prior chat history. Execute ONLY the "Next Active Chunk" in `STATE_HANDOFF.md`, run its Verification Gate, and update `STATE_HANDOFF.md` when finished.
```

---

## 4. Step-by-Step Chunked Implementation Plan

### Epic 0: Repository Skeleton & Locked Contracts (Foundation)

| Chunk ID | Role | Scope & Deliverables | Inputs to Read | Verification Gate |
| :--- | :--- | :--- | :--- | :--- |
| **CHUNK-0.1** | `ROLE-ARCH` | Create monorepo layout (`/control-plane`, `/endpoint-agent`, `/contracts`, `/deploy`, `/tests`), ADR-001 (Cell + RLS + Per-Org DEK), and CI lint config. | `project_core.md` | Directory tree exists; `git status` clean; ADR-001 committed. |
| **CHUNK-0.2** | `ROLE-ARCH` | Define Protobuf & OpenAPI contracts: Enrollment (`MakeCredential`/`ActivateCredential`), Policy Bundle (Ed25519 envelope + `version_epoch`), Telemetry/Audit event schemas. | `project_core.md`, `CHUNK-0.1` tree | `buf lint` / `protoc` compiles cleanly to Go and C# stubs with 0 warnings. |
| **CHUNK-0.3** | `ROLE-PKI` | Define X.509 certificate profiles (Root, Org Intermediate, 7-day Device mTLS, Ed25519 Policy Signing) and KMS/HSM interface abstraction. | `contracts/`, `project_core.md` (§4.2) | PKI interface unit tests pass using mock software HSM; cert extensions validated. |

---

### Epic 1: Control Plane Core & PKI (Phase 1)

> **Chunk numbering note:** CHUNK-0.4 was inserted after CHUNK-0.3 to deliver the end-to-end control-plane vertical slice (schema, RLS, gRPC services, policy signing/encryption). The CHUNK-1.x rows below are the remaining hardening/extensions and assume CHUNK-0.4 is complete.

| Chunk ID | Role | Scope & Deliverables | Inputs to Read | Verification Gate |
| :--- | :--- | :--- | :--- | :--- |
| **CHUNK-0.4** | `ROLE-CP` | Control Plane Core Services: RLS migrations (`organizations`, `devices`, `policies`, `enrollment_tokens`, `audit_events`, `policy_assignments`, `certificates`), transactional tenant context, gRPC Enrollment/Policy/Audit handlers, Ed25519 policy signing, per-org DEK envelope encryption, and mTLS org/device extraction. | `project_core.md` (§4.1), `contracts/`, `CHUNK-0.3` | `go build/vet/test`; PostgreSQL integration: no-context query returns 0 rows, cross-org write rejected, token replay/cross-org use denied, policy ciphertext at rest, audit UPDATE/DELETE rejected. |
| **CHUNK-1.1** | `ROLE-CP` | RLS regression/fuzz harness and migration hardening (100-org cross-tenant fuzzing, connection-pool context-leak checks). Schema itself is delivered by CHUNK-0.4. | `project_core.md` (§4.1.B), `control-plane/migrations` | Automated fuzz harness reports 0 cross-org rows/leaks across 10,000 requests. |
| **CHUNK-1.2** | `ROLE-CP` | API Gateway (Envoy config) + AuthN/AuthZ middleware: split OIDC JWT route (`/v1/admin/*`) vs. mTLS device route (`/v1/device/*`) with Gateway-signed internal assertion. | `project_core.md` (§4.1.A), `CHUNK-0.4` | Integration test: spoofed `X-Org-Id` header is stripped; invalid client cert returns `403`. |
| **CHUNK-1.3** | `ROLE-PKI` | TPM `MakeCredential`/`ActivateCredential` attestation + admin enrollment-token issuance API. Token consumption, uniqueness, and CSR-bound issuance are delivered by CHUNK-0.4. | `CHUNK-0.3`, `CHUNK-0.4`, `contracts/` | Unit + integration test: simulated TPM EK/AK enrolls once; token replay fails with `409/401`; CSR key must be TPM-resident. |
| **CHUNK-1.4** | `ROLE-CP` | Policy engine extensions: rule compiler/targeting APIs and device-assignment management. Canonical compiler, monotonic epoch, Ed25519 signing, and DEK encryption are delivered by CHUNK-0.4. | `CHUNK-0.3`, `CHUNK-0.4` | Test: v1 → v2 targeting, signature verification passes, tampered payload fails verification. |
| **CHUNK-1.5** | `ROLE-CP` | Connection Manager (persistent gRPC/HTTP2 outbound stream handler with jittered reconnect) + Immutable Audit Log anchoring (SHA-256 Merkle tree, external sink, `403` on `DELETE`). Basic stream RPCs and append-only storage are delivered by CHUNK-0.4. | `CHUNK-1.2`, `CHUNK-1.4` | 100 simulated streams receive policy push `< 5s`; tampering with an audit row breaks Merkle verification; `DELETE /v1/admin/audit` returns `403`. |

---

### Epic 2: Windows Endpoint Agent, TPM & Enforcement (Phase 1 + Phase 3 Core)

| Chunk ID | Role | Scope & Deliverables | Inputs to Read | Verification Gate |
| :--- | :--- | :--- | :--- | :--- |
| **CHUNK-2.1** | `ROLE-EP` | `.NET 8` solution skeleton (`Agent.Core`, `Agent.Service`, `Agent.Watchdog`, `Agent.UI`, `Agent.Tests`) + TPM 2.0 wrapper (NCrypt/TBS keygen, `ActivateCredential`, NV-Index `version_epoch`). | `project_core.md` (§4.2, §4.3), `contracts/` | `dotnet test`: TPM simulator/mock proves non-exportable keygen and NV-Index rollback rejection. |
| **CHUNK-2.2** | `ROLE-EP` | mTLS gRPC/HTTP2 Client + Enrollment bootstrap + Jittered reconnect + 70%-lifetime certificate auto-renewal. | `CHUNK-2.1`, `CHUNK-1.3`, `CHUNK-1.5` | End-to-end test against local Control Plane: device enrolls, receives cert, opens stream. |
| **CHUNK-2.3** | `ROLE-EP` | Policy Validator (Ed25519 + TPM NV-Index monotonicity), DPAPI/TPM-sealed Offline Cache, monotonic offline TTL (`GetTickCount64` + fail-closed), and SQLite WAL 100MB bounded queue. | `CHUNK-2.1`, `contracts/` | Tests: older signed policy rejected; clock rollback does not reset 14-day TTL; queue caps at 100MB retaining Critical alerts. |
| **CHUNK-2.4** | `ROLE-EP` | Transactional Apply Engine (Dry-Run → Commit → Rollback) + Enforcement Adapters: WFP Network Allow-List, USB/Removable Storage (`WriteProtect=1`/eject), WDAC/AppLocker adapter. | `CHUNK-2.3` | Dry-run failure rolls back cleanly without locking out Control Plane connectivity; adapter unit tests pass. |
| **CHUNK-2.5** | `ROLE-EP` | Split Named Pipe IPC (`agent_user` vs. `agent_admin` with `ImpersonateNamedPipeClient` + SID checks) + Separate `Agent.Watchdog` service (binary hash check, SCM recovery, tamper alerts). | `project_core.md` (§4.3.1–2), `CHUNK-2.1` | Standard user cannot call `TriggerSync`; Watchdog detects simulated `Agent.Service` kill `< 10s`. |

---

### Epic 3: Multi-Tenancy, Event Bus & Admin Portal (Phase 2)

| Chunk ID | Role | Scope & Deliverables | Inputs to Read | Verification Gate |
| :--- | :--- | :--- | :--- | :--- |
| **CHUNK-3.1** | `ROLE-CP` | Per-org Kafka/Pulsar topics + Event Bus producer/consumer + Alerting deduplication & correlation service. | `project_core.md` (§4.1.B), `CHUNK-1.5` | Cross-org topic ACL test fails closed; duplicate tamper alerts within 60s collapse cleanly. |
| **CHUNK-3.2** | `ROLE-CP` | Custom RBAC + Hierarchical Device Groups + Admin Portal (React + TS) with OIDC/WebAuthn MFA login and policy/device views. | `CHUNK-1.2`, `CHUNK-1.4` | E2E Playwright/API test: Viewer role cannot push policy (`403`); Admin can target specific group. |
| **CHUNK-3.3** | `ROLE-RED` | Multi-Tenant Isolation & Scale Test Suite: automated RLS fuzzing across 100 simulated orgs + 10k devices/org load generator. | `CHUNK-1.1`–`3.2` | 0 cross-org data leaks across 10,000 fuzzed requests; p99 policy push `< 60s`. |

---

### Epic 4: Hardening, Enterprise & Chaos/Red-Team Gates (Phase 3 & 4)

| Chunk ID | Role | Scope & Deliverables | Inputs to Read | Verification Gate |
| :--- | :--- | :--- | :--- | :--- |
| **CHUNK-4.1** | `ROLE-PKI` | External Audit Merkle Root anchoring (S3 Object Lock WORM + SIEM CEF/JSON exporter) + Delta CRL / OCSP stapling for offline policy key revocation. | `project_core.md` (§3.7, §4.1.C), `CHUNK-1.5` | Tampering with 1 DB audit row breaks Merkle root verification against WORM anchor. |
| **CHUNK-4.2** | `ROLE-CP` | Enterprise integrations: SCIM 2.0 user/group provisioning, GitOps policy-as-code PR sync, Dual-Approval Break-Glass workflow. | `CHUNK-3.2` | Break-glass requires 2 distinct WebAuthn approvals and emits Critical SIEM alert. |
| **CHUNK-4.3** | `ROLE-RED` | Deployment & DR: Helm charts + Terraform + Air-Gapped Self-Hosted bundle (Customer HSM hook) + Cross-region DR failover runbook. | `project_core.md` (§4.4) | DR drill achieves `RTO < 4h, RPO < 1h`; air-gap bundle deploys with 0 internet calls. |
| **CHUNK-4.4** | `ROLE-RED` | Final Chaos, Fuzzing & Soak Gate: 100k-iteration Named Pipe IPC fuzzer, service-kill/binary-mod/clock-skew/Safe-Mode chaos tests, 100k-device cell stress + 7-day soak. | All components | IPC fuzzer = 0 crashes; tamper alerts `< 60s`; 100k rotation `< 5 min`; 0 Critical/High findings. |
