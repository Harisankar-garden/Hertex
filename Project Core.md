# Project Core: Multi-Tenant Zero-Trust Endpoint Security & Management Platform

**Document Role:** Canonical Problem Statement, Architectural Audit, & Deep-Depth Technical Specification  
**Version:** 2.0 (Audited & Corrected)  
**Date:** 2026-11-20  
**Target Stack:** Cloud Control Plane (Go/Rust microservices, Envoy/NGINX Gateway, PostgreSQL + RLS, Kafka/Pulsar, KMS/HSM) + Windows Endpoint Agent (.NET 8 / C++ / Rust native interop, TPM 2.0, WFP, WDAC)

---

## 1. Assigned Senior Engineering Character Roles

To maintain strict separation of concerns across architecture, implementation, and security review, all work on this platform is governed by five senior specialist roles:

| Role ID | Title | Core Responsibility | Sign-Off Authority |
| :--- | :--- | :--- | :--- |
| **ROLE-ARCH** | Principal Security & Systems Architect | Threat modeling, trust boundaries, cryptographic protocols, multi-tenant isolation, and cross-plane contracts | Architecture Decision Records (ADRs), API/Proto schemas |
| **ROLE-PKI** | Staff Cryptography & Identity Engineer | TPM 2.0 attestation, X.509 lifecycle, per-org Intermediate CA, HSM/KMS integration, Ed25519 policy signing, Merkle audit anchoring | PKI hierarchy, enrollment challenge, revocation |
| **ROLE-CP** | Staff Distributed Systems Engineer (Control Plane) | API Gateway, mTLS/OIDC AuthZ split, gRPC/WebSocket connection manager, PostgreSQL RLS, Kafka per-org topics, Policy Engine | Control Plane services, scale & backpressure gates |
| **ROLE-EP** | Principal Windows Endpoint Engineer | Session 0 service, ELAM/PPL Watchdog, TPM NV-Index/PCR sealing, Named Pipe IPC, WFP firewall, USB/WDAC enforcement | Endpoint agent, offline cache, OS-level stability |
| **ROLE-RED** | Lead DevSecOps, Chaos & Red-Team Engineer | Fuzzing (IPC/parsers), chaos testing (clock skew, service kill, binary mod), pen-test gates, CI/CD & Helm/air-gap packaging | Phase acceptance gates, security release sign-off |

---

## 2. Problem Statement

Organizations managing distributed Windows endpoints (ranging from 100-seat studios to 100,000+ device enterprises) need **continuous, tamper-evident security policy enforcement** (network allow-listing via WFP, removable storage control, and application control via WDAC/AppLocker) across both **online** and **extended offline** environments.

Existing solutions fail in one of three ways:
1. **Single-Tenant / Local-Only Fragility:** Local configuration files (`config.json`) without cryptographic signing or central telemetry allow local administrators or malware to silently disable enforcement, roll back policies, or tamper with logs.
2. **Naive Multi-Tenancy:** Shared cloud control planes that rely solely on application-layer `org_id` checks risk catastrophic cross-tenant data leakage, shared blast radius on CA compromise, and "noisy neighbor" outages.
3. **Unrealistic "Unbreakable" Claims:** Endpoint agents that claim to be invincible against local `SYSTEM`/Admin attackers fail when a privileged user kills the service, hooks callbacks, or rolls back the system clock.

**Objective:** Build a **Multi-Tenant Zero-Trust Endpoint Management Platform** (supporting both Multi-Tenant SaaS and Air-Gapped Self-Hosted deployments) that provides:
- Hardware-rooted per-device identity (TPM 2.0) and mutual TLS (mTLS).
- Cryptographically isolated organizations (per-org Intermediate CA, per-org DEKs, PostgreSQL RLS, isolated event streams).
- Honest **detect-and-contain** endpoint security (external PPL Watchdog, TPM monotonic counters, fail-closed offline enforcement).
- Tamper-evident, externally anchored audit logging.

---

## 3. Architectural Audit: Drawbacks & Corrections from v1.0 Diagram

A full security and systems audit of `multi-tenant-endpoint-architecture.html` (v1.0) uncovered **10 critical architectural, cryptographic, and operational flaws** that must be corrected before implementation begins.

| # | Flaw in v1.0 Architecture | Security / Operational Risk | Corrected v2.0 Solution |
| :--- | :--- | :--- | :--- |
| **1** | **Enrollment Token Replay & Weak TPM Binding:** One-time JWT (24h TTL) with CSR validation only. | An attacker who intercepts a 24h enrollment JWT can enroll a rogue VM before the real endpoint does; CSR alone does not prove the key lives in a hardware TPM. | Use short-lived single-use `jti`-tracked tokens (15–60 min TTL) + **TPM 2.0 `MakeCredential` / `ActivateCredential` challenge** proving the CSR key is bound to the hardware Endorsement Key (EK). |
| **2** | **mTLS Termination & AuthZ Confusion:** API Gateway terminates mTLS while `AuthZ Service` only mentions "JWT Validation". | Downstream services cannot trust `X-Org-Id` headers if not cryptographically bound; mixing human OIDC JWTs and device mTLS certs in one validator invites auth bypass. | **Split AuthN:** Human Admin Portal uses OIDC/SAML + WebAuthn MFA (JWT). Device Agents use mTLS X.509. Gateway strips untrusted headers, verifies cert chain against Org Intermediate CA, and mints a short-lived **Gateway-signed internal assertion (SPIFFE/EdDSA)** carrying verified `org_id` + `device_id`. |
| **3** | **Org Isolation vs. Cost/Scale Contradiction:** Diagram duplicates entire microservices, Kafka, and PostgreSQL (`RLS`) per org, while claiming 100 orgs × 10k devices = 1M devices, yet P4 tests only 100k. | Running 100+ dedicated DB/Kafka clusters is financially unviable for SaaS; RLS is redundant if DBs are already physically separate. Scale numbers conflict (1M vs 100k). | Adopt **Cell-Based Multi-Tenancy** (100k devices/cell, 10 cells = 1M). Within a cell: shared stateless compute, **PostgreSQL with `FORCE ROW LEVEL SECURITY`** + per-org KMS/HSM **Data Encryption Keys (DEKs)**, and per-org Kafka topics. Dedicated physical isolation is an Enterprise/Self-Hosted tier. |
| **4** | **Direct Device-to-Event-Bus Arrow & Impossible Push:** Diagram draws `Event Queue -> Event Bus` bypassing the API Gateway, and assumes cloud can "push" to endpoints behind NAT. | Devices talking directly to Kafka/Pulsar destroys the DMZ/perimeter; inbound push to NATed corporate laptops fails. | **All** device traffic enters via API Gateway (mTLS). For low-latency policy/revocation "push", the agent maintains an **outbound persistent gRPC/HTTP2 mTLS stream** to a Connection Manager, with **jittered reconnect** to prevent thundering-herd outages. |
| **5** | **Offline Clock-Skew & Fail-Open Ambiguity:** 14-day offline TTL relies on wall-clock time and never specifies what happens on expiration. | A local admin can disconnect the network and roll back the Windows system clock to extend the 14-day cache indefinitely. Fail-open on expiry creates a trivial bypass. | Track offline duration using **TPM monotonic counters + OS monotonic uptime (`GetTickCount64`)** anchored to signed server UTC. On TTL expiry, **fail-closed** (keep last-valid restrictive policies active, block new allowances, emit `OFFLINE_TTL_EXPIRED` on reconnect). |
| **6** | **Offline Policy Rollback Vulnerability:** Signed policy stored in AES-encrypted `Offline Cache` on disk. | An attacker can replace the cache file with an older (still validly signed) v1 policy file to downgrade security rules. | Store the **minimum accepted `policy_epoch` / monotonic version** in a **TPM NV-Index** (or TPM-sealed state), rejecting any policy with `version < nv_epoch` regardless of valid Ed25519 signature. |
| **7** | **Bloom Filter False Positives for Offline Revocation:** Phase 3 proposes a Bloom filter on endpoints for offline revocation checks. | Bloom filters have non-zero false-positive rates—a false positive offline will falsely treat a valid policy signing key or device as revoked, causing self-DoS. | **Drop Bloom filters.** Endpoints only validate **Policy Signing Keys** (<100 certs total), which fit in a **<10 KB signed Delta CRL / OCSP staple**. Device-to-cloud revocation happens server-side at the API Gateway via short-lived certs (24h–7d) + real-time CRL/Redis lookup. |
| **8** | **Watchdog Inside Agent & Broken IPC ACLs:** `Watchdog` is drawn inside the Agent box; `Admin UI (Medium IL)` mixes user consent + admin ops on one pipe with `Admin Group` ACL. | If the agent is killed or compromised, an internal watchdog dies too. Standard users at Medium IL cannot connect to an Admin-ACL pipe for "Approval Requests", or else opening the ACL exposes admin commands to standard users. | Run **Watchdog as a separate OS service** (Protected Process Light / PPL + SCM recovery) with mutual heartbeat. **Split Named Pipes:** `\\.\pipe\agent_user_{id}` (narrow read-only status + user-consent requests, strict schema + rate limit) and `\\.\pipe\agent_admin_{id}` (`ImpersonateNamedPipeClient` + verified `BUILTIN\Administrators` SID). |
| **9** | **Customer HSM Diagram Crossing & Unanchored Merkle Tree:** SaaS Control Plane connects directly to Customer On-Prem HSM; Audit Log Merkle tree has no external anchor. | Cross-network HSM signing adds latency/outage risk; an attacker with Control Plane DB access can rewrite logs and recompute the entire Merkle tree. | In SaaS, use **Cloud KMS/HSM** (with optional BYOK); reserve direct Customer HSM root signing for **Self-Hosted / Air-Gapped**. Periodically **anchor the Audit Merkle Root** to an immutable external sink (S3 Object Lock WORM + Customer SIEM). |
| **10** | **HTML/SVG & Safe-Mode Omissions:** Diagram has overlapping paths, out-of-bounds legend badges, unescaped `<` in XML (`RTO<4h`), and omits Windows Safe Mode. | Windows Safe Mode disables standard third-party services, bypassing WFP/USB enforcement completely. | Fix SVG layout/escaping in any updated diagrams; enforce **Safe Mode persistence** (boot-start ELAM/driver or immediate tamper-on-boot detection via TPM PCR7/PCR11 attestation). |

---

## 4. Deep-Depth Solution Architecture

### 4.1 Control Plane (Multi-Tenant SaaS & Cell Architecture)

#### A. Perimeter & AuthN/AuthZ Split
1. **API Gateway (Envoy Proxy):**
   - Enforces **TLS 1.3 only** (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`).
   - **Device Route (`/v1/device/*`):** Requires mTLS client certificate. Verifies chain against the tenant's Intermediate CA, checks short-lived cert revocation cache (Redis/CRL), strips any client-supplied `X-Org-Id` / `X-Device-Id` headers, and injects a **Gateway-signed EdDSA internal token** containing `{org_id, device_id, cert_serial, cell_id}`.
   - **Admin Route (`/v1/admin/*`):** No device mTLS; routes to OIDC/SAML + WebAuthn MFA validated JWTs.
2. **Connection Manager (Edge gRPC/HTTP2):**
   - Maintains persistent outbound bidirectional streams from online devices for sub-60s policy push and revocation notifications.
   - Enforces **randomized jitter (0–30s)** on reconnects and token-bucket rate limiting per `org_id` to absorb fleet-wide reconnect storms.

#### B. Tenant Isolation & Storage
- **Cell-Based Scaling:** Each cell supports up to **100,000 devices** (10 cells = 1M devices).
- **PostgreSQL + `FORCE ROW LEVEL SECURITY`:**
  - Every table containing tenant data includes `org_id UUID NOT NULL`.
  - Every DB session executes `SET LOCAL app.current_org_id = '<verified_org_id>'` inside a transaction; RLS policies reject any query lacking a matching `org_id`.
- **Envelope Encryption:** Sensitive fields (policy payloads, enrollment secrets, audit exports) are encrypted with **per-org Data Encryption Keys (DEKs)** wrapped by KMS/HSM, enabling cryptographic tenant deletion ("crypto-shredding").
- **Event Bus (Kafka/Pulsar):** Per-org logical topics or `org_id`-partitioned topics with strict ACLs and dead-letter queues (DLQs) for SIEM export.

#### C. Immutable Audit Log & External Anchoring
- Append-only PostgreSQL partition / log store (`REVOKE UPDATE, DELETE` at DB role level; `DELETE` HTTP endpoints return `403 Forbidden`).
- Events are chained into a **SHA-256 Merkle Tree** per organization.
- Every 5 minutes (or 1,000 events), the **Signed Merkle Root** is exported to:
  1. Immutable WORM storage (S3 Object Lock in Compliance Mode).
  2. Customer SIEM (Splunk / Microsoft Sentinel via CEF/JSON).

---

### 4.2 PKI, Identity & Policy Signing

1. **Certificate Hierarchy:**
   - **SaaS:** Platform Offline Root CA → Per-Cell/Per-Org Intermediate CA (stored in Cloud HSM) → Short-lived Device mTLS Certs (7-day TTL, auto-renewed at 70% lifetime).
   - **Self-Hosted:** Customer HSM holds Root CA → Signs Platform Intermediate CA → Device Certs.
2. **Hardware-Bound Enrollment Flow:**
   1. Admin generates a single-use **Enrollment Token** (`jti`, `org_id`, 30-min TTL).
   2. Endpoint Agent generates a **non-exportable ECDSA-P256 keypair inside TPM 2.0** (`NCryptCreatePersistedKey` / TPM2_Create) and collects its **EK Certificate** + **AK**.
   3. Agent sends `Enrollment Token` + `EK/AK` + `CSR` to Enrollment Service.
   4. Enrollment Service verifies `jti` (atomically marks used in Redis/PG), issues a **TPM `MakeCredential` challenge** encrypted to the device's EK.
   5. Agent solves `ActivateCredential` inside the TPM, proving hardware residency, and receives its **Org-scoped mTLS Certificate**.
3. **Policy Signing & Monotonicity:**
   - Policies are compiled to canonical JSON/Protobuf, stamped with `{org_id, policy_id, version_epoch (uint64), issued_at, expires_at}`, and signed with the **Org Ed25519 Policy Signing Key**.

---

### 4.3 Windows Device Plane (Endpoint Agent & Enforcement)

1. **Process & Service Architecture:**
   - **`EndpointAgent.Service` (Session 0, `NT AUTHORITY\SYSTEM`, PPL-protected):** Core mTLS client, policy validator, offline cache, SQLite WAL event queue, and enforcement orchestrator.
   - **`EndpointAgent.Watchdog` (Separate Session 0 Service, PPL + ELAM):** Monitors `EndpointAgent.Service` binary hash (Authenticode + SHA-256), service state, and registry/ACL integrity. Configured with Windows SCM auto-restart (`sc failure`). Emits tamper events independently if the main agent is killed or modified.
   - **`EndpointAgent.UI` (User Session, Medium IL):** Tray/status UI with zero privileges.
2. **Split Named Pipe IPC:**
   - **User Pipe (`\\.\pipe\endpoint_user_{org_hash}`):** Accessible to `Authenticated Users`. Supports only `GetStatus`, `GetLastSyncTime`, and `SubmitApprovalRequest` (strictly schema-validated, max 4KB payload, rate-limited).
   - **Admin Pipe (`\\.\pipe\endpoint_admin_{org_hash}`):** ACL restricted to `SYSTEM` + `BUILTIN\Administrators`. Server calls `ImpersonateNamedPipeClient` + `CheckTokenMembership` before executing `TriggerSync` or `RunDiagnostics`.
3. **Offline Cache, Anti-Rollback & Time Skew:**
   - Encrypted at rest with **DPAPI + TPM PCR binding** (or AES-256-GCM key sealed to TPM).
   - **Anti-Rollback:** Last-applied `version_epoch` is written to a **TPM NV-Index**. Any policy with `version_epoch <= stored_epoch` is rejected.
   - **Anti-Time-Skew:** Offline TTL (default 14 days, configurable 1–30 days) is measured via **OS monotonic tick count (`GetTickCount64`) + TPM Clock/ResetCount**, not just Windows wall-clock time. On TTL expiry, enforcement **fails closed** (retains all active blocks).
4. **SQLite WAL Bounded Event Queue:**
   - Stores compliance, USB, firewall, and tamper events locally when offline.
   - Hard cap at **100 MB** with priority retention (Critical tamper/security alerts never evicted by noisy info logs).
5. **Enforcement Adapters (Transactional: Dry-Run → Commit → Rollback on Failure):**
   - **Network:** Windows Filtering Platform (WFP) callouts/filters enforcing allow-list outbound rules (always permitting Control Plane IP/FQDN + DNS/DHCP).
   - **Removable Storage:** Device installation/mount interception + `WriteProtect=1` / selective VID-PID allow-listing.
   - **Application Control:** **WDAC (Windows Defender Application Control)** / AppLocker (replacing deprecated SRP).

---

### 4.4 Honest Threat Model & Phase Acceptance Gates

**What Local Admin / Physical Attacker CAN Do:**
- Stop services (if PPL is bypassed via kernel exploit), boot into another OS, or attempt physical TPM bus sniffing (without Secure Boot + BitLocker).

**What We DETECT (< 60s online, or immediately on next attestation):**
- Service stop/kill, binary hash mismatch, unauthorized key access attempt, policy version rollback attempt, system clock skew (> 5 min drift vs. TPM/server), and Secure Boot / PCR measurement mismatch.

**What We LIMIT (Blast Radius):**
- Per-device non-exportable keys (no shared fleet secret), 7-day cert TTL, strict org namespace + RLS + per-org DEK isolation, and server-side revocation.

**Acceptance Gates:**
- **Phase 1 (Foundation, M1–M3):** 100 devices enroll (with TPM `ActivateCredential`) → receive Ed25519 policy → report compliance in `< 5 min`; policy rotation v1→v2 `< 60s`; audit `DELETE` returns `403`.
- **Phase 2 (Multi-Tenancy, M4–M6):** Zero cross-org leakage under automated RLS fuzzing; 10k devices/org × 100 orgs capacity validated per cell; 3rd-party pen-test = 0 Critical/High.
- **Phase 3 (Hardening, M7–M9):** 14-day offline enforcement survives clock rollback; tamper alerts `< 60s`; Named Pipe IPC fuzzing (100k iterations) = 0 crashes; Red Team = 0 Critical.
- **Phase 4 (Enterprise, M10–M12):** Self-hosted Helm + air-gap bundle + Customer HSM; DR failover `RTO < 4h, RPO < 1h`; 100k device/cell rotation `< 5 min`; SOC2/ISO/FedRAMP readiness.
