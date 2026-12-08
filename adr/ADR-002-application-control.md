# ADR-002: Application Control via Windows Defender Application Control (WDAC)

## Context
Phase 2C of `AGENT_TODO.md` requires a native application-control adapter behind
`IEnforcementAdapter` (`endpoint-agent/Agent.Core/Enforcement/IEnforcementAdapter.cs`).
The agent already receives a signed `PolicyDocument` whose `AppControlPolicy`
carries `Enabled`, `AllowedPublishers`, `AllowedHashes`, `AllowedProcesses`,
`BlockedProcesses` and `AuditOnly`. Enforcement is currently simulated
(`SimulatedAppControlAdapter`); `EnforcementAdapterFactory` is the swap point.
Two Windows mechanisms are candidates: WDAC (Code Integrity, driven by
`CiTool.exe`) and AppLocker.

The decision must fit the existing Dry-Run → Apply → Rollback contract, the
Ed25519-signed policy pipeline (`PolicyValidator` → `PolicyBundleDecoder` →
`PolicyApplier` → `ApplyEngine`), and the Windows-VM gate (Phase 8.5).

**Assumption:** endpoints are Windows 10 1903+/Windows 11 or Server 2016+; the
agent runs as `LocalSystem`; bundles are signature-verified before
`ApplyEngine.Apply` is called.

## Decision
Adopt **WDAC** as the application-control backend. Implement one
`WindowsWdacAdapter : IEnforcementAdapter`, selected by
`EnforcementAdapterFactory` on Windows, with the simulator retained for
non-Windows development. AppLocker is rejected as the primary mechanism.

WDAC wins because it enforces in the kernel (Code Integrity), is available on
Pro as well as Enterprise/Education and Server, needs no extra service, uses a
GUID/versioned signed policy that can be updated and removed atomically, has a
native audit mode, and is Microsoft's recommended strategic application-control
mechanism (AppLocker remains supported but is no longer the recommended path).

## Comparison

| Criterion | WDAC (`CiTool`) | AppLocker |
| --- | --- | --- |
| Edition / SKU | Win10 1903+, Win11, Server 2016+; Pro, Enterprise, Education (some features Enterprise-only) | Enterprise / Education only; not Pro/Home |
| Enforcement point | Kernel Code Integrity (user + kernel mode) | User-mode `AppIDSvc` plus kernel driver |
| Policy format / signing | `.cip` signed with PKCS#7/Authenticode; policy GUID + version | XML via GPO/Intune/CSP; no native signing |
| Publisher rules | Signer rules: subject, issuer, PCA, EKU, file version | Publisher rules (Enterprise only) |
| Hash rules | SHA-256 flat/file hash | SHA-256 file hash |
| Path rules | Filepath rules | Path rules |
| Audit-only | Rule option `Enabled:Audit Mode` | Enforcement mode "Audit only" |
| Rollback | `CiTool --remove-policy <guid>`, or re-apply prior `.cip`; multiple policies coexist (1903+) | Restore prior XML and refresh policy |
| Update / rotation | Stable GUID, increment version, re-sign | Replace XML |
| Testability | Pro VM, `CiTool --list-policies`, CodeIntegrity event log | Enterprise VM, `AppIDSvc`, AppLocker event logs |
| Operational deps | None beyond Code Integrity | `AppIDSvc` must be running |

## Mapping to the existing adapter
`IEnforcementAdapter` remains unchanged: `Name`, `string? DryRun(PolicyDocument)`,
`void Apply(PolicyDocument)`, `void Rollback(PolicyDocument)`.

| Policy field / condition | WDAC behaviour |
| --- | --- |
| `Enabled = false` | `DryRun` no-op; `Apply` removes the product policy if present |
| `Exempt = true` | Adapter no-ops (`PolicyApplier` already short-circuits; defensive) |
| `AllowedPublishers` | WDAC signer rules |
| `AllowedHashes` | SHA-256 file/hash allow rules |
| `AllowedProcesses` | Filepath/file allow rules (interim: resolve process name to path) |
| `BlockedProcesses` | Explicit deny rules |
| `AuditOnly` | `Enabled:Audit Mode`; log-only, no block |

**DryRun** must verify the OS build/SKU, `CiTool.exe` availability, admin
rights, and the policy-signing certificate; generate a candidate XML in a temp
directory; and reject any policy that lacks the mandatory allow set (Microsoft
signers, the agent install path, and its runtime) so the machine cannot be
locked out. It must never install the policy.

**Apply** writes the signed `.cip` under
`%ProgramData%\EndpointSecurityAgent\wdac\`, records the prior policy list and
product GUID for rollback, then runs `CiTool --update-policy <cip>`.

**Rollback** removes the product policy with `CiTool --remove-policy <guid>` or
re-applies the recorded prior `.cip`; it is best-effort and idempotent (missing
policy is success), matching `ApplyEngine`'s reverse-order rollback contract.

### Phase 2C tasks
- **2C.2** — build the WDAC XML from `AllowedPublishers`/`AllowedHashes`,
  compile/sign the `.cip`, and apply it. **Gap:** the control plane's
  `rules.Application` currently carries only `id`, `name`, `process`,
  `category`, `allowed`, and `PolicyBundleDecoder` never populates
  `AllowedPublishers`/`AllowedHashes`. Either extend the rule schema first, or
  map `AllowedProcesses`/`BlockedProcesses` to filepath rules as the interim
  path.
- **2C.3** — map `AuditOnly` to `Enabled:Audit Mode` and emit
  `application.blocked` only in enforce mode. **Gap:** the decoder does not set
  `AuditOnly` today; a rule-document field or agent config flag is required.
- **2C.4** — snapshot the prior WDAC state in `DryRun`/`Apply` and restore it in
  `Rollback`, as described above.

## Consequences
### Positive
- Kernel-level enforcement that covers user- and kernel-mode binaries, with no
  dependency on `AppIDSvc`.
- Works on the Pro edition used for the test VM, so Phase 8.5 is cheaper.
- GUID/versioned signed policy gives atomic update, clear rollback, and
  coexistence with existing policies via the multiple-policy format.
- Audit mode supports a safe staged rollout before blocking.

### Negative
- `.cip` generation and Authenticode signing add build/ops steps the XML-based
  AppLocker path does not have.
- WDAC's allow-list default is fail-closed: an incomplete policy can block
  Windows or the agent. DryRun guardrails are mandatory.
- Kernel policies may require a reboot; user-mode policy refresh is simpler.
- The policy-signing key becomes a high-value secret on the endpoint.

## Risks and mitigations
- **Agent/OS lockout.** Require Microsoft signer rules plus the agent install
  path and runtime in every enforced policy; reject unsafe policies in
  `DryRun`; roll out in audit mode first; document `CiTool` removal / WinRE
  recovery. **Implemented:** `AppControlAllowSet` is injected into every
  generated policy, and a policy whose deny rules would override it is
  refused. Still to do on the VM: the staged rollout and the WinRE recovery
  procedure.
- **Signing-key compromise.** Use a dedicated policy-signing certificate with a
  TPM-backed key and short validity. Control-plane signing is preferable long
  term, but `PolicyBundle` has no `.cip` field today, so it needs a contract
  change.
- **Coexistence with customer WDAC.** Use a product-owned GUID and the
  multiple-policy format; never overwrite a customer policy; restore the prior
  snapshot on rollback.
- **Reboot/refresh behaviour.** Start with a user-mode policy; surface a reboot
  requirement rather than assuming refresh is immediate.

## Status
Accepted. **Implemented and unit-tested on Linux** for Phase 2C.2–2C.4; the
Windows-VM verification (gate 8.5) is still pending.

The adapter is `WindowsAppControlAdapter` in
`endpoint-agent/Agent.Core/Enforcement/WindowsAppControlAdapter.cs`, split into
a pure `AppControlPolicyPlanner` and an `IAppControlEngine` interface so the
policy logic is verifiable without Windows. `EnforcementAdapterFactory` selects
it on Windows and the simulator elsewhere.

**The mandatory allow set is implemented** (`AppControlAllowSet`). The planner
injects it into every policy it builds, so a generated policy can never lack
it, and it refuses any policy whose deny rules would override it:

- the Microsoft signers (`Microsoft Windows`, `Microsoft Corporation`,
  `Microsoft .NET`) so Windows itself keeps running;
- the agent's install directory (`C:\Program Files\Endpoint Security Agent` by
  default, resolved from the running process in production) so the agent keeps
  running — the agent is signed with the organisation's own certificate, not
  with a Microsoft one, so no publisher rule can stand in for the path rule;
- the directories the agent's runtime is loaded from. The agent publishes as a
  self-contained single file with `IncludeNativeLibrariesForSelfExtract`, so it
  executes native code from the temporary directory; a framework-dependent
  deployment needs the shared runtime instead.

A deny rule wins over an allow rule in a CI policy, so a deny that covers the
agent, its runtime or Windows would lock the machine up even with the allow
set present. Such a policy is refused in `DryRun` and in `Apply` rather than
installed.

Still unverified without a Windows host: the real CI-policy XML schema, the
`ConvertFrom-CIPolicy` invocation, the policy signing path, the `CiTool.exe`
command-line contract, the enforcement semantics, and the rollback on real
hardware.
