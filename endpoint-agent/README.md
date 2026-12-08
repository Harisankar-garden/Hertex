# Hertex Agent (.NET 8)

This directory contains the Windows endpoint-agent solution.

## Projects

| Project | Purpose |
|---|---|
| `Agent.Core` | TPM abstraction, simulator, anti-rollback epoch store, Windows NCrypt/TBS provider, mTLS transport, enrollment client, policy stream client, certificate renewal monitor. |
| `Agent.Service` | Session 0 service process; enrollment bootstrap + persistent policy stream + cert renewal. |
| `Agent.Watchdog` | Independent watchdog service host; supervises `HertexAgent` through SCM, watches the agent heartbeat, and verifies the installed binaries against the hashes the publisher pinned. |
| `Agent.UI` | Medium-integrity user process: Windows Forms notification-area tray host that reports the endpoint's status over the agent's local named pipe. |
| `Agent.Tests` | TPM simulator tests, enrollment integration tests, policy stream tests, cert renewal tests, IPC tests, integrity tests. |
| `Contracts` | Generates message + gRPC client/server stubs from canonical `contracts/proto/device.proto`. |

## CHUNK-2.1: TPM Boundary

`EndpointAgent.Core.Tpm.ITpmProvider` is the only TPM surface consumed by the
agent. It exposes public-key metadata, credential activation, CSR creation,
and monotonic NV storage—but no private-key export operation.

- `SimulatedTpmProvider` keeps private keys inside the simulator, models an
  EK-bound/AK-bound credential challenge, and provides an in-memory NV index.
- `WindowsTpmProvider` composes `WindowsNcryptTpmKeyStore` (Microsoft Platform
  Crypto Provider) with `TbsTpmClient` (TPM Base Services).
- `VersionEpochStore` rejects an epoch ≤ the stored value.

## CHUNK-2.2: mTLS gRPC Client + Enrollment + Reconnect + Renewal

### Enrollment Bootstrap (`Agent.Core/Enrollment/`)
1. Generate/open a non-exportable ECDSA-P256 TPM key.
2. Create a PKCS#10 CSR signed inside the TPM (CNG on Windows, ECDsa in simulator).
3. Call `DeviceService.Enroll` with jti + org_id + CSR + AK public key.
4. Receive the org-scoped mTLS device certificate.

### Persistent Policy Stream (`Agent.Core/Connection/`)
- Opens `StreamPolicies` server-streaming RPC.
- Receives `PolicyBundle` messages and tracks `LastVersionEpoch`.
- On disconnect: exponential backoff (1s base, 2× growth, 5min cap) plus
  uniform random jitter in [0, 30s] to prevent thundering-herd storms.
- State machine: Disconnected → Connecting → Connected → Reconnecting → …

### Certificate Auto-Renewal (`Agent.Core/Certificates/`)
- Monitors the device certificate lifetime.
- Triggers renewal at **70% of validity period** (NotBefore + 0.70 × lifetime).
- Background loop checks every 5 minutes (configurable).
- Renewal callback re-enrolls with a fresh token.

### mTLS Transport (`Agent.Core/Transport/`)
- `MtlsChannelFactory.Create()` builds a `GrpcChannel` with:
  - Client certificate presentation (mTLS).
  - Server CA chain validation (or `AllowInsecure` for dev/test).
  - HTTP/2 via `Grpc.Net.Client`.

## CHUNK-2.5: Local IPC and the Tray Host

The service runs as SYSTEM in session 0; the UI runs with zero privileges in
the signed-in user's session. The local named pipes are the only channel
between them.

- `Agent.Core/Ipc/IpcPipeProtocol.cs` — framing: a 4-byte little-endian
  length prefix plus a UTF-8 JSON body, with a hard frame-size limit so a
  broken peer cannot make the agent allocate unbounded memory.
- `Agent.Core/Ipc/IpcPipeHost.cs` — the server side. Two pipes:
  - `endpoint_user_endpointagent` — every authenticated user may connect; the
    request layer only answers read-only status commands.
  - `endpoint_admin_endpointagent` — Windows only. Its DACL admits only
    SYSTEM and BUILTIN\Administrators, and the caller's token is inspected
    (`RunAsClient` + `WindowsPrincipal`) before a privileged command runs.
    Elsewhere the pipe is not offered rather than handed to every local user.
- `Agent.Core/Ipc/IpcPipeClient.cs` — the client side, with a bounded timeout
  and one retry (the service recycles the pipe instance after each request).
- `Agent.Core/Ipc/AgentStatus.cs` — the status the service reports and the
  rules the tray renders (healthy / attention / error, 63-character tooltip).
- `Agent.Service/IpcHostService.cs` — hosts the pipes and answers from
  `AgentRuntimeState`, which the service worker keeps up to date.
- `Agent.UI/` — the Windows Forms tray host: a notification-area icon that
  polls the user pipe every 15 seconds, shows the endpoint's protection state,
  and can ask for a policy sync over the admin pipe.

Pipe ids can be overridden with `HERTEX_IPC_PIPE_ID` (legacy
`ENDPOINT_IPC_PIPE_ID` still works) so a second agent instance can run next to
the installed one.

## CHUNK-2.6: Watchdog Tamper Monitoring

The watchdog does not only watch process liveness any more.

- `Agent.Core/Watchdog/AgentHeartbeat.cs` — the agent service writes
  `agent-heartbeat.json` every 5 seconds (atomic write, so a reader never sees
  half a heartbeat). A service that is alive but has stopped writing its
  heartbeat is wedged, and the watchdog reports it as `HeartbeatTimeout`. The
  writer is its own hosted service (`Agent.Service/AgentHeartbeatService.cs`),
  so it starts with the host, before enrollment.
- `Agent.Core/Watchdog/AgentIntegrity.cs` — the manifest of the files the
  publisher pinned: the SHA-256 and the size of `Agent.Service.exe`,
  `Agent.Watchdog.exe`, and `Agent.UI.exe`. The reader rejects unknown fields,
  a wrong version, a duplicate name, a malformed hash, and any name that is
  not a plain file name (no directory, no traversal).
- `Agent.Core/Watchdog/BinaryIntegrityVerifier.cs` — compares each pinned file
  with the file on disk and reports `Missing`, `SizeMismatch`, `Modified`, or
  `Unreadable`.
- `Agent.Core/Watchdog/WatchdogMonitor.cs` — liveness and heartbeat every 5
  seconds, the integrity check every 5 minutes. A finding is reported once and
  again only after it has cleared.
- `Agent.Watchdog/ServiceWatchdogTarget.cs` — the real target: the SCM service
  state, the heartbeat file and the integrity manifest. A missing or malformed
  manifest is a finding, never "everything is fine". The watchdog only reads.
- The publisher (`scripts/publish-windows.sh`, `scripts/publish-windows.ps1`)
  writes `agent-integrity.json`; `deploy/windows/sign-release.ps1` re-pins it
  after signing, because signing rewrites the executables.
- `deploy/windows/install-agent.ps1` verifies the payload against the manifest
  before copying anything into Program Files.

The pinned hashes are an integrity baseline, not a signature: they detect
corruption and post-install replacement, but they do not defend against an
attacker who can write to the install directory. Per-file hashes inside the
signed release manifest that the control plane serves are still to be done.

## Verification

```sh
dotnet test endpoint-agent/EndpointAgent.sln -warnaserror
# or
make agent-test
```

434 tests: TPM non-exportability, credential activation, NV rollback,
enrollment round-trip (in-process gRPC server), policy stream backoff/jitter,
certificate renewal threshold + callback trigger, the local IPC protocol
(real named pipes, end to end), the status the tray renders, and the integrity
manifest / verifier / heartbeat / watchdog monitor.

## Running the Service (dev)

```sh
HERTEX_CP_ADDRESS=http://localhost:50051 \
HERTEX_ORG_ID=<org-uuid> \
HERTEX_JTI=<enrollment-token> \
HERTEX_ALLOW_INSECURE=1 \
dotnet run --project endpoint-agent/Agent.Service
```

The service reads `appsettings.json` (section `Agent`) from its executable
directory; the `HERTEX_*` variables above override those values. The legacy
`ENDPOINT_*` names still work. In production it runs as a Windows service named
`HertexAgent`.

## Windows packaging

The agent ships as a self-contained win-x64 executable plus an installer:

```sh
make agent-publish     # dist/windows/app + HertexAgent-<ver>-win-x64.zip
```

On Windows, `deploy/windows/EndpointAgent.iss` wraps the same payload in an
Inno Setup `.exe`. Full build, silent-install, and troubleshooting instructions
are in [`deploy/windows/README.md`](../deploy/windows/README.md).
