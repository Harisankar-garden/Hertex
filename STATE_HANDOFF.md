# STATE_HANDOFF — Hertex

Short baton. History: [`docs/archive/HANDOFF_HISTORY.md`](docs/archive/HANDOFF_HISTORY.md).
Component map: `ARCHITECTURE.md`; status: `you-know.md`; rules: `AGENTS.md`.

## Objective

Zero-trust endpoint security platform: Go control plane (gRPC + admin HTTP +
Envoy ext_authz), React console (Hertex), .NET 8 Windows agent, locked
contracts. Push to `Harisankar-garden/Hertex`. The user verifies Windows on a
real VM; do not attempt VM work.

## Current state

Recent: `fefced9` installer/nginx/USB/cache hardening; `453538d` NCrypt +
certificate-SAN identity; `1a4f3c0` CI fixes; `52226d6` CI workflow. Preserve
`safe/eb5cb41`, `backup/worktree-nov30`, `backup/pre-squash-2026-12-08`,
`main-with-ci`.

Landed:

- Device id comes from cert URI SAN `device:<id>`, then CN `device-<id>`, then
  DNS, matching `internal/auth`. `NCryptFinalizeKey(key, flags)` and the
  8-argument `NCryptExportKey` are correct.
- Installer drops the Start Menu uninstall shortcut and restricts config, CA
  and `%ProgramData%\HertexAgent` to SYSTEM/Administrators (locale-safe SIDs).
  `deploy/windows/build-installer.ps1` publishes + runs ISCC.
- nginx sets CSP, X-Frame-Options, nosniff, Referrer-Policy,
  Permissions-Policy and `server_tokens off`.
- Allowed domains expand to TCP 80/443 and UDP 443; `include_subdomains`
  reaches `NetworkRule` (WFP limitation below).
- USB control only enumerates `USBSTOR\` mass storage, excludes the system
  volume's disks, and `--cleanup` restores recorded devices.
- Offline cache stores the signed bundle, uses a machine-scope DPAPI key on
  Windows, and re-applies at startup after a signature check.
- CI adds the portal job, handoff-size gate, and Inno compile/upload.
- Production assets: `docker-compose.prod.yml`, `deploy/server-setup.sh`
  (TLS, non-superuser role), portal `nginx.prod.conf`, Helm portal/Envoy
  Deployments with probes.

## Gates

```sh
make verify && make admin-test && make contracts-lint
cd admin-portal && npx tsc -b --noEmit && npm test -- --run && npm run build
```

Local: 481 .NET, Go suite, portal tests/build green.

## Next moves

1. Real Windows VM run of `deploy/windows/README.md` §7: join-code install,
   enrollment, policy stream, WFP/DNS permits, USB block, tray, renewal,
   `--cleanup`, upgrade-in-place.
2. BFF HttpOnly OIDC cookie (replace `sessionStorage`); sign
   `agent-integrity.json` (watchdog treats it as a baseline today).
3. CsWin32 P/Invoke migration; replace `pki.NewMockSoftwareHSM` with a real
   KMS/PKCS#11 provider; revisit Go (module pinned `go 1.18`, Docker uses 1.27).
4. Push and re-run the CI workflow; check the portal, docs, Inno and Windows
   jobs on the remote runner.

## Traps

- The repo path contains a space: quote paths.
- Do not edit locked contracts; regenerate with
  `scripts/gen-contracts.sh` and update hashes.
- All DB access goes through `internal/db.WithOrgTx`; run `make rls-fuzz` after
  RLS/policy/audit changes.
- Fail closed; no silent fallbacks that weaken enforcement.
- Never commit secrets, `.env`, keys, logs, `node_modules`, `dist`, `bin/obj`,
  or the PAT.
- Keep `STATE_HANDOFF.md` under 4 KB (CI enforces); archive history instead.
- `make lab-enroll` prints the install command; the admin API serves the
  installer from `-downloads-dir`, proxied by nginx `/downloads/`.

## Key files

- `control-plane/cmd/{server,admin,authz}`, `internal/{auth,enrollment,policy,db}`.
- `endpoint-agent/Agent.Service/AgentWorker.cs`; `Agent.Core/{Identity,Enforcement,Cache}`.
- `deploy/windows/*.ps1`, `deploy/windows/EndpointAgent.iss`.
- `admin-portal/nginx.conf`, `.github/workflows/ci.yml`.

## Known limitations

- Windows enforcement, TPM 4.5, installer/service/signing/tray are unit-tested
  but not proven on real hardware.
- WFP matches addresses, not names: `include_subdomains` is carried, resolved
  hosts are permitted at apply time, but true wildcard enforcement needs a
  DNS-aware enforcer (follow-up).
- PKCS#11/HSM and real WebAuthn are absent; AWS KMS is present.
- Compose weakens security deliberately; not production.
