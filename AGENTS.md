# AGENTS.md — Working in this repository

This file is the entry point for any AI agent (or new engineer) picking up the
project. Read it before changing code. `README.md` is the human quick start,
`ARCHITECTURE.md` is the component map, `you-know.md` is the living status
document, and `STATE_HANDOFF.md` is the chunk-by-chunk history.

## What this is

A multi-tenant, zero-trust endpoint security platform. Four moving parts:

| Part | Stack | Lives in |
|---|---|---|
| Control plane (gRPC + admin HTTP API + Envoy ext_authz) | Go, PostgreSQL | `control-plane/` |
| Admin console ("Hertex") | React 18 + TypeScript + Vite + Tailwind | `admin-portal/` |
| Windows endpoint agent (service, tray, watchdog) | .NET 8 | `endpoint-agent/` |
| Locked contracts (protobuf + OpenAPI) and generated stubs | Protobuf/OpenAPI | `contracts/` |

Deployment assets are under `deploy/` (Envoy, Helm, Terraform, Windows
installer, DR runbook). The local evaluation stack is `docker-compose.yml`.

## Golden rules

1. **The working directory contains a space.** Quote paths in every command.
2. **Do not edit the locked contracts casually.**
   - `contracts/proto/device.proto` and `contracts/openapi/admin.yaml` are
     locked and have recorded SHA-256 hashes. Regenerate stubs with
     `scripts/gen-contracts.sh` if a contract change is genuinely required, and
     update the hashes/docs in `STATE_HANDOFF.md` and `you-know.md`.
3. **Never commit secrets or runtime junk.** Never commit `run.txt`,
   `nohup.out`, `.env` files, private keys, tokens, `dev.log`, `mock.log`,
   `control-plane/keys/`, `node_modules/`, `.tmp/`, `.bin/`, `dist/`, or
   `bin/`/`obj/` output. `.gitignore` covers them; do not override it.
4. **Tenant isolation is the core invariant.** Every DB access goes through
   `internal/db.WithOrgTx` (transaction-local `app.current_org_id`). Never add a
   query that reads across organisations. Run `make rls-fuzz` after touching
   RLS, policies, devices, or audit.
5. **Fail closed.** Do not add a silent fallback that weakens a security control
   (the codebase deliberately fails loud, e.g. enforcement adapters on Windows).
6. **Development-only flags stay development-only.** `-allow-insecure`,
   `-allow-superuser`, `-allow-ephemeral-kms`, `-dev-insecure`, and
   `-pki-backend=software` are local-evaluation escape hatches. Never make them
   the default or the only path.
7. **Update the docs you invalidate.** If you change behaviour, update
   `README.md`, `ARCHITECTURE.md`, `you-know.md`, and (for history) the relevant
   section of `STATE_HANDOFF.md`.

## Fast commands (run from the repository root)

```sh
make verify          # core gate: Go vet/tests, contracts, C# build, 434 .NET tests, lint
make test            # Go contracts + control-plane vet/test
make lint            # golangci-lint
make contracts-lint  # Protobuf + OpenAPI validation
make gateway-test    # authz/gateway with -race
make admin-test      # admin API routes, assertions, RBAC
make integration     # PostgreSQL integration suite (needs TEST_*_DATABASE_URL)
make rls-fuzz        # 100 orgs / 10k requests cross-tenant isolation gate
make vulncheck       # govulncheck + npm audit + NuGet advisories
make agent-publish   # self-contained win-x64 agent payload
make contracts       # compile generated Go contract stubs
```

The portal has its own gates:

```sh
cd admin-portal
npx tsc -b --noEmit
npm run build
npm test -- --run
npm audit --omit=dev
```

The full local stack:

```sh
docker compose up --build     # console at http://localhost:3000
docker compose logs -f admin-api
docker compose down
```

Enroll a Windows endpoint with one command (server IP + join code):

```sh
make lab-enroll               # prints HertexAgentSetup.exe /SERVER=… /CODE=HRTX1.…
```

## Repository map

```
contracts/proto/          Locked protobuf contract + generated Go/C# stubs
contracts/openapi/        Locked OpenAPI admin contract
control-plane/cmd/server  gRPC device service (enrollment, policy stream, audit)
control-plane/cmd/admin   Admin HTTP API (assertion auth, RBAC, inventory)
control-plane/cmd/authz   Envoy ext_authz service
control-plane/internal/*  Domain packages (see ARCHITECTURE.md)
control-plane/migrations  goose SQL migrations (RLS, audit, policy, groups)
admin-portal/src/*        React console (pages, api, auth, components)
endpoint-agent/Agent.*    .NET service, core library, tray UI, watchdog, tests
deploy/{envoy,helm,terraform,windows,docker}
scripts/                  Contract generation, verification, Windows publish
adr/                      Architecture decision records
```

## Environment notes

- Go: `go.mod` declares `go 1.18`. The host toolchain may be older; the Docker
  builder uses Go 1.27 (`ARG GO_VERSION` in `control-plane/Dockerfile`) so
  shipped binaries get a patched standard library. `govulncheck` is pinned to
  v1.0.0 in the Makefile because newer releases require a newer host Go.
- PostgreSQL 14+ is required (`gen_random_uuid()`, `FORCE ROW LEVEL SECURITY`).
  The application must connect as a non-superuser role that inherits
  `endpoint_control_plane`; `-allow-superuser` exists only for local use.
- .NET 8 SDK builds the agent and the 434-test suite on Linux. The agent cannot
  *run* on Linux; enforcement (WFP/USB/WDAC) and the tray require Windows.
- The integration fixtures used during development (not committed):
  `esp-pg-int` (Postgres, 55432), `esp-vgw` (VersityGW, 10000), `esp-kafka`
  (Redpanda, 9092), `esp-localstack` (KMS, 4566).

## Testing rules

- Prefer the narrowest test while iterating, then run the full gate before
  committing: `make verify`, `make contracts-lint`, portal `tsc`/tests, and the
  relevant integration target.
- New Go behaviour needs unit tests; changes to RLS/policy/audit need an
  integration test plus `make rls-fuzz`.
- New agent behaviour needs .NET tests that run on Linux (the suite does).
- Never weaken a test to make a change pass. If a test is genuinely wrong,
  explain why in the commit message.

## Known limitations (do not "fix" by pretending)

- Windows enforcement paths (WFP, USB, WDAC), TPM 4.5, installer/service/Event
  Log/signing, and the tray are implemented and unit-tested but **not proven on
  real Windows hardware**. The checklist is `deploy/windows/README.md` §7.
- PKCS#11/HSM and a real WebAuthn IdP are not implemented. AWS KMS is.
- The signed release manifest does not yet carry per-file hashes; the watchdog
  integrity manifest is a baseline, not a signature.
- `GetAssigned` is not wired into the gRPC flow (only `CompiledForDevice` is).
- The local compose stack deliberately weakens security; it is not production.

## Commit / review etiquette

- Keep commits scoped and use an imperative subject (e.g. `control-plane: ...`,
  `admin-portal: ...`, `endpoint-agent: ...`).
- State what you verified in the body.
- Do not rewrite shared history without an explicit instruction and a backup
  branch.
- Preserve the `safe/eb5cb41` and `backup/worktree-nov30` branches.
