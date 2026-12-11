# Hertex

**Hertex** is a multi-tenant, zero-trust endpoint security platform: a Go control
plane with PostgreSQL row-level security, an Envoy gateway, a React admin
console, and a .NET 8 Windows endpoint agent (the **Hertex Agent**).

- **Architecture map:** [`ARCHITECTURE.md`](ARCHITECTURE.md)
- **Problem statement & threat model:** [`Project Core.md`](Project%20Core.md)
- **Current baton:** [`STATE_HANDOFF.md`](STATE_HANDOFF.md)
- **Chunk history & locked hashes:** [`docs/archive/HANDOFF_HISTORY.md`](docs/archive/HANDOFF_HISTORY.md)

## What the product does

Two applications:

1. **Admin console** (browser) — four workflow screens:
   **Overview** (fleet KPIs, live security feed, quick actions),
   **Devices & Groups** (group tree + device table), **Policies**
   (**Applications**, **External devices**, **Restricted domains** — scoped to
   the organisation default or a device group), and **Audit Log**
   (tamper-evident chain with a slide-over inspector). Clicking a PC opens a
   plain-language live report (what is blocked, what is allowed, what it tried
   to reach) with its own enforcement switch.
2. **Windows agent** (service on each PC) — receives the signed policy, blocks
   what the policy forbids, and reports blocked attempts back to the console.

Domains are **default-deny**: only explicitly allowed domains are reachable.
Searching `whatsapp` shows every related domain and sub-domain, and one click
allows or blocks the whole group. Each PC can carry its own domain overrides,
and an administrator PC can be switched to **Unrestricted mode** so it is never
blocked.

Policies are **scoped**: the console edits either the organisation default
(`global`) or one device group. A group without its own document inherits the
organisation default, and the scope bar says so.

## Repository at a glance

```
contracts/        Locked protobuf + OpenAPI contracts and generated stubs
control-plane/    Go: gRPC server, admin API, gateway authorizer, migrations
admin-portal/     React 18 + TypeScript + Vite + Tailwind admin console
endpoint-agent/   .NET 8 Windows agent (service, UI, watchdog, tests)
deploy/           Envoy, Helm, Terraform, Windows installer, DR runbook
scripts/          Contract generation, verification, Windows publish
```

## Verify everything

```sh
make verify     # Go vet + tests, contracts, C# build, 481 .NET tests, lint
```

Other gates: `make integration` (PostgreSQL), `make rls-fuzz`,
`make gateway-test`, `make admin-test`, `make agent-publish`, `make vulncheck`
(Go `govulncheck` + npm + NuGet advisories).

## Run the whole stack with Docker

The fastest way to see the product end to end. It brings up PostgreSQL, the Go
gRPC control plane, the admin REST API, and the React console (served by Nginx,
which proxies `/v1/admin` to the API).

```sh
docker compose up --build
```

Then open **http://localhost:3000**. The stack seeds a demo organisation and
runs the admin API in a clearly gated development mode, so the console loads
without an OIDC provider or the Envoy gateway.

| Service | URL / port |
| --- | --- |
| Admin console | http://localhost:3000 |
| Admin API | http://localhost:8080 (`/healthz`, `/v1/admin/...`) |
| gRPC control plane | `localhost:50051` |
| PostgreSQL | `localhost:5432` |

> **Local/evaluation only.** This stack uses the PostgreSQL superuser,
> `-allow-insecure` (no device mTLS), an in-memory DEK key, and
> `-dev-insecure` (the admin API trusts one organisation instead of the
> gateway assertion). These options weaken the security model and must never be
> used in production — see [`SECURITY.md`](SECURITY.md). The production path is
> the Envoy gateway plus the Helm chart under `deploy/helm`.

The images are built from the repository root because the Go module has local
`replace` directives. To rebuild just one service:

```sh
docker compose build control-plane   # Go binaries (server, admin, authz)
docker compose build admin-portal    # SPA + Nginx
```

### Production-shaped stack (self-hosted)

`docker-compose.prod.yml` runs the same binaries without the development escape
hatches: a dedicated non-superuser database role that inherits
`endpoint_control_plane`, TLS 1.3 on the device gRPC listener, signed gateway
assertions only (no `-dev-insecure`), a file-backed DEK master key, and Caddy
terminating public HTTPS. `deploy/server-setup.sh` generates the passwords,
local CA, certificate, assertion key pair and shared secrets, then starts the
stack:

```sh
sudo bash deploy/server-setup.sh --domain hertex.example.com
# or, to only write deploy/secrets and .env.prod:
sudo bash deploy/server-setup.sh --domain hertex.example.com --no-start
```

The script writes only to git-ignored paths (`deploy/secrets/`, `.env.prod`,
`deploy/envoy/envoy.prod.yaml`). Run `make agent-publish` first so the admin API
has an installer to serve from `dist/windows/`. For a public DNS name, switch
`deploy/Caddyfile` from `tls internal` to ACME and open ports 80/443.

> The production stack still uses the software PKI mock for CA issuance; a real
> KMS/PKCS#11 backend is the remaining production swap (see `you-know.md`).

### Enroll a Windows endpoint in one step

With the stack running, print a ready-to-paste installer command:

```sh
make lab-enroll
# or: ./scripts/lab-enroll.sh
# Windows host: .\scripts\lab-enroll.ps1 -HostIp 192.168.1.50
```

The script detects the host's LAN address, waits for the admin API, issues a
single-use token, and prints one line:

```text
curl.exe -fsSL "http://192.168.1.50:8080/downloads/HertexAgentSetup.exe" -o "%TEMP%\hertex-setup.exe" && "%TEMP%\hertex-setup.exe" /VERYSILENT /NORESTART /CODE=HRTX1.eyJvIjoi...
```

Run it as Administrator inside the Windows VM. The **join code** (`HRTX1.…`)
carries the organisation, token, control-plane address, policy-signing public
key and control-plane CA (with its SHA-256 fingerprint), so there is nothing
else to copy and no server address to type. The console's **Enroll device**
dialog produces the same command and detects the server address itself; use
its **Advanced** field only for a split-host deployment.

Fleet/group deployments can issue one reusable, revocable key for a whole group
from the same dialog. The key places every enrolled PC in the selected group, so
scoped policy applies on the first connection.

> The default key is single-use and expires in 15 minutes. Re-run
> `make lab-enroll` (or click **Generate command** again) for a fresh code. The
> compose stack serves plaintext gRPC, so its join code marks the endpoint as
> development-only insecure; a production install uses `https://` plus mTLS and
> never sets that flag.

## Run the control plane

```sh
cd control-plane
go run ./cmd/server -migrate -db-user postgres -db-password postgres \
  -db-name endpoint_security -migrations-dir ./migrations
go run ./cmd/server -db-user postgres -db-password postgres \
  -db-name endpoint_security -allow-insecure -allow-superuser
# Admin API without the gateway: local development only.
go run ./cmd/admin -db-user postgres -db-password postgres \
  -allow-superuser -dev-insecure \
  -dev-org-id 00000000-0000-0000-0000-000000000001
```

See [`control-plane/README.md`](control-plane/README.md) for the non-superuser
role setup, TLS, PKI, and gateway configuration.

## Run the Hertex console

The admin portal is a React + Vite application in `admin-portal/`. It needs an
admin API as well as the web development server. For local UI work, use the
included mock API; no PostgreSQL, Go services, or OIDC provider is required.

**Prerequisites:** Node.js 20 LTS (recommended) and npm.

### Quick start with the mock API

Open **two terminals** from the repository root.

**Terminal 1 — install dependencies and start the mock API:**

```sh
cd admin-portal
npm install
node mock-server.mjs --port 8080
```

Keep this terminal running. The mock API listens on
`http://localhost:8080`; it is an API endpoint, not the website.

**Terminal 2 — start the admin portal:**

```sh
cd admin-portal
npm run dev
```

Open **http://localhost:3000** in a browser. Vite automatically proxies
`/v1/admin` and `/healthz` requests to the API on port `8080`.

Sign in using one of these development bearer tokens:

| Token | Role | Intended use |
| --- | --- | --- |
| `admin` | Administrator | Full administrative access |
| `operator` | Operator | Day-to-day endpoint and policy operations |
| `viewer` | Viewer | Read-only access and permission testing |

The role is resolved by the API from the token; it is not selected in the UI.
Mock data is stored in memory, so approvals, policy edits, and other changes
reset when `mock-server.mjs` restarts. The mock server is for local development
only and must not be exposed publicly.

### Use the real control-plane API

Start the PostgreSQL database and control-plane services as described in
[Run the control plane](#run-the-control-plane). The admin API listens on port
`8080` by default. Once it is running, start the portal in another terminal:

```sh
cd admin-portal
npm install
npm run dev
```

If the API is running at a different address, override the Vite proxy target:

```sh
cd admin-portal
VITE_API_PROXY=http://127.0.0.1:8080 npm run dev
```

The browser normally uses the same-origin `/v1/admin` path. To call an API at a
different origin directly, set `VITE_API_BASE_URL` instead; that API must allow
requests from the portal's origin:

```sh
VITE_API_BASE_URL=https://api.example.com/v1/admin npm run dev
```

### Optional OIDC single sign-on

Without OIDC configuration, the login page shows the development bearer-token
form. To enable SSO, create `admin-portal/.env.local`:

```dotenv
VITE_OIDC_AUTHORITY=https://idp.example.com/realms/example
VITE_OIDC_CLIENT_ID=hertex-admin-portal
VITE_OIDC_REDIRECT_URI=http://localhost:3000/auth/callback
```

Optional settings are `VITE_OIDC_SCOPES` (default: `openid profile email`) and
`VITE_OIDC_AUDIENCE`. Register the redirect URI with the identity provider,
then restart `npm run dev` after changing any environment variable.

### Production build and local preview

```sh
cd admin-portal
npm run lint       # TypeScript validation
npm run build      # Writes the production site to admin-portal/dist/
npm run preview    # Serves the build locally at http://localhost:3000
```

`npm run preview` is for checking the production build locally, not for hosting
it in production. Deploy `dist/` behind the same gateway/proxy used for the
admin API, and provide the required production environment variables at build
time.

### Common problems

- **Network errors or `502 Bad Gateway`:** the API is not running on port
  `8080`, or `VITE_API_PROXY` points to the wrong address. Start either the
  mock API or the real control plane before opening the portal.
- **Port `3000` is already in use:** stop the other Vite process, or run
  `npm run dev -- --port 3001` and open `http://localhost:3001`. Update the
  OIDC redirect URI as well when SSO is enabled.
- **Sign-in returns `401`:** the token is invalid or expired. With the mock API,
  use exactly `admin`, `operator`, or `viewer`.
- **Environment changes have no effect:** restart Vite. Variables prefixed with
  `VITE_` are embedded when the application starts or is built.

## Build the Windows agent installer

```sh
make agent-publish   # dist/windows/app + HertexAgent-<ver>-win-x64.zip
```

On Windows, run the build wrapper (it publishes the payload, locates
`ISCC.exe`, compiles, and prints the SHA-256):

```powershell
pwsh deploy/windows/build-installer.ps1
```

That produces a one-click `dist/windows/HertexAgentSetup-<ver>-win-x64.exe`.
Add `-SkipPublish` when `make agent-publish` already produced the payload (CI
does this). Signing stays a separate release step: run
`deploy/windows/sign-release.ps1` against the built installer. Build,
silent-install, and troubleshooting steps are in
[`deploy/windows/README.md`](deploy/windows/README.md).
