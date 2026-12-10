#!/usr/bin/env bash
# Verification gate for the platform.
#
# Runs the Go contract/PKI/control-plane checks, the .NET contracts build and
# golangci-lint. Contract linters (buf / Redocly) run only when their inputs
# and tools are available, and the PostgreSQL integration tests run only when
# TEST_ADMIN_DATABASE_URL and TEST_DATABASE_URL are set.
#
# `make verify` is the supported entry point; this script exists for CI systems
# or contributors that prefer a single shell entry point.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

# Keep caches inside the repository when possible; some sandboxes expose a
# read-only HOME, which breaks golangci-lint and npx otherwise.
export GOCACHE="${GOCACHE:-$repo_root/.tmp/gocache}"
export GOLANGCI_LINT_CACHE="${GOLANGCI_LINT_CACHE:-$repo_root/.tmp/golangci-cache}"
export BUF_CACHE_DIR="${BUF_CACHE_DIR:-$repo_root/.tmp/buf-cache}"
export npm_config_cache="${npm_config_cache:-$repo_root/.tmp/npm-cache}"
mkdir -p "$GOCACHE" "$GOLANGCI_LINT_CACHE" "$BUF_CACHE_DIR" "$npm_config_cache"

echo "==> contracts (Go stubs)"
(cd "$repo_root/contracts/proto/go" && go build ./...)

echo "==> handoff baton"
test -f "$repo_root/STATE_HANDOFF.md"
test -f "$repo_root/docs/archive/HANDOFF_HISTORY.md"
handoff_bytes=$(wc -c < "$repo_root/STATE_HANDOFF.md")
if (( handoff_bytes > 4096 )); then
  echo "STATE_HANDOFF.md is ${handoff_bytes} bytes; keep it under 4096 and archive history." >&2
  exit 1
fi

echo "==> PKI module"
(cd "$repo_root/control-plane/pki" && go test ./...)

echo "==> control-plane"
(cd "$repo_root/control-plane" && go vet ./... && go test ./...)

echo "==> .NET contracts"
if command -v dotnet >/dev/null 2>&1; then
  dotnet build "$repo_root/endpoint-agent/Contracts/Contracts.csproj" -warnaserror
else
  echo "warning: dotnet not found; skipping C# contracts build" >&2
fi

echo "==> golangci-lint"
if [[ ! -x "$repo_root/.bin/golangci-lint" ]]; then
  bash "$repo_root/scripts/install-tools.sh" golangci-lint
fi
(cd "$repo_root/control-plane" && "$repo_root/.bin/golangci-lint" run ./...)

echo "==> contract lint (best effort)"
buf_bin="${BUF:-$repo_root/.bin/buf}"
if [[ -f "$repo_root/buf.yaml" ]]; then
  if [[ -x "$buf_bin" ]]; then
    (cd "$repo_root" && "$buf_bin" lint)
  elif command -v buf >/dev/null 2>&1; then
    (cd "$repo_root" && buf lint)
  else
    echo "buf is not installed; skipping buf lint (run: make tools)" >&2
  fi
else
  echo "buf.yaml is not present; skipping buf lint" >&2
fi

if [[ -f "$repo_root/contracts/openapi/admin.yaml" ]]; then
  if command -v npx >/dev/null 2>&1; then
    (cd "$repo_root" && npx --yes @redocly/cli@latest lint --extends minimal \
      contracts/openapi/admin.yaml)
  else
    echo "npx is not installed; skipping OpenAPI lint" >&2
  fi
else
  echo "contracts/openapi/admin.yaml is not present; skipping OpenAPI lint" >&2
fi

if [[ -n "${TEST_ADMIN_DATABASE_URL:-}" && -n "${TEST_DATABASE_URL:-}" ]]; then
  echo "==> control-plane PostgreSQL integration tests"
  (cd "$repo_root/control-plane" && \
    TEST_MIGRATIONS_DIR="${TEST_MIGRATIONS_DIR:-$repo_root/control-plane/migrations}" \
    go test ./internal/db -run Integration -v)
else
  echo "==> skipping PostgreSQL integration tests (TEST_*_DATABASE_URL not set)"
fi

echo "==> all verification gates passed"
