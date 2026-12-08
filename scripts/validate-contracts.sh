#!/usr/bin/env bash
# CHUNK-0.2 verification gate: Protobuf lint/generation, Go + C# compilation,
# and OpenAPI lint. Run from anywhere; all artifacts stay inside the repo.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

bin_dir="$repo_root/.bin"
tmp_dir="$repo_root/.tmp"
mkdir -p "$bin_dir" "$tmp_dir" \
  "$tmp_dir/gopath" "$tmp_dir/gomodcache" "$tmp_dir/gocache" \
  "$tmp_dir/buf-cache" "$tmp_dir/npm-cache"

export GOPATH="${CONTRACTS_GOPATH:-$tmp_dir/gopath}"
export GOMODCACHE="${CONTRACTS_GOMODCACHE:-$tmp_dir/gomodcache}"
export GOCACHE="${CONTRACTS_GOCACHE:-$tmp_dir/gocache}"
export BUF_CACHE_DIR="${BUF_CACHE_DIR:-$tmp_dir/buf-cache}"
export npm_config_cache="${npm_config_cache:-$tmp_dir/npm-cache}"
export npm_config_update_notifier=false

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

# ---------------------------------------------------------------------------
# 1. Toolchain + generated stubs.
# ---------------------------------------------------------------------------
if [[ ! -x "$bin_dir/buf" ]] || [[ ! -x "$bin_dir/protoc-gen-go" ]] \
  || [[ ! -x "$bin_dir/protoc-gen-go-grpc" ]]; then
  printf '==> bootstrapping contract toolchain\n'
  ./scripts/gen-contracts.sh
fi

# The endpoint-agent copy is kept byte-identical for the .NET toolchain but is
# deliberately outside the buf module.
cmp -s contracts/proto/device.proto endpoint-agent/Contracts/device.proto \
  || die "endpoint-agent/Contracts/device.proto has drifted from contracts/proto/device.proto"
printf '==> canonical proto and endpoint-agent copy match\n'

printf '==> buf lint\n'
"$bin_dir/buf" lint

# Generation must be idempotent: a clean checkout should not produce a diff.
generated_files=(
  contracts/proto/go/device.pb.go
  contracts/proto/go/device_grpc.pb.go
  contracts/proto/csharp/Device.cs
)
hash_generated() {
  sha256sum "${generated_files[@]}" | sha256sum | cut -d' ' -f1
}
before="$(hash_generated)"
printf '==> regenerating contracts (idempotency check)\n'
./scripts/gen-contracts.sh >/dev/null
after="$(hash_generated)"
[[ "$before" == "$after" ]] \
  || die "generated stubs changed during regeneration; commit the regenerated files"

# ---------------------------------------------------------------------------
# 2. Go stubs.
# ---------------------------------------------------------------------------
printf '==> go build ./... (contracts/proto/go)\n'
(cd contracts/proto/go && go build ./...)

# ---------------------------------------------------------------------------
# 3. C# stubs, warnings are errors.
# ---------------------------------------------------------------------------
command -v dotnet >/dev/null 2>&1 || die "dotnet SDK 8 is required"
printf '==> dotnet build endpoint-agent/Contracts/Contracts.csproj -warnaserror\n'
dotnet build endpoint-agent/Contracts/Contracts.csproj -warnaserror

# ---------------------------------------------------------------------------
# 4. OpenAPI.
# ---------------------------------------------------------------------------
command -v npx >/dev/null 2>&1 || die "Node.js 22 + npx are required"
printf '==> redocly lint contracts/openapi/admin.yaml\n'
npx --yes @redocly/cli@latest lint contracts/openapi/admin.yaml

printf '==> contract validation passed\n'
