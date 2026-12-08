#!/usr/bin/env bash
# Regenerate the canonical Protobuf stubs (Go + C#) for CHUNK-0.2.
#
# Pins the generator versions used by the locked v1.0 contract:
#   - protoc-gen-go      v1.27.1
#   - protoc-gen-go-grpc v1.3.0 (compatible with grpc-go v1.50)
#   - buf                v1.75.0 (only lints/generates contracts/proto; the
#                        duplicate copy under endpoint-agent is out of scope)
#
# Tool binaries land in .bin/ and all Go/NuGet/buf caches are kept under .tmp/
# so the script works when $HOME is read-only (CI containers, sandboxes).
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

BUF_VERSION="${BUF_VERSION:-v1.75.0}"
PROTOC_GEN_GO_VERSION="${PROTOC_GEN_GO_VERSION:-v1.27.1}"
PROTOC_GEN_GO_GRPC_VERSION="${PROTOC_GEN_GO_GRPC_VERSION:-v1.3.0}"

bin_dir="$repo_root/.bin"
tmp_dir="$repo_root/.tmp"
mkdir -p "$bin_dir" "$tmp_dir"

# Keep every cache inside the repo. These paths are .gitignore'd.
export GOPATH="${CONTRACTS_GOPATH:-$tmp_dir/gopath}"
export GOMODCACHE="${CONTRACTS_GOMODCACHE:-$tmp_dir/gomodcache}"
export GOCACHE="${CONTRACTS_GOCACHE:-$tmp_dir/gocache}"
export GOBIN="$bin_dir"
export PATH="$bin_dir:$PATH"
export BUF_CACHE_DIR="${BUF_CACHE_DIR:-$tmp_dir/buf-cache}"
mkdir -p "$GOPATH" "$GOMODCACHE" "$GOCACHE" "$BUF_CACHE_DIR"

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

command -v go >/dev/null 2>&1 || die "go is required (Go 1.18+ for the pinned plugins)"

install_go_tool() {
  local package="$1"
  local version="$2"
  local binary="$3"
  local path="$bin_dir/$binary"

  if [[ -x "$path" ]] && "$path" --version 2>/dev/null | grep -Fq "${version#v}"; then
    printf '==> %s %s already installed in .bin\n' "$binary" "$version"
    return
  fi

  printf '==> installing %s %s into .bin\n' "$binary" "$version"
  go install "${package}@${version}"
  [[ -x "$path" ]] || die "$binary was not installed into .bin"
}

install_buf() {
  local buf="$bin_dir/buf"
  local expected="${BUF_VERSION#v}"
  local actual=""

  if [[ -x "$buf" ]]; then
    actual="$("$buf" --version 2>/dev/null || true)"
  fi
  if [[ "$actual" == "$expected" ]]; then
    printf '==> buf %s already installed in .bin\n' "$BUF_VERSION"
    return
  fi

  local uname_m
  uname_m="$(uname -m)"
  local asset=""
  case "$(uname -s)/$uname_m" in
    Linux/x86_64 | Linux/amd64) asset="buf-Linux-x86_64" ;;
    Linux/aarch64 | Linux/arm64) asset="buf-Linux-aarch64" ;;
    Darwin/x86_64 | Darwin/amd64) asset="buf-Darwin-x86_64" ;;
    Darwin/arm64) asset="buf-Darwin-arm64" ;;
    *) die "no pinned buf binary for $(uname -s)/$uname_m" ;;
  esac

  local tmp_buf="$tmp_dir/buf.download"
  printf '==> downloading buf %s into .bin\n' "$BUF_VERSION"
  curl -fsSL -o "$tmp_buf" \
    "https://github.com/bufbuild/buf/releases/download/${BUF_VERSION}/${asset}"
  chmod +x "$tmp_buf"
  mv -f "$tmp_buf" "$buf"

  actual="$("$buf" --version 2>/dev/null || true)"
  [[ "$actual" == "$expected" ]] || die "downloaded buf version '$actual', expected '$expected'"
}

install_go_tool "google.golang.org/protobuf/cmd/protoc-gen-go" \
  "$PROTOC_GEN_GO_VERSION" "protoc-gen-go"
install_go_tool "google.golang.org/grpc/cmd/protoc-gen-go-grpc" \
  "$PROTOC_GEN_GO_GRPC_VERSION" "protoc-gen-go-grpc"
install_buf

printf '==> buf lint (contracts/proto only)\n'
./.bin/buf lint

printf '==> buf generate (Go + C# stubs)\n'
./.bin/buf generate

for generated in \
  contracts/proto/go/device.pb.go \
  contracts/proto/go/device_grpc.pb.go \
  contracts/proto/csharp/Device.cs; do
  [[ -s "$generated" ]] || die "generation did not produce $generated"
done

printf '==> verifying generated Go stubs build\n'
(cd contracts/proto/go && go build ./...)

printf '==> regeneration complete\n'
