#!/usr/bin/env bash
# Install repository-local developer tools under .bin/.
#
# Usage:
#   scripts/install-tools.sh                # golangci-lint only
#   scripts/install-tools.sh golangci-lint
#   scripts/install-tools.sh buf
#   scripts/install-tools.sh all
#
# Environment:
#   GOLANGCI_LINT_VERSION  pinned golangci-lint release (default: v1.55.2)
#   BUF_VERSION            pinned buf release (default: v1.75.0)
#   FORCE=1                re-download even when the tool already exists
#
# Everything is installed into .bin/ (git-ignored); no global state is touched.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bin_dir="${repo_root}/.bin"

GOLANGCI_LINT_VERSION="${GOLANGCI_LINT_VERSION:-v1.55.2}"
BUF_VERSION="${BUF_VERSION:-v1.75.0}"

log() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

need() { command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"; }

detect_platform() {
  case "$(uname -s)" in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    *) die "unsupported operating system: $(uname -s)" ;;
  esac
  case "$(uname -m)" in
    x86_64 | amd64) arch=amd64 ;;
    arm64 | aarch64) arch=arm64 ;;
    *) die "unsupported architecture: $(uname -m)" ;;
  esac
}

download() {
  need curl
  curl -fsSL --retry 3 --retry-delay 1 "$1" -o "$2"
}

# verify_checksum <checksum-file> <asset-name>
# Works with GNU sha256sum (Linux) and shasum (macOS).
verify_checksum() {
  local checksums="$1" asset="$2" line
  line="$(grep "  ${asset}\$" "${checksums}" || true)"
  [[ -n "${line}" ]] || die "checksum for ${asset} not found in ${checksums}"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$(dirname "${checksums}")" && printf '%s\n' "${line}" | sha256sum -c -)
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$(dirname "${checksums}")" && printf '%s\n' "${line}" | shasum -a 256 -c -)
  else
    die "neither sha256sum nor shasum is available for checksum verification"
  fi
}

install_golangci_lint() {
  if [[ -x "${bin_dir}/golangci-lint" && "${FORCE:-0}" != "1" ]]; then
    log "golangci-lint already installed (set FORCE=1 to reinstall)"
    return 0
  fi

  detect_platform
  local asset="golangci-lint-${GOLANGCI_LINT_VERSION}-${os}-${arch}.tar.gz"
  local base="https://github.com/golangci/golangci-lint/releases/download/${GOLANGCI_LINT_VERSION}"
  local tmp
  tmp="$(mktemp -d)"

  log "downloading ${asset}"
  download "${base}/${asset}" "${tmp}/${asset}"
  download "${base}/golangci-lint-${GOLANGCI_LINT_VERSION}-checksums.txt" "${tmp}/checksums.txt"
  verify_checksum "${tmp}/checksums.txt" "${asset}"
  tar -xzf "${tmp}/${asset}" -C "${tmp}"
  mkdir -p "${bin_dir}"
  install -m 0755 \
    "${tmp}/golangci-lint-${GOLANGCI_LINT_VERSION}-${os}-${arch}/golangci-lint" \
    "${bin_dir}/golangci-lint"
  rm -rf "${tmp}"
  log "installed $("${bin_dir}/golangci-lint" version | head -n 1)"
}

install_buf() {
  if [[ -x "${bin_dir}/buf" && "${FORCE:-0}" != "1" ]]; then
    log "buf already installed (set FORCE=1 to reinstall)"
    return 0
  fi

  detect_platform
  local os_name arch_name asset base tmp
  case "${os}" in
    linux) os_name=Linux ;;
    darwin) os_name=Darwin ;;
    *) die "unsupported operating system for buf: ${os}" ;;
  esac
  case "${arch}" in
    amd64) arch_name=x86_64 ;;
    arm64) arch_name=arm64 ;;
    *) die "unsupported architecture for buf: ${arch}" ;;
  esac
  asset="buf-${os_name}-${arch_name}"
  base="https://github.com/bufbuild/buf/releases/download/${BUF_VERSION}"
  tmp="$(mktemp -d)"

  log "downloading ${asset} ${BUF_VERSION}"
  download "${base}/${asset}" "${tmp}/${asset}"
  download "${base}/sha256.txt" "${tmp}/sha256.txt"
  verify_checksum "${tmp}/sha256.txt" "${asset}"
  mkdir -p "${bin_dir}"
  install -m 0755 "${tmp}/${asset}" "${bin_dir}/buf"
  rm -rf "${tmp}"
  log "installed $("${bin_dir}/buf" --version)"
}

tools=("$@")
if [[ ${#tools[@]} -eq 0 ]]; then
  tools=(golangci-lint)
fi

for tool in "${tools[@]}"; do
  case "${tool}" in
    golangci-lint) install_golangci_lint ;;
    buf) install_buf ;;
    all)
      install_golangci_lint
      install_buf
      ;;
    *) die "unknown tool '${tool}' (expected: golangci-lint, buf, all)" ;;
  esac
done
