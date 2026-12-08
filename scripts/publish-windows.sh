#!/usr/bin/env bash
# Publish the .NET endpoint agent for Windows and assemble a portable payload.
#
# Works from Linux, macOS, or Windows (Git Bash): the .NET SDK cross-publishes
# the win-x64 runtime. Compiling the Inno Setup installer still requires
# Windows (see deploy/windows/README.md).
#
# Usage:
#   scripts/publish-windows.sh [--no-zip] [--repack]
#
# Environment:
#   AGENT_VERSION  version stamped into the artifact names (default: 0.1.0)
#   DOTNET         dotnet executable (default: dotnet)
#   OUT_DIR        output directory (default: <repo>/dist/windows)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DOTNET="${DOTNET:-dotnet}"
AGENT_VERSION="${AGENT_VERSION:-0.1.0}"
OUT_DIR="${OUT_DIR:-$ROOT/dist/windows}"
APP_DIR="$OUT_DIR/app"
WORK_DIR="$OUT_DIR/.publish"
MAKE_ZIP=1
REPACK_ONLY=0

usage() {
  cat <<'EOF'
Publish the endpoint agent for Windows (win-x64) and stage a portable payload.

Usage: scripts/publish-windows.sh [--no-zip] [--repack]

  --no-zip   skip creating the .zip archive (payload directory is still built)
  --repack   do not publish anything; re-create the .zip archive and its
             checksum from the payload directory that is already there. Use
             this after signing the payload in place, so the archive contains
             the signed binaries instead of the unsigned ones.

Environment:
  AGENT_VERSION  version stamped into artifact names (default: 0.1.0)
  DOTNET         dotnet executable (default: dotnet)
  OUT_DIR        output directory (default: <repo>/dist/windows)

Output:
  dist/windows/app/                                   installer payload
  dist/windows/EndpointSecurityAgent-<ver>-win-x64.zip
EOF
}

for arg in "$@"; do
  case "$arg" in
    --no-zip) MAKE_ZIP=0 ;;
    --repack) REPACK_ONLY=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $arg" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ "$REPACK_ONLY" -eq 0 ]] && ! command -v "$DOTNET" >/dev/null 2>&1; then
  echo "error: '$DOTNET' was not found on PATH. Install the .NET 8 SDK." >&2
  exit 1
fi

# Prints the SHA-256 of a file as lower-case hex.
sha256_of() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | cut -d' ' -f1 | tr '[:upper:]' '[:lower:]'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | cut -d' ' -f1 | tr '[:upper:]' '[:lower:]'
  else
    echo "error: neither 'sha256sum' nor 'shasum' is available." >&2
    exit 1
  fi
}

# Writes the integrity manifest: the hashes of the shipped binaries, so the
# watchdog can detect a binary that was replaced after installation.
# appsettings.json is deliberately not pinned: it is meant to be edited.
write_integrity_manifest() {
  local out="$APP_DIR/agent-integrity.json"
  local first=1
  local file hash size

  {
    printf '{\n'
    printf '  "version": 1,\n'
    printf '  "files": [\n'
    for file in Agent.Service.exe Agent.Watchdog.exe Agent.UI.exe; do
      if [[ ! -f "$APP_DIR/$file" ]]; then
        echo "error: expected $file in $APP_DIR" >&2
        exit 1
      fi
      hash="$(sha256_of "$APP_DIR/$file")"
      size="$(wc -c < "$APP_DIR/$file" | tr -d '[:space:]')"
      if [[ $first -eq 0 ]]; then
        printf ',\n'
      fi
      first=0
      printf '    { "file_name": "%s", "sha256": "%s", "size_bytes": %s }' "$file" "$hash" "$size"
    done
    printf '\n  ]\n'
    printf '}\n'
  } > "$out"

  echo "==> pinned the hashes of 3 binaries"
}

if [[ "$REPACK_ONLY" -eq 1 ]]; then
  # Re-pack mode: the payload is already built (and may have been signed in
  # place). Only the archive and its checksum are regenerated.
  if [[ ! -d "$APP_DIR" ]]; then
    echo "error: payload directory '$APP_DIR' does not exist; run the publish first." >&2
    exit 1
  fi

  echo "Re-packing the existing payload (no publish, no dotnet)."
  echo

  # The payload may have been signed in place since it was published, which
  # rewrote the executables. Re-pin the hashes so the manifest matches the
  # files that are actually shipped.
  write_integrity_manifest
else
  rm -rf "$WORK_DIR" "$APP_DIR"
  # Older payloads staged the UI/watchdog skeletons in extras/; drop any stale
  # copy so it cannot be mistaken for the installed payload.
  rm -rf "$OUT_DIR/extras"
  mkdir -p "$WORK_DIR" "$APP_DIR"

  publish() {
    local project="$1" out="$2"
    echo "==> publishing $project (win-x64, self-contained, single file)"
    "$DOTNET" publish "$ROOT/endpoint-agent/$project/$project.csproj" \
      -c Release \
      -p:PublishProfile=win-x64 \
      -p:Version="$AGENT_VERSION" \
      -o "$out" \
      --nologo
  }

  publish Agent.Service "$WORK_DIR/service"
  publish Agent.UI "$WORK_DIR/ui"
  publish Agent.Watchdog "$WORK_DIR/watchdog"

  copy_required() {
    local from="$1" name="$2"
    if [[ ! -f "$from/$name" ]]; then
      echo "error: expected $name in $from" >&2
      exit 1
    fi
    cp "$from/$name" "$APP_DIR/$name"
  }

  # All three processes share one flat payload directory. The installer
  # (deploy/windows/EndpointAgent.iss) and install-agent.ps1 expect this layout:
  #   Agent.Service.exe   Windows service
  #   Agent.Watchdog.exe  second Windows service (SCM recovery)
  #   Agent.UI.exe        user-session status UI
  copy_required "$WORK_DIR/service" Agent.Service.exe
  copy_required "$WORK_DIR/service" appsettings.json
  copy_required "$WORK_DIR/watchdog" Agent.Watchdog.exe
  copy_required "$WORK_DIR/ui" Agent.UI.exe

  cp "$ROOT/deploy/windows/install-agent.ps1" "$APP_DIR/"
  cp "$ROOT/deploy/windows/uninstall-agent.ps1" "$APP_DIR/"
  cp "$ROOT/deploy/windows/README.txt" "$APP_DIR/"

  # Pin the hashes of the shipped binaries. The installer copies this manifest
  # into the install directory and the watchdog verifies the installed files
  # against it, so a binary that is replaced after installation is reported.
  # appsettings.json is deliberately not pinned: it is meant to be edited.
  write_integrity_manifest

  # A single-file publish should leave nothing but the executable (and the
  # operator-editable appsettings.json) in the output directory.
  for project in service ui watchdog; do
    extra="$(find "$WORK_DIR/$project" -maxdepth 1 -type f \
      ! -name '*.exe' ! -name 'appsettings.json' ! -name '*.pdb' -print)"
    if [[ -n "$extra" ]]; then
      echo "warning: unexpected publish output in $project/:" >&2
      echo "$extra" >&2
    fi
  done

  rm -rf "$WORK_DIR"
fi

echo
echo "Payload: $APP_DIR"
ls -lh "$APP_DIR"

if [[ "$MAKE_ZIP" -eq 1 ]]; then
  ZIP="$OUT_DIR/EndpointSecurityAgent-${AGENT_VERSION}-win-x64.zip"
  rm -f "$ZIP"
  if command -v zip >/dev/null 2>&1; then
    (cd "$APP_DIR" && zip -q -r "$ZIP" .)
  elif command -v python3 >/dev/null 2>&1; then
    python3 - "$ZIP" "$APP_DIR" <<'PY'
import os, shutil, sys
archive = sys.argv[1][:-4] if sys.argv[1].endswith(".zip") else sys.argv[1]
shutil.make_archive(archive, "zip", sys.argv[2])
PY
  else
    echo "warning: neither 'zip' nor 'python3' is available; skipping archive." >&2
    MAKE_ZIP=0
  fi

  if [[ "$MAKE_ZIP" -eq 1 ]]; then
    if command -v sha256sum >/dev/null 2>&1; then
      (cd "$OUT_DIR" && sha256sum "$(basename "$ZIP")" > "$(basename "$ZIP").sha256")
    elif command -v shasum >/dev/null 2>&1; then
      (cd "$OUT_DIR" && shasum -a 256 "$(basename "$ZIP")" > "$(basename "$ZIP").sha256")
    fi
    echo
    echo "Archive: $ZIP"
    [[ -f "$ZIP.sha256" ]] && cat "$ZIP.sha256"
  fi
fi

echo
echo "Next steps:"
echo "  * Install directly from the payload (elevated PowerShell):"
echo "      .\\install-agent.ps1 -ControlPlaneAddress https://cp.example.com:50051 -OrgId <uuid> -Jti <token>"
echo "  * Or build the single-file installer on Windows with Inno Setup 6:"
echo "      ISCC.exe deploy\\windows\\EndpointAgent.iss"
