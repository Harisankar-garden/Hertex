# Repository-wide build and verification entry points.
#
# Every recipe runs from the repository root as a subshell so the Makefile can
# be invoked from anywhere with `make -C <repo-root> <target>`.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := verify

ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))

GO ?= go
DOTNET ?= dotnet
NPX ?= npx
BUF ?= $(ROOT)/.bin/buf

# Local, git-ignored toolchain. `make lint` installs golangci-lint on demand.
GOLANGCI_LINT ?= $(ROOT)/.bin/golangci-lint
GOLANGCI_LINT_VERSION ?= v1.55.2

# Keep caches inside the repository when the caller has not chosen one; this
# also keeps `make verify` working in sandboxed/read-only HOME environments.
GOCACHE ?= $(ROOT)/.tmp/gocache
GOLANGCI_LINT_CACHE ?= $(ROOT)/.tmp/golangci-cache
BUF_CACHE_DIR ?= $(ROOT)/.tmp/buf-cache
npm_config_cache ?= $(ROOT)/.tmp/npm-cache
export GOCACHE GOLANGCI_LINT_CACHE BUF_CACHE_DIR npm_config_cache

.PHONY: help all verify test contracts pki-test csharp agent-build agent-test lint contracts-lint integration s3-integration kafka-integration kms-integration rls-fuzz gateway-test authz-build envoy-validate vulncheck lab-enroll tools clean

help:
	@printf '%s\n' \
	  'make verify         Run the Go, C# and lint gates (core local gate)' \
	  'make test           Build Go contracts, then vet and test control-plane' \
	  'make contracts      Compile the generated Go contract stubs' \
	  'make csharp         Build endpoint-agent/Contracts with warnings as errors' \
	  'make agent-build    Build the .NET 8 endpoint-agent solution' \
	  'make agent-test     Run the .NET 8 endpoint-agent TPM tests' \
	  'make agent-publish  Publish the win-x64 agent payload + zip (any OS)' \
	  'make lint           Run golangci-lint against control-plane' \
	  'make contracts-lint Lint Protobuf/OpenAPI contracts (installs nothing)' \
	  'make integration    Run PostgreSQL integration tests (TEST_*_DATABASE_URL required)' \
	  'make s3-integration Run S3 Object Lock tests against TEST_S3_ENDPOINT' \
	  'make kafka-integration Run event-bus tests against TEST_KAFKA_BROKERS' \
	  'make kms-integration Run AWS KMS envelope tests against TEST_KMS_ENDPOINT' \
	  'make rls-fuzz       Run the 100-org / 10,000-request RLS fuzz harness' \
	  'make gateway-test   Run the gateway authz tests with the race detector' \
	  'make authz-build    Build the cmd/authz ext_authz binary' \
	  'make admin-build    Build the cmd/admin API server binary' \
	  'make admin-test     Run the admin API tests' \
	  'make tpm-test       Run the TPM attestation tests' \
	  'make policy-test    Run the policy engine tests with race detector' \
	  'make connmgr-test   Run the connection manager tests with race detector' \
	  'make merkle-test    Run the Merkle tree tests with race detector' \
	  'make anchor-test    Run the audit anchoring tests with race detector' \
	  'make envoy-validate Validate deploy/envoy/envoy.yaml in Docker' \
	  'make vulncheck      Scan Go/npm/NuGet dependencies for known CVEs' \
	  'make lab-enroll     Print a one-line Windows enrollment command for the compose stack' \
	  'make tools          Install golangci-lint and buf into .bin/' \
	  'make clean          Remove local caches and .bin/'

all: verify

# --- Core gates -------------------------------------------------------------

verify: test csharp agent-test agent-build-win lint
	@printf '\nAll verification gates passed.\n'

test: contracts pki-test
	(cd "$(ROOT)/control-plane" && $(GO) vet ./... && $(GO) test ./...)

contracts:
	(cd "$(ROOT)/contracts/proto/go" && $(GO) build ./...)

pki-test:
	(cd "$(ROOT)/control-plane/pki" && $(GO) test ./...)

csharp:
	$(DOTNET) build "$(ROOT)/endpoint-agent/Contracts/Contracts.csproj" -warnaserror

agent-build:
	$(DOTNET) build "$(ROOT)/endpoint-agent/EndpointAgent.sln" -warnaserror

# Every change under endpoint-agent/ must compile for the shipped runtime, not
# only for the Linux development host. Agent.Core owns the Windows P/Invoke
# surface (WFP, CiTool, NCrypt, TBS), so a win-x64 Release build is the gate.
# The Marshal.SizeOf/OffsetOf tests in Agent.Tests pin the native layouts.
agent-build-win:
	$(DOTNET) build "$(ROOT)/endpoint-agent/Agent.Core/Agent.Core.csproj" \
	  -c Release -r win-x64 --nologo -warnaserror

# CHUNK-2.1 acceptance gate: the TPM simulator proves that private keys cannot
# be exported and that an older NV version_epoch is rejected.
agent-test:
	$(DOTNET) test "$(ROOT)/endpoint-agent/EndpointAgent.sln" -warnaserror

# CHUNK-2.2 packaging: self-contained win-x64 single-file publish + portable
# payload. The Inno Setup .exe is compiled on Windows from the same payload.
agent-publish:
	bash "$(ROOT)/scripts/publish-windows.sh"

# Prints a one-line enrollment command (server + join code) for the running
# docker-compose stack. Wraps scripts/lab-enroll.sh so the flow is one command.
lab-enroll:
	bash "$(ROOT)/scripts/lab-enroll.sh"

lint:
	@if [ ! -x "$(GOLANGCI_LINT)" ]; then \
	  GOLANGCI_LINT_VERSION="$(GOLANGCI_LINT_VERSION)" \
	    bash "$(ROOT)/scripts/install-tools.sh" golangci-lint; \
	fi
	(cd "$(ROOT)/control-plane" && "$(GOLANGCI_LINT)" run ./...)

# Full contract pipeline required by the refactoring rules before any change to
# contracts/proto or contracts/openapi. It also proves the endpoint-agent copy
# is byte-identical and that regeneration is idempotent.
contracts-validate:
	bash "$(ROOT)/scripts/validate-contracts.sh"

# --- Optional contract gate -------------------------------------------------

# Protobuf lint requires a root buf.yaml (added by the contracts chunk); both
# checks are skipped rather than failed when their inputs/tools are absent.
contracts-lint:
	@if [ -f "$(ROOT)/buf.yaml" ]; then \
	  if command -v "$(BUF)" >/dev/null 2>&1; then \
	    (cd "$(ROOT)" && "$(BUF)" lint); \
	  else \
	    echo "buf is not installed; skipping buf lint (run: make tools)"; \
	  fi; \
	else \
	  echo "buf.yaml is not present; skipping buf lint"; \
	fi
	@if [ -f "$(ROOT)/contracts/openapi/admin.yaml" ]; then \
	  if command -v "$(NPX)" >/dev/null 2>&1; then \
	    (cd "$(ROOT)" && "$(NPX)" --yes @redocly/cli@latest lint --extends minimal \
	      contracts/openapi/admin.yaml); \
	  else \
	    echo "npx is not installed; skipping OpenAPI lint"; \
	  fi; \
	else \
	  echo "contracts/openapi/admin.yaml is not present; skipping OpenAPI lint"; \
	fi

# --- Integration ------------------------------------------------------------

integration:
	@if [ -z "$${TEST_ADMIN_DATABASE_URL:-}" ] || [ -z "$${TEST_DATABASE_URL:-}" ]; then \
	  echo "TEST_ADMIN_DATABASE_URL and TEST_DATABASE_URL must be set (see control-plane/README.md)" >&2; \
	  exit 1; \
	fi
	(cd "$(ROOT)/control-plane" && \
	  TEST_MIGRATIONS_DIR="$${TEST_MIGRATIONS_DIR:-$(ROOT)/control-plane/migrations}" \
	  $(GO) test ./internal/db -run Integration -v -count=1)

# Item #4: the WORM sink is only credible against a real S3 implementation
# that enforces Object Lock. Point TEST_S3_ENDPOINT at such a server (MinIO,
# Ceph RGW, AWS S3, LocalStack). Credentials default to the usual
# TEST_S3_ACCESS_KEY / TEST_S3_SECRET_KEY pair.
s3-integration:
	@if [ -z "$${TEST_S3_ENDPOINT:-}" ]; then \
	  echo "TEST_S3_ENDPOINT must be set (see control-plane/README.md)" >&2; \
	  exit 1; \
	fi
	(cd "$(ROOT)/control-plane" && $(GO) test ./internal/anchor -run Integration -v -count=1)

# Item #5: the Kafka event-bus adapter needs a real broker to prove topic
# creation, publish/consume and cross-org refusal. A single-node Redpanda or
# Kafka broker is enough; see control-plane/README.md.
kafka-integration:
	@if [ -z "$${TEST_KAFKA_BROKERS:-}" ]; then \
	  echo "TEST_KAFKA_BROKERS must be set (see control-plane/README.md)" >&2; \
	  exit 1; \
	fi
	(cd "$(ROOT)/control-plane" && $(GO) test ./internal/eventbus -run Integration -v -count=1)

# Item #7 (partial): the AWS KMS wrapper needs a real KMS API to prove that
# wrapping is bound to the organisation. LocalStack or any KMS-compatible
# endpoint works; see control-plane/README.md.
kms-integration:
	@if [ -z "$${TEST_KMS_ENDPOINT:-}" ]; then \
	  echo "TEST_KMS_ENDPOINT must be set (see control-plane/README.md)" >&2; \
	  exit 1; \
	fi
	(cd "$(ROOT)/control-plane" && $(GO) test ./internal/envelope -run Integration -v -count=1)

# CHUNK-1.1 gate: 100 organisations x 10,000 fuzzed requests plus the migration
# hardening assertions. Override the scale with RLS_FUZZ_ORGS / RLS_FUZZ_REQUESTS.
rls-fuzz:
	@if [ -z "$${TEST_ADMIN_DATABASE_URL:-}" ] || [ -z "$${TEST_DATABASE_URL:-}" ]; then \
	  echo "TEST_ADMIN_DATABASE_URL and TEST_DATABASE_URL must be set (see control-plane/README.md)" >&2; \
	  exit 1; \
	fi
	(cd "$(ROOT)/control-plane" && \
	  TEST_MIGRATIONS_DIR="$${TEST_MIGRATIONS_DIR:-$(ROOT)/control-plane/migrations}" \
	  $(GO) test ./internal/db -run 'TestIntegrationRLSFuzz|TestIntegrationRLSHardening' -v -count=1)

# --- Gateway ----------------------------------------------------------------

# CHUNK-1.2 gate: mTLS/JWT split, spoofed-header stripping, signed assertion,
# and admin RBAC. Run with -race because the middleware is used per request.
gateway-test:
	(cd "$(ROOT)/control-plane" && $(GO) test -race ./internal/gateway ./cmd/authz -count=1)

authz-build:
	@mkdir -p "$(ROOT)/.bin"
	(cd "$(ROOT)/control-plane" && $(GO) build -o "$(ROOT)/.bin/authz" ./cmd/authz)

admin-build:
	@mkdir -p "$(ROOT)/.bin"
	(cd "$(ROOT)/control-plane" && $(GO) build -o "$(ROOT)/.bin/admin" ./cmd/admin)

admin-test:
	(cd "$(ROOT)/control-plane" && $(GO) test ./cmd/admin -count=1)

tpm-test:
	(cd "$(ROOT)/control-plane" && $(GO) test ./internal/tpm -count=1)

policy-test:
	(cd "$(ROOT)/control-plane" && $(GO) test -race ./internal/policy -count=1)

connmgr-test:
	(cd "$(ROOT)/control-plane" && $(GO) test -race ./internal/connmgr -count=1)

merkle-test:
	(cd "$(ROOT)/control-plane" && $(GO) test -race ./internal/merkle -count=1)

anchor-test:
	(cd "$(ROOT)/control-plane" && $(GO) test -race ./internal/audit -count=1)

envoy-validate:
	bash "$(ROOT)/scripts/validate-envoy.sh"

# --- Dependency vulnerability scan ------------------------------------------

# Govulncheck is pinned because the host toolchain is Go 1.18; newer
# govulncheck releases require a newer Go. The Docker build uses a current
# toolchain, so the shipped binaries do not inherit the local stdlib findings.
# Override with GOVULNCHECK="govulncheck" once the host Go is >= 1.27.
GOVULNCHECK ?= go run golang.org/x/vuln/cmd/govulncheck@v1.0.0

vulncheck:
	@echo "==> Go (govulncheck)"
	(cd "$(ROOT)/control-plane" && $(GOVULNCHECK) ./...)
	@echo "==> admin-portal (npm audit)"
	(cd "$(ROOT)/admin-portal" && npm audit --omit=dev) || true
	@echo "==> endpoint-agent (NuGet)"
	(cd "$(ROOT)/endpoint-agent" && $(DOTNET) list package --vulnerable --include-transitive) || true

# --- Tooling ----------------------------------------------------------------

tools:
	bash "$(ROOT)/scripts/install-tools.sh" all

clean:
	rm -rf "$(ROOT)/.tmp" "$(ROOT)/.bin"
