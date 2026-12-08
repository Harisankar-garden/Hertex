# -------------------------------------------------
# control-plane — Go control plane
#
# Multi-stage build:
#   builder  → compile server (gRPC), admin (HTTP API), authz (Envoy ext_authz)
#   runtime  → small Alpine image with the three binaries + migrations
#
# Build context is the repository root (the module has local replace
# directives for ./pki and ../contracts/proto/go):
#   docker build -f control-plane/Dockerfile -t hertex/control-plane .
#
# The image entrypoint is the gRPC server. Override it for the other binaries:
#   docker run … hertex/control-plane /usr/local/bin/admin
#   docker run … hertex/control-plane /usr/local/bin/authz
# -------------------------------------------------

# STAGE 1: build
# Build with a current Go toolchain: the shipped binaries then use a modern
# standard library (the `go 1.18` directive in go.mod still builds fine). Override
# with `--build-arg GO_VERSION=…` if needed.
ARG GO_VERSION=1.27
FROM golang:${GO_VERSION}-alpine AS builder
WORKDIR /src

RUN apk add --no-cache git ca-certificates

# Resolve the two local `replace` targets before downloading modules.
COPY control-plane/go.mod control-plane/go.sum ./
COPY control-plane/pki ./pki
COPY contracts /contracts/
RUN go mod download

COPY control-plane/cmd ./cmd
COPY control-plane/internal ./internal
COPY control-plane/migrations ./migrations

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/server ./cmd/server \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/admin  ./cmd/admin \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/authz  ./cmd/authz

# STAGE 2: runtime
FROM alpine:3.20

RUN apk add --no-cache ca-certificates \
 && addgroup -S esp \
 && adduser -S -G esp esp

WORKDIR /app

COPY --from=builder /out/server /usr/local/bin/server
COPY --from=builder /out/admin  /usr/local/bin/admin
COPY --from=builder /out/authz  /usr/local/bin/authz
COPY --from=builder /src/migrations /app/migrations

# The software PKI/DEK keys live here; it must be writable by the runtime user.
RUN mkdir -p /app/keys && chown -R esp:esp /app
USER esp

EXPOSE 50051 8080 9191

# Default: gRPC server. Override with `entrypoint:` in Compose (see
# docker-compose.yml) to run the admin API or the ext_authz service.
ENTRYPOINT ["/usr/local/bin/server"]
