// Package auth implements the mTLS identity extraction used by the gRPC
// control plane. Human/OIDC authentication is handled by the API gateway and is
// intentionally not mixed with device certificate validation here.
package auth

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"regexp"
	"strings"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// OrgIDContextKey is the context key for the verified org_id.
type OrgIDContextKey struct{}

// DeviceIDContextKey is the context key for the verified device_id.
type DeviceIDContextKey struct{}

// CertContextKey is the context key for the verified client certificate.
type CertContextKey struct{}

var deviceIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// ExtractOrgIDFromContext extracts the verified org_id from context.
func ExtractOrgIDFromContext(ctx context.Context) (string, error) {
	orgID, ok := ctx.Value(OrgIDContextKey{}).(string)
	if !ok || orgID == "" {
		return "", errors.New("org_id not found in context")
	}
	return orgID, nil
}

// ExtractDeviceIDFromContext extracts the verified device_id from context.
func ExtractDeviceIDFromContext(ctx context.Context) (string, error) {
	deviceID, ok := ctx.Value(DeviceIDContextKey{}).(string)
	if !ok || deviceID == "" {
		return "", errors.New("device_id not found in context")
	}
	return deviceID, nil
}

// ExtractCertFromContext extracts the verified client certificate from context.
func ExtractCertFromContext(ctx context.Context) (*x509.Certificate, error) {
	cert, ok := ctx.Value(CertContextKey{}).(*x509.Certificate)
	if !ok || cert == nil {
		return nil, errors.New("certificate not found in context")
	}
	return cert, nil
}

// MTLSAuthInterceptor validates the client certificate and injects the verified
// org/device identity into context. Methods listed in exemptMethods are allowed
// to proceed without a client certificate (bootstrap enrollment); handlers for
// those methods must perform their own single-use token validation.
func MTLSAuthInterceptor(exemptMethods ...string) grpc.UnaryServerInterceptor {
	return mtlsAuthInterceptor(false, exemptMethods...)
}

// MTLSAuthInterceptorAllowInsecure is MTLSAuthInterceptor with an explicit
// local-development fallback: when enabled, requests without a certificate may
// identify themselves with x-org-id/x-device-id metadata. This is spoofable and
// must never be enabled outside local development.
func MTLSAuthInterceptorAllowInsecure(allowDevFallback bool, exemptMethods ...string) grpc.UnaryServerInterceptor {
	return mtlsAuthInterceptor(allowDevFallback, exemptMethods...)
}

func mtlsAuthInterceptor(allowDevFallback bool, exemptMethods ...string) grpc.UnaryServerInterceptor {
	exempt := methodSet(exemptMethods)

	return func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
		certs, certErr := peerCertificates(ctx)
		if certErr != nil || len(certs) == 0 {
			if allowDevFallback {
				if devCtx, ok := devMetadataIdentity(ctx); ok {
					return handler(devCtx, req)
				}
			}
			if exempt[info.FullMethod] {
				return handler(ctx, req)
			}
			if certErr != nil {
				return nil, status.Error(codes.Unauthenticated, certErr.Error())
			}
			return nil, status.Error(codes.Unauthenticated, "client certificate required")
		}

		authed, err := withCertIdentity(ctx, certs[0])
		if err != nil {
			return nil, status.Error(codes.Unauthenticated, err.Error())
		}
		return handler(authed, req)
	}
}

// MTLSStreamAuthInterceptor is the streaming equivalent of MTLSAuthInterceptor.
func MTLSStreamAuthInterceptor(exemptMethods ...string) grpc.StreamServerInterceptor {
	return mtlsStreamAuthInterceptor(false, exemptMethods...)
}

// MTLSStreamAuthInterceptorAllowInsecure is the streaming counterpart of
// MTLSAuthInterceptorAllowInsecure.
func MTLSStreamAuthInterceptorAllowInsecure(allowDevFallback bool, exemptMethods ...string) grpc.StreamServerInterceptor {
	return mtlsStreamAuthInterceptor(allowDevFallback, exemptMethods...)
}

func mtlsStreamAuthInterceptor(allowDevFallback bool, exemptMethods ...string) grpc.StreamServerInterceptor {
	exempt := methodSet(exemptMethods)

	return func(srv interface{}, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		certs, certErr := peerCertificates(ss.Context())
		if certErr != nil || len(certs) == 0 {
			if allowDevFallback {
				if devCtx, ok := devMetadataIdentity(ss.Context()); ok {
					return handler(srv, &wrappedStream{ServerStream: ss, ctx: devCtx})
				}
			}
			if exempt[info.FullMethod] {
				return handler(srv, ss)
			}
			if certErr != nil {
				return status.Error(codes.Unauthenticated, certErr.Error())
			}
			return status.Error(codes.Unauthenticated, "client certificate required")
		}

		authed, err := withCertIdentity(ss.Context(), certs[0])
		if err != nil {
			return status.Error(codes.Unauthenticated, err.Error())
		}
		return handler(srv, &wrappedStream{ServerStream: ss, ctx: authed})
	}
}

func methodSet(methods []string) map[string]bool {
	set := make(map[string]bool, len(methods))
	for _, method := range methods {
		set[method] = true
	}
	return set
}

func withCertIdentity(ctx context.Context, cert *x509.Certificate) (context.Context, error) {
	orgID := extractOrgIDFromCert(cert)
	if orgID == "" {
		return nil, errors.New("org_id not found in certificate")
	}
	if _, err := uuid.Parse(orgID); err != nil {
		return nil, errors.New("org_id in certificate is not a UUID")
	}
	deviceID := extractDeviceIDFromCert(cert)
	if deviceID == "" {
		return nil, errors.New("device_id not found in certificate")
	}

	ctx = context.WithValue(ctx, OrgIDContextKey{}, orgID)
	ctx = context.WithValue(ctx, DeviceIDContextKey{}, deviceID)
	ctx = context.WithValue(ctx, CertContextKey{}, cert)
	return ctx, nil
}

func peerCertificates(ctx context.Context) ([]*x509.Certificate, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return nil, errors.New("peer info not found")
	}

	switch info := p.AuthInfo.(type) {
	case credentials.TLSInfo:
		return info.State.PeerCertificates, nil
	case *credentials.TLSInfo:
		return info.State.PeerCertificates, nil
	}

	// Allow tests and alternative transports to provide a certificate getter.
	if provider, ok := p.AuthInfo.(interface {
		GetCertificates() []*x509.Certificate
	}); ok {
		return provider.GetCertificates(), nil
	}
	return nil, errors.New("no TLS certificates found")
}

// devMetadataIdentity is only used when the operator explicitly enables the
// insecure development fallback.
func devMetadataIdentity(ctx context.Context) (context.Context, bool) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ctx, false
	}
	orgValues := md.Get("x-org-id")
	deviceValues := md.Get("x-device-id")
	if len(orgValues) == 0 || len(deviceValues) == 0 {
		return ctx, false
	}

	orgID := strings.TrimSpace(orgValues[0])
	if _, err := uuid.Parse(orgID); err != nil {
		return ctx, false
	}
	deviceID := normaliseDeviceID(deviceValues[0])
	if deviceID == "" {
		return ctx, false
	}

	ctx = context.WithValue(ctx, OrgIDContextKey{}, orgID)
	ctx = context.WithValue(ctx, DeviceIDContextKey{}, deviceID)
	return ctx, true
}

type wrappedStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (w *wrappedStream) Context() context.Context {
	return w.ctx
}

// extractOrgIDFromCert extracts the org UUID from the certificate identity SANs.
// The canonical encoding is the URI SAN org:<uuid>; Subject.Organization is
// accepted for interoperability.
func extractOrgIDFromCert(cert *x509.Certificate) string {
	for _, uri := range cert.URIs {
		if uri.Scheme != "org" {
			continue
		}
		value := uri.Opaque
		if value == "" {
			value = uri.Host
		}
		if id := normaliseOrgID(value); id != "" {
			return id
		}
	}

	for _, org := range cert.Subject.Organization {
		if id := normaliseOrgID(org); id != "" {
			return id
		}
	}
	return ""
}

func normaliseOrgID(value string) string {
	value = strings.TrimSpace(value)
	value = strings.TrimPrefix(value, "org-")
	if _, err := uuid.Parse(value); err != nil {
		return ""
	}
	return value
}

// extractDeviceIDFromCert extracts the device id from URI SAN device:<id> or
// the canonical CN device-<id>.
func extractDeviceIDFromCert(cert *x509.Certificate) string {
	for _, uri := range cert.URIs {
		if uri.Scheme != "device" {
			continue
		}
		value := uri.Opaque
		if value == "" {
			value = uri.Host
		}
		if candidate := normaliseDeviceID(value); candidate != "" {
			return candidate
		}
	}

	if candidate := normaliseDeviceID(cert.Subject.CommonName); candidate != "" {
		return candidate
	}

	for _, dns := range cert.DNSNames {
		if candidate := normaliseDeviceID(dns); candidate != "" {
			return candidate
		}
	}
	return ""
}

func normaliseDeviceID(value string) string {
	value = strings.TrimSpace(value)
	value = strings.TrimPrefix(value, "device-")
	if !deviceIDPattern.MatchString(value) {
		return ""
	}
	return value
}

// ExtractOrgIDFromCertificate returns the org UUID encoded in a device
// certificate's URI SANs (org:<uuid>), falling back to Subject.Organization.
// It is exported for the API gateway, which performs the same verification
// before minting a signed internal assertion.
func ExtractOrgIDFromCertificate(cert *x509.Certificate) string {
	return extractOrgIDFromCert(cert)
}

// ExtractDeviceIDFromCertificate returns the device id encoded in a device
// certificate's URI SANs (device:<id>) or canonical CN (device-<id>).
func ExtractDeviceIDFromCertificate(cert *x509.Certificate) string {
	return extractDeviceIDFromCert(cert)
}

// AdminAPIKeyAuthInterceptor validates a static API key for admin endpoints.
// Kept for local tooling; the production admin route uses OIDC/SAML + WebAuthn
// JWTs at the API gateway.
func AdminAPIKeyAuthInterceptor(validAPIKeys map[string]string) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
		md, ok := metadata.FromIncomingContext(ctx)
		if !ok {
			return nil, status.Error(codes.Unauthenticated, "missing metadata")
		}

		apiKeys := md.Get("x-api-key")
		if len(apiKeys) == 0 {
			return nil, status.Error(codes.Unauthenticated, "missing API key")
		}

		apiKey := apiKeys[0]
		for candidate, orgID := range validAPIKeys {
			if subtle.ConstantTimeCompare([]byte(apiKey), []byte(candidate)) == 1 {
				ctx = context.WithValue(ctx, OrgIDContextKey{}, orgID)
				return handler(ctx, req)
			}
		}
		return nil, status.Error(codes.Unauthenticated, "invalid API key")
	}
}
