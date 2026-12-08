package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/url"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

const (
	testOrg    = "11111111-1111-1111-1111-111111111111"
	testDevice = "laptop-1"
)

func testCert() *x509.Certificate {
	orgURI, _ := url.Parse("org:" + testOrg)
	deviceURI, _ := url.Parse("device:" + testDevice)
	return &x509.Certificate{
		Subject: pkix.Name{
			CommonName:   "device-" + testDevice,
			Organization: []string{testOrg},
		},
		URIs: []*url.URL{orgURI, deviceURI},
	}
}

func peerContext(certs ...*x509.Certificate) context.Context {
	return peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: credentials.TLSInfo{
			State: tls.ConnectionState{PeerCertificates: certs},
		},
	})
}

func TestMTLSAuthInterceptorInjectsIdentity(t *testing.T) {
	interceptor := MTLSAuthInterceptor()
	var gotOrg, gotDevice string

	handler := func(ctx context.Context, req interface{}) (interface{}, error) {
		gotOrg, _ = ExtractOrgIDFromContext(ctx)
		gotDevice, _ = ExtractDeviceIDFromContext(ctx)
		if _, err := ExtractCertFromContext(ctx); err != nil {
			t.Errorf("certificate missing from context: %v", err)
		}
		return "ok", nil
	}

	resp, err := interceptor(peerContext(testCert()), nil, &grpc.UnaryServerInfo{FullMethod: "/device.DeviceService/GetPolicy"}, handler)
	if err != nil {
		t.Fatalf("interceptor returned error: %v", err)
	}
	if resp != "ok" || gotOrg != testOrg || gotDevice != testDevice {
		t.Fatalf("unexpected identity: org=%q device=%q resp=%v", gotOrg, gotDevice, resp)
	}
}

func TestMTLSAuthInterceptorRejectsMissingCert(t *testing.T) {
	interceptor := MTLSAuthInterceptor()
	handler := func(ctx context.Context, req interface{}) (interface{}, error) { return "ok", nil }

	_, err := interceptor(peerContext(), nil, &grpc.UnaryServerInfo{FullMethod: "/device.DeviceService/GetPolicy"}, handler)
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated, got %v", err)
	}
}

func TestMTLSAuthInterceptorAllowsExemptEnrollWithoutCert(t *testing.T) {
	interceptor := MTLSAuthInterceptor("/device.DeviceService/Enroll")
	handler := func(ctx context.Context, req interface{}) (interface{}, error) {
		if _, err := ExtractOrgIDFromContext(ctx); err == nil {
			t.Error("bootstrap enrollment must not carry a certificate-derived org identity")
		}
		return "ok", nil
	}

	if _, err := interceptor(peerContext(), nil, &grpc.UnaryServerInfo{FullMethod: "/device.DeviceService/Enroll"}, handler); err != nil {
		t.Fatalf("exempt enrollment was rejected: %v", err)
	}
}

func TestMTLSAuthInterceptorRejectsCertificateWithoutOrg(t *testing.T) {
	cert := testCert()
	cert.Subject.Organization = nil
	cert.URIs = nil

	interceptor := MTLSAuthInterceptor()
	handler := func(ctx context.Context, req interface{}) (interface{}, error) { return "ok", nil }
	_, err := interceptor(peerContext(cert), nil, &grpc.UnaryServerInfo{FullMethod: "/device.DeviceService/GetPolicy"}, handler)
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated, got %v", err)
	}
}

func TestMTLSStreamAuthInterceptorWrapsContext(t *testing.T) {
	interceptor := MTLSStreamAuthInterceptor()
	stream := &fakeServerStream{ctx: peerContext(testCert())}

	handler := func(_ interface{}, ss grpc.ServerStream) error {
		org, err := ExtractOrgIDFromContext(ss.Context())
		if err != nil {
			return err
		}
		if org != testOrg {
			t.Fatalf("wrong org: %s", org)
		}
		return nil
	}

	if err := interceptor(nil, stream, &grpc.StreamServerInfo{FullMethod: "/device.DeviceService/StreamPolicies"}, handler); err != nil {
		t.Fatalf("stream interceptor: %v", err)
	}
}

type fakeServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (f *fakeServerStream) Context() context.Context { return f.ctx }

func TestExtractOrgIDFromCertVariants(t *testing.T) {
	orgURI, _ := url.Parse("org:" + testOrg)
	cert := &x509.Certificate{URIs: []*url.URL{orgURI}}
	if got := extractOrgIDFromCert(cert); got != testOrg {
		t.Fatalf("URI SAN extraction: got %q", got)
	}

	cert = &x509.Certificate{Subject: pkix.Name{Organization: []string{"org-" + testOrg}}}
	if got := extractOrgIDFromCert(cert); got != testOrg {
		t.Fatalf("Organization extraction: got %q", got)
	}

	cert = &x509.Certificate{Subject: pkix.Name{Organization: []string{"not-a-uuid"}}}
	if got := extractOrgIDFromCert(cert); got != "" {
		t.Fatalf("invalid org must be rejected, got %q", got)
	}
}

func TestExtractDeviceIDFromCertVariants(t *testing.T) {
	deviceURI, _ := url.Parse("device:" + testDevice)
	cert := &x509.Certificate{URIs: []*url.URL{deviceURI}}
	if got := extractDeviceIDFromCert(cert); got != testDevice {
		t.Fatalf("URI SAN extraction: got %q", got)
	}

	cert = &x509.Certificate{Subject: pkix.Name{CommonName: "device-" + testDevice}}
	if got := extractDeviceIDFromCert(cert); got != testDevice {
		t.Fatalf("CN extraction: got %q", got)
	}

	cert = &x509.Certificate{Subject: pkix.Name{CommonName: "device-"}}
	if got := extractDeviceIDFromCert(cert); got != "" {
		t.Fatalf("empty device id must be rejected, got %q", got)
	}
}

func TestMTLSAuthInterceptorInsecureDevFallback(t *testing.T) {
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		"x-org-id", testOrg,
		"x-device-id", testDevice,
	))
	handler := func(ctx context.Context, req interface{}) (interface{}, error) {
		org, err := ExtractOrgIDFromContext(ctx)
		if err != nil {
			return nil, err
		}
		device, err := ExtractDeviceIDFromContext(ctx)
		if err != nil {
			return nil, err
		}
		return org + "/" + device, nil
	}

	// Disabled by default: metadata must not authenticate.
	strict := MTLSAuthInterceptor()
	if _, err := strict(ctx, nil, &grpc.UnaryServerInfo{FullMethod: "/device.DeviceService/GetPolicy"}, handler); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("strict interceptor accepted metadata identity: %v", err)
	}

	// Explicit development fallback accepts metadata identity.
	insecure := MTLSAuthInterceptorAllowInsecure(true)
	resp, err := insecure(ctx, nil, &grpc.UnaryServerInfo{FullMethod: "/device.DeviceService/GetPolicy"}, handler)
	if err != nil {
		t.Fatalf("dev fallback rejected metadata identity: %v", err)
	}
	if resp != testOrg+"/"+testDevice {
		t.Fatalf("unexpected identity: %v", resp)
	}

	// Invalid metadata still fails closed.
	badCtx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-org-id", "not-a-uuid", "x-device-id", testDevice))
	if _, err := insecure(badCtx, nil, &grpc.UnaryServerInfo{FullMethod: "/device.DeviceService/GetPolicy"}, handler); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("invalid metadata should be Unauthenticated, got %v", err)
	}
}
