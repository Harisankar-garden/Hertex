package grpc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/test/bufconn"

	device "contracts.proto"
	"control-plane/internal/auth"
	"control-plane/internal/connmgr"
	"control-plane/internal/policy"
)

const bufAddr = "bufnet"

type transportFixture struct {
	listener *bufconn.Listener
	pool     *x509.CertPool
	ca       *x509.Certificate
	caKey    *ecdsa.PrivateKey
}

func newTestCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Transport Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}
	return cert, key
}

func issueCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn, orgID, deviceID string, server bool) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	if server {
		template.DNSNames = []string{"localhost"}
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	} else {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		template.Subject.Organization = []string{orgID}
		orgURI, _ := url.Parse("org:" + orgID)
		deviceURI, _ := url.Parse("device:" + deviceID)
		template.URIs = []*url.URL{orgURI, deviceURI}
	}

	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func startTransportServer(t *testing.T, policySvc PolicyService) *transportFixture {
	t.Helper()
	ca, caKey := newTestCA(t)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	serverCert := issueCert(t, ca, caKey, "server", "", "", true)

	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{
			Certificates: []tls.Certificate{serverCert},
			ClientAuth:   tls.VerifyClientCertIfGiven,
			ClientCAs:    pool,
			MinVersion:   tls.VersionTLS13,
		})),
		grpc.UnaryInterceptor(auth.MTLSAuthInterceptor(device.DeviceService_Enroll_FullMethodName)),
	)
	device.RegisterDeviceServiceServer(server, NewDeviceServer(&fakeEnrollment{
		response: &device.EnrollmentResponse{DeviceCertificate: []byte("cert")},
	}, policySvc, &fakeAudit{}, connmgr.NewHub()))

	go func() {
		_ = server.Serve(listener)
	}()
	t.Cleanup(server.Stop)

	return &transportFixture{listener: listener, pool: pool, ca: ca, caKey: caKey}
}

func (f *transportFixture) dial(t *testing.T, clientCert *tls.Certificate) *grpc.ClientConn {
	t.Helper()
	tlsConfig := &tls.Config{
		RootCAs:    f.pool,
		ServerName: "localhost",
		MinVersion: tls.VersionTLS13,
	}
	if clientCert != nil {
		tlsConfig.Certificates = []tls.Certificate{*clientCert}
	}

	conn, err := grpc.DialContext(context.Background(), bufAddr,
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
			return f.listener.Dial()
		}),
		grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)),
	)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestTransportBootstrapEnrollmentWithoutClientCert(t *testing.T) {
	fixture := startTransportServer(t, &fakePolicy{})
	conn := fixture.dial(t, nil)

	resp, err := device.NewDeviceServiceClient(conn).Enroll(context.Background(), &device.EnrollmentRequest{
		Jti: "token", OrgId: testOrg,
	})
	if err != nil {
		t.Fatalf("Enroll over mTLS: %v", err)
	}
	if string(resp.GetDeviceCertificate()) != "cert" {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestTransportRejectsMissingClientCertForNonExemptMethod(t *testing.T) {
	fixture := startTransportServer(t, &fakePolicy{})
	conn := fixture.dial(t, nil)

	if _, err := device.NewDeviceServiceClient(conn).GetPolicy(
		context.Background(), &device.PolicyRequest{PolicyId: "p1"}); err == nil {
		t.Fatal("GetPolicy without a client certificate unexpectedly succeeded")
	}
}

func TestTransportDerivesIdentityFromClientCert(t *testing.T) {
	policySvc := &fakePolicy{bundle: &policy.Bundle{
		PolicyID: "p1", VersionEpoch: 1, Payload: []byte("payload"), Signature: []byte("sig"),
	}}
	fixture := startTransportServer(t, policySvc)

	clientCert := issueCert(t, fixture.ca, fixture.caKey, "device-"+testDevice, testOrg, testDevice, false)
	conn := fixture.dial(t, &clientCert)

	resp, err := device.NewDeviceServiceClient(conn).GetPolicy(
		context.Background(), &device.PolicyRequest{PolicyId: "p1"})
	if err != nil {
		t.Fatalf("GetPolicy with client certificate: %v", err)
	}
	if resp.GetPolicyId() != "p1" || string(resp.GetPayload()) != "payload" {
		t.Fatalf("unexpected bundle: %+v", resp)
	}
	if policySvc.gotOrg != testOrg {
		t.Fatalf("interceptor passed wrong org to service: %q", policySvc.gotOrg)
	}
}

func TestTransportRejectsClientCertFromUntrustedCA(t *testing.T) {
	fixture := startTransportServer(t, &fakePolicy{})

	otherCA, otherKey := newTestCA(t)
	rogue := issueCert(t, otherCA, otherKey, "device-"+testDevice, testOrg, testDevice, false)
	conn := fixture.dial(t, &rogue)

	if _, err := device.NewDeviceServiceClient(conn).GetPolicy(
		context.Background(), &device.PolicyRequest{PolicyId: "p1"}); err == nil {
		t.Fatal("GetPolicy with an untrusted client certificate unexpectedly succeeded")
	}
}
