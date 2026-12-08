package grpc

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	device "contracts.proto"
	"control-plane/internal/audit"
	"control-plane/internal/auth"
	"control-plane/internal/connmgr"
	"control-plane/internal/db"
	"control-plane/internal/enrollment"
	"control-plane/internal/policy"
	"control-plane/internal/update"
)

const (
	testOrg    = "11111111-1111-1111-1111-111111111111"
	testDevice = "laptop-1"
)

func authenticatedContext() context.Context {
	ctx := context.WithValue(context.Background(), auth.OrgIDContextKey{}, testOrg)
	return context.WithValue(ctx, auth.DeviceIDContextKey{}, testDevice)
}

type fakeEnrollment struct {
	gotAuthOrg      string
	response        *device.EnrollmentResponse
	err             error
	renewalOrg      string
	renewalDevice   string
	renewalCert     *x509.Certificate
	renewalResponse *device.RenewCertificateResponse
	renewalErr      error
}

func (f *fakeEnrollment) Enroll(_ context.Context, _ *device.EnrollmentRequest, authenticatedOrgID string) (*device.EnrollmentResponse, error) {
	f.gotAuthOrg = authenticatedOrgID
	return f.response, f.err
}

func (f *fakeEnrollment) RenewCertificate(_ context.Context, _ *device.RenewCertificateRequest, orgID, deviceID string, currentCert *x509.Certificate) (*device.RenewCertificateResponse, error) {
	f.renewalOrg, f.renewalDevice, f.renewalCert = orgID, deviceID, currentCert
	return f.renewalResponse, f.renewalErr
}

type fakePolicy struct {
	gotOrg         string
	gotDevice      string
	gotDeviceGroup string
	gotSince       uint64
	bundle         *policy.Bundle
	bundles        []*policy.Bundle
	compiledMu     sync.Mutex
	compiled       *policy.Bundle
	err            error
}

func (f *fakePolicy) setCompiled(bundle *policy.Bundle) {
	f.compiledMu.Lock()
	f.compiled = bundle
	f.compiledMu.Unlock()
}

func (f *fakePolicy) Get(_ context.Context, orgID, _ string, _ uint64) (*policy.Bundle, error) {
	f.gotOrg = orgID
	return f.bundle, f.err
}

func (f *fakePolicy) GetAssigned(_ context.Context, orgID, deviceID, deviceGroup string, since uint64) ([]*policy.Bundle, error) {
	f.gotOrg, f.gotDevice, f.gotDeviceGroup, f.gotSince = orgID, deviceID, deviceGroup, since
	return f.bundles, f.err
}

func (f *fakePolicy) CompiledForDevice(_ context.Context, orgID, deviceID string) (*policy.Bundle, error) {
	f.gotOrg, f.gotDevice = orgID, deviceID
	f.compiledMu.Lock()
	bundle := f.compiled
	f.compiledMu.Unlock()
	return bundle, f.err
}

type fakeAudit struct {
	gotOrg    string
	gotDevice string
	count     int
	err       error
}

func (f *fakeAudit) Submit(_ context.Context, orgID, deviceID string, _ *device.AuditEvent) (*device.AuditAck, error) {
	f.gotOrg, f.gotDevice = orgID, deviceID
	f.count++
	if f.err != nil {
		return nil, f.err
	}
	return &device.AuditAck{Accepted: true}, nil
}

func TestEnrollAllowsBootstrapWithoutCertificate(t *testing.T) {
	enroll := &fakeEnrollment{response: &device.EnrollmentResponse{DeviceCertificate: []byte("cert")}}
	server := NewDeviceServer(enroll, &fakePolicy{}, &fakeAudit{}, connmgr.NewHub())

	resp, err := server.Enroll(context.Background(), &device.EnrollmentRequest{Jti: "jti", OrgId: testOrg})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if string(resp.GetDeviceCertificate()) != "cert" || enroll.gotAuthOrg != "" {
		t.Fatalf("unexpected enrollment result: %+v authOrg=%q", resp, enroll.gotAuthOrg)
	}
}

func TestEnrollForwardsCertificateIdentity(t *testing.T) {
	enroll := &fakeEnrollment{response: &device.EnrollmentResponse{}}
	server := NewDeviceServer(enroll, &fakePolicy{}, &fakeAudit{}, connmgr.NewHub())

	if _, err := server.Enroll(authenticatedContext(), &device.EnrollmentRequest{Jti: "jti", OrgId: testOrg}); err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if enroll.gotAuthOrg != testOrg {
		t.Fatalf("expected certificate org %q, got %q", testOrg, enroll.gotAuthOrg)
	}
}

func TestRenewCertificateRequiresAuthenticatedCertificate(t *testing.T) {
	server := NewDeviceServer(&fakeEnrollment{}, &fakePolicy{}, &fakeAudit{}, connmgr.NewHub())

	_, err := server.RenewCertificate(authenticatedContext(), &device.RenewCertificateRequest{Csr: []byte("csr")})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated, got %v", err)
	}
}

func TestRenewCertificateForwardsVerifiedIdentity(t *testing.T) {
	enroll := &fakeEnrollment{renewalResponse: &device.RenewCertificateResponse{
		DeviceCertificate: []byte("new-cert"),
		VersionEpoch:      9,
	}}
	server := NewDeviceServer(enroll, &fakePolicy{}, &fakeAudit{}, connmgr.NewHub())
	cert := &x509.Certificate{SerialNumber: big.NewInt(42)}
	ctx := context.WithValue(authenticatedContext(), auth.CertContextKey{}, cert)

	resp, err := server.RenewCertificate(ctx, &device.RenewCertificateRequest{Csr: []byte("csr")})
	if err != nil {
		t.Fatalf("RenewCertificate: %v", err)
	}
	if string(resp.GetDeviceCertificate()) != "new-cert" || resp.GetVersionEpoch() != 9 {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if enroll.renewalOrg != testOrg || enroll.renewalDevice != testDevice || enroll.renewalCert != cert {
		t.Fatalf("verified identity not forwarded: org=%q device=%q cert=%p", enroll.renewalOrg, enroll.renewalDevice, enroll.renewalCert)
	}
}

func TestGetPolicyRequiresOrgContext(t *testing.T) {
	server := NewDeviceServer(&fakeEnrollment{}, &fakePolicy{}, &fakeAudit{}, connmgr.NewHub())
	_, err := server.GetPolicy(context.Background(), &device.PolicyRequest{PolicyId: "p1"})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated, got %v", err)
	}
}

func TestGetPolicyRequiresPolicyID(t *testing.T) {
	server := NewDeviceServer(&fakeEnrollment{}, &fakePolicy{}, &fakeAudit{}, connmgr.NewHub())
	_, err := server.GetPolicy(authenticatedContext(), &device.PolicyRequest{})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument, got %v", err)
	}
}

func TestGetPolicyMapsNotFound(t *testing.T) {
	policySvc := &fakePolicy{err: db.ErrNotFound}
	server := NewDeviceServer(&fakeEnrollment{}, policySvc, &fakeAudit{}, connmgr.NewHub())

	_, err := server.GetPolicy(authenticatedContext(), &device.PolicyRequest{PolicyId: "p1"})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("expected NotFound, got %v", err)
	}
	if policySvc.gotOrg != testOrg {
		t.Fatalf("wrong org passed to service: %q", policySvc.gotOrg)
	}
}

func TestGetPolicyReturnsBundle(t *testing.T) {
	policySvc := &fakePolicy{bundle: &policy.Bundle{
		PolicyID:     "p1",
		VersionEpoch: 3,
		Payload:      []byte("payload"),
		Signature:    []byte("sig"),
	}}
	server := NewDeviceServer(&fakeEnrollment{}, policySvc, &fakeAudit{}, connmgr.NewHub())

	resp, err := server.GetPolicy(authenticatedContext(), &device.PolicyRequest{PolicyId: "p1", VersionEpoch: 3})
	if err != nil {
		t.Fatalf("GetPolicy: %v", err)
	}
	if resp.GetPolicyId() != "p1" || resp.GetVersionEpoch() != 3 ||
		string(resp.GetPayload()) != "payload" || string(resp.GetEd25519Signature()) != "sig" {
		t.Fatalf("unexpected bundle: %+v", resp)
	}
}

func TestStreamPoliciesUsesAuthenticatedDeviceAndStaysOpenForPush(t *testing.T) {
	policySvc := &fakePolicy{}
	policySvc.setCompiled(&policy.Bundle{
		PolicyID: "device-rules", VersionEpoch: 2, Payload: []byte("a"), Signature: []byte("s"),
	})
	hub := connmgr.NewHub()
	server := NewDeviceServer(&fakeEnrollment{}, policySvc, &fakeAudit{}, hub)
	ctx, cancel := context.WithCancel(authenticatedContext())
	defer cancel()
	stream := &fakePolicyStream{ctx: ctx}
	errCh := make(chan error, 1)

	go func() {
		errCh <- server.StreamPolicies(&device.PolicyStreamRequest{
			DeviceId:         "spoofed-device",
			LastVersionEpoch: 1,
		}, stream)
	}()

	waitFor(t, time.Second, func() bool { return stream.count() == 1 })
	if policySvc.gotDevice != testDevice || policySvc.gotOrg != testOrg {
		t.Fatalf("wrong identity passed: org=%q device=%q",
			policySvc.gotOrg, policySvc.gotDevice)
	}
	waitFor(t, time.Second, func() bool { return hub.Connected(testOrg, testDevice) })

	server.PushBundle(testOrg, &policy.Bundle{
		PolicyID: "p3", VersionEpoch: 5, Payload: []byte("c"), Signature: []byte("s"),
	})
	waitFor(t, time.Second, func() bool { return stream.count() == 2 })

	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("StreamPolicies returned %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("StreamPolicies did not stop after cancellation")
	}
}

func TestStreamPoliciesRefreshesWhenCompiledRevisionAdvances(t *testing.T) {
	previous := policyRefreshInterval
	policyRefreshInterval = 20 * time.Millisecond
	defer func() { policyRefreshInterval = previous }()

	policySvc := &fakePolicy{}
	policySvc.setCompiled(&policy.Bundle{
		PolicyID: "device-rules", VersionEpoch: 2, Payload: []byte("a"), Signature: []byte("s"),
	})
	server := NewDeviceServer(&fakeEnrollment{}, policySvc, &fakeAudit{}, connmgr.NewHub())
	ctx, cancel := context.WithCancel(authenticatedContext())
	defer cancel()
	stream := &fakePolicyStream{ctx: ctx}
	errCh := make(chan error, 1)

	go func() {
		errCh <- server.StreamPolicies(&device.PolicyStreamRequest{LastVersionEpoch: 1}, stream)
	}()

	waitFor(t, time.Second, func() bool { return stream.count() == 1 })

	// A saved rule bumps the revision; the open stream must deliver it
	// without waiting for a reconnect.
	policySvc.setCompiled(&policy.Bundle{
		PolicyID: "device-rules", VersionEpoch: 3, Payload: []byte("b"), Signature: []byte("s"),
	})
	waitFor(t, 2*time.Second, func() bool { return stream.count() == 2 })

	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("StreamPolicies returned %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("StreamPolicies did not stop after cancellation")
	}
}

func TestSubmitAuditIgnoresSpoofedIDs(t *testing.T) {
	auditSvc := &fakeAudit{}
	server := NewDeviceServer(&fakeEnrollment{}, &fakePolicy{}, auditSvc, connmgr.NewHub())

	_, err := server.SubmitAudit(authenticatedContext(), &device.AuditEvent{
		EventId:   "evt-1",
		OrgId:     "99999999-9999-9999-9999-999999999999",
		DeviceId:  "spoofed-device",
		EventType: "usb_blocked",
	})
	if err != nil {
		t.Fatalf("SubmitAudit: %v", err)
	}
	if auditSvc.gotOrg != testOrg || auditSvc.gotDevice != testDevice {
		t.Fatalf("spoofed identity used: org=%q device=%q", auditSvc.gotOrg, auditSvc.gotDevice)
	}
}

func TestStreamAuditStoresEventsAndAcks(t *testing.T) {
	auditSvc := &fakeAudit{}
	server := NewDeviceServer(&fakeEnrollment{}, &fakePolicy{}, auditSvc, connmgr.NewHub())
	stream := &fakeAuditStream{
		ctx: authenticatedContext(),
		events: []*device.AuditEvent{
			{EventId: "evt-1", EventType: "a"},
			{EventId: "evt-2", EventType: "b"},
		},
	}

	if err := server.StreamAudit(stream); err != nil {
		t.Fatalf("StreamAudit: %v", err)
	}
	if auditSvc.count != 2 {
		t.Fatalf("expected 2 audit events, got %d", auditSvc.count)
	}
	if stream.ack == nil || !stream.ack.GetAccepted() || stream.ack.GetEventId() != "evt-2" {
		t.Fatalf("unexpected ack: %+v", stream.ack)
	}
}

func TestStreamAuditPropagatesDomainError(t *testing.T) {
	auditSvc := &fakeAudit{err: audit.ErrDeviceUnknown}
	server := NewDeviceServer(&fakeEnrollment{}, &fakePolicy{}, auditSvc, connmgr.NewHub())
	stream := &fakeAuditStream{
		ctx:    authenticatedContext(),
		events: []*device.AuditEvent{{EventId: "evt-1", EventType: "a"}},
	}

	err := server.StreamAudit(stream)
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("expected FailedPrecondition, got %v", err)
	}
}

func TestStatusFromErrorMapping(t *testing.T) {
	cases := []struct {
		err  error
		code codes.Code
	}{
		{enrollment.ErrInvalidRequest, codes.InvalidArgument},
		{enrollment.ErrUnsupportedKey, codes.InvalidArgument},
		{enrollment.ErrDenied, codes.Unauthenticated},
		{db.ErrNotFound, codes.NotFound},
		{db.ErrConflict, codes.AlreadyExists},
		{policy.ErrSignatureInvalid, codes.FailedPrecondition},
		{audit.ErrDeviceUnknown, codes.FailedPrecondition},
		{errors.New("boom"), codes.Internal},
	}
	for _, tc := range cases {
		if got := status.Code(statusFromError("test", tc.err)); got != tc.code {
			t.Errorf("error %v: expected %s, got %s", tc.err, tc.code, got)
		}
	}
}

type fakePolicyStream struct {
	grpc.ServerStream
	ctx  context.Context
	mu   sync.Mutex
	sent []*device.PolicyBundle
}

func (f *fakePolicyStream) Context() context.Context { return f.ctx }

func (f *fakePolicyStream) Send(bundle *device.PolicyBundle) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, bundle)
	return nil
}

func (f *fakePolicyStream) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}

func waitFor(t *testing.T, timeout time.Duration, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("condition was not met before timeout")
		}
		time.Sleep(time.Millisecond)
	}
}

type fakeAuditStream struct {
	grpc.ServerStream
	ctx    context.Context
	events []*device.AuditEvent
	index  int
	ack    *device.AuditAck
}

func (f *fakeAuditStream) Context() context.Context { return f.ctx }

func (f *fakeAuditStream) Recv() (*device.AuditEvent, error) {
	if f.index >= len(f.events) {
		return nil, io.EOF
	}
	event := f.events[f.index]
	f.index++
	return event, nil
}

func (f *fakeAuditStream) SendAndClose(ack *device.AuditAck) error {
	f.ack = ack
	return nil
}

type fakeUpdates struct {
	signed *update.Signed
	err    error
	gotOrg string
}

func (f *fakeUpdates) SignedManifest(_ context.Context, orgID string) (*update.Signed, error) {
	f.gotOrg = orgID
	return f.signed, f.err
}

func TestGetUpdateManifestReturnsSignedRelease(t *testing.T) {
	updates := &fakeUpdates{signed: &update.Signed{
		Manifest: &update.Manifest{
			Version:        "1.4.2",
			DownloadURL:    "https://releases.example.test/agent.exe",
			SHA256:         "aaaa",
			SizeBytes:      2048,
			ReleasedAtUnix: 1764547200,
			Mandatory:      true,
			Notes:          "Security fixes.",
		},
		Payload:      []byte(`{"org_id":"org"}`),
		Signature:    []byte("signature"),
		SigningKeyID: "policy-signing-org",
	}}
	server := NewDeviceServer(&fakeEnrollment{}, &fakePolicy{}, &fakeAudit{}, connmgr.NewHub()).
		WithUpdates(updates)

	manifest, err := server.GetUpdateManifest(authenticatedContext(), &device.UpdateRequest{
		DeviceId:       "spoofed",
		CurrentVersion: "1.0.0",
	})
	if err != nil {
		t.Fatalf("GetUpdateManifest: %v", err)
	}
	if updates.gotOrg != testOrg {
		t.Fatalf("org = %q, want %q", updates.gotOrg, testOrg)
	}
	if manifest.GetVersion() != "1.4.2" ||
		manifest.GetDownloadUrl() != "https://releases.example.test/agent.exe" ||
		manifest.GetSizeBytes() != 2048 ||
		!manifest.GetMandatory() ||
		string(manifest.GetEd25519Signature()) != "signature" ||
		manifest.GetSigningKeyId() != "policy-signing-org" ||
		string(manifest.GetPayload()) != `{"org_id":"org"}` {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
}

func TestGetUpdateManifestDisabledIsNotFound(t *testing.T) {
	server := NewDeviceServer(&fakeEnrollment{}, &fakePolicy{}, &fakeAudit{}, connmgr.NewHub())

	_, err := server.GetUpdateManifest(authenticatedContext(), &device.UpdateRequest{})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("error = %v, want NotFound", err)
	}
}

func TestGetUpdateManifestUnconfiguredOrgIsNotFound(t *testing.T) {
	updates := &fakeUpdates{err: update.ErrNotFound}
	server := NewDeviceServer(&fakeEnrollment{}, &fakePolicy{}, &fakeAudit{}, connmgr.NewHub()).
		WithUpdates(updates)

	_, err := server.GetUpdateManifest(authenticatedContext(), &device.UpdateRequest{})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("error = %v, want NotFound", err)
	}
}

func TestGetUpdateManifestRequiresAuthentication(t *testing.T) {
	server := NewDeviceServer(&fakeEnrollment{}, &fakePolicy{}, &fakeAudit{}, connmgr.NewHub()).
		WithUpdates(&fakeUpdates{})

	_, err := server.GetUpdateManifest(context.Background(), &device.UpdateRequest{})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("error = %v, want Unauthenticated", err)
	}
}
