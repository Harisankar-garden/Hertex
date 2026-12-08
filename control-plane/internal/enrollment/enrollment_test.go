package enrollment

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	device "contracts.proto"
	"control-plane.pki"
	"control-plane/internal/db"
	"control-plane/internal/tpm"
)

const (
	testOrg    = "11111111-1111-1111-1111-111111111111"
	testDevice = "laptop-1"
)

type fakeTx struct {
	db.Tx
	token       *db.EnrollmentToken
	consumed    bool
	device      *db.Device
	certificate *db.Certificate
	epoch       uint64
	upsertErr   error
}

func (f *fakeTx) ConsumeEnrollmentToken(_ context.Context, orgID, jti string) (*db.EnrollmentToken, error) {
	if f.token == nil || f.consumed || f.token.OrgID != orgID || f.token.JTI != jti {
		return nil, db.ErrTokenInvalid
	}
	f.consumed = true
	return f.token, nil
}

func (f *fakeTx) UpsertDevice(_ context.Context, d *db.Device) error {
	if f.upsertErr != nil {
		return f.upsertErr
	}
	d.ID = "22222222-2222-2222-2222-222222222222"
	f.device = d
	return nil
}

func (f *fakeTx) InsertCertificate(_ context.Context, c *db.Certificate) error {
	f.certificate = c
	return nil
}

func (f *fakeTx) GetDevice(_ context.Context, _ string, deviceID string) (*db.Device, error) {
	if f.device == nil || f.device.DeviceID != deviceID {
		return nil, db.ErrDeviceNotFound
	}
	return f.device, nil
}

func (f *fakeTx) CurrentPolicyEpoch(context.Context, string) (uint64, error) {
	return f.epoch, nil
}

type fakeStore struct {
	tx     *fakeTx
	orgID  string
	lastFn func(db.Tx) error
}

func (f *fakeStore) WithOrgTx(ctx context.Context, orgID string, fn func(db.Tx) error) error {
	f.orgID = orgID
	return fn(f.tx)
}

type fakeIssuer struct {
	request *pki.CertificateRequest
	err     error
	revoked []string
}

func (f *fakeIssuer) IssueCertificate(_ context.Context, req *pki.CertificateRequest) (*pki.IssuedCertificate, error) {
	f.request = req
	if f.err != nil {
		return nil, f.err
	}
	now := time.Now().UTC()
	return &pki.IssuedCertificate{
		Certificate: &x509.Certificate{
			Subject:   pkix.Name{CommonName: req.Subject},
			NotBefore: now,
			NotAfter:  now.Add(req.TTL),
		},
		CertificatePEM: []byte("-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----"),
		SerialNumber:   "1234",
		ExpiresAt:      now.Add(req.TTL),
		Profile:        req.Profile,
	}, nil
}

func (f *fakeIssuer) RevokeCertificate(_ context.Context, serialNumber string, _ pki.RevocationReason) error {
	f.revoked = append(f.revoked, serialNumber)
	return nil
}

func newTestService(t *testing.T) (*Service, *fakeStore, *fakeIssuer) {
	t.Helper()
	store := &fakeStore{tx: &fakeTx{
		token: &db.EnrollmentToken{OrgID: testOrg, JTI: "token-1", DeviceIDHint: testDevice},
		epoch: 42,
	}}
	issuer := &fakeIssuer{}
	svc := NewService(store, issuer)
	svc.now = func() time.Time { return time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC) }
	return svc, store, issuer
}

func makeCSR(t *testing.T, key interface{}, commonName string) []byte {
	t.Helper()
	template := &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: commonName},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatalf("CreateCertificateRequest: %v", err)
	}
	return der
}

func TestEnrollSuccess(t *testing.T) {
	svc, store, issuer := newTestService(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	resp, err := svc.Enroll(context.Background(), &device.EnrollmentRequest{
		Jti:   "token-1",
		OrgId: testOrg,
		Csr:   makeCSR(t, key, "device-ignored-by-server"),
	}, "")
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	if store.orgID != testOrg {
		t.Fatalf("wrong org tx: %q", store.orgID)
	}
	if !store.tx.consumed {
		t.Fatal("enrollment token was not consumed")
	}
	if store.tx.device == nil || store.tx.device.DeviceID != testDevice {
		t.Fatalf("device not recorded correctly: %+v", store.tx.device)
	}
	if store.tx.certificate == nil || store.tx.certificate.SerialNumber != "1234" {
		t.Fatalf("certificate not recorded: %+v", store.tx.certificate)
	}
	if issuer.request == nil || issuer.request.CSR == nil {
		t.Fatal("issuer did not receive the parsed CSR")
	}
	if issuer.request.DeviceID != testDevice || issuer.request.Subject != "device-"+testDevice {
		t.Fatalf("server did not force identity: %+v", issuer.request)
	}
	if string(resp.GetDeviceCertificate()) == "" || resp.GetVersionEpoch() != 42 {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestEnrollRejectsReplayedToken(t *testing.T) {
	svc, store, _ := newTestService(t)
	store.tx.consumed = true
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	_, err := svc.Enroll(context.Background(), &device.EnrollmentRequest{
		Jti: "token-1", OrgId: testOrg, Csr: makeCSR(t, key, "device-1"),
	}, "")
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("expected ErrDenied, got %v", err)
	}
}

func TestEnrollRejectsOrgMismatch(t *testing.T) {
	svc, _, _ := newTestService(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	_, err := svc.Enroll(context.Background(), &device.EnrollmentRequest{
		Jti: "token-1", OrgId: testOrg, Csr: makeCSR(t, key, "device-1"),
	}, "33333333-3333-3333-3333-333333333333")
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("expected ErrDenied, got %v", err)
	}
}

func TestEnrollRejectsInvalidCSR(t *testing.T) {
	svc, _, _ := newTestService(t)
	for _, csr := range [][]byte{nil, []byte("not a csr"), []byte("-----BEGIN CERTIFICATE REQUEST-----\nbad\n-----END CERTIFICATE REQUEST-----")} {
		_, err := svc.Enroll(context.Background(), &device.EnrollmentRequest{
			Jti: "token-1", OrgId: testOrg, Csr: csr,
		}, "")
		if !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("csr %q: expected ErrInvalidRequest, got %v", csr, err)
		}
	}
}

func TestEnrollRejectsRSAKey(t *testing.T) {
	svc, _, _ := newTestService(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	_, err = svc.Enroll(context.Background(), &device.EnrollmentRequest{
		Jti: "token-1", OrgId: testOrg, Csr: makeCSR(t, key, "device-1"),
	}, "")
	if !errors.Is(err, ErrUnsupportedKey) {
		t.Fatalf("expected ErrUnsupportedKey, got %v", err)
	}
}

func TestEnrollRevokesCertificateWhenDatabaseWriteFails(t *testing.T) {
	svc, store, issuer := newTestService(t)
	store.tx.upsertErr = errors.New("database unavailable")
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	_, err := svc.Enroll(context.Background(), &device.EnrollmentRequest{
		Jti: "token-1", OrgId: testOrg, Csr: makeCSR(t, key, "device-1"),
	}, "")
	if err == nil {
		t.Fatal("expected enrollment failure")
	}
	if len(issuer.revoked) != 1 || issuer.revoked[0] != "1234" {
		t.Fatalf("issued certificate was not revoked: %v", issuer.revoked)
	}
}

func TestRenewCertificatePreservesDeviceIdentity(t *testing.T) {
	svc, store, issuer := newTestService(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	enrolledAt := time.Date(2026, 11, 1, 9, 30, 0, 0, time.UTC)
	store.tx.device = &db.Device{
		DeviceID:   testDevice,
		CommonName: "device-" + testDevice,
		Serial:     "old-serial",
		Status:     "enrolled",
		EnrolledAt: enrolledAt,
	}
	current := &x509.Certificate{
		SerialNumber: big.NewInt(99),
		PublicKey:    &key.PublicKey,
	}

	resp, err := svc.RenewCertificate(context.Background(), &device.RenewCertificateRequest{
		Csr: makeCSR(t, key, "ignored-by-server"),
	}, testOrg, testDevice, current)
	if err != nil {
		t.Fatalf("RenewCertificate: %v", err)
	}

	if store.tx.device.DeviceID != testDevice {
		t.Fatalf("device identity changed: %+v", store.tx.device)
	}
	if !store.tx.device.EnrolledAt.Equal(enrolledAt) {
		t.Fatalf("enrollment time changed: %v", store.tx.device.EnrolledAt)
	}
	if store.tx.device.Serial != "1234" || store.tx.device.Status != "enrolled" {
		t.Fatalf("device certificate fields not updated: %+v", store.tx.device)
	}
	if store.tx.certificate == nil || store.tx.certificate.SerialNumber != "1234" {
		t.Fatalf("renewed certificate not recorded: %+v", store.tx.certificate)
	}
	if issuer.request == nil || issuer.request.DeviceID != testDevice {
		t.Fatalf("issuer received wrong identity: %+v", issuer.request)
	}
	if issuer.request.Metadata["renewal_of"] != "99" {
		t.Fatalf("issuer metadata missing renewal_of: %+v", issuer.request.Metadata)
	}
	if string(resp.GetDeviceCertificate()) == "" || resp.GetVersionEpoch() != 42 {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestRenewCertificateRejectsDifferentKey(t *testing.T) {
	svc, store, _ := newTestService(t)
	enrolledKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	store.tx.device = &db.Device{DeviceID: testDevice, Status: "enrolled"}
	current := &x509.Certificate{SerialNumber: big.NewInt(1), PublicKey: &enrolledKey.PublicKey}

	_, err := svc.RenewCertificate(context.Background(), &device.RenewCertificateRequest{
		Csr: makeCSR(t, otherKey, testDevice),
	}, testOrg, testDevice, current)
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("expected ErrDenied for a different key, got %v", err)
	}
}

func TestRenewCertificateRejectsUnknownDevice(t *testing.T) {
	svc, _, _ := newTestService(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	current := &x509.Certificate{SerialNumber: big.NewInt(1), PublicKey: &key.PublicKey}

	_, err := svc.RenewCertificate(context.Background(), &device.RenewCertificateRequest{
		Csr: makeCSR(t, key, testDevice),
	}, testOrg, "not-enrolled", current)
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("expected ErrDenied for unknown device, got %v", err)
	}
}

func TestRenewCertificateRevokesIssuedCertWhenDatabaseWriteFails(t *testing.T) {
	svc, store, issuer := newTestService(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	store.tx.device = &db.Device{DeviceID: testDevice, Status: "enrolled"}
	store.tx.upsertErr = errors.New("database unavailable")
	current := &x509.Certificate{SerialNumber: big.NewInt(1), PublicKey: &key.PublicKey}

	_, err := svc.RenewCertificate(context.Background(), &device.RenewCertificateRequest{
		Csr: makeCSR(t, key, testDevice),
	}, testOrg, testDevice, current)
	if err == nil {
		t.Fatal("expected renewal failure")
	}
	if len(issuer.revoked) != 1 || issuer.revoked[0] != "1234" {
		t.Fatalf("issued certificate was not revoked: %v", issuer.revoked)
	}
}

func TestEnrollStripsDevicePrefixFromHint(t *testing.T) {
	svc, store, _ := newTestService(t)
	store.tx.token.DeviceIDHint = "device-laptop-2"
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	if _, err := svc.Enroll(context.Background(), &device.EnrollmentRequest{
		Jti: "token-1", OrgId: testOrg, Csr: makeCSR(t, key, "device-whatever"),
	}, ""); err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if store.tx.device.DeviceID != "laptop-2" || store.tx.device.CommonName != "device-laptop-2" {
		t.Fatalf("device id normalisation failed: %+v", store.tx.device)
	}
}

func TestEnrollRejectsInvalidTokenHint(t *testing.T) {
	svc, store, _ := newTestService(t)
	store.tx.token.DeviceIDHint = "bad id with spaces"
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	_, err := svc.Enroll(context.Background(), &device.EnrollmentRequest{
		Jti: "token-1", OrgId: testOrg, Csr: makeCSR(t, key, "device-1"),
	}, "")
	if !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest, got %v", err)
	}
}

func newTestServiceWithTPM(t *testing.T, registerEK bool) (*Service, *fakeStore, *fakeIssuer, *tpm.Simulator) {
	t.Helper()
	store := &fakeStore{tx: &fakeTx{
		token: &db.EnrollmentToken{OrgID: testOrg, JTI: "token-1", DeviceIDHint: testDevice},
		epoch: 42,
	}}
	issuer := &fakeIssuer{}
	sim := tpm.NewSimulator()
	if registerEK {
		sim.RegisterEK(testDevice, mustRandBytesTPM(t, 32))
	}
	svc := NewServiceWithTPM(store, issuer, tpm.NewTPMAttestor(sim))
	svc.now = func() time.Time { return time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC) }
	return svc, store, issuer, sim
}

func mustRandBytesTPM(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return b
}

func TestEnrollWithTPMSuccess(t *testing.T) {
	svc, store, issuer, _ := newTestServiceWithTPM(t, true)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	resp, err := svc.Enroll(context.Background(), &device.EnrollmentRequest{
		Jti:         "token-1",
		OrgId:       testOrg,
		Csr:         makeCSR(t, key, "device-"+testDevice),
		AkPublicKey: []byte("ak-public-key-bytes"),
	}, "")
	if err != nil {
		t.Fatalf("Enroll with TPM: %v", err)
	}
	if !store.tx.consumed {
		t.Fatal("enrollment token was not consumed")
	}
	if store.tx.device == nil || store.tx.device.DeviceID != testDevice {
		t.Fatalf("device not recorded correctly: %+v", store.tx.device)
	}
	if issuer.request == nil || issuer.request.CSR == nil {
		t.Fatal("issuer did not receive the parsed CSR")
	}
	if string(resp.GetDeviceCertificate()) == "" {
		t.Fatal("no device certificate returned")
	}
}

func TestEnrollWithTPMRejectsNoEK(t *testing.T) {
	svc, _, _, _ := newTestServiceWithTPM(t, false)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	_, err := svc.Enroll(context.Background(), &device.EnrollmentRequest{
		Jti:         "token-1",
		OrgId:       testOrg,
		Csr:         makeCSR(t, key, "device-"+testDevice),
		AkPublicKey: []byte("ak-public-key-bytes"),
	}, "")
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("expected ErrDenied without EK, got %v", err)
	}
}

func TestEnrollWithTPMRejectsNoAkPublicKey(t *testing.T) {
	svc, _, _, _ := newTestServiceWithTPM(t, true)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	_, err := svc.Enroll(context.Background(), &device.EnrollmentRequest{
		Jti:   "token-1",
		OrgId: testOrg,
		Csr:   makeCSR(t, key, "device-"+testDevice),
	}, "")
	if !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest without ak_public_key, got %v", err)
	}
}

func TestEnrollWithTPMRejectsReplayedToken(t *testing.T) {
	svc, store, _, _ := newTestServiceWithTPM(t, true)
	store.tx.consumed = true
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	_, err := svc.Enroll(context.Background(), &device.EnrollmentRequest{
		Jti:         "token-1",
		OrgId:       testOrg,
		Csr:         makeCSR(t, key, "device-"+testDevice),
		AkPublicKey: []byte("ak-public-key-bytes"),
	}, "")
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("expected ErrDenied for replayed token, got %v", err)
	}
}
