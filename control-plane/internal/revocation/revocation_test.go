package revocation

import (
	"crypto/sha256"
	"fmt"
	"testing"
)

func testSign(data []byte) ([]byte, error) {
	h := sha256.Sum256(data)
	return h[:], nil
}

func TestRevokeAndCheck(t *testing.T) {
	s := NewStore()
	if s.IsRevoked("key-1") {
		t.Fatal("key-1 should not be revoked initially")
	}
	s.Revoke("key-1")
	if !s.IsRevoked("key-1") {
		t.Fatal("key-1 should be revoked")
	}
	if s.IsRevoked("key-2") {
		t.Fatal("key-2 should not be revoked")
	}
}

func TestDeltaCRL_ContainsRevokedKeys(t *testing.T) {
	s := NewStore()
	s.Revoke("policy-key-org1")
	s.Revoke("policy-key-org2")

	crl, err := s.IssueDeltaCRL("platform-ca", testSign)
	if err != nil {
		t.Fatalf("issue CRL: %v", err)
	}
	if !crl.IsRevoked("policy-key-org1") {
		t.Fatal("CRL should contain policy-key-org1")
	}
	if !crl.IsRevoked("policy-key-org2") {
		t.Fatal("CRL should contain policy-key-org2")
	}
	if crl.IsRevoked("good-key") {
		t.Fatal("CRL should not contain good-key")
	}
	if len(crl.Signature) == 0 {
		t.Fatal("CRL must be signed")
	}
}

func TestDeltaCRL_SizeUnder10KB(t *testing.T) {
	s := NewStore()
	// Revoke 50 keys (typical enterprise has <100 policy signing keys).
	for i := 0; i < 50; i++ {
		s.Revoke(fmt.Sprintf("key-%03d", i))
	}
	crl, err := s.IssueDeltaCRL("platform-ca", testSign)
	if err != nil {
		t.Fatalf("issue CRL: %v", err)
	}
	if crl.Size() > 10*1024 {
		t.Fatalf("CRL size %d exceeds 10 KB", crl.Size())
	}
	t.Logf("CRL size: %d bytes (%d revoked keys)", crl.Size(), len(crl.Revoked))
}

func TestOCSPStaple_GoodKey(t *testing.T) {
	s := NewStore()
	staple, err := s.IssueOCSPStaple("good-key", testSign)
	if err != nil {
		t.Fatalf("issue OCSP: %v", err)
	}
	if staple.Status != "good" {
		t.Fatalf("expected good, got %s", staple.Status)
	}
	if len(staple.Signature) == 0 {
		t.Fatal("OCSP staple must be signed")
	}
}

func TestOCSPStaple_RevokedKey(t *testing.T) {
	s := NewStore()
	s.Revoke("bad-key")
	staple, err := s.IssueOCSPStaple("bad-key", testSign)
	if err != nil {
		t.Fatalf("issue OCSP: %v", err)
	}
	if staple.Status != "revoked" {
		t.Fatalf("expected revoked, got %s", staple.Status)
	}
}

func TestDeltaCRL_SequenceAdvances(t *testing.T) {
	s := NewStore()
	s.Revoke("k1")
	crl1, _ := s.IssueDeltaCRL("ca", testSign)
	s.Revoke("k2")
	crl2, _ := s.IssueDeltaCRL("ca", testSign)

	if crl2.Sequence <= crl1.Sequence {
		t.Fatalf("sequence did not advance: %d -> %d", crl1.Sequence, crl2.Sequence)
	}
}
