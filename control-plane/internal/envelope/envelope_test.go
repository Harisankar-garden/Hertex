package envelope

import (
	"bytes"
	"context"
	"database/sql"
	"sync"
	"testing"
)

type memDEKStore struct {
	mu      sync.Mutex
	wrapped map[string][]byte
}

func newMemDEKStore() *memDEKStore {
	return &memDEKStore{wrapped: make(map[string][]byte)}
}

func (s *memDEKStore) GetOrgDEK(_ context.Context, orgID string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	wrapped, ok := s.wrapped[orgID]
	if !ok || len(wrapped) == 0 {
		return nil, sql.ErrNoRows
	}
	return append([]byte(nil), wrapped...), nil
}

func (s *memDEKStore) SetOrgDEK(_ context.Context, orgID string, candidate []byte, _ string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.wrapped[orgID]; ok && len(existing) > 0 {
		return append([]byte(nil), existing...), nil
	}
	s.wrapped[orgID] = append([]byte(nil), candidate...)
	return append([]byte(nil), candidate...), nil
}

const testOrg = "11111111-1111-1111-1111-111111111111"

func TestLocalKMSWrapUnwrap(t *testing.T) {
	kms, err := NewLocalKMS(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatalf("NewLocalKMS: %v", err)
	}

	dek := bytes.Repeat([]byte{0x07}, 32)
	wrapped, err := kms.Wrap(context.Background(), testOrg, dek)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if bytes.Contains(wrapped, dek) {
		t.Fatal("wrapped DEK contains plaintext key material")
	}

	got, err := kms.Unwrap(context.Background(), testOrg, wrapped)
	if err != nil {
		t.Fatalf("Unwrap: %v", err)
	}
	if !bytes.Equal(got, dek) {
		t.Fatalf("unwrapped DEK mismatch")
	}

	if _, err := kms.Unwrap(context.Background(), "22222222-2222-2222-2222-222222222222", wrapped); err == nil {
		t.Fatal("unwrap with the wrong org must fail")
	}
}

func TestManagerEncryptDecrypt(t *testing.T) {
	kms, err := GenerateLocalKMS()
	if err != nil {
		t.Fatalf("GenerateLocalKMS: %v", err)
	}
	store := newMemDEKStore()
	manager := NewManager(kms, store)
	ctx := context.Background()

	plaintext := []byte(`{"org_id":"` + testOrg + `","rules":{"usb":"block"}}`)
	ciphertext, err := manager.Encrypt(ctx, testOrg, plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if bytes.Contains(ciphertext, plaintext) {
		t.Fatal("ciphertext contains plaintext")
	}

	got, err := manager.Decrypt(ctx, testOrg, ciphertext)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("round-trip mismatch: %q", got)
	}

	// A second manager sharing the same store must recover the persisted DEK.
	second := NewManager(kms, store)
	got, err = second.Decrypt(ctx, testOrg, ciphertext)
	if err != nil {
		t.Fatalf("Decrypt with second manager: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("second manager round-trip mismatch")
	}
}

func TestManagerRejectsTamperingAndWrongOrg(t *testing.T) {
	kms, err := GenerateLocalKMS()
	if err != nil {
		t.Fatalf("GenerateLocalKMS: %v", err)
	}
	manager := NewManager(kms, newMemDEKStore())
	ctx := context.Background()

	ciphertext, err := manager.Encrypt(ctx, testOrg, []byte("policy"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	tampered := append([]byte(nil), ciphertext...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := manager.Decrypt(ctx, testOrg, tampered); err == nil {
		t.Fatal("tampered ciphertext must fail authentication")
	}

	if _, err := manager.Decrypt(ctx, "22222222-2222-2222-2222-222222222222", ciphertext); err == nil {
		t.Fatal("decrypting with the wrong org must fail")
	}

	if _, err := manager.Decrypt(ctx, testOrg, []byte{payloadVersion}); err == nil {
		t.Fatal("truncated ciphertext must fail")
	}
}

func TestManagerUsesFreshNonce(t *testing.T) {
	kms, err := GenerateLocalKMS()
	if err != nil {
		t.Fatalf("GenerateLocalKMS: %v", err)
	}
	manager := NewManager(kms, newMemDEKStore())
	ctx := context.Background()

	plaintext := []byte("same plaintext")
	first, err := manager.Encrypt(ctx, testOrg, plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	second, err := manager.Encrypt(ctx, testOrg, plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if bytes.Equal(first, second) {
		t.Fatal("encryption reused a nonce/ciphertext")
	}
}
