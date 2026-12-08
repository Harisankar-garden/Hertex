package envelope

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
)

// fakeKMS mimics the two KMS operations and enforces the encryption context
// exactly as the real service does: a Decrypt with a different context fails.
type fakeKMS struct {
	keyID      string
	next       int
	ciphertext map[string][]byte
	contexts   map[string]map[string]string
	encrypts   int
	decrypts   int
}

func newFakeKMS(keyID string) *fakeKMS {
	return &fakeKMS{
		keyID:      keyID,
		ciphertext: make(map[string][]byte),
		contexts:   make(map[string]map[string]string),
	}
}

func (f *fakeKMS) Encrypt(_ context.Context, in *kms.EncryptInput, _ ...func(*kms.Options)) (*kms.EncryptOutput, error) {
	f.encrypts++
	if aws.ToString(in.KeyId) != f.keyID {
		return nil, fmt.Errorf("wrong key %q", aws.ToString(in.KeyId))
	}
	f.next++
	blob := []byte(fmt.Sprintf("kms-ciphertext-%d", f.next))
	f.ciphertext[string(blob)] = append([]byte(nil), in.Plaintext...)
	f.contexts[string(blob)] = in.EncryptionContext
	return &kms.EncryptOutput{CiphertextBlob: blob, KeyId: in.KeyId}, nil
}

func (f *fakeKMS) Decrypt(_ context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	f.decrypts++
	plaintext, ok := f.ciphertext[string(in.CiphertextBlob)]
	if !ok {
		return nil, errors.New("InvalidCiphertextException")
	}
	stored := f.contexts[string(in.CiphertextBlob)]
	if len(stored) != len(in.EncryptionContext) {
		return nil, errors.New("InvalidCiphertextException: encryption context mismatch")
	}
	for key, want := range stored {
		if in.EncryptionContext[key] != want {
			return nil, errors.New("InvalidCiphertextException: encryption context mismatch")
		}
	}
	return &kms.DecryptOutput{Plaintext: append([]byte(nil), plaintext...)}, nil
}

func randomDEK(t *testing.T) []byte {
	t.Helper()
	dek := make([]byte, dekSize)
	if _, err := rand.Read(dek); err != nil {
		t.Fatalf("random DEK: %v", err)
	}
	return dek
}

func TestNewAWSKMS_ValidatesConfig(t *testing.T) {
	ctx := context.Background()
	if _, err := NewAWSKMS(ctx, AWSKMSConfig{}); err == nil {
		t.Fatal("expected an error without a key id")
	}
	if _, err := NewAWSKMS(ctx, AWSKMSConfig{KeyID: "key-1", AccessKeyID: "only-access"}); err == nil {
		t.Fatal("expected an error with a half-configured credential pair")
	}
}

func TestAWSKMS_WrapUnwrapRoundTrip(t *testing.T) {
	ctx := context.Background()
	fake := newFakeKMS("key-1")
	wrapper := &AWSKMS{client: fake, keyID: "key-1", timeout: time.Second}

	dek := randomDEK(t)
	wrapped, err := wrapper.Wrap(ctx, "org-a", dek)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if len(wrapped) < 2 || wrapped[0] != awsWrappedVersion {
		t.Fatalf("wrapped blob is not version-tagged: %x", wrapped)
	}
	if fake.encrypts != 1 {
		t.Fatalf("expected one KMS Encrypt, got %d", fake.encrypts)
	}

	got, err := wrapper.Unwrap(ctx, "org-a", wrapped)
	if err != nil {
		t.Fatalf("Unwrap: %v", err)
	}
	if !bytes.Equal(got, dek) {
		t.Fatal("unwrapped DEK differs from the original")
	}
	if fake.decrypts != 1 {
		t.Fatalf("expected one KMS Decrypt, got %d", fake.decrypts)
	}
}

func TestAWSKMS_EncryptionContextBindsOrganisation(t *testing.T) {
	ctx := context.Background()
	fake := newFakeKMS("key-1")
	wrapper := &AWSKMS{client: fake, keyID: "key-1", timeout: time.Second}

	wrapped, err := wrapper.Wrap(ctx, "org-a", randomDEK(t))
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}

	// A blob moved to another organisation's row must not decrypt.
	if _, err := wrapper.Unwrap(ctx, "org-b", wrapped); err == nil {
		t.Fatal("a wrapped DEK from another organisation was unwrapped")
	}
}

func TestAWSKMS_UnwrapRejectsBadInput(t *testing.T) {
	ctx := context.Background()
	wrapper := &AWSKMS{client: newFakeKMS("key-1"), keyID: "key-1", timeout: time.Second}

	if _, err := wrapper.Unwrap(ctx, "org-a", nil); err == nil {
		t.Fatal("expected an error for an empty blob")
	}
	// A LocalKMS blob starts with version 1, which this wrapper must not send
	// to KMS.
	if _, err := wrapper.Unwrap(ctx, "org-a", []byte{wrappedVersion, 1, 2, 3}); err == nil {
		t.Fatal("expected an error for a foreign wrapped-DEK version")
	}
	unknown := append([]byte{awsWrappedVersion}, []byte("not-a-kms-blob")...)
	if _, err := wrapper.Unwrap(ctx, "org-a", unknown); err == nil {
		t.Fatal("expected an error for a ciphertext the KMS does not know")
	}
}

func TestAWSKMS_WrapRejectsInvalidDEK(t *testing.T) {
	ctx := context.Background()
	wrapper := &AWSKMS{client: newFakeKMS("key-1"), keyID: "key-1", timeout: time.Second}
	if _, err := wrapper.Wrap(ctx, "org-a", []byte("short")); err == nil {
		t.Fatal("expected an error for a non-32-byte DEK")
	}
	if _, err := wrapper.Wrap(ctx, "", randomDEK(t)); err == nil {
		t.Fatal("expected an error for an empty organisation")
	}
}

func TestAWSKMS_KeyID(t *testing.T) {
	wrapper := &AWSKMS{client: newFakeKMS("alias/esp"), keyID: "alias/esp"}
	if wrapper.KeyID() != "alias/esp" {
		t.Fatalf("KeyID = %q", wrapper.KeyID())
	}
}

// End-to-end through the envelope Manager: the KMS wrapper is the only thing
// that changes relative to LocalKMS.
func TestAWSKMS_ManagerEncryptDecrypt(t *testing.T) {
	ctx := context.Background()
	fake := newFakeKMS("key-1")
	wrapper := &AWSKMS{client: fake, keyID: "key-1", timeout: time.Second}
	store := newMemDEKStore()
	manager := NewManager(wrapper, store)

	plaintext := []byte(`{"usb":"block"}`)
	ciphertext, err := manager.Encrypt(ctx, "org-a", plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	got, err := manager.Decrypt(ctx, "org-a", ciphertext)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("round-trip mismatch: %q", got)
	}
	if wrapped, ok := store.wrapped["org-a"]; !ok || len(wrapped) == 0 {
		t.Fatal("the manager did not persist a wrapped DEK")
	}
}
