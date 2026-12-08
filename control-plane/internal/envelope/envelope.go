// Package envelope implements per-organisation DEK envelope encryption.
//
// Each organisation has a random 256-bit Data Encryption Key (DEK). The DEK is
// wrapped by a KeyWrapper (cloud KMS in SaaS, HSM/file key in self-hosted) and
// only the wrapped form is stored in PostgreSQL. Policy payloads are encrypted
// with AES-256-GCM using the org DEK and a random nonce, with the org id bound
// as additional authenticated data (AAD).
package envelope

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"sync"
)

const (
	// dekSize is the AES-256 key size.
	dekSize = 32
	// wrappedVersion prefixes wrapped DEK blobs.
	wrappedVersion byte = 1
	// payloadVersion prefixes encrypted payload blobs.
	payloadVersion byte = 1
	nonceSize           = 12
)

// KeyWrapper wraps and unwraps per-org DEKs. Implementations must be safe for
// concurrent use. Cloud KMS/HSM adapters implement this interface; LocalKMS is
// provided for tests and self-hosted deployments.
type KeyWrapper interface {
	// KeyID identifies the wrapping key, for auditing/rotation.
	KeyID() string
	// Wrap encrypts a DEK for orgID.
	Wrap(ctx context.Context, orgID string, dek []byte) ([]byte, error)
	// Unwrap decrypts a wrapped DEK for orgID.
	Unwrap(ctx context.Context, orgID string, wrapped []byte) ([]byte, error)
}

// DEKStore persists the wrapped DEK for an organisation.
type DEKStore interface {
	// GetOrgDEK returns the wrapped DEK, or an error satisfying
	// errors.Is(err, sql.ErrNoRows) when the org has no DEK yet.
	GetOrgDEK(ctx context.Context, orgID string) ([]byte, error)
	// SetOrgDEK stores candidate only if no DEK exists and returns the
	// authoritative wrapped DEK (which may belong to a concurrent writer).
	SetOrgDEK(ctx context.Context, orgID string, candidate []byte, keyID string) ([]byte, error)
}

// Manager performs envelope encryption for organisations.
type Manager struct {
	kms   KeyWrapper
	store DEKStore

	mu    sync.Mutex
	cache map[string][]byte
}

// NewManager creates an envelope manager.
func NewManager(kms KeyWrapper, store DEKStore) *Manager {
	return &Manager{
		kms:   kms,
		store: store,
		cache: make(map[string][]byte),
	}
}

// Encrypt encrypts plaintext with the organisation's DEK.
func (m *Manager) Encrypt(ctx context.Context, orgID string, plaintext []byte) ([]byte, error) {
	dek, err := m.getDEK(ctx, orgID)
	if err != nil {
		return nil, err
	}
	aead, err := newAEAD(dek)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	out := make([]byte, 0, 1+nonceSize+len(plaintext)+aead.Overhead())
	out = append(out, payloadVersion)
	out = append(out, nonce...)
	out = aead.Seal(out, nonce, plaintext, aad(orgID))
	return out, nil
}

// Decrypt decrypts a payload previously produced by Encrypt.
func (m *Manager) Decrypt(ctx context.Context, orgID string, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < 1+nonceSize {
		return nil, errors.New("ciphertext is truncated")
	}
	if ciphertext[0] != payloadVersion {
		return nil, fmt.Errorf("unsupported ciphertext version %d", ciphertext[0])
	}

	dek, err := m.getDEK(ctx, orgID)
	if err != nil {
		return nil, err
	}
	aead, err := newAEAD(dek)
	if err != nil {
		return nil, err
	}

	nonce := ciphertext[1 : 1+nonceSize]
	plaintext, err := aead.Open(nil, nonce, ciphertext[1+nonceSize:], aad(orgID))
	if err != nil {
		return nil, fmt.Errorf("decrypt payload: %w", err)
	}
	return plaintext, nil
}

func (m *Manager) getDEK(ctx context.Context, orgID string) ([]byte, error) {
	if orgID == "" {
		return nil, errors.New("org id is required")
	}

	m.mu.Lock()
	if dek, ok := m.cache[orgID]; ok {
		m.mu.Unlock()
		return dek, nil
	}
	m.mu.Unlock()

	wrapped, err := m.store.GetOrgDEK(ctx, orgID)
	if err == nil && len(wrapped) > 0 {
		dek, unwrapErr := m.kms.Unwrap(ctx, orgID, wrapped)
		if unwrapErr != nil {
			return nil, fmt.Errorf("unwrap org dek: %w", unwrapErr)
		}
		m.remember(orgID, dek)
		return dek, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("load org dek: %w", err)
	}

	// No DEK exists: create one and let the store resolve concurrent writers.
	dek := make([]byte, dekSize)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return nil, fmt.Errorf("generate org dek: %w", err)
	}
	candidate, err := m.kms.Wrap(ctx, orgID, dek)
	if err != nil {
		return nil, fmt.Errorf("wrap org dek: %w", err)
	}
	stored, err := m.store.SetOrgDEK(ctx, orgID, candidate, m.kms.KeyID())
	if err != nil {
		return nil, fmt.Errorf("persist org dek: %w", err)
	}
	authoritative, err := m.kms.Unwrap(ctx, orgID, stored)
	if err != nil {
		return nil, fmt.Errorf("unwrap persisted org dek: %w", err)
	}
	m.remember(orgID, authoritative)
	return authoritative, nil
}

func (m *Manager) remember(orgID string, dek []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cache[orgID] = dek
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != dekSize {
		return nil, fmt.Errorf("invalid DEK length %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}
	return aead, nil
}

func aad(orgID string) []byte {
	return []byte("org-dek:" + orgID)
}

// LocalKMS is a file/env-key backed KeyWrapper for tests and self-hosted
// deployments. The master key never leaves the process. SaaS deployments must
// inject a cloud KMS/HSM implementation instead.
type LocalKMS struct {
	aead cipher.AEAD
	id   string
}

// NewLocalKMS creates a LocalKMS from a 32-byte master key.
func NewLocalKMS(masterKey []byte) (*LocalKMS, error) {
	aead, err := newAEAD(masterKey)
	if err != nil {
		return nil, fmt.Errorf("local kms: %w", err)
	}
	return &LocalKMS{aead: aead, id: "local-aes256gcm-v1"}, nil
}

// GenerateLocalKMS creates a random in-memory master key. Intended for
// development/tests only: wrapped DEKs cannot be recovered after restart.
func GenerateLocalKMS() (*LocalKMS, error) {
	key := make([]byte, dekSize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("generate master key: %w", err)
	}
	return NewLocalKMS(key)
}

// KeyID implements KeyWrapper.
func (k *LocalKMS) KeyID() string { return k.id }

// Wrap implements KeyWrapper.
func (k *LocalKMS) Wrap(_ context.Context, orgID string, dek []byte) ([]byte, error) {
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate wrap nonce: %w", err)
	}
	out := make([]byte, 0, 1+nonceSize+len(dek)+k.aead.Overhead())
	out = append(out, wrappedVersion)
	out = append(out, nonce...)
	out = k.aead.Seal(out, nonce, dek, aad(orgID))
	return out, nil
}

// Unwrap implements KeyWrapper.
func (k *LocalKMS) Unwrap(_ context.Context, orgID string, wrapped []byte) ([]byte, error) {
	if len(wrapped) < 1+nonceSize {
		return nil, errors.New("wrapped DEK is truncated")
	}
	if wrapped[0] != wrappedVersion {
		return nil, fmt.Errorf("unsupported wrapped DEK version %d", wrapped[0])
	}
	nonce := wrapped[1 : 1+nonceSize]
	dek, err := k.aead.Open(nil, nonce, wrapped[1+nonceSize:], aad(orgID))
	if err != nil {
		return nil, fmt.Errorf("unwrap DEK: %w", err)
	}
	return dek, nil
}
