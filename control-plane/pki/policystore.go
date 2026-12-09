package pki

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
)

// policyKeyNamePattern keeps an org id from escaping the key directory. Real
// organisation ids are UUIDs; the pattern is deliberately narrow.
var policyKeyNamePattern = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// LoadOrCreatePolicySigningKey loads the organisation's Ed25519 policy-signing
// key from keyDir, creating and persisting one on first use.
//
// The software PKI used to keep the private key only in memory, so a restart
// silently replaced it and every endpoint pinned to the old public key rejected
// the next policy bundle. Persisting the key makes it stable across restarts and
// lets the admin API read the same public key the control plane will sign with.
//
// Creation is race-safe: the key is written to a temporary file and hard-linked
// into place, so two processes that start together still agree on one key, and
// a reader never observes a half-written key.
func LoadOrCreatePolicySigningKey(keyDir, orgID string) (ed25519.PrivateKey, error) {
	if keyDir == "" {
		return nil, errors.New("policy signing key directory is not configured")
	}
	if !policyKeyNamePattern.MatchString(orgID) {
		return nil, fmt.Errorf("invalid organisation id %q for a policy signing key", orgID)
	}

	if err := os.MkdirAll(keyDir, 0700); err != nil {
		return nil, fmt.Errorf("create policy key directory: %w", err)
	}

	keyPath := filepath.Join(keyDir, "policy-"+orgID+".key")
	if key, err := readPolicySigningKey(keyPath); err == nil {
		return key, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}

	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate policy signing key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("encode policy signing key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	temp, err := os.CreateTemp(keyDir, ".policy-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("create policy signing key temp file: %w", err)
	}
	tempName := temp.Name()
	defer os.Remove(tempName)

	if err := temp.Chmod(0600); err != nil {
		temp.Close()
		return nil, fmt.Errorf("protect policy signing key: %w", err)
	}
	if _, err := temp.Write(pemBytes); err != nil {
		temp.Close()
		return nil, fmt.Errorf("write policy signing key: %w", err)
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return nil, fmt.Errorf("sync policy signing key: %w", err)
	}
	if err := temp.Close(); err != nil {
		return nil, fmt.Errorf("close policy signing key: %w", err)
	}

	// os.Link is atomic and fails when the destination exists, which turns the
	// create into a compare-and-swap: exactly one racing process installs its
	// key and every other process re-reads that key.
	if err := os.Link(tempName, keyPath); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return readPolicySigningKey(keyPath)
		}
		// Filesystems without hard links (some containers) fall back to an
		// exclusive create. The window is small and the file is only read after
		// this function returns.
		return createPolicySigningKeyExclusive(keyPath, pemBytes)
	}
	return privateKey, nil
}

func createPolicySigningKeyExclusive(keyPath string, pemBytes []byte) (ed25519.PrivateKey, error) {
	file, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return readPolicySigningKey(keyPath)
		}
		return nil, fmt.Errorf("create policy signing key: %w", err)
	}
	if _, err := file.Write(pemBytes); err != nil {
		file.Close()
		_ = os.Remove(keyPath)
		return nil, fmt.Errorf("write policy signing key: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(keyPath)
		return nil, fmt.Errorf("close policy signing key: %w", err)
	}
	return readPolicySigningKey(keyPath)
}

func readPolicySigningKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("policy signing key %s is not a PKCS#8 PEM private key", path)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse policy signing key: %w", err)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("policy signing key %s is not Ed25519", path)
	}
	return key, nil
}

// PolicySigningPublicKeyPEM returns the PKIX SubjectPublicKeyInfo PEM for the
// key. The agent accepts this form directly as PolicySigningPublicKey.
func PolicySigningPublicKeyPEM(key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("not an Ed25519 private key")
	}
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, fmt.Errorf("encode policy public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// LoadOrCreatePolicySigningPublicKey is the admin API's read path: it returns
// the same public key the control plane signs with, creating the key pair on
// first use so a brand-new organisation can enroll before any policy has been
// signed.
func LoadOrCreatePolicySigningPublicKey(keyDir, orgID string) ([]byte, error) {
	key, err := LoadOrCreatePolicySigningKey(keyDir, orgID)
	if err != nil {
		return nil, err
	}
	return PolicySigningPublicKeyPEM(key)
}
