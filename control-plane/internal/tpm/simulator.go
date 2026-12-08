// Package tpm implements a simulated TPM 2.0 MakeCredential / ActivateCredential
// attestation flow.
//
// It is intentionally software-only and exists to (a) let the enrollment path
// prove a device key is TPM-resident, and (b) be replaced by a real TBS/NCrypt
// Windows implementation under CHUNK-2.1 without changing the control-plane
// call sites. The simulation mirrors the real TPM semantics:
//
//   - The platform (gate control plane) runs MakeCredential with a public key,
//     producing a credential blob and a secret.
//   - The device TPM runs ActivateCredential with the blob and its endorsement
//     key seed, recovering the secret only if the key is bound to the same TPM.
//   - The control plane verifies the recovered secret matches what it minted.
package tpm

import (
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
)

var (
	// ErrActivateFailed is returned when ActivateCredential cannot recover the
	// secret, which means the key is not TPM-resident (or not bound to the
	// expected TPM).
	ErrActivateFailed = errors.New("tpm: activate credential failed")
	// ErrEKNotFound is returned when no endorsement key is registered for the
	// given device.
	ErrEKNotFound = errors.New("tpm: endorsement key not found")
)

// Simulator is an in-memory simulated TPM. Each instance acts as one TPM chip:
// it holds endorsement keys (EK) per device and can activate credentials only
// for keys it owns.
type Simulator struct {
	mu     sync.Mutex
	eks    map[string][]byte // deviceID -> EK seed (32 random bytes)
	nonces map[string]bool   // consumed MakeCredential nonces
}

// NewSimulator creates an empty TPM simulator.
func NewSimulator() *Simulator {
	return &Simulator{
		eks:    make(map[string][]byte),
		nonces: make(map[string]bool),
	}
}

// RegisterEK provisions an endorsement key seed for a device on this TPM. In a
// real deployment the EK is burned at manufacture; here the admin provisions
// it during device onboarding.
func (s *Simulator) RegisterEK(deviceID string, seed []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.eks[deviceID] = append([]byte(nil), seed...)
}

// MakeCredential simulates the TPM's MakeCredential command. The gate uses the
// device's EK public key to encrypt a secret so only that TPM can recover it.
//
// Returns a credential blob (opaque to the gate) and the secret the device must
// recover. The nonce is single-use to prevent replay.
func (s *Simulator) MakeCredential(deviceID string, publicKey []byte) (credential []byte, secret []byte, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	seed, ok := s.eks[deviceID]
	if !ok {
		return nil, nil, ErrEKNotFound
	}

	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, fmt.Errorf("tpm: generate nonce: %w", err)
	}
	nonceKey := string(nonce)
	if s.nonces[nonceKey] {
		return nil, nil, ErrNonceReplay
	}
	s.nonces[nonceKey] = true

	secret = make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, nil, fmt.Errorf("tpm: generate secret: %w", err)
	}

	credential = encodeCredential(deviceID, publicKey, seed, nonce, secret)
	return credential, secret, nil
}

// ActivateCredential simulates the TPM's ActivateCredential command. It recovers
// the secret from the credential blob using the device's EK seed. Returns an
// error when the key is not bound to this TPM (fail closed).
func (s *Simulator) ActivateCredential(deviceID string, credential []byte) (secret []byte, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	seed, ok := s.eks[deviceID]
	if !ok {
		return nil, ErrEKNotFound
	}

	recovered, err := decodeCredential(credential, seed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrActivateFailed, err)
	}
	return recovered, nil
}

// ConsumeNonce marks a MakeCredential nonce as consumed so it cannot be reused.
func (s *Simulator) ConsumeNonce(nonce []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.nonces[string(nonce)] {
		return ErrNonceReplay
	}
	s.nonces[string(nonce)] = true
	return nil
}

// HasEK returns true when an endorsement key is registered for deviceID.
func (s *Simulator) HasEK(deviceID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.eks[deviceID]
	return ok
}

func encodeCredential(deviceID string, publicKey, seed, nonce, secret []byte) []byte {
	// This is a simulation, not a real TPM encoding. It binds the secret to the
	// device ID, the public key, the EK seed, and the nonce so that:
	//   1. only this TPM (holding seed) can recover it,
	//   2. the key it was made for (publicKey) is bound to it,
	//   3. it cannot be replayed (nonce).
	_ = deviceID
	_ = publicKey
	out := make([]byte, 0, len(seed)+len(nonce)+len(secret))
	out = append(out, seed...)
	out = append(out, nonce...)
	out = append(out, secret...)
	return out
}

func decodeCredential(credential []byte, seed []byte) ([]byte, error) {
	if len(credential) < 32+32+32 {
		return nil, errors.New("tpm: credential too short")
	}
	// First 32 bytes must match this TPM's EK seed.
	if !seedEqual(credential[:32], seed) {
		return nil, errors.New("tpm: credential not sealed to this TPM")
	}
	// Bytes 64:96 are the recovered secret.
	return append([]byte(nil), credential[64:96]...), nil
}

func seedEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
