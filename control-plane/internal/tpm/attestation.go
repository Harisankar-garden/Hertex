// Package tpm provides TPM 2.0 MakeCredential / ActivateCredential attestation
// primitives and a simulated TPM backend.
//
// The control plane uses this to prove that a device's CSR key is bound to a
// TPM (i.e., TPM-resident) before issuing a device mTLS certificate. In
// production the device runs MakeCredential/ActivateCredential against a real
// TPM via TBS/NCrypt (CHUNK-2.1); here the simulator plays both sides for
// testing and self-hosted deployments.
package tpm

import (
	"errors"
	"fmt"
	"sync"
)

// Attestor proves a public key is TPM-resident on a given device's TPM.
//
// Implementations model the real TPM commands:
//
//	Challenge(deviceID, akPublicKey) -> (credential, secret)
//	The platform mints a secret sealed to the device's EK and returns an opaque
//	credential blob plus the secret. The device runs ActivateCredential with the
//	blob and recovers the secret only if its key is bound to the same TPM.
//
//	Verify(deviceID, credential, recoveredSecret) -> error
//	The platform checks the recovered secret matches what it minted.
type Attestor interface {
	Challenge(deviceID string, akPublicKey []byte) (credential []byte, secret []byte, err error)
	Verify(deviceID string, credential []byte, recoveredSecret []byte) error
}

// ErrNotTPMResident is returned when ActivateCredential cannot recover the
// secret, meaning the key is not bound to the device's TPM.
var ErrNotTPMResident = errors.New("tpm: key is not TPM-resident")

// ErrNonceReplay is returned when a credential nonce has already been consumed.
var ErrNonceReplay = errors.New("tpm: credential nonce already consumed")

// TPMAttestor wraps a Simulator and exposes the Attestor interface. Each
// instance is one simulated TPM chip; devices must register their endorsement
// key before they can be attested.
type TPMAttestor struct {
	sim     *Simulator
	secrets map[string][]byte // nonce hex -> expected secret
	mu      sync.Mutex
}

// NewTPMAttestor creates an attestor backed by the given simulator.
func NewTPMAttestor(sim *Simulator) *TPMAttestor {
	return &TPMAttestor{
		sim:     sim,
		secrets: make(map[string][]byte),
	}
}

// Challenge runs MakeCredential: seals a secret to the device's EK and returns
// an opaque credential blob plus the secret. The nonce is single-use.
func (a *TPMAttestor) Challenge(deviceID string, akPublicKey []byte) ([]byte, []byte, error) {
	credential, secret, err := a.sim.MakeCredential(deviceID, akPublicKey)
	if err != nil {
		return nil, nil, err
	}
	nonce := credentialNonce(credential)
	a.mu.Lock()
	a.secrets[string(nonce)] = append([]byte(nil), secret...)
	a.mu.Unlock()
	return credential, secret, nil
}

// Verify runs ActivateCredential: recovers the secret from the credential blob
// and compares it to recoveredSecret. Fails closed on any mismatch.
func (a *TPMAttestor) Verify(deviceID string, credential []byte, recoveredSecret []byte) error {
	nonce := credentialNonce(credential)

	a.mu.Lock()
	expected, ok := a.secrets[string(nonce)]
	if ok {
		delete(a.secrets, string(nonce))
	}
	a.mu.Unlock()

	if !ok {
		return ErrNonceReplay
	}

	actual, err := a.sim.ActivateCredential(deviceID, credential)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNotTPMResident, err)
	}

	if !bytesEqual(actual, recoveredSecret) {
		return ErrNotTPMResident
	}
	if !bytesEqual(actual, expected) {
		return ErrNotTPMResident
	}
	return nil
}

// credentialNonce extracts the nonce portion from a simulator credential blob.
func credentialNonce(credential []byte) []byte {
	if len(credential) < 64 {
		return credential
	}
	return append([]byte(nil), credential[32:64]...)
}

var _ Attestor = (*TPMAttestor)(nil)

func bytesEqual(a, b []byte) bool {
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
