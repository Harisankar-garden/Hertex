package tpm

import (
	"crypto/rand"
	"errors"
	"testing"
)

func TestTPMAttestorRoundTrip(t *testing.T) {
	sim := NewSimulator()
	sim.RegisterEK("device-1", mustRandBytes(t, 32))
	attestor := NewTPMAttestor(sim)

	akPublicKey := mustRandBytes(t, 32)

	credential, secret, err := attestor.Challenge("device-1", akPublicKey)
	if err != nil {
		t.Fatalf("Challenge: %v", err)
	}
	if len(credential) == 0 {
		t.Fatal("credential is empty")
	}
	if len(secret) != 32 {
		t.Fatalf("secret length = %d, want 32", len(secret))
	}

	// The device recovers the secret via ActivateCredential (simulated here by
	// the same TPM, which is the honest-device case).
	recovered, err := sim.ActivateCredential("device-1", credential)
	if err != nil {
		t.Fatalf("ActivateCredential: %v", err)
	}

	if err := attestor.Verify("device-1", credential, recovered); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestTPMAttestorRejectsWrongDevice(t *testing.T) {
	sim := NewSimulator()
	sim.RegisterEK("device-1", mustRandBytes(t, 32))
	attestor := NewTPMAttestor(sim)

	akPublicKey := mustRandBytes(t, 32)
	credential, secret, err := attestor.Challenge("device-1", akPublicKey)
	if err != nil {
		t.Fatalf("Challenge: %v", err)
	}

	// Verifying against a different device that has no EK must fail.
	if err := attestor.Verify("device-2", credential, secret); !errors.Is(err, ErrNotTPMResident) {
		t.Fatalf("wrong device error = %v, want ErrNotTPMResident", err)
	}
}

func TestTPMAttestorRejectsNonceReplay(t *testing.T) {
	sim := NewSimulator()
	sim.RegisterEK("device-1", mustRandBytes(t, 32))
	attestor := NewTPMAttestor(sim)

	credential, secret, err := attestor.Challenge("device-1", mustRandBytes(t, 32))
	if err != nil {
		t.Fatalf("Challenge: %v", err)
	}

	if err := attestor.Verify("device-1", credential, secret); err != nil {
		t.Fatalf("first Verify: %v", err)
	}
	if err := attestor.Verify("device-1", credential, secret); !errors.Is(err, ErrNonceReplay) {
		t.Fatalf("replay Verify error = %v, want ErrNonceReplay", err)
	}
}

func TestTPMAttestorRejectsWrongSecret(t *testing.T) {
	sim := NewSimulator()
	sim.RegisterEK("device-1", mustRandBytes(t, 32))
	attestor := NewTPMAttestor(sim)

	credential, _, err := attestor.Challenge("device-1", mustRandBytes(t, 32))
	if err != nil {
		t.Fatalf("Challenge: %v", err)
	}

	recovered, err := sim.ActivateCredential("device-1", credential)
	if err != nil {
		t.Fatalf("ActivateCredential: %v", err)
	}
	tampered := append([]byte(nil), recovered...)
	tampered[0] ^= 0xff

	if err := attestor.Verify("device-1", credential, tampered); !errors.Is(err, ErrNotTPMResident) {
		t.Fatalf("tampered secret error = %v, want ErrNotTPMResident", err)
	}
}

func TestTPMAttestorRequiresEK(t *testing.T) {
	attestor := NewTPMAttestor(NewSimulator())

	if _, _, err := attestor.Challenge("unknown-device", mustRandBytes(t, 32)); !errors.Is(err, ErrEKNotFound) {
		t.Fatalf("challenge without EK error = %v, want ErrEKNotFound", err)
	}
}

func mustRandBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return b
}
