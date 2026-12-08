// Package revocation implements Delta CRL and OCSP stapling for offline
// policy signing key revocation. Endpoints validate a small (<10 KB) signed
// Delta CRL rather than using Bloom filters (which have false positives).
package revocation

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// DeltaCRL is a signed list of revoked policy signing key IDs.
// It is small enough (<10 KB) to be stapled to every policy response.
type DeltaCRL struct {
	IssuerID   string    `json:"issuer_id"`
	Sequence   uint64    `json:"sequence"`
	IssuedAt   time.Time `json:"issued_at"`
	NextUpdate time.Time `json:"next_update"`
	Revoked    []string  `json:"revoked_key_ids"`
	Signature  []byte    `json:"signature"`
}

// Size returns the approximate serialized size in bytes.
func (c *DeltaCRL) Size() int {
	data, _ := json.Marshal(c)
	return len(data)
}

// IsRevoked checks if a key ID appears in the CRL.
func (c *DeltaCRL) IsRevoked(keyID string) bool {
	for _, id := range c.Revoked {
		if id == keyID {
			return true
		}
	}
	return false
}

// OCSPStaple is a signed response attesting to a key's revocation status.
type OCSPStaple struct {
	KeyID     string    `json:"key_id"`
	Status    string    `json:"status"` // "good", "revoked", "unknown"
	ProducedAt time.Time `json:"produced_at"`
	Signature []byte    `json:"signature"`
}

// Store manages CRL issuance and OCSP responses.
type Store struct {
	mu       sync.RWMutex
	revoked  map[string]time.Time // keyID -> revocation time
	sequence uint64
}

// NewStore creates a revocation store.
func NewStore() *Store {
	return &Store{revoked: make(map[string]time.Time)}
}

// Revoke marks a policy signing key as revoked.
func (s *Store) Revoke(keyID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked[keyID] = time.Now().UTC()
	s.sequence++
}

// IsRevoked checks if a key is revoked.
func (s *Store) IsRevoked(keyID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.revoked[keyID]
	return ok
}

// IssueDeltaCRL produces a signed Delta CRL containing all revoked keys.
func (s *Store) IssueDeltaCRL(issuerID string, sign func([]byte) ([]byte, error)) (*DeltaCRL, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var revoked []string
	for id := range s.revoked {
		revoked = append(revoked, id)
	}

	crl := &DeltaCRL{
		IssuerID:   issuerID,
		Sequence:   s.sequence,
		IssuedAt:   time.Now().UTC(),
		NextUpdate: time.Now().UTC().Add(24 * time.Hour),
		Revoked:    revoked,
	}

	// Sign the CRL content (excluding signature field).
	payload, err := json.Marshal(struct {
		IssuerID   string    `json:"issuer_id"`
		Sequence   uint64    `json:"sequence"`
		IssuedAt   time.Time `json:"issued_at"`
		NextUpdate time.Time `json:"next_update"`
		Revoked    []string  `json:"revoked_key_ids"`
	}{crl.IssuerID, crl.Sequence, crl.IssuedAt, crl.NextUpdate, crl.Revoked})
	if err != nil {
		return nil, fmt.Errorf("revocation: marshal CRL: %w", err)
	}

	sig, err := sign(payload)
	if err != nil {
		return nil, fmt.Errorf("revocation: sign CRL: %w", err)
	}
	crl.Signature = sig
	return crl, nil
}

// IssueOCSPStaple produces a signed OCSP response for a specific key.
func (s *Store) IssueOCSPStaple(keyID string, sign func([]byte) ([]byte, error)) (*OCSPStaple, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	status := "good"
	if _, ok := s.revoked[keyID]; ok {
		status = "revoked"
	}

	staple := &OCSPStaple{
		KeyID:      keyID,
		Status:     status,
		ProducedAt: time.Now().UTC(),
	}

	payload := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d", keyID, status, staple.ProducedAt.Unix())))
	sig, err := sign(payload[:])
	if err != nil {
		return nil, fmt.Errorf("revocation: sign OCSP: %w", err)
	}
	staple.Signature = sig
	return staple, nil
}
