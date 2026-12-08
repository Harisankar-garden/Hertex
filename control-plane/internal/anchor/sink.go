package anchor

// The bridge between the WORM storage abstraction and the audit service.
//
// The audit service exports a signed Merkle root through its own AnchorSink
// contract; the WORM storage is a separate abstraction that can also be read
// back for verification. This adapter connects the two, so the audit service
// does not have to know whether it is talking to S3 or to the in-memory sink.
//
// The adapter satisfies audit.AnchorSink structurally: Go interfaces are
// implicit, so this package does not import the audit package and the
// dependency does not turn into a cycle.

import (
	"context"

	"control-plane/internal/merkle"
)

// Sink exports signed Merkle roots to WORM storage.
type Sink struct {
	worm WORMSink
}

// NewSink adapts a WORM sink to the audit service's anchor contract.
//
// A nil WORM sink is rejected: silently dropping anchors would make the
// tamper-evident claim false, which is exactly what this sink exists to
// prevent.
func NewSink(worm WORMSink) (*Sink, error) {
	if worm == nil {
		return nil, ErrNoWormsink
	}
	return &Sink{worm: worm}, nil
}

// Anchor stores a signed Merkle root in WORM storage.
func (s *Sink) Anchor(ctx context.Context, orgID string, seq uint64, root merkle.Hash, signature []byte) error {
	return s.worm.WriteAnchor(ctx, orgID, seq, root[:], signature)
}

// WORM returns the underlying WORM storage, so a verifier can read the
// anchors back.
func (s *Sink) WORM() WORMSink {
	return s.worm
}
