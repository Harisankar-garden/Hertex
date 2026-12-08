package audit

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"
	"time"

	device "contracts.proto"
	"control-plane/internal/db"
	"control-plane/internal/merkle"
)

const (
	anchorTestOrg    = "11111111-1111-4111-8111-111111111111"
	anchorTestDevice = "laptop-1"
)

type fakeAnchorSink struct {
	mu      sync.Mutex
	anchors []anchorRecord
}

type anchorRecord struct {
	OrgID     string
	Seq       uint64
	Root      merkle.Hash
	Signature []byte
}

func (s *fakeAnchorSink) Anchor(_ context.Context, orgID string, seq uint64, root merkle.Hash, signature []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.anchors = append(s.anchors, anchorRecord{OrgID: orgID, Seq: seq, Root: root, Signature: append([]byte(nil), signature...)})
	return nil
}

type fakeSigner struct {
	signatures map[string][]byte
	mu         sync.Mutex
}

func (s *fakeSigner) SignPolicy(_ context.Context, orgID string, payload []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := orgID + "/" + string(payload)
	if sig, ok := s.signatures[key]; ok {
		return append([]byte(nil), sig...), nil
	}
	sig := append([]byte(nil), "sig-"...)
	sig = append(sig, payload...)
	s.signatures[key] = sig
	return sig, nil
}

type fakeAnchorTx struct {
	db.Tx
	anchors []*dbAnchor
	err     error
}

type dbAnchor struct {
	OrgID     string
	Seq       uint64
	Root      []byte
	Signature []byte
}

func (f *fakeAnchorTx) InsertAnchor(_ context.Context, orgID string, seq uint64, root []byte, signature []byte) error {
	if f.err != nil {
		return f.err
	}
	f.anchors = append(f.anchors, &dbAnchor{OrgID: orgID, Seq: seq, Root: append([]byte(nil), root...), Signature: append([]byte(nil), signature...)})
	return nil
}

type fakeAnchorStore struct {
	tx *fakeAnchorTx
}

func (f *fakeAnchorStore) WithOrgTx(_ context.Context, orgID string, fn func(db.Tx) error) error {
	return fn(f.tx)
}

func newAnchorService(t *testing.T) (*Service, *AnchorService, *fakeAnchorSink, *fakeSigner, *fakeAnchorStore) {
	t.Helper()
	store := &fakeStore{tx: &fakeTx{inserted: true}}
	ingest := NewService(store)
	sink := &fakeAnchorSink{}
	signer := &fakeSigner{signatures: make(map[string][]byte)}
	anchorStore := &fakeAnchorStore{tx: &fakeAnchorTx{}}
	a := NewAnchorService(ingest, anchorStore, signer, sink)
	a.interval = 10 * time.Hour // disable periodic anchoring for tests
	a.maxEvents = 2             // anchor after 2 events for testing
	return ingest, a, sink, signer, anchorStore
}

func validAnchorEvent() *device.AuditEvent {
	hash := sha256.Sum256([]byte("payload"))
	return &device.AuditEvent{
		EventId:       "evt-1",
		OrgId:         anchorTestOrg,
		DeviceId:      anchorTestDevice,
		EventType:     "usb_blocked",
		PayloadHash:   hash[:],
		TimestampUnix: 1795000000,
	}
}

func TestAnchorAccumulatesAndAnchors(t *testing.T) {
	_, a, sink, _, anchorStore := newAnchorService(t)
	ctx := context.Background()

	// First event: no anchor yet (maxEvents=2).
	_, err := a.Submit(ctx, anchorTestOrg, anchorTestDevice, validAnchorEvent())
	if err != nil {
		t.Fatalf("Submit 1: %v", err)
	}
	if a.PendingCount(anchorTestOrg) != 1 {
		t.Fatalf("pending count = %d, want 1", a.PendingCount(anchorTestOrg))
	}
	if len(sink.anchors) != 0 {
		t.Fatalf("expected no anchors after 1 event, got %d", len(sink.anchors))
	}

	// Second event: triggers anchor.
	event2 := validAnchorEvent()
	event2.EventId = "evt-2"
	h2 := sha256.Sum256([]byte("payload-2"))
	event2.PayloadHash = h2[:]
	_, err = a.Submit(ctx, anchorTestOrg, anchorTestDevice, event2)
	if err != nil {
		t.Fatalf("Submit 2: %v", err)
	}
	if a.PendingCount(anchorTestOrg) != 0 {
		t.Fatalf("pending count = %d, want 0 after anchor", a.PendingCount(anchorTestOrg))
	}
	if len(sink.anchors) != 1 {
		t.Fatalf("expected 1 anchor, got %d", len(sink.anchors))
	}
	anchor := sink.anchors[0]
	if anchor.OrgID != anchorTestOrg {
		t.Fatalf("anchor org = %q, want %q", anchor.OrgID, anchorTestOrg)
	}
	if anchor.Seq != 1 {
		t.Fatalf("anchor seq = %d, want 1", anchor.Seq)
	}
	if len(anchor.Root[:]) != merkle.HashSize {
		t.Fatalf("anchor root size = %d, want %d", len(anchor.Root[:]), merkle.HashSize)
	}
	if len(anchor.Signature) == 0 {
		t.Fatal("anchor signature is empty")
	}

	// Anchor should also be persisted to DB.
	if len(anchorStore.tx.anchors) != 1 {
		t.Fatalf("expected 1 persisted anchor, got %d", len(anchorStore.tx.anchors))
	}
	if anchorStore.tx.anchors[0].Seq != 1 {
		t.Fatalf("persisted seq = %d, want 1", anchorStore.tx.anchors[0].Seq)
	}
}

func TestAnchorNow(t *testing.T) {
	_, a, sink, _, _ := newAnchorService(t)
	ctx := context.Background()

	// Submit one event, then force anchor.
	_, err := a.Submit(ctx, anchorTestOrg, anchorTestDevice, validAnchorEvent())
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}

	seq, root, err := a.AnchorNow(ctx, anchorTestOrg)
	if err != nil {
		t.Fatalf("AnchorNow: %v", err)
	}
	if seq != 1 {
		t.Fatalf("seq = %d, want 1", seq)
	}
	if len(root[:]) != merkle.HashSize {
		t.Fatalf("root size = %d, want %d", len(root[:]), merkle.HashSize)
	}
	if a.PendingCount(anchorTestOrg) != 0 {
		t.Fatalf("pending count = %d, want 0 after AnchorNow", a.PendingCount(anchorTestOrg))
	}
	if len(sink.anchors) != 1 {
		t.Fatalf("expected 1 anchor, got %d", len(sink.anchors))
	}
}

type failingAnchorSink struct{}

func (failingAnchorSink) Anchor(context.Context, string, uint64, merkle.Hash, []byte) error {
	return errors.New("sink unavailable")
}

func TestAnchorFailureRestoresPendingLeaves(t *testing.T) {
	_, a, _, _, _ := newAnchorService(t)
	ctx := context.Background()
	a.sink = failingAnchorSink{}

	if _, err := a.Submit(ctx, anchorTestOrg, anchorTestDevice, validAnchorEvent()); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if _, _, err := a.AnchorNow(ctx, anchorTestOrg); err == nil {
		t.Fatal("AnchorNow succeeded with a failing sink")
	}
	if got := a.PendingCount(anchorTestOrg); got != 1 {
		t.Fatalf("pending count after failed anchor = %d, want 1", got)
	}
}

// A failed export must not consume a sequence number: the retry has to be
// stored under the same number, or the audit trail shows a gap that looks
// like lost events.
func TestAnchorFailureDoesNotConsumeASequenceNumber(t *testing.T) {
	_, a, sink, _, _ := newAnchorService(t)
	ctx := context.Background()
	a.sink = failingAnchorSink{}

	if _, err := a.Submit(ctx, anchorTestOrg, anchorTestDevice, validAnchorEvent()); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if _, _, err := a.AnchorNow(ctx, anchorTestOrg); err == nil {
		t.Fatal("AnchorNow succeeded with a failing sink")
	}

	// The sink recovers; the retry must use sequence 1 again.
	a.sink = sink
	seq, _, err := a.AnchorNow(ctx, anchorTestOrg)
	if err != nil {
		t.Fatalf("retry AnchorNow: %v", err)
	}
	if seq != 1 {
		t.Fatalf("retry sequence = %d, want 1 (the failed attempt must not consume a number)", seq)
	}
	if len(sink.anchors) != 1 {
		t.Fatalf("expected 1 anchor, got %d", len(sink.anchors))
	}
	if sink.anchors[0].Seq != 1 {
		t.Fatalf("stored sequence = %d, want 1", sink.anchors[0].Seq)
	}
}

// The same applies when the export succeeds but persisting the anchor to the
// database fails.
func TestAnchorPersistFailureDoesNotConsumeASequenceNumber(t *testing.T) {
	_, a, sink, _, anchorStore := newAnchorService(t)
	ctx := context.Background()

	if _, err := a.Submit(ctx, anchorTestOrg, anchorTestDevice, validAnchorEvent()); err != nil {
		t.Fatalf("Submit: %v", err)
	}

	anchorStore.tx.err = errors.New("database is down")
	if _, _, err := a.AnchorNow(ctx, anchorTestOrg); err == nil {
		t.Fatal("AnchorNow succeeded with a failing database")
	}

	anchorStore.tx.err = nil
	seq, _, err := a.AnchorNow(ctx, anchorTestOrg)
	if err != nil {
		t.Fatalf("retry AnchorNow: %v", err)
	}
	if seq != 1 {
		t.Fatalf("retry sequence = %d, want 1", seq)
	}
	if len(sink.anchors) != 2 {
		t.Fatalf("expected 2 export attempts, got %d", len(sink.anchors))
	}
}

func TestAnchorNowNoPending(t *testing.T) {
	_, a, _, _, _ := newAnchorService(t)
	ctx := context.Background()

	if _, _, err := a.AnchorNow(ctx, anchorTestOrg); err == nil || err.Error() != "audit: no pending events to anchor" {
		t.Fatalf("expected 'no pending events' error, got %v", err)
	}
}

func TestVerifyRoot(t *testing.T) {
	leaves := []merkle.Hash{merkle.Leaf([]byte("a")), merkle.Leaf([]byte("b"))}
	tree, err := merkle.New(leaves)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	proof, err := tree.Proof(0)
	if err != nil {
		t.Fatalf("Proof: %v", err)
	}
	if !VerifyRoot(tree.Root(), leaves[0], 0, proof) {
		t.Fatal("VerifyRoot failed for valid proof")
	}
	if VerifyRoot(tree.Root(), merkle.Leaf([]byte("zzz")), 0, proof) {
		t.Fatal("VerifyRoot accepted invalid leaf")
	}
}

func TestAnchorStop(t *testing.T) {
	_, a, _, _, _ := newAnchorService(t)
	a.Stop()
	// Should not panic after stop.
	a.Stop()
}
