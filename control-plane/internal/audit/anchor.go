// Package audit provides append-only audit event ingestion with optional
// SHA-256 Merkle anchoring. The AnchorService wraps the ingestion Service and
// accumulates per-org event hashes, exporting a signed Merkle root every 5
// minutes or every 1,000 events (Project Core §4.1.C).
package audit

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	device "contracts.proto"
	"control-plane/internal/db"
	"control-plane/internal/merkle"
)

// AnchorSink exports a signed Merkle root to WORM storage or a SIEM.
type AnchorSink interface {
	Anchor(ctx context.Context, orgID string, seq uint64, root merkle.Hash, signature []byte) error
}

// NoopSink discards anchors (useful when anchoring is not yet wired).
type NoopSink struct{}

func (NoopSink) Anchor(context.Context, string, uint64, merkle.Hash, []byte) error { return nil }

// Signer signs a Merkle root hash with an organisation-scoped key. The
// control-plane PKI implementation satisfies this contract through its policy
// signing key.
type Signer interface {
	SignPolicy(ctx context.Context, orgID string, payload []byte) ([]byte, error)
}

// Tx extends db.Tx with anchor persistence.
type Tx interface {
	db.Tx
	// InsertAnchor records a signed Merkle root for an org.
	InsertAnchor(ctx context.Context, orgID string, seq uint64, root []byte, signature []byte) error
}

// AnchorService wraps audit ingestion with Merkle accumulation and anchoring.
type AnchorService struct {
	ingest *Service
	sink   AnchorSink
	signer Signer
	store  Store

	mu         sync.Mutex
	pending    map[string][]merkle.Hash // orgID -> unanchored leaf hashes
	eventIDs   map[string][]string      // orgID -> event ids (for debugging)
	seq        map[string]uint64        // orgID -> next anchor sequence
	eventCount map[string]int           // orgID -> count since last anchor

	interval  time.Duration // anchor interval (default 5 minutes)
	maxEvents int           // max events before forced anchor (default 1000)
	timer     *time.Timer   // fires at next interval
	clock     func() time.Time
}

const (
	defaultAnchorInterval = 5 * time.Minute
	defaultMaxEvents      = 1000
)

// NewAnchorService wraps an ingestion service and starts periodic anchoring.
// A nil sink uses NoopSink (anchors are computed but not exported).
func NewAnchorService(ingest *Service, store Store, signer Signer, sink AnchorSink) *AnchorService {
	if sink == nil {
		sink = NoopSink{}
	}
	a := &AnchorService{
		ingest:     ingest,
		sink:       sink,
		signer:     signer,
		store:      store,
		pending:    make(map[string][]merkle.Hash),
		eventIDs:   make(map[string][]string),
		seq:        make(map[string]uint64),
		eventCount: make(map[string]int),
		interval:   defaultAnchorInterval,
		maxEvents:  defaultMaxEvents,
		clock:      time.Now,
	}
	// Start the periodic anchor timer.
	a.timer = time.AfterFunc(a.interval, a.anchorDue)
	return a
}

// Submit passes through to the ingestion service and accumulates the event
// hash for Merkle anchoring.
func (a *AnchorService) Submit(ctx context.Context, orgID, deviceID string, event *device.AuditEvent) (*device.AuditAck, error) {
	ack, err := a.ingest.Submit(ctx, orgID, deviceID, event)
	if err != nil {
		return nil, err
	}

	hash := merkle.Leaf(event.GetPayloadHash())
	a.mu.Lock()
	a.pending[orgID] = append(a.pending[orgID], hash)
	a.eventIDs[orgID] = append(a.eventIDs[orgID], event.GetEventId())
	count := a.eventCount[orgID] + 1
	a.eventCount[orgID] = count
	shouldAnchor := count >= a.maxEvents
	a.mu.Unlock()

	if shouldAnchor {
		if _, _, err := a.anchorOrg(ctx, orgID); err != nil {
			// Anchor failure must not fail audit ingestion.
			// Log and continue; the pending events will be retried on the
			// next interval.
			_ = err
		}
	}
	return ack, nil
}

// AnchorNow forces an anchor for the given org immediately. Returns the
// sequence number and root of the anchored tree, or an error if there are no
// pending events.
func (a *AnchorService) AnchorNow(ctx context.Context, orgID string) (uint64, merkle.Hash, error) {
	a.mu.Lock()
	leaves := a.pending[orgID]
	if len(leaves) == 0 {
		a.mu.Unlock()
		return 0, merkle.Hash{}, errors.New("audit: no pending events to anchor")
	}
	a.mu.Unlock()
	return a.anchorOrg(ctx, orgID)
}

// anchorOrg builds a Merkle tree from pending leaves, signs the root, exports
// it, and clears the pending set for the org. Must be called with a.mu NOT held.
func (a *AnchorService) anchorOrg(ctx context.Context, orgID string) (uint64, merkle.Hash, error) {
	a.mu.Lock()
	leaves := append([]merkle.Hash(nil), a.pending[orgID]...)
	if len(leaves) == 0 {
		a.mu.Unlock()
		return 0, merkle.Hash{}, errors.New("audit: no pending events to anchor")
	}
	seq := a.seq[orgID] + 1
	a.seq[orgID] = seq
	a.pending[orgID] = nil
	a.eventIDs[orgID] = nil
	a.eventCount[orgID] = 0
	a.mu.Unlock()

	tree, err := merkle.New(leaves)
	if err != nil {
		a.restorePending(orgID, leaves)
		a.rollbackSeq(orgID, seq)
		return 0, merkle.Hash{}, fmt.Errorf("build merkle tree: %w", err)
	}
	root := tree.Root()

	var signature []byte
	if a.signer != nil {
		signature, err = a.signer.SignPolicy(ctx, orgID, root[:])
		if err != nil {
			a.restorePending(orgID, leaves)
			a.rollbackSeq(orgID, seq)
			return 0, root, fmt.Errorf("sign merkle root: %w", err)
		}
	}

	if err := a.sink.Anchor(ctx, orgID, seq, root, signature); err != nil {
		a.restorePending(orgID, leaves)
		a.rollbackSeq(orgID, seq)
		return 0, root, fmt.Errorf("export anchor: %w", err)
	}

	// Persist anchor to DB.
	if a.store != nil {
		if err := a.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
			anchorTx, ok := tx.(Tx)
			if !ok {
				return errors.New("audit: store Tx does not support anchor persistence")
			}
			return anchorTx.InsertAnchor(ctx, orgID, seq, root[:], signature)
		}); err != nil {
			a.restorePending(orgID, leaves)
			a.rollbackSeq(orgID, seq)
			return 0, root, fmt.Errorf("persist anchor: %w", err)
		}
	}

	return seq, root, nil
}

// rollbackSeq gives a failed anchor its sequence number back.
//
// Without this, an export that failed (a WORM sink that was unreachable, a
// database that was down) would consume a sequence number, and the retry
// would be stored under the next one. The audit trail would then show a gap
// — a missing anchor number — which looks exactly like lost audit events.
//
// The rollback only applies when no later anchor has already taken a higher
// sequence number for the same organisation, so two concurrent anchors cannot
// make the counter go backwards.
func (a *AnchorService) rollbackSeq(orgID string, seq uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.seq[orgID] == seq && seq > 0 {
		a.seq[orgID] = seq - 1
	}
}

// restorePending puts a failed anchor's leaves back at the front of the
// organisation queue. A later timer tick can retry them. Any events accepted
// while the export was in flight remain after the restored snapshot.
func (a *AnchorService) restorePending(orgID string, leaves []merkle.Hash) {
	if len(leaves) == 0 {
		return
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	a.pending[orgID] = append(append([]merkle.Hash(nil), leaves...), a.pending[orgID]...)
	a.eventCount[orgID] += len(leaves)
}

// anchorDue is fired by the periodic timer. It anchors every org with pending
// events, then rearms the timer.
func (a *AnchorService) anchorDue() {
	a.mu.Lock()
	orgs := make([]string, 0, len(a.pending))
	for orgID, leaves := range a.pending {
		if len(leaves) > 0 {
			orgs = append(orgs, orgID)
		}
	}
	a.mu.Unlock()

	ctx := context.Background()
	for _, orgID := range orgs {
		_, _, err := a.anchorOrg(ctx, orgID)
		if err != nil {
			// Anchor failure is non-fatal; events remain pending for next interval.
			_ = err
		}
	}

	a.mu.Lock()
	a.timer = time.AfterFunc(a.interval, a.anchorDue)
	a.mu.Unlock()
}

// Stop halts the periodic anchor timer. Pending events are not anchored.
func (a *AnchorService) Stop() {
	a.mu.Lock()
	if a.timer != nil {
		a.timer.Stop()
	}
	a.mu.Unlock()
}

// PendingCount returns the number of unanchored events for an org.
func (a *AnchorService) PendingCount(orgID string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.eventCount[orgID]
}

// SetInterval changes the anchor interval. Safe to call concurrently.
func (a *AnchorService) SetInterval(d time.Duration) {
	a.mu.Lock()
	a.interval = d
	a.mu.Unlock()
}

// SetMaxEvents changes the max events before forced anchor. Safe to call
// concurrently.
func (a *AnchorService) SetMaxEvents(n int) {
	a.mu.Lock()
	a.maxEvents = n
	a.mu.Unlock()
}

// VerifyRoot checks that a previously anchored root matches the supplied leaf
// and proof. Used by auditors to verify inclusion without trusting the sink.
func VerifyRoot(root merkle.Hash, leaf merkle.Hash, index int, proof []merkle.Hash) bool {
	return merkle.Verify(root, leaf, index, proof)
}

// EventHash returns the Merkle leaf hash for an audit event's payload hash.
func EventHash(event *device.AuditEvent) merkle.Hash {
	return merkle.Leaf(event.GetPayloadHash())
}
