// Package anchor implements external WORM anchoring of Merkle roots and
// SIEM export. In production the WORM sink is S3 Object Lock (Compliance
// mode); the SIEM exporter sends CEF/JSON to Splunk/Sentinel.
package anchor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"control-plane/internal/audit"
)

// ErrNoWormsink means a WORM sink was required but none was supplied.
var ErrNoWormsink = errors.New("anchor: a WORM sink is required")

// WORMSink is an immutable external storage for signed Merkle roots.
// Once written, a root cannot be modified or deleted (S3 Object Lock).
type WORMSink interface {
	// WriteAnchor stores a signed root immutably. Returns error if the
	// sequence already exists (idempotency guard).
	WriteAnchor(ctx context.Context, orgID string, seq uint64, root []byte, signature []byte) error
	// ReadAnchor retrieves a previously stored anchor for verification.
	ReadAnchor(ctx context.Context, orgID string, seq uint64) (*StoredAnchor, error)
}

// StoredAnchor is a root retrieved from WORM storage.
type StoredAnchor struct {
	OrgID     string
	Seq       uint64
	Root      []byte
	Signature []byte
	StoredAt  time.Time
}

// SIEMExporter sends audit events to an external SIEM in CEF or JSON format.
type SIEMExporter interface {
	Export(ctx context.Context, events []audit.SIEMEvent) error
}

// FormatCEF formats an event as Common Event Format (CEF).
//
// The device identifier is emitted as the vendor extension key "deviceId"
// rather than CEF's standard "src", which is defined as the source IP address.
// A device id is not an address, and writing it to "src" makes a collector map
// it to a source-address field that will never match.
//
// The payload carries agent-supplied text (the operator summary), so it is
// escaped. Without that, a summary containing a newline could inject a second
// CEF record into the collector, and an unescaped "=" could forge an extension
// field. Header fields are escaped separately: CEF reserves the pipe there.
func FormatCEF(e audit.SIEMEvent) string {
	return fmt.Sprintf("CEF:0|EndpointSecurity|Agent|1.0|%s|%s|%s|rt=%d deviceId=%s msg=%s",
		cefHeader(e.EventType), cefHeader(e.EventType), cefHeader(e.Severity),
		e.Timestamp.UnixMilli(), cefExtension(e.DeviceID), cefExtension(e.Payload))
}

// cefHeader escapes a CEF header field. Backslash, pipe and newlines are the
// characters that would break out of the field.
var cefHeader = strings.NewReplacer(
	`\`, `\\`,
	"|", `\|`,
	"\r", `\r`,
	"\n", `\n`,
).Replace

// cefExtension escapes a CEF extension value. The extension syntax reserves
// backslash, equals and newlines.
var cefExtension = strings.NewReplacer(
	`\`, `\\`,
	"=", `\=`,
	"\r", `\r`,
	"\n", `\n`,
).Replace

// FormatJSON formats an event as JSON for SIEM ingestion.
func FormatJSON(e audit.SIEMEvent) ([]byte, error) {
	return json.Marshal(map[string]interface{}{
		"org_id":     e.OrgID,
		"device_id":  e.DeviceID,
		"event_type": e.EventType,
		"timestamp":  e.Timestamp.UTC().Format(time.RFC3339),
		"payload":    e.Payload,
		"severity":   e.Severity,
	})
}

// MemoryWORMSink is an in-memory WORM sink for testing. It enforces
// immutability: once written, an anchor cannot be overwritten.
type MemoryWORMSink struct {
	mu      sync.RWMutex
	anchors map[string]*StoredAnchor // key: orgID/seq
}

// NewMemoryWORMSink creates a test WORM sink.
func NewMemoryWORMSink() *MemoryWORMSink {
	return &MemoryWORMSink{anchors: make(map[string]*StoredAnchor)}
}

func (s *MemoryWORMSink) key(orgID string, seq uint64) string {
	return fmt.Sprintf("%s/%d", orgID, seq)
}

func (s *MemoryWORMSink) WriteAnchor(_ context.Context, orgID string, seq uint64, root, signature []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.key(orgID, seq)
	if _, exists := s.anchors[k]; exists {
		return fmt.Errorf("anchor: WORM violation — seq %d already exists for org %s", seq, orgID)
	}
	s.anchors[k] = &StoredAnchor{
		OrgID:     orgID,
		Seq:       seq,
		Root:      append([]byte(nil), root...),
		Signature: append([]byte(nil), signature...),
		StoredAt:  time.Now().UTC(),
	}
	return nil
}

func (s *MemoryWORMSink) ReadAnchor(_ context.Context, orgID string, seq uint64) (*StoredAnchor, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.anchors[s.key(orgID, seq)]
	if !ok {
		return nil, fmt.Errorf("anchor: not found org=%s seq=%d", orgID, seq)
	}
	return a, nil
}

// MemorySIEMExporter collects events in memory for testing.
type MemorySIEMExporter struct {
	mu     sync.Mutex
	Events []audit.SIEMEvent
}

func (e *MemorySIEMExporter) Export(_ context.Context, events []audit.SIEMEvent) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.Events = append(e.Events, events...)
	return nil
}

// VerifyAgainstWORM recomputes the Merkle root from audit event hashes and
// compares it to the WORM-stored anchor. Returns nil if they match;
// returns an error if tampering is detected.
func VerifyAgainstWORM(ctx context.Context, sink WORMSink, orgID string, seq uint64, eventHashes [][]byte) error {
	stored, err := sink.ReadAnchor(ctx, orgID, seq)
	if err != nil {
		return fmt.Errorf("anchor: read WORM: %w", err)
	}

	// Recompute root from event hashes (SHA-256 binary Merkle tree).
	computed := computeMerkleRoot(eventHashes)
	if hex.EncodeToString(computed) != hex.EncodeToString(stored.Root) {
		return fmt.Errorf("anchor: TAMPER DETECTED — computed root %s != WORM root %s",
			hex.EncodeToString(computed), hex.EncodeToString(stored.Root))
	}
	return nil
}

// computeMerkleRoot builds a SHA-256 binary Merkle tree (leaf duplication
// for odd counts, matching internal/merkle).
func computeMerkleRoot(leaves [][]byte) []byte {
	if len(leaves) == 0 {
		empty := sha256.Sum256(nil)
		return empty[:]
	}

	level := make([][]byte, len(leaves))
	for i, l := range leaves {
		h := sha256.Sum256(l)
		level[i] = h[:]
	}

	for len(level) > 1 {
		if len(level)%2 != 0 {
			level = append(level, level[len(level)-1])
		}
		var next [][]byte
		for i := 0; i < len(level); i += 2 {
			combined := append(level[i], level[i+1]...)
			h := sha256.Sum256(combined)
			next = append(next, h[:])
		}
		level = next
	}
	return level[0]
}
