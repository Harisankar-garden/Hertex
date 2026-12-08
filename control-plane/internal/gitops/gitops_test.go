package gitops

import (
	"encoding/json"
	"testing"
)

func TestSync_ValidPolicies_Applied(t *testing.T) {
	s := NewSyncer(nil)
	files := []PolicyFile{
		{PolicyID: "baseline", VersionEpoch: 1, Payload: json.RawMessage(`{"usb":"block"}`)},
		{PolicyID: "network", VersionEpoch: 1, Payload: json.RawMessage(`{"allow":["10.0.0.0/8"]}`)},
	}
	result := s.Sync("abc123", files)
	if len(result.Applied) != 2 {
		t.Fatalf("expected 2 applied, got %d", len(result.Applied))
	}
}

func TestSync_RollbackRejected(t *testing.T) {
	s := NewSyncer(nil)
	s.Sync("commit1", []PolicyFile{{PolicyID: "p1", VersionEpoch: 5, Payload: json.RawMessage(`{}`)}})

	result := s.Sync("commit2", []PolicyFile{{PolicyID: "p1", VersionEpoch: 3, Payload: json.RawMessage(`{}`)}})
	if len(result.Rejected) != 1 {
		t.Fatalf("expected 1 rejected, got %d", len(result.Rejected))
	}
}

func TestSync_InvalidPayload_Rejected(t *testing.T) {
	s := NewSyncer(nil)
	result := s.Sync("c1", []PolicyFile{{PolicyID: "p1", VersionEpoch: 1, Payload: json.RawMessage(`not-json`)}})
	if len(result.Rejected) != 1 {
		t.Fatalf("expected rejection for invalid JSON")
	}
}

func TestSync_MissingFields_Rejected(t *testing.T) {
	s := NewSyncer(nil)
	result := s.Sync("c1", []PolicyFile{{VersionEpoch: 1, Payload: json.RawMessage(`{}`)}})
	if len(result.Rejected) != 1 {
		t.Fatal("expected rejection for missing policy_id")
	}
}

func TestHistory_Recorded(t *testing.T) {
	s := NewSyncer(nil)
	s.Sync("sha-1", []PolicyFile{{PolicyID: "p1", VersionEpoch: 1, Payload: json.RawMessage(`{}`)}})
	s.Sync("sha-2", []PolicyFile{{PolicyID: "p1", VersionEpoch: 2, Payload: json.RawMessage(`{}`)}})

	history := s.History()
	if len(history) != 2 {
		t.Fatalf("expected 2 history records, got %d", len(history))
	}
	if history[0].CommitSHA != "sha-1" {
		t.Fatalf("unexpected commit: %s", history[0].CommitSHA)
	}
}
