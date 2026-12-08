// Package gitops implements policy-as-code synchronization from Git
// repositories. Policies defined in YAML/JSON files are validated, signed,
// and applied when a PR is merged.
package gitops

import (
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// PolicyFile represents a policy defined in a Git repository.
type PolicyFile struct {
	Path         string          `json:"path"`
	PolicyID     string          `json:"policy_id"`
	VersionEpoch uint64          `json:"version_epoch"`
	Payload      json.RawMessage `json:"payload"`
	CommitSHA    string          `json:"commit_sha"`
}

// SyncResult is the outcome of a GitOps sync operation.
type SyncResult struct {
	Applied  []string
	Rejected []string
	Errors   []string
}

// Validator checks policy files before they are applied.
type Validator interface {
	Validate(file PolicyFile) error
}

// DefaultValidator rejects policies with missing fields or invalid epochs.
type DefaultValidator struct{}

func (v DefaultValidator) Validate(file PolicyFile) error {
	if file.PolicyID == "" {
		return fmt.Errorf("gitops: policy_id is required")
	}
	if file.VersionEpoch == 0 {
		return fmt.Errorf("gitops: version_epoch must be > 0")
	}
	if len(file.Payload) == 0 {
		return fmt.Errorf("gitops: payload is required")
	}
	if !json.Valid(file.Payload) {
		return fmt.Errorf("gitops: payload is not valid JSON")
	}
	return nil
}

// Syncer processes policy files from a Git repository.
type Syncer struct {
	mu        sync.Mutex
	validator Validator
	applied   map[string]uint64 // policyID -> last applied epoch
	history   []SyncRecord
}

// SyncRecord tracks a sync operation for audit.
type SyncRecord struct {
	CommitSHA string
	Timestamp time.Time
	Result    SyncResult
}

// NewSyncer creates a GitOps syncer.
func NewSyncer(validator Validator) *Syncer {
	if validator == nil {
		validator = DefaultValidator{}
	}
	return &Syncer{
		validator: validator,
		applied:   make(map[string]uint64),
	}
}

// Sync processes a batch of policy files (e.g., from a merged PR).
// Validates each file, rejects rollback attempts, and applies valid ones.
func (s *Syncer) Sync(commitSHA string, files []PolicyFile) SyncResult {
	s.mu.Lock()
	defer s.mu.Unlock()

	var result SyncResult
	for _, file := range files {
		file.CommitSHA = commitSHA

		if err := s.validator.Validate(file); err != nil {
			result.Rejected = append(result.Rejected, file.PolicyID)
			result.Errors = append(result.Errors, err.Error())
			continue
		}

		// Anti-rollback: reject epoch <= last applied.
		if lastEpoch, ok := s.applied[file.PolicyID]; ok && file.VersionEpoch <= lastEpoch {
			result.Rejected = append(result.Rejected, file.PolicyID)
			result.Errors = append(result.Errors,
				fmt.Sprintf("gitops: rollback rejected for %s (epoch %d <= %d)",
					file.PolicyID, file.VersionEpoch, lastEpoch))
			continue
		}

		s.applied[file.PolicyID] = file.VersionEpoch
		result.Applied = append(result.Applied, file.PolicyID)
	}

	s.history = append(s.history, SyncRecord{
		CommitSHA: commitSHA,
		Timestamp: time.Now().UTC(),
		Result:    result,
	})
	return result
}

// History returns the sync audit trail.
func (s *Syncer) History() []SyncRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]SyncRecord, len(s.history))
	copy(out, s.history)
	return out
}
