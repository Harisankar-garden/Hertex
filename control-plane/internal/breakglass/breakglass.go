// Package breakglass implements the Dual-Approval Break-Glass workflow.
// Emergency policy overrides require 2 distinct WebAuthn approvals from
// different administrators. A Critical SIEM alert is emitted on activation.
package breakglass

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrSameApprover     = errors.New("breakglass: approvals must be from distinct administrators")
	ErrInsufficient     = errors.New("breakglass: requires 2 distinct approvals")
	ErrAlreadyActivated = errors.New("breakglass: request already activated")
	ErrExpired          = errors.New("breakglass: request expired")
)

// Approval represents a single WebAuthn-verified administrator approval.
type Approval struct {
	AdminID     string    `json:"admin_id"`
	WebAuthnID  string    `json:"webauthn_credential_id"`
	ApprovedAt  time.Time `json:"approved_at"`
	Signature   []byte    `json:"signature"`
}

// Request is a break-glass emergency override request.
type Request struct {
	ID          string     `json:"id"`
	OrgID       string     `json:"org_id"`
	Reason      string     `json:"reason"`
	PolicyID    string     `json:"policy_id"`
	RequestedBy string     `json:"requested_by"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	Approvals   []Approval `json:"approvals"`
	Activated   bool       `json:"activated"`
	ActivatedAt *time.Time `json:"activated_at,omitempty"`
}

// SIEMAlert is emitted when break-glass is activated.
type SIEMAlert struct {
	Severity  string    `json:"severity"`
	EventType string    `json:"event_type"`
	OrgID     string    `json:"org_id"`
	RequestID string    `json:"request_id"`
	Approvers []string  `json:"approvers"`
	Timestamp time.Time `json:"timestamp"`
}

// Store manages break-glass requests.
type Store struct {
	mu       sync.Mutex
	requests map[string]*Request
	alerts   []SIEMAlert
	ttl      time.Duration
}

// NewStore creates a break-glass store with the given request TTL.
func NewStore(ttl time.Duration) *Store {
	if ttl <= 0 {
		ttl = 1 * time.Hour
	}
	return &Store{
		requests: make(map[string]*Request),
		ttl:      ttl,
	}
}

// CreateRequest initiates a break-glass request.
func (s *Store) CreateRequest(orgID, policyID, reason, requestedBy string) *Request {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	req := &Request{
		ID:          fmt.Sprintf("bg-%d", now.UnixNano()),
		OrgID:       orgID,
		PolicyID:    policyID,
		Reason:      reason,
		RequestedBy: requestedBy,
		CreatedAt:   now,
		ExpiresAt:   now.Add(s.ttl),
	}
	s.requests[req.ID] = req
	return req
}

// Approve adds a WebAuthn-verified approval. Returns error if the same
// admin tries to approve twice.
func (s *Store) Approve(requestID string, approval Approval) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	req, ok := s.requests[requestID]
	if !ok {
		return fmt.Errorf("breakglass: request %s not found", requestID)
	}
	if req.Activated {
		return ErrAlreadyActivated
	}
	if time.Now().UTC().After(req.ExpiresAt) {
		return ErrExpired
	}

	// Check for duplicate approver.
	for _, existing := range req.Approvals {
		if existing.AdminID == approval.AdminID {
			return ErrSameApprover
		}
	}

	approval.ApprovedAt = time.Now().UTC()
	req.Approvals = append(req.Approvals, approval)
	return nil
}

// Activate checks that 2 distinct approvals exist and activates the override.
// Emits a Critical SIEM alert. Returns the alert for external forwarding.
func (s *Store) Activate(requestID string) (*SIEMAlert, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	req, ok := s.requests[requestID]
	if !ok {
		return nil, fmt.Errorf("breakglass: request %s not found", requestID)
	}
	if req.Activated {
		return nil, ErrAlreadyActivated
	}
	if time.Now().UTC().After(req.ExpiresAt) {
		return nil, ErrExpired
	}

	// Require exactly 2 distinct approvals.
	if len(req.Approvals) < 2 {
		return nil, ErrInsufficient
	}

	// Verify distinctness.
	seen := make(map[string]bool)
	for _, a := range req.Approvals {
		if seen[a.AdminID] {
			return nil, ErrSameApprover
		}
		seen[a.AdminID] = true
	}

	now := time.Now().UTC()
	req.Activated = true
	req.ActivatedAt = &now

	// Emit Critical SIEM alert.
	var approvers []string
	for _, a := range req.Approvals {
		approvers = append(approvers, a.AdminID)
	}
	alert := SIEMAlert{
		Severity:  "critical",
		EventType: "break_glass_activated",
		OrgID:     req.OrgID,
		RequestID: req.ID,
		Approvers: approvers,
		Timestamp: now,
	}
	s.alerts = append(s.alerts, alert)
	return &alert, nil
}

// Alerts returns all emitted SIEM alerts.
func (s *Store) Alerts() []SIEMAlert {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]SIEMAlert, len(s.alerts))
	copy(out, s.alerts)
	return out
}
