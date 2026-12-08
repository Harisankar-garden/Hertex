package breakglass

import (
	"errors"
	"testing"
	"time"
)

func TestActivate_Requires2DistinctApprovals(t *testing.T) {
	s := NewStore(time.Hour)
	req := s.CreateRequest("org-1", "emergency-policy", "incident", "admin-1")

	// Only 1 approval — cannot activate.
	if err := s.Approve(req.ID, Approval{AdminID: "admin-1", WebAuthnID: "cred-1"}); err != nil { t.Fatal(err) }
	_, err := s.Activate(req.ID)
	if !errors.Is(err, ErrInsufficient) {
		t.Fatalf("expected ErrInsufficient, got %v", err)
	}
}

func TestActivate_SameAdminTwice_Rejected(t *testing.T) {
	s := NewStore(time.Hour)
	req := s.CreateRequest("org-1", "p1", "reason", "admin-1")

	if err := s.Approve(req.ID, Approval{AdminID: "admin-1", WebAuthnID: "cred-1"}); err != nil { t.Fatal(err) }
	err := s.Approve(req.ID, Approval{AdminID: "admin-1", WebAuthnID: "cred-2"})
	if !errors.Is(err, ErrSameApprover) {
		t.Fatalf("expected ErrSameApprover, got %v", err)
	}
}

func TestActivate_2DistinctAdmins_Succeeds_EmitsCriticalAlert(t *testing.T) {
	s := NewStore(time.Hour)
	req := s.CreateRequest("org-1", "emergency", "incident-response", "admin-1")

	if err := s.Approve(req.ID, Approval{AdminID: "admin-1", WebAuthnID: "cred-1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Approve(req.ID, Approval{AdminID: "admin-2", WebAuthnID: "cred-2"}); err != nil {
		t.Fatal(err)
	}

	alert, err := s.Activate(req.ID)
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	if alert.Severity != "critical" {
		t.Fatalf("expected critical severity, got %s", alert.Severity)
	}
	if alert.EventType != "break_glass_activated" {
		t.Fatalf("unexpected event type: %s", alert.EventType)
	}
	if len(alert.Approvers) != 2 {
		t.Fatalf("expected 2 approvers, got %d", len(alert.Approvers))
	}

	// Verify alert is stored.
	alerts := s.Alerts()
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(alerts))
	}
}

func TestActivate_AlreadyActivated_Rejected(t *testing.T) {
	s := NewStore(time.Hour)
	req := s.CreateRequest("org-1", "p1", "r", "a1")
	if err := s.Approve(req.ID, Approval{AdminID: "a1"}); err != nil { t.Fatal(err) }
	if err := s.Approve(req.ID, Approval{AdminID: "a2"}); err != nil { t.Fatal(err) }
	if _, err := s.Activate(req.ID); err != nil { t.Fatal(err) }

	_, err := s.Activate(req.ID)
	if !errors.Is(err, ErrAlreadyActivated) {
		t.Fatalf("expected ErrAlreadyActivated, got %v", err)
	}
}

func TestExpiredRequest_Rejected(t *testing.T) {
	s := NewStore(1 * time.Millisecond)
	req := s.CreateRequest("org-1", "p1", "r", "a1")
	time.Sleep(5 * time.Millisecond)

	err := s.Approve(req.ID, Approval{AdminID: "a1"})
	if !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired, got %v", err)
	}
}
