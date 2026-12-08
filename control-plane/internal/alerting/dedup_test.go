package alerting

import (
	"testing"
	"time"
)

func TestDuplicateAlerts_CollapseWithin60s(t *testing.T) {
	dedup := NewDeduplicator(DefaultDedupWindow)
	now := time.Now()
	dedup.now = func() time.Time { return now }

	alert := Alert{
		OrgID:     "org-1",
		DeviceID:  "device-1",
		AlertType: "tamper",
		Message:   "binary modified",
		Severity:  "critical",
		Timestamp: now,
	}

	// First submission — new.
	ca, isNew := dedup.Submit(alert)
	if !isNew || ca.Count != 1 {
		t.Fatalf("first alert: isNew=%v count=%d", isNew, ca.Count)
	}

	// Duplicate within 30s — collapsed.
	dedup.now = func() time.Time { return now.Add(30 * time.Second) }
	ca, isNew = dedup.Submit(alert)
	if isNew || ca.Count != 2 {
		t.Fatalf("duplicate: isNew=%v count=%d", isNew, ca.Count)
	}

	// Another duplicate at 59s — still collapsed.
	dedup.now = func() time.Time { return now.Add(59 * time.Second) }
	ca, isNew = dedup.Submit(alert)
	if isNew || ca.Count != 3 {
		t.Fatalf("duplicate at 59s: isNew=%v count=%d", isNew, ca.Count)
	}
}

func TestAlertAfterWindow_NewCorrelation(t *testing.T) {
	dedup := NewDeduplicator(DefaultDedupWindow)
	now := time.Now()
	dedup.now = func() time.Time { return now }

	alert := Alert{OrgID: "org-1", DeviceID: "d1", AlertType: "tamper", Severity: "critical"}

	dedup.Submit(alert)

	// After 61s — new correlation.
	dedup.now = func() time.Time { return now.Add(61 * time.Second) }
	ca, isNew := dedup.Submit(alert)
	if !isNew || ca.Count != 1 {
		t.Fatalf("after window: isNew=%v count=%d", isNew, ca.Count)
	}
}

func TestDifferentDevices_NotCollapsed(t *testing.T) {
	dedup := NewDeduplicator(DefaultDedupWindow)

	a1 := Alert{OrgID: "org-1", DeviceID: "device-1", AlertType: "tamper"}
	a2 := Alert{OrgID: "org-1", DeviceID: "device-2", AlertType: "tamper"}

	_, isNew1 := dedup.Submit(a1)
	_, isNew2 := dedup.Submit(a2)

	if !isNew1 || !isNew2 {
		t.Fatal("different devices should not collapse")
	}
	if dedup.PendingCount() != 2 {
		t.Fatalf("expected 2 pending, got %d", dedup.PendingCount())
	}
}

func TestDifferentOrgs_NotCollapsed(t *testing.T) {
	dedup := NewDeduplicator(DefaultDedupWindow)

	a1 := Alert{OrgID: "org-1", DeviceID: "d1", AlertType: "tamper"}
	a2 := Alert{OrgID: "org-2", DeviceID: "d1", AlertType: "tamper"}

	dedup.Submit(a1)
	_, isNew := dedup.Submit(a2)
	if !isNew {
		t.Fatal("different orgs should not collapse")
	}
}

func TestDifferentAlertTypes_NotCollapsed(t *testing.T) {
	dedup := NewDeduplicator(DefaultDedupWindow)

	a1 := Alert{OrgID: "org-1", DeviceID: "d1", AlertType: "tamper"}
	a2 := Alert{OrgID: "org-1", DeviceID: "d1", AlertType: "policy_rollback"}

	dedup.Submit(a1)
	_, isNew := dedup.Submit(a2)
	if !isNew {
		t.Fatal("different alert types should not collapse")
	}
}

func TestFlush_RemovesExpired(t *testing.T) {
	dedup := NewDeduplicator(DefaultDedupWindow)
	now := time.Now()
	dedup.now = func() time.Time { return now }

	dedup.Submit(Alert{OrgID: "org-1", DeviceID: "d1", AlertType: "tamper"})

	// Advance past window.
	dedup.now = func() time.Time { return now.Add(120 * time.Second) }
	active := dedup.Flush()
	if len(active) != 0 {
		t.Fatalf("expected 0 active after expiry, got %d", len(active))
	}
}

func TestDefaultWindow_Is60Seconds(t *testing.T) {
	if DefaultDedupWindow != 60*time.Second {
		t.Fatalf("expected 60s, got %v", DefaultDedupWindow)
	}
}
