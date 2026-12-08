package inventory

import "testing"

// The severity fallback must not understate an enforcement problem: a failed
// policy push leaves the endpoint on a possibly stale policy.
func TestSeverityFor_AgentEvents(t *testing.T) {
	tests := []struct {
		eventType string
		declared  string
		want      string
	}{
		{"policy.apply_failed", "", "critical"},
		{"policy.rejected", "", "warning"},
		{"policy.exempt", "", "warning"},
		{"domain.blocked", "", "warning"},
		{"application.blocked", "", "warning"},
		{"policy.applied", "", "info"},
		{"agent.enrolled", "", "info"},
		{"usb.storage_detected", "", "info"},
		{"certificate.renewed", "", "info"},
		{"certificate.renewal_failed", "", "critical"},
		{"tamper.binary_hash_mismatch", "", "critical"},

		// An explicit severity from the agent always wins.
		{"policy.applied", "warning", "warning"},
		{"policy.apply_failed", "info", "info"},
		{"agent.enrolled", "CRITICAL", "critical"},
	}

	for _, tc := range tests {
		if got := severityFor(tc.eventType, tc.declared); got != tc.want {
			t.Errorf("severityFor(%q, %q) = %q, want %q", tc.eventType, tc.declared, got, tc.want)
		}
	}
}

func TestSummaryFor_FallsBackToEventType(t *testing.T) {
	if got := summaryFor("policy.apply_failed", ""); got != "Policy Apply Failed" {
		t.Errorf("summaryFor fallback = %q", got)
	}

	// USB registry events get a richer summary from the metadata.
	got := summaryFor("usb.serial_approved", "", auditMetadata{
		SerialNumber:     "4C530001290814112345",
		DetectedDeviceID: "LAPTOP-DEV-042",
	})
	want := "USB serial 4C530001290814112345 approved for LAPTOP-DEV-042"
	if got != want {
		t.Errorf("summaryFor usb = %q, want %q", got, want)
	}
}
