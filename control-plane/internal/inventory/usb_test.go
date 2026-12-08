package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"testing"
	"time"

	"control-plane/internal/db"
	"control-plane/internal/devicegroup"
)

// usbFakeTx implements the registry portion of db.Tx for service tests.
type usbFakeTx struct {
	db.Tx
	devices    []*db.USBDevice
	rules      []*db.PeripheralRule
	audits     []*db.AuditEvent
	knownHosts map[string]bool
	now        time.Time
}

// GetDevice reports whether an endpoint is enrolled. The fake only knows the
// endpoints listed in knownHosts; every other id is unknown.
func (f *usbFakeTx) GetDevice(_ context.Context, _ string, deviceID string) (*db.Device, error) {
	if !f.knownHosts[deviceID] {
		return nil, db.ErrDeviceNotFound
	}
	return &db.Device{DeviceID: deviceID}, nil
}

func (f *usbFakeTx) ListUSBDevices(_ context.Context, _ string) ([]*db.USBDevice, error) {
	devices := append([]*db.USBDevice(nil), f.devices...)
	sort.Slice(devices, func(i, j int) bool {
		return devices[i].SerialNumber < devices[j].SerialNumber
	})
	return devices, nil
}

func (f *usbFakeTx) GetUSBDevice(_ context.Context, _ string, id string) (*db.USBDevice, error) {
	for _, device := range f.devices {
		if device.ID == id {
			return device, nil
		}
	}
	return nil, db.ErrNotFound
}

func (f *usbFakeTx) CreateUSBDevice(_ context.Context, device *db.USBDevice) error {
	for _, existing := range f.devices {
		if existing.SerialNumber == device.SerialNumber {
			return db.ErrConflict
		}
	}
	device.ID = "usb-test-1"
	device.OrgID = "org-1"
	device.DetectedAt = f.now
	device.CreatedAt = f.now
	device.UpdatedAt = f.now
	f.devices = append(f.devices, device)
	return nil
}

func (f *usbFakeTx) SetUSBDeviceStatus(
	_ context.Context,
	_, id, status, accessMode, scope, scopeTarget, decidedBy string,
) (*db.USBDevice, error) {
	for _, device := range f.devices {
		if device.ID != id {
			continue
		}
		if accessMode != "" {
			device.AccessMode = accessMode
		}
		if scope != "" {
			device.Scope = scope
		}
		if scope == ScopeGlobal {
			device.ScopeTarget = ""
		} else if scopeTarget != "" {
			device.ScopeTarget = scopeTarget
		}
		device.Status = status
		if status == USBStatusPending {
			device.DecidedAt = time.Time{}
			device.DecidedBy = ""
		} else {
			device.DecidedAt = f.now
			device.DecidedBy = decidedBy
		}
		device.UpdatedAt = f.now
		return device, nil
	}
	return nil, db.ErrNotFound
}

func (f *usbFakeTx) ListPeripheralRules(_ context.Context, _ string) ([]*db.PeripheralRule, error) {
	return append([]*db.PeripheralRule(nil), f.rules...), nil
}

func (f *usbFakeTx) UpsertPeripheralRules(_ context.Context, rules []*db.PeripheralRule) ([]*db.PeripheralRule, error) {
	f.rules = nil
	for _, rule := range rules {
		copy := *rule
		copy.UpdatedAt = f.now
		f.rules = append(f.rules, &copy)
	}
	return append([]*db.PeripheralRule(nil), f.rules...), nil
}

func (f *usbFakeTx) InsertAuditEvent(_ context.Context, event *db.AuditEvent) (bool, error) {
	copy := *event
	copy.ID = "audit-test-1"
	f.audits = append(f.audits, &copy)
	return true, nil
}

type usbFakeStore struct {
	tx *usbFakeTx
}

func (f *usbFakeStore) WithOrgTx(_ context.Context, _ string, fn func(db.Tx) error) error {
	return fn(f.tx)
}

func newUSBService(t *testing.T) (*Service, *usbFakeTx) {
	t.Helper()
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	tx := &usbFakeTx{
		now: now,
		knownHosts: map[string]bool{
			"DESKTOP-FIN-019": true,
			"LAPTOP-DEV-042":  true,
		},
	}
	store := &usbFakeStore{tx: tx}
	svc := NewService(store, devicegroup.NewService(store))
	svc.now = func() time.Time { return now }
	return svc, tx
}

func TestRegisterUSBDevice_ValidatesAndTrimsPayload(t *testing.T) {
	svc, tx := newUSBService(t)

	device, err := svc.RegisterUSBDevice(
		context.Background(), "org-1", "admin@example.com",
		USBRegistrationRequest{SerialNumber: "  SERIAL-1234  ", Vendor: " SanDisk "},
	)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if device.SerialNumber != "SERIAL-1234" || device.Vendor != "SanDisk" {
		t.Fatalf("payload was not normalised: %+v", device)
	}
	if device.AccessMode != USBAccessModeReadWrite || device.Scope != ScopeGlobal {
		t.Fatalf("defaults were not applied: %+v", device)
	}
	if device.Status != USBStatusPending || device.DecidedAt != "" || device.DecidedBy != "" {
		t.Fatalf("a new serial must be pending and undecided: %+v", device)
	}
	if len(tx.audits) != 1 {
		t.Fatalf("audit event count = %d, want 1", len(tx.audits))
	}
	if tx.audits[0].EventType != USBEventSerialRegistered {
		t.Fatalf("event type = %q", tx.audits[0].EventType)
	}
}

func TestRegisterUSBDevice_RejectsInvalidPayload(t *testing.T) {
	svc, _ := newUSBService(t)
	tests := []struct {
		name    string
		request USBRegistrationRequest
	}{
		{name: "short serial", request: USBRegistrationRequest{SerialNumber: "abc"}},
		{name: "long serial", request: USBRegistrationRequest{SerialNumber: string(make([]byte, 129))}},
		{name: "invalid access mode", request: USBRegistrationRequest{SerialNumber: "SERIAL-1234", AccessMode: "write"}},
		{name: "invalid scope", request: USBRegistrationRequest{SerialNumber: "SERIAL-1234", Scope: "organisation"}},
		{name: "missing scope target", request: USBRegistrationRequest{SerialNumber: "SERIAL-1234", Scope: USBScopeDevice}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := svc.RegisterUSBDevice(context.Background(), "org-1", "admin", test.request)
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("expected ErrInvalid, got %v", err)
			}
		})
	}
}

func TestRegisterUSBDevice_RejectsDuplicateSerial(t *testing.T) {
	svc, _ := newUSBService(t)
	request := USBRegistrationRequest{SerialNumber: "SERIAL-1234"}
	if _, err := svc.RegisterUSBDevice(context.Background(), "org-1", "admin", request); err != nil {
		t.Fatalf("first registration: %v", err)
	}
	if _, err := svc.RegisterUSBDevice(context.Background(), "org-1", "admin", request); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}
}

func TestUSBDeviceTransitionsAndAuditEvents(t *testing.T) {
	svc, tx := newUSBService(t)
	registered, err := svc.RegisterUSBDevice(
		context.Background(), "org-1", "admin@example.com",
		USBRegistrationRequest{SerialNumber: "SERIAL-1234", Vendor: "Kingston", Model: "DT100"},
	)
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	approved, err := svc.ApproveUSBDevice(
		context.Background(), "org-1", registered.ID, "operator@example.com",
		USBApprovalRequest{
			AccessMode:  USBAccessModeReadOnly,
			Scope:       USBScopeDevice,
			ScopeTarget: "DESKTOP-FIN-019",
		},
	)
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if approved.Status != USBStatusApproved || approved.AccessMode != USBAccessModeReadOnly {
		t.Fatalf("unexpected approval: %+v", approved)
	}
	if approved.Scope != USBScopeDevice || approved.ScopeTarget != "DESKTOP-FIN-019" {
		t.Fatalf("approval scope was not stored: %+v", approved)
	}
	if approved.DecidedBy != "operator@example.com" || approved.DecidedAt == "" {
		t.Fatalf("approval decision was not stored: %+v", approved)
	}

	blocked, err := svc.BlockUSBDevice(context.Background(), "org-1", registered.ID, "operator@example.com")
	if err != nil {
		t.Fatalf("block: %v", err)
	}
	if blocked.Status != USBStatusBlocked {
		t.Fatalf("status = %q, want blocked", blocked.Status)
	}
	if blocked.DecidedBy != "operator@example.com" || blocked.DecidedAt == "" {
		t.Fatalf("block decision was not stored: %+v", blocked)
	}

	// A blocked serial can be revoked too: it goes back to pending.
	revoked, err := svc.RevokeUSBDevice(context.Background(), "org-1", registered.ID, "operator@example.com")
	if err != nil {
		t.Fatalf("revoke from blocked: %v", err)
	}
	if revoked.Status != USBStatusPending || revoked.DecidedAt != "" || revoked.DecidedBy != "" {
		t.Fatalf("revoked serial must be pending and undecided: %+v", revoked)
	}
	if _, err := svc.RevokeUSBDevice(context.Background(), "org-1", registered.ID, "operator@example.com"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("revoking a pending serial should fail, got %v", err)
	}

	approved, err = svc.ApproveUSBDevice(
		context.Background(), "org-1", registered.ID, "operator@example.com", USBApprovalRequest{},
	)
	if err != nil {
		t.Fatalf("re-approve: %v", err)
	}
	if approved.Status != USBStatusApproved {
		t.Fatalf("status = %q, want approved", approved.Status)
	}

	revoked, err = svc.RevokeUSBDevice(context.Background(), "org-1", registered.ID, "operator@example.com")
	if err != nil {
		t.Fatalf("revoke from approved: %v", err)
	}
	if revoked.Status != USBStatusPending || revoked.DecidedAt != "" || revoked.DecidedBy != "" {
		t.Fatalf("revoked serial must be pending and undecided: %+v", revoked)
	}

	if len(tx.audits) != 6 {
		t.Fatalf("audit event count = %d, want 6", len(tx.audits))
	}
	last := tx.audits[len(tx.audits)-1]
	if last.EventType != USBEventSerialRevoked {
		t.Fatalf("event type = %q", last.EventType)
	}
	var metadata map[string]any
	if err := json.Unmarshal(last.Metadata, &metadata); err != nil {
		t.Fatalf("decode metadata: %v", err)
	}
	if metadata["serial_number"] != "SERIAL-1234" || metadata["vendor"] != "Kingston" || metadata["model"] != "DT100" {
		t.Fatalf("unexpected audit metadata: %+v", metadata)
	}
	if metadata["actor"] != "operator@example.com" || metadata["target"] != "SERIAL-1234" {
		t.Fatalf("unexpected audit actor or target: %+v", metadata)
	}
	if metadata["policy"] != USBPolicyName {
		t.Fatalf("unexpected audit policy: %+v", metadata)
	}
	if metadata["severity"] != "warning" {
		t.Fatalf("revoked event severity = %v, want warning", metadata["severity"])
	}
}

// TestUSBDeviceAuditEventsAreUniqueAndDeviceOptional checks that every
// decision appends a distinct audit record and that a serial with no
// endpoint is stored with an empty device id (a NULL device_id in SQL).
func TestUSBDeviceAuditEventsAreUniqueAndDeviceOptional(t *testing.T) {
	svc, tx := newUSBService(t)
	registered, err := svc.RegisterUSBDevice(
		context.Background(), "org-1", "admin@example.com",
		USBRegistrationRequest{SerialNumber: "SERIAL-1234"},
	)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if registered.DetectedDeviceID != "" {
		t.Fatalf("a pre-registered serial has no endpoint: %+v", registered)
	}
	if _, err := svc.ApproveUSBDevice(
		context.Background(), "org-1", registered.ID, "operator@example.com", USBApprovalRequest{},
	); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if _, err := svc.ApproveUSBDevice(
		context.Background(), "org-1", registered.ID, "operator@example.com", USBApprovalRequest{},
	); err != nil {
		t.Fatalf("re-approve: %v", err)
	}

	if len(tx.audits) != 3 {
		t.Fatalf("audit event count = %d, want 3", len(tx.audits))
	}
	seenIDs := map[string]bool{}
	seenHashes := map[string]bool{}
	for _, event := range tx.audits {
		if event.EventID == "" {
			t.Fatal("audit event has no event id")
		}
		if seenIDs[event.EventID] {
			t.Fatalf("audit event id %q was reused", event.EventID)
		}
		seenIDs[event.EventID] = true
		if len(event.PayloadHash) == 0 {
			t.Fatal("audit event has no payload hash")
		}
		hash := string(event.PayloadHash)
		if seenHashes[hash] {
			t.Fatal("two audit events share the same payload hash")
		}
		seenHashes[hash] = true
		if event.DeviceID != "" {
			t.Fatalf("audit event device id = %q, want empty", event.DeviceID)
		}
	}
}

// TestUSBDeviceAuditAttributesKnownEndpoint checks that the endpoint that
// reported a drive is recorded on the audit row when it is enrolled.
func TestUSBDeviceAuditAttributesKnownEndpoint(t *testing.T) {
	svc, tx := newUSBService(t)
	registered, err := svc.RegisterUSBDevice(
		context.Background(), "org-1", "admin@example.com",
		USBRegistrationRequest{SerialNumber: "SERIAL-1234"},
	)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	tx.devices[0].DetectedDeviceID = "DESKTOP-FIN-019"
	if _, err := svc.ApproveUSBDevice(
		context.Background(), "org-1", registered.ID, "operator@example.com", USBApprovalRequest{},
	); err != nil {
		t.Fatalf("approve: %v", err)
	}
	last := tx.audits[len(tx.audits)-1]
	if last.DeviceID != "DESKTOP-FIN-019" {
		t.Fatalf("audit device id = %q, want DESKTOP-FIN-019", last.DeviceID)
	}

	// An endpoint that is not enrolled must not fail the decision.
	tx.devices[0].DetectedDeviceID = "GONE-404"
	if _, err := svc.BlockUSBDevice(
		context.Background(), "org-1", registered.ID, "operator@example.com",
	); err != nil {
		t.Fatalf("block: %v", err)
	}
	last = tx.audits[len(tx.audits)-1]
	if last.DeviceID != "" {
		t.Fatalf("audit device id = %q, want empty for an unknown endpoint", last.DeviceID)
	}
}

// TestUSBDeviceJSONShape locks the portal-facing JSON keys.
func TestUSBDeviceJSONShape(t *testing.T) {
	view := USBDeviceView{
		ID:               "usb-1",
		SerialNumber:     "SERIAL-1234",
		Vendor:           "Kingston",
		Model:            "DT100",
		Capacity:         "64 GB",
		Label:            "Kingston DataTraveler",
		AccessMode:       USBAccessModeReadOnly,
		Scope:            ScopeGlobal,
		ScopeTarget:      "",
		Status:           USBStatusApproved,
		DetectedDeviceID: "DESKTOP-FIN-019",
		DetectedAt:       "2026-11-27T11:00:00Z",
		DecidedAt:        "2026-11-27T12:00:00Z",
		DecidedBy:        "admin@example.com",
	}
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	want := []string{
		"id", "serial_number", "vendor", "model", "capacity", "label",
		"access_mode", "scope", "scope_target", "status", "detected_device_id",
		"detected_at", "decided_at", "decided_by",
	}
	if len(decoded) != len(want) {
		t.Fatalf("device JSON has %d keys, want %d: %s", len(decoded), len(want), raw)
	}
	for _, key := range want {
		if _, ok := decoded[key]; !ok {
			t.Fatalf("device JSON is missing %q: %s", key, raw)
		}
	}
}

// TestDefaultPeripheralRulesMatchContract locks the documented defaults.
func TestDefaultPeripheralRulesMatchContract(t *testing.T) {
	want := []PeripheralRuleView{
		{
			ID:          "block-unknown-usb",
			Name:        "Block Unknown USB Storage by Default",
			Description: "Removable storage is blocked until an admin approves its serial number.",
			Enabled:     true,
		},
		{
			ID:          "allow-write-on-approved",
			Name:        "Allow Write Access on Approved Drives",
			Description: "Approved drives are mounted read/write instead of read-only.",
			Enabled:     false,
		},
		{
			ID:          "hid-devices",
			Name:        "USB Keyboards & Mice (HID)",
			Description: "Human interface devices are always permitted.",
			Enabled:     true,
		},
		{
			ID:          "printers-scanners",
			Name:        "USB Printers & Scanners",
			Description: "Printing and imaging devices are always permitted.",
			Enabled:     true,
		},
		{
			ID:          "bluetooth-transfer",
			Name:        "Bluetooth File Transfers",
			Description: "File transfer over Bluetooth is blocked.",
			Enabled:     false,
		},
		{
			ID:          "optical-drives",
			Name:        "Optical Drives",
			Description: "CD and DVD writers are permitted.",
			Enabled:     true,
		},
	}
	got := DefaultPeripheralRules()
	if len(got) != len(want) {
		t.Fatalf("rule count = %d, want %d", len(got), len(want))
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("rule %d = %+v, want %+v", index, got[index], want[index])
		}
	}
}

func TestPeripheralRules_ReturnDefaultsForNewOrganisation(t *testing.T) {
	svc, _ := newUSBService(t)
	rules, err := svc.PeripheralRules(context.Background(), "org-1")
	if err != nil {
		t.Fatalf("peripheral rules: %v", err)
	}
	want := DefaultPeripheralRules()
	if len(rules) != len(want) {
		t.Fatalf("rule count = %d, want %d", len(rules), len(want))
	}
	for index := range want {
		if rules[index] != want[index] {
			t.Fatalf("rule %d = %+v, want %+v", index, rules[index], want[index])
		}
	}
}

func TestPeripheralRules_SaveReplacesStoredSet(t *testing.T) {
	svc, tx := newUSBService(t)
	rules := []PeripheralRuleView{{
		ID:          "custom-rule",
		Name:        "Custom rule",
		Description: "A custom peripheral rule",
		Enabled:     true,
	}}
	saved, err := svc.SavePeripheralRules(context.Background(), "org-1", rules)
	if err != nil {
		t.Fatalf("save rules: %v", err)
	}
	if len(saved) != 1 || saved[0].ID != "custom-rule" {
		t.Fatalf("unexpected saved rules: %+v", saved)
	}
	if len(tx.rules) != 1 || tx.rules[0].ID != "custom-rule" {
		t.Fatalf("unexpected stored rules: %+v", tx.rules)
	}
}
