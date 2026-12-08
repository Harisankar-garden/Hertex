package inventory

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"control-plane/internal/db"
	"control-plane/internal/eventtypes"
)

const (
	// USBAccessModeReadOnly permits a drive to be mounted without writes.
	USBAccessModeReadOnly = "read_only"
	// USBAccessModeReadWrite permits normal reads and writes.
	USBAccessModeReadWrite = "read_write"

	// USBScopeDevice limits an approval to one endpoint.
	USBScopeDevice = "device"
	// USBScopeGroup limits an approval to one device group.
	USBScopeGroup = "group"

	// USBStatusPending means an administrator has not decided the serial.
	USBStatusPending = "pending"
	// USBStatusApproved means the serial is allowed under its access policy.
	USBStatusApproved = "approved"
	// USBStatusBlocked means the serial is explicitly denied.
	USBStatusBlocked = "blocked"

	// USBPolicyName is the policy identifier carried by every USB registry
	// audit event.
	USBPolicyName = "usb-registry"

	// USBEventStorageDetected records that an agent reported a removable drive.
	USBEventStorageDetected = eventtypes.USBStorageDetected
	// USBEventSerialRegistered records a pre-registration.
	USBEventSerialRegistered = "usb.serial_registered"
	// USBEventSerialApproved records an approval decision.
	USBEventSerialApproved = "usb.serial_approved"
	// USBEventSerialBlocked records a block decision.
	USBEventSerialBlocked = "usb.serial_blocked"
	// USBEventSerialRevoked records an approval revocation.
	USBEventSerialRevoked = "usb.serial_revoked"
)

var (
	// ErrInvalid marks an invalid USB registry request.
	ErrInvalid = db.ErrInvalidArgument
	// ErrConflict marks a duplicate USB serial number.
	ErrConflict = db.ErrConflict
)

// USBDeviceView is the portal-facing representation of one registered drive.
type USBDeviceView struct {
	ID               string `json:"id"`
	SerialNumber     string `json:"serial_number"`
	Vendor           string `json:"vendor"`
	Model            string `json:"model"`
	Capacity         string `json:"capacity"`
	Label            string `json:"label"`
	AccessMode       string `json:"access_mode"`
	Scope            string `json:"scope"`
	ScopeTarget      string `json:"scope_target"`
	Status           string `json:"status"`
	DetectedDeviceID string `json:"detected_device_id"`
	DetectedAt       string `json:"detected_at"`
	DecidedAt        string `json:"decided_at"`
	DecidedBy        string `json:"decided_by"`
}

// USBDeviceCountsView contains the registry totals by decision state.
type USBDeviceCountsView struct {
	Pending  int `json:"pending"`
	Approved int `json:"approved"`
	Blocked  int `json:"blocked"`
}

// USBRegistrationRequest is the payload used to pre-register a serial number.
type USBRegistrationRequest struct {
	SerialNumber string `json:"serial_number"`
	Label        string `json:"label"`
	AccessMode   string `json:"access_mode"`
	Scope        string `json:"scope"`
	ScopeTarget  string `json:"scope_target"`
	Vendor       string `json:"vendor"`
	Model        string `json:"model"`
	Capacity     string `json:"capacity"`
}

// USBApprovalRequest optionally narrows an approval's access and scope.
type USBApprovalRequest struct {
	AccessMode  string `json:"access_mode"`
	Scope       string `json:"scope"`
	ScopeTarget string `json:"scope_target"`
}

// PeripheralRuleView is one editable peripheral-class rule.
type PeripheralRuleView struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
}

// DefaultPeripheralRules returns the built-in rules for a new organisation.
func DefaultPeripheralRules() []PeripheralRuleView {
	return []PeripheralRuleView{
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
}

// USBDevices returns the USB registry and its status totals for the org.
func (s *Service) USBDevices(ctx context.Context, orgID string) ([]USBDeviceView, USBDeviceCountsView, error) {
	var records []*db.USBDevice
	if err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var txErr error
		records, txErr = tx.ListUSBDevices(ctx, orgID)
		return txErr
	}); err != nil {
		return nil, USBDeviceCountsView{}, fmt.Errorf("inventory: list USB devices: %w", err)
	}

	devices := make([]USBDeviceView, 0, len(records))
	counts := USBDeviceCountsView{}
	for _, record := range records {
		devices = append(devices, usbDeviceView(record))
		switch record.Status {
		case USBStatusApproved:
			counts.Approved++
		case USBStatusBlocked:
			counts.Blocked++
		default:
			counts.Pending++
		}
	}
	return devices, counts, nil
}

// ListUSBDevices is an alias for USBDevices.
func (s *Service) ListUSBDevices(ctx context.Context, orgID string) ([]USBDeviceView, USBDeviceCountsView, error) {
	return s.USBDevices(ctx, orgID)
}

// RegisterUSBDevice pre-registers a removable-storage serial for approval.
func (s *Service) RegisterUSBDevice(
	ctx context.Context,
	orgID, actor string,
	request USBRegistrationRequest,
) (*USBDeviceView, error) {
	normalized, err := normalizeUSBRegistration(request)
	if err != nil {
		return nil, err
	}
	record := &db.USBDevice{
		OrgID:        orgID,
		SerialNumber: normalized.SerialNumber,
		Vendor:       normalized.Vendor,
		Model:        normalized.Model,
		Capacity:     normalized.Capacity,
		Label:        normalized.Label,
		AccessMode:   normalized.AccessMode,
		Scope:        normalized.Scope,
		ScopeTarget:  normalized.ScopeTarget,
		Status:       USBStatusPending,
	}

	if err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		if err := tx.CreateUSBDevice(ctx, record); err != nil {
			return err
		}
		return s.appendUSBAuditEvent(
			ctx, tx, orgID, actor, USBEventSerialRegistered, "info", record,
		)
	}); err != nil {
		return nil, fmt.Errorf("inventory: register USB device: %w", err)
	}
	view := usbDeviceView(record)
	return &view, nil
}

// CreateUSBDevice is an alias for RegisterUSBDevice.
func (s *Service) CreateUSBDevice(
	ctx context.Context,
	orgID, actor string,
	request USBRegistrationRequest,
) (*USBDeviceView, error) {
	return s.RegisterUSBDevice(ctx, orgID, actor, request)
}

// ApproveUSBDevice approves a serial and optionally updates its access policy.
func (s *Service) ApproveUSBDevice(
	ctx context.Context,
	orgID, id, actor string,
	request USBApprovalRequest,
) (*USBDeviceView, error) {
	var record *db.USBDevice
	if err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var txErr error
		record, txErr = tx.GetUSBDevice(ctx, orgID, id)
		if txErr != nil {
			return txErr
		}

		accessMode := record.AccessMode
		if request.AccessMode != "" {
			accessMode = strings.TrimSpace(request.AccessMode)
			if !validUSBAccessMode(accessMode) {
				return fmt.Errorf("%w: access_mode must be %q or %q", ErrInvalid,
					USBAccessModeReadOnly, USBAccessModeReadWrite)
			}
		}

		scope := record.Scope
		if request.Scope != "" {
			scope = strings.TrimSpace(request.Scope)
			if !validUSBScope(scope) {
				return fmt.Errorf("%w: scope must be %q, %q or %q", ErrInvalid,
					ScopeGlobal, USBScopeDevice, USBScopeGroup)
			}
		}
		scopeTarget := record.ScopeTarget
		if request.ScopeTarget != "" {
			scopeTarget = strings.TrimSpace(request.ScopeTarget)
		} else if request.Scope != "" && scope != record.Scope {
			// The scope changed, so the previous target no longer applies:
			// the caller has to name the new device or group.
			scopeTarget = ""
		}
		if scope == ScopeGlobal {
			scopeTarget = ""
		}
		if scope != ScopeGlobal && scopeTarget == "" {
			return fmt.Errorf("%w: scope_target is required when scope is %q", ErrInvalid, scope)
		}

		record, txErr = tx.SetUSBDeviceStatus(
			ctx, orgID, id, USBStatusApproved, accessMode, scope, scopeTarget, actor,
		)
		if txErr != nil {
			return txErr
		}
		return s.appendUSBAuditEvent(
			ctx, tx, orgID, actor, USBEventSerialApproved, "info", record,
		)
	}); err != nil {
		return nil, mapUSBError("approve USB device", err)
	}
	view := usbDeviceView(record)
	return &view, nil
}

// BlockUSBDevice denies a serial for the organisation.
func (s *Service) BlockUSBDevice(ctx context.Context, orgID, id, actor string) (*USBDeviceView, error) {
	var record *db.USBDevice
	if err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var txErr error
		record, txErr = tx.GetUSBDevice(ctx, orgID, id)
		if txErr != nil {
			return txErr
		}
		record, txErr = tx.SetUSBDeviceStatus(
			ctx, orgID, id, USBStatusBlocked, record.AccessMode, record.Scope,
			record.ScopeTarget, actor,
		)
		if txErr != nil {
			return txErr
		}
		return s.appendUSBAuditEvent(
			ctx, tx, orgID, actor, USBEventSerialBlocked, "warning", record,
		)
	}); err != nil {
		return nil, mapUSBError("block USB device", err)
	}
	view := usbDeviceView(record)
	return &view, nil
}

// RevokeUSBDevice revokes a decision and returns the serial to pending. Both
// an approved and a blocked serial can be revoked: either way the drive goes
// back to the undecided state and needs a fresh decision.
func (s *Service) RevokeUSBDevice(ctx context.Context, orgID, id, actor string) (*USBDeviceView, error) {
	var record *db.USBDevice
	if err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var txErr error
		record, txErr = tx.GetUSBDevice(ctx, orgID, id)
		if txErr != nil {
			return txErr
		}
		if record.Status != USBStatusApproved && record.Status != USBStatusBlocked {
			return fmt.Errorf(
				"%w: only an approved or blocked USB serial can be revoked", ErrInvalid,
			)
		}
		record, txErr = tx.SetUSBDeviceStatus(
			ctx, orgID, id, USBStatusPending, record.AccessMode, record.Scope,
			record.ScopeTarget, actor,
		)
		if txErr != nil {
			return txErr
		}
		return s.appendUSBAuditEvent(
			ctx, tx, orgID, actor, USBEventSerialRevoked, "warning", record,
		)
	}); err != nil {
		return nil, mapUSBError("revoke USB device", err)
	}
	view := usbDeviceView(record)
	return &view, nil
}

// PeripheralRules returns the organisation's peripheral-class rules. A new
// organisation receives the built-in defaults until an administrator saves a
// customised set.
func (s *Service) PeripheralRules(ctx context.Context, orgID string) ([]PeripheralRuleView, error) {
	var records []*db.PeripheralRule
	if err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var txErr error
		records, txErr = tx.ListPeripheralRules(ctx, orgID)
		return txErr
	}); err != nil {
		return nil, fmt.Errorf("inventory: list peripheral rules: %w", err)
	}
	if len(records) == 0 {
		return DefaultPeripheralRules(), nil
	}
	return orderPeripheralRules(peripheralRuleViews(records)), nil
}

// ListPeripheralRules is an alias for PeripheralRules.
func (s *Service) ListPeripheralRules(ctx context.Context, orgID string) ([]PeripheralRuleView, error) {
	return s.PeripheralRules(ctx, orgID)
}

// SavePeripheralRules replaces the organisation's peripheral-class rules.
func (s *Service) SavePeripheralRules(
	ctx context.Context,
	orgID string,
	rules []PeripheralRuleView,
) ([]PeripheralRuleView, error) {
	if len(rules) == 0 {
		return nil, fmt.Errorf("%w: at least one peripheral rule is required", ErrInvalid)
	}
	records := make([]*db.PeripheralRule, 0, len(rules))
	seen := make(map[string]bool, len(rules))
	for _, rule := range rules {
		id := strings.TrimSpace(rule.ID)
		name := strings.TrimSpace(rule.Name)
		if id == "" || name == "" {
			return nil, fmt.Errorf("%w: peripheral rule id and name are required", ErrInvalid)
		}
		if seen[id] {
			return nil, fmt.Errorf("%w: duplicate peripheral rule id %q", ErrInvalid, id)
		}
		seen[id] = true
		records = append(records, &db.PeripheralRule{
			OrgID:       orgID,
			ID:          id,
			Name:        name,
			Description: strings.TrimSpace(rule.Description),
			Enabled:     rule.Enabled,
		})
	}

	var saved []*db.PeripheralRule
	if err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var txErr error
		saved, txErr = tx.UpsertPeripheralRules(ctx, records)
		return txErr
	}); err != nil {
		return nil, fmt.Errorf("inventory: save peripheral rules: %w", err)
	}
	return orderPeripheralRules(peripheralRuleViews(saved)), nil
}

// UpsertPeripheralRules is an alias for SavePeripheralRules.
func (s *Service) UpsertPeripheralRules(
	ctx context.Context,
	orgID string,
	rules []PeripheralRuleView,
) ([]PeripheralRuleView, error) {
	return s.SavePeripheralRules(ctx, orgID, rules)
}

// normalizeUSBRegistration validates and trims a pre-registration request.
func normalizeUSBRegistration(request USBRegistrationRequest) (USBRegistrationRequest, error) {
	normalized := request
	normalized.SerialNumber = strings.TrimSpace(request.SerialNumber)
	length := utf8.RuneCountInString(normalized.SerialNumber)
	if length < 4 || length > 128 {
		return USBRegistrationRequest{}, fmt.Errorf(
			"%w: serial_number must contain between 4 and 128 characters", ErrInvalid,
		)
	}
	normalized.Label = strings.TrimSpace(request.Label)
	normalized.Vendor = strings.TrimSpace(request.Vendor)
	normalized.Model = strings.TrimSpace(request.Model)
	normalized.Capacity = strings.TrimSpace(request.Capacity)

	normalized.AccessMode = strings.TrimSpace(request.AccessMode)
	if normalized.AccessMode == "" {
		normalized.AccessMode = USBAccessModeReadWrite
	}
	if !validUSBAccessMode(normalized.AccessMode) {
		return USBRegistrationRequest{}, fmt.Errorf("%w: access_mode must be %q or %q", ErrInvalid,
			USBAccessModeReadOnly, USBAccessModeReadWrite)
	}

	normalized.Scope = strings.TrimSpace(request.Scope)
	if normalized.Scope == "" {
		normalized.Scope = ScopeGlobal
	}
	if !validUSBScope(normalized.Scope) {
		return USBRegistrationRequest{}, fmt.Errorf("%w: scope must be %q, %q or %q", ErrInvalid,
			ScopeGlobal, USBScopeDevice, USBScopeGroup)
	}
	normalized.ScopeTarget = strings.TrimSpace(request.ScopeTarget)
	if normalized.Scope == ScopeGlobal {
		normalized.ScopeTarget = ""
	} else if normalized.ScopeTarget == "" {
		return USBRegistrationRequest{}, fmt.Errorf(
			"%w: scope_target is required when scope is %q", ErrInvalid, normalized.Scope,
		)
	}
	return normalized, nil
}

func validUSBAccessMode(accessMode string) bool {
	return accessMode == USBAccessModeReadOnly || accessMode == USBAccessModeReadWrite
}

func validUSBScope(scope string) bool {
	return scope == ScopeGlobal || scope == USBScopeDevice || scope == USBScopeGroup
}

// appendUSBAuditEvent appends one immutable registry decision to the chain.
//
// The event is always written, even when the drive has no endpoint to
// attribute it to: an empty DeviceID is stored as a NULL device_id so a
// pre-registered serial (or a serial whose endpoint was decommissioned)
// never blocks the decision it belongs to.
func (s *Service) appendUSBAuditEvent(
	ctx context.Context,
	tx db.Tx,
	orgID, actor, eventType, severity string,
	device *db.USBDevice,
) error {
	eventID := uuid.NewString()
	timestampUnix := uint64(s.now().UTC().Unix())

	payload, err := json.Marshal(map[string]any{
		"event_id":           eventID,
		"event_type":         eventType,
		"timestamp_unix":     timestampUnix,
		"serial_number":      device.SerialNumber,
		"vendor":             device.Vendor,
		"model":              device.Model,
		"scope":              device.Scope,
		"scope_target":       device.ScopeTarget,
		"access_mode":        device.AccessMode,
		"status":             device.Status,
		"detected_device_id": device.DetectedDeviceID,
	})
	if err != nil {
		return fmt.Errorf("inventory: encode USB audit payload: %w", err)
	}
	hash := sha256.Sum256(payload)
	metadata, err := json.Marshal(map[string]any{
		"severity":           severity,
		"actor":              actor,
		"policy":             USBPolicyName,
		"target":             device.SerialNumber,
		"serial_number":      device.SerialNumber,
		"vendor":             device.Vendor,
		"model":              device.Model,
		"scope":              device.Scope,
		"scope_target":       device.ScopeTarget,
		"access_mode":        device.AccessMode,
		"status":             device.Status,
		"detected_device_id": device.DetectedDeviceID,
	})
	if err != nil {
		return fmt.Errorf("inventory: encode USB audit metadata: %w", err)
	}

	detectedDeviceID, err := resolveAuditDevice(ctx, tx, orgID, device.DetectedDeviceID)
	if err != nil {
		return err
	}

	event := &db.AuditEvent{
		OrgID:         orgID,
		DeviceID:      detectedDeviceID,
		EventID:       eventID,
		EventType:     eventType,
		PayloadHash:   hash[:],
		TimestampUnix: timestampUnix,
		Metadata:      metadata,
	}
	inserted, err := tx.InsertAuditEvent(ctx, event)
	if err != nil {
		return fmt.Errorf("inventory: insert USB audit event: %w", err)
	}
	if !inserted {
		return fmt.Errorf("inventory: USB audit event %s was not inserted", event.EventID)
	}
	return nil
}

// resolveAuditDevice maps the endpoint that reported a drive to the
// organisation-scoped device identifier stored on an audit row. An unknown or
// empty endpoint resolves to an empty string, which the store writes as a
// NULL device_id.
func resolveAuditDevice(
	ctx context.Context,
	tx db.Tx,
	orgID, detectedDeviceID string,
) (string, error) {
	if detectedDeviceID == "" {
		return "", nil
	}
	if _, err := tx.GetDevice(ctx, orgID, detectedDeviceID); err != nil {
		if errors.Is(err, db.ErrDeviceNotFound) {
			return "", nil
		}
		return "", fmt.Errorf("inventory: resolve USB audit device: %w", err)
	}
	return detectedDeviceID, nil
}

// usbDeviceView converts a stored registry row into the portal DTO.
func usbDeviceView(device *db.USBDevice) USBDeviceView {
	view := USBDeviceView{
		ID:               device.ID,
		SerialNumber:     device.SerialNumber,
		Vendor:           device.Vendor,
		Model:            device.Model,
		Capacity:         device.Capacity,
		Label:            device.Label,
		AccessMode:       device.AccessMode,
		Scope:            device.Scope,
		ScopeTarget:      device.ScopeTarget,
		Status:           device.Status,
		DetectedDeviceID: device.DetectedDeviceID,
		DetectedAt:       device.DetectedAt.UTC().Format(time.RFC3339),
		DecidedBy:        device.DecidedBy,
	}
	if !device.DecidedAt.IsZero() {
		view.DecidedAt = device.DecidedAt.UTC().Format(time.RFC3339)
	}
	return view
}

func peripheralRuleViews(records []*db.PeripheralRule) []PeripheralRuleView {
	rules := make([]PeripheralRuleView, 0, len(records))
	for _, record := range records {
		rules = append(rules, PeripheralRuleView{
			ID:          record.ID,
			Name:        record.Name,
			Description: record.Description,
			Enabled:     record.Enabled,
		})
	}
	return rules
}

// orderPeripheralRules keeps the built-in rules in their documented order and
// places any custom rules after them in identifier order.
func orderPeripheralRules(rules []PeripheralRuleView) []PeripheralRuleView {
	defaults := DefaultPeripheralRules()
	rank := make(map[string]int, len(defaults))
	for index, rule := range defaults {
		rank[rule.ID] = index
	}
	ordered := append([]PeripheralRuleView(nil), rules...)
	sort.SliceStable(ordered, func(i, j int) bool {
		left, leftKnown := rank[ordered[i].ID]
		right, rightKnown := rank[ordered[j].ID]
		if leftKnown != rightKnown {
			return leftKnown
		}
		if leftKnown {
			return left < right
		}
		return ordered[i].ID < ordered[j].ID
	})
	return ordered
}

// mapUSBError converts storage errors into the inventory service's domain.
func mapUSBError(operation string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrConflict) {
		return fmt.Errorf("inventory: %s: %w", operation, err)
	}
	if errors.Is(err, db.ErrNotFound) {
		return fmt.Errorf("%w: %s", ErrNotFound, operation)
	}
	return fmt.Errorf("inventory: %s: %w", operation, err)
}
