package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"control-plane/internal/inventory"
)

// usbDevicesHandler serves the organisation's removable-storage registry.
func usbDevicesHandler(svc *inventory.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		assertion := assertionFromContext(r)
		if assertion == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing assertion")
			return
		}

		switch r.Method {
		case http.MethodGet:
			devices, counts, err := svc.USBDevices(r.Context(), assertion.OrgID)
			if err != nil {
				writeUSBError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"devices": devices,
				"counts":  counts,
			})

		case http.MethodPost:
			var request inventory.USBRegistrationRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				writeError(w, http.StatusBadRequest, "invalid_request", "malformed request body")
				return
			}
			device, err := svc.RegisterUSBDevice(
				r.Context(), assertion.OrgID, assertion.Subject, request,
			)
			if err != nil {
				writeUSBError(w, err)
				return
			}
			writeJSON(w, http.StatusCreated, device)

		default:
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "")
		}
	}
}

// usbDeviceActionHandler serves approve, block and revoke decisions for one
// registered removable-storage serial.
func usbDeviceActionHandler(svc *inventory.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		assertion := assertionFromContext(r)
		if assertion == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing assertion")
			return
		}
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "")
			return
		}

		remainder := trimPrefix(r.URL.Path, "/v1/admin/usb-devices/")
		parts := splitPath(remainder)
		if len(parts) != 2 || parts[0] == "" {
			writeError(w, http.StatusNotFound, "not_found", "unknown USB device action")
			return
		}
		id := parts[0]

		var (
			device *inventory.USBDeviceView
			err    error
		)
		switch parts[1] {
		case "approve":
			var request inventory.USBApprovalRequest
			if err := decodeOptionalJSON(r, &request); err != nil {
				writeError(w, http.StatusBadRequest, "invalid_request", "malformed request body")
				return
			}
			device, err = svc.ApproveUSBDevice(
				r.Context(), assertion.OrgID, id, assertion.Subject, request,
			)
		case "block":
			device, err = svc.BlockUSBDevice(
				r.Context(), assertion.OrgID, id, assertion.Subject,
			)
		case "revoke":
			device, err = svc.RevokeUSBDevice(
				r.Context(), assertion.OrgID, id, assertion.Subject,
			)
		default:
			writeError(w, http.StatusNotFound, "not_found", "unknown USB device action")
			return
		}
		if err != nil {
			writeUSBError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, device)
	}
}

// peripheralRulesHandler serves the organisation's peripheral-class rules.
func peripheralRulesHandler(svc *inventory.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		assertion := assertionFromContext(r)
		if assertion == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing assertion")
			return
		}

		switch r.Method {
		case http.MethodGet:
			rules, err := svc.PeripheralRules(r.Context(), assertion.OrgID)
			if err != nil {
				writeUSBError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"rules": rules})

		case http.MethodPut:
			var request struct {
				Rules []struct {
					ID          string `json:"id"`
					Name        string `json:"name"`
					Description string `json:"description"`
					Enabled     *bool  `json:"enabled"`
				} `json:"rules"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				writeError(w, http.StatusBadRequest, "invalid_request", "malformed request body")
				return
			}
			rules := make([]inventory.PeripheralRuleView, 0, len(request.Rules))
			for _, rule := range request.Rules {
				if rule.Enabled == nil {
					writeError(w, http.StatusBadRequest, "invalid_request", "enabled is required for every peripheral rule")
					return
				}
				rules = append(rules, inventory.PeripheralRuleView{
					ID:          strings.TrimSpace(rule.ID),
					Name:        strings.TrimSpace(rule.Name),
					Description: strings.TrimSpace(rule.Description),
					Enabled:     *rule.Enabled,
				})
			}
			saved, err := svc.SavePeripheralRules(r.Context(), assertion.OrgID, rules)
			if err != nil {
				writeUSBError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"rules": saved})

		default:
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "")
		}
	}
}

// decodeOptionalJSON decodes an optional request body. An empty body is
// accepted and leaves the destination at its zero value.
func decodeOptionalJSON(r *http.Request, destination any) error {
	if r.Body == nil {
		return nil
	}
	if err := json.NewDecoder(r.Body).Decode(destination); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	return nil
}

// writeUSBError maps registry validation and persistence failures to the
// admin API's error responses.
func writeUSBError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, inventory.ErrInvalid):
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
	case errors.Is(err, inventory.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", err.Error())
	case errors.Is(err, inventory.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "internal", err.Error())
	}
}
