package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"control-plane/internal/inventory"
	"control-plane/internal/rules"
)

// deviceAdminService is the subset of the inventory service used by the
// per-device admin routes. Keeping it as an interface makes the handlers
// testable without a live database.
type deviceAdminService interface {
	HasDevice(ctx context.Context, orgID, deviceID string) (bool, error)
	DeviceReport(ctx context.Context, orgID, deviceID string) (*inventory.DeviceReportView, error)
	SaveDevicePolicy(ctx context.Context, orgID, deviceID string, exempt bool, exemptReason string, overrides map[string]bool) (*inventory.DevicePolicyView, error)
}

// enrollmentTokenIssuer issues the single-use JTI an agent presents when it
// enrolls. *db.DB satisfies it.
type enrollmentTokenIssuer interface {
	IssueEnrollmentToken(ctx context.Context, orgID, jti string, ttl time.Duration, deviceHint string) error
}

// policyRulesHandler serves the editable rule document. GET returns the
// current rules; PUT validates and stores a new revision.
//
// The optional "scope" query parameter selects the organisation default
// ("global") or a device-group scope. A group scope without its own document
// inherits the global one.
func policyRulesHandler(svc *inventory.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		assertion := assertionFromContext(r)
		if assertion == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing assertion")
			return
		}

		scope := scopeFromRequest(r)

		switch r.Method {
		case http.MethodGet:
			document, err := svc.PolicyRules(r.Context(), assertion.OrgID, scope)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "internal", err.Error())
				return
			}
			writeJSON(w, http.StatusOK, document)

		case http.MethodPut:
			var request struct {
				Applications        []rules.Application    `json:"applications"`
				ExternalDevices     []rules.ExternalDevice `json:"external_devices"`
				Domains             []rules.Domain         `json:"domains"`
				DefaultDomainAction string                 `json:"default_domain_action"`
				AuditOnly           bool                   `json:"audit_only"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				writeError(w, http.StatusBadRequest, "invalid_request", "malformed request body")
				return
			}

			document := &rules.Document{
				DefaultDomainAction: request.DefaultDomainAction,
				AuditOnly:           request.AuditOnly,
				Applications:        request.Applications,
				ExternalDevices:     request.ExternalDevices,
				Domains:             request.Domains,
			}
			saved, err := svc.SavePolicyRules(r.Context(), assertion.OrgID, scope, document, assertion.Subject)
			if err != nil {
				if errors.Is(err, rules.ErrInvalid) {
					writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
					return
				}
				writeError(w, http.StatusInternalServerError, "internal", err.Error())
				return
			}
			writeJSON(w, http.StatusOK, saved)

		default:
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "")
		}
	}
}

// scopeFromRequest reads the policy scope from the query string.
func scopeFromRequest(r *http.Request) string {
	scope := strings.TrimSpace(r.URL.Query().Get("scope"))
	if scope == "" {
		return inventory.ScopeGlobal
	}
	return scope
}

// domainCatalogHandler searches the built-in service catalogue so the portal
// can turn "whatsapp" into every related domain.
func domainCatalogHandler(svc *inventory.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		assertion := assertionFromContext(r)
		if assertion == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing assertion")
			return
		}
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "")
			return
		}

		query := r.URL.Query().Get("q")
		services, err := svc.DomainCatalog(r.Context(), assertion.OrgID, scopeFromRequest(r), query)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		document, err := svc.PolicyRules(r.Context(), assertion.OrgID, scopeFromRequest(r))
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"services":              services,
			"total":                 len(services),
			"scope":                 document.Scope,
			"inherited":             document.Inherited,
			"default_domain_action": document.DefaultDomainAction,
		})
	}
}

// violationsHandler serves recent blocked attempts. The optional device_id
// query parameter narrows the list to a single endpoint.
func violationsHandler(svc *inventory.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		assertion := assertionFromContext(r)
		if assertion == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing assertion")
			return
		}
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "")
			return
		}

		deviceID := r.URL.Query().Get("device_id")
		limit := 100
		if raw := r.URL.Query().Get("limit"); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed <= 0 {
				writeError(w, http.StatusBadRequest, "invalid_request", "limit must be a positive integer")
				return
			}
			limit = parsed
		}

		violations, counts, err := svc.Violations(r.Context(), assertion.OrgID, deviceID, limit)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"violations": violations,
			"counts":     counts,
		})
	}
}

// deviceSubresourceHandler serves the per-device report, the per-device policy
// overrides and the recovery-token endpoint under
// /v1/admin/devices/{device_id}/...
func deviceSubresourceHandler(svc deviceAdminService, tokens enrollmentTokenIssuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		assertion := assertionFromContext(r)
		if assertion == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing assertion")
			return
		}

		remainder := trimPrefix(r.URL.Path, "/v1/admin/devices/")
		parts := splitPath(remainder)
		if len(parts) == 0 {
			writeError(w, http.StatusBadRequest, "invalid_request", "device_id is required")
			return
		}
		deviceID := parts[0]

		switch {
		case len(parts) == 2 && parts[1] == "report" && r.Method == http.MethodGet:
			report, err := svc.DeviceReport(r.Context(), assertion.OrgID, deviceID)
			if err != nil {
				if errors.Is(err, inventory.ErrNotFound) {
					writeError(w, http.StatusNotFound, "not_found", "device not found")
					return
				}
				writeError(w, http.StatusInternalServerError, "internal", err.Error())
				return
			}
			writeJSON(w, http.StatusOK, report)

		case len(parts) == 2 && parts[1] == "policy" && r.Method == http.MethodPut:
			var request struct {
				Exempt          bool            `json:"exempt"`
				ExemptReason    string          `json:"exempt_reason"`
				DomainOverrides map[string]bool `json:"domain_overrides"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				writeError(w, http.StatusBadRequest, "invalid_request", "malformed request body")
				return
			}
			policy, err := svc.SaveDevicePolicy(
				r.Context(), assertion.OrgID, deviceID,
				request.Exempt, strings.TrimSpace(request.ExemptReason), request.DomainOverrides,
			)
			if err != nil {
				switch {
				case errors.Is(err, inventory.ErrNotFound):
					writeError(w, http.StatusNotFound, "not_found", "device not found")
				case errors.Is(err, rules.ErrInvalid):
					writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
				default:
					writeError(w, http.StatusInternalServerError, "internal", err.Error())
				}
				return
			}
			writeJSON(w, http.StatusOK, policy)

		case len(parts) == 2 && parts[1] == "renew-token" && r.Method == http.MethodPost:
			// A recovery token lets a device whose certificate has already
			// expired re-enroll with the same identity. Healthy devices renew
			// through the mTLS RenewCertificate RPC and never need this.
			if tokens == nil {
				writeError(w, http.StatusServiceUnavailable, "unavailable", "token issuance is not configured")
				return
			}

			exists, err := svc.HasDevice(r.Context(), assertion.OrgID, deviceID)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "internal", err.Error())
				return
			}
			if !exists {
				writeError(w, http.StatusNotFound, "not_found", "device not found")
				return
			}

			jti := "renew-" + uuid.NewString()
			const ttl = 15 * time.Minute
			if err := tokens.IssueEnrollmentToken(r.Context(), assertion.OrgID, jti, ttl, deviceID); err != nil {
				writeError(w, http.StatusInternalServerError, "internal", err.Error())
				return
			}

			writeJSON(w, http.StatusCreated, map[string]any{
				"jti":        jti,
				"org_id":     assertion.OrgID,
				"device_id":  deviceID,
				"command":    enrollmentCommand(assertion.OrgID, jti),
				"expires_at": time.Now().UTC().Add(ttl).Format(time.RFC3339),
			})

		default:
			writeError(w, http.StatusNotFound, "not_found", "unknown device sub-resource")
		}
	}
}
