package gateway

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Admin roles, ordered from least to most privileged.
const (
	RoleViewer   = "viewer"
	RoleOperator = "operator"
	RoleAdmin    = "admin"
)

// ErrRoleForbidden marks a request the caller's role may not perform.
var ErrRoleForbidden = errors.New("role does not permit this operation")

var roleRanks = map[string]int{
	RoleViewer:   1,
	RoleOperator: 2,
	RoleAdmin:    3,
}

// normaliseRole returns the highest known role from role/roles claims. An
// unknown or missing role is treated as viewer (least privilege).
func normaliseRole(role string, roles ...string) string {
	best := ""
	bestRank := 0
	for _, candidate := range append([]string{role}, roles...) {
		candidate = strings.ToLower(strings.TrimSpace(candidate))
		rank, ok := roleRanks[candidate]
		if !ok {
			continue
		}
		if rank > bestRank {
			best = candidate
			bestRank = rank
		}
	}
	if best == "" {
		return RoleViewer
	}
	return best
}

// authorizeAdminRequest applies the admin RBAC matrix:
//
//	viewer:   read-only
//	operator: read + create/update
//	admin:    full control, except append-only audit deletion
//
// The audit log is append-only for every role (Project Core §4.1.C).
func authorizeAdminRequest(role, method, path string) error {
	role = normaliseRole(role)
	rank, ok := roleRanks[role]
	if !ok {
		return fmt.Errorf("%w: unknown role %q", ErrRoleForbidden, role)
	}

	if method == http.MethodDelete && isAppendOnlyAuditPath(path) {
		return fmt.Errorf("%w: the audit log is append-only", ErrRoleForbidden)
	}

	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return nil
	}

	if rank >= roleRanks[RoleOperator] && method != http.MethodDelete {
		return nil
	}
	if rank >= roleRanks[RoleAdmin] {
		return nil
	}
	return fmt.Errorf("%w: role %q may not %s %s", ErrRoleForbidden, role, method, path)
}

func isAppendOnlyAuditPath(path string) bool {
	path = strings.ToLower(strings.TrimSpace(path))
	return path == "/v1/admin/audit" || strings.HasPrefix(path, "/v1/admin/audit/")
}
