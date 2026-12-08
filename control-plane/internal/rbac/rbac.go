// Package rbac implements custom role-based access control with fine-grained
// permissions. Roles: viewer (read-only), operator (read + limited write),
// admin (full control). Permissions are checked per-action, not just per-role.
package rbac

import "fmt"

// Role defines the access level.
type Role string

const (
	RoleViewer   Role = "viewer"
	RoleOperator Role = "operator"
	RoleAdmin    Role = "admin"
)

// Permission is a fine-grained action.
type Permission string

const (
	PermViewPolicies    Permission = "policies:view"
	PermCreatePolicy    Permission = "policies:create"
	PermPushPolicy      Permission = "policies:push"
	PermDeletePolicy    Permission = "policies:delete"
	PermViewDevices     Permission = "devices:view"
	PermManageDevices   Permission = "devices:manage"
	PermViewGroups      Permission = "groups:view"
	PermManageGroups    Permission = "groups:manage"
	PermTargetGroup     Permission = "groups:target"
	PermViewAudit       Permission = "audit:view"
	PermManageTokens    Permission = "tokens:manage"
	PermManageOrg       Permission = "org:manage"
)

// rolePermissions maps each role to its granted permissions.
var rolePermissions = map[Role]map[Permission]bool{
	RoleViewer: {
		PermViewPolicies: true,
		PermViewDevices:  true,
		PermViewGroups:   true,
		PermViewAudit:    true,
	},
	RoleOperator: {
		PermViewPolicies:  true,
		PermCreatePolicy:  true,
		PermPushPolicy:    true,
		PermViewDevices:   true,
		PermManageDevices: true,
		PermViewGroups:    true,
		PermManageGroups:  true,
		PermTargetGroup:   true,
		PermViewAudit:     true,
	},
	RoleAdmin: {
		PermViewPolicies:  true,
		PermCreatePolicy:  true,
		PermPushPolicy:    true,
		PermDeletePolicy:  true,
		PermViewDevices:   true,
		PermManageDevices: true,
		PermViewGroups:    true,
		PermManageGroups:  true,
		PermTargetGroup:   true,
		PermViewAudit:     true,
		PermManageTokens:  true,
		PermManageOrg:     true,
	},
}

// ErrForbidden is returned when a role lacks the required permission.
var ErrForbidden = fmt.Errorf("rbac: forbidden")

// Check verifies that the role has the given permission.
// Returns nil if allowed, ErrForbidden if denied.
func Check(role Role, perm Permission) error {
	perms, ok := rolePermissions[role]
	if !ok {
		return fmt.Errorf("%w: unknown role %q", ErrForbidden, role)
	}
	if !perms[perm] {
		return fmt.Errorf("%w: role %q lacks %q", ErrForbidden, role, perm)
	}
	return nil
}

// HasPermission returns true if the role grants the permission.
func HasPermission(role Role, perm Permission) bool {
	return Check(role, perm) == nil
}

// ValidRole returns true if the role is recognized.
func ValidRole(role Role) bool {
	_, ok := rolePermissions[role]
	return ok
}
