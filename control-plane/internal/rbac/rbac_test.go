package rbac

import (
	"errors"
	"testing"
)

func TestViewer_CannotPushPolicy(t *testing.T) {
	err := Check(RoleViewer, PermPushPolicy)
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("viewer push policy: expected ErrForbidden, got %v", err)
	}
}

func TestViewer_CannotCreatePolicy(t *testing.T) {
	err := Check(RoleViewer, PermCreatePolicy)
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("viewer create policy: expected ErrForbidden, got %v", err)
	}
}

func TestViewer_CanViewPolicies(t *testing.T) {
	if err := Check(RoleViewer, PermViewPolicies); err != nil {
		t.Fatalf("viewer view policies: %v", err)
	}
}

func TestViewer_CannotManageTokens(t *testing.T) {
	err := Check(RoleViewer, PermManageTokens)
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("viewer manage tokens: expected ErrForbidden, got %v", err)
	}
}

func TestOperator_CanPushPolicy(t *testing.T) {
	if err := Check(RoleOperator, PermPushPolicy); err != nil {
		t.Fatalf("operator push policy: %v", err)
	}
}

func TestOperator_CanTargetGroup(t *testing.T) {
	if err := Check(RoleOperator, PermTargetGroup); err != nil {
		t.Fatalf("operator target group: %v", err)
	}
}

func TestOperator_CannotDeletePolicy(t *testing.T) {
	err := Check(RoleOperator, PermDeletePolicy)
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator delete policy: expected ErrForbidden, got %v", err)
	}
}

func TestAdmin_CanDoEverything(t *testing.T) {
	allPerms := []Permission{
		PermViewPolicies, PermCreatePolicy, PermPushPolicy, PermDeletePolicy,
		PermViewDevices, PermManageDevices, PermViewGroups, PermManageGroups,
		PermTargetGroup, PermViewAudit, PermManageTokens, PermManageOrg,
	}
	for _, perm := range allPerms {
		if err := Check(RoleAdmin, perm); err != nil {
			t.Errorf("admin %s: %v", perm, err)
		}
	}
}

func TestAdmin_CanTargetSpecificGroup(t *testing.T) {
	if err := Check(RoleAdmin, PermTargetGroup); err != nil {
		t.Fatalf("admin target group: %v", err)
	}
}

func TestUnknownRole_Forbidden(t *testing.T) {
	err := Check(Role("hacker"), PermViewPolicies)
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("unknown role: expected ErrForbidden, got %v", err)
	}
}

func TestValidRole(t *testing.T) {
	if !ValidRole(RoleViewer) || !ValidRole(RoleOperator) || !ValidRole(RoleAdmin) {
		t.Fatal("known roles should be valid")
	}
	if ValidRole(Role("unknown")) {
		t.Fatal("unknown role should be invalid")
	}
}
