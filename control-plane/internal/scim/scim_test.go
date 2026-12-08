package scim

import "testing"

func TestCreateAndGetUser(t *testing.T) {
	s := NewStore()
	err := s.CreateUser("org-1", &User{ID: "u1", UserName: "alice@corp.com", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	u, err := s.GetUser("org-1", "u1")
	if err != nil {
		t.Fatal(err)
	}
	if u.UserName != "alice@corp.com" || !u.Active {
		t.Fatalf("unexpected user: %+v", u)
	}
}

func TestDeactivateUser(t *testing.T) {
	s := NewStore()
	if err := s.CreateUser("org-1", &User{ID: "u1", UserName: "bob", Active: true}); err != nil { t.Fatal(err) }
	if err := s.UpdateUser("org-1", &User{ID: "u1", UserName: "bob", Active: false}); err != nil { t.Fatal(err) }

	u, _ := s.GetUser("org-1", "u1")
	if u.Active {
		t.Fatal("user should be deactivated")
	}
}

func TestDeleteUser(t *testing.T) {
	s := NewStore()
	if err := s.CreateUser("org-1", &User{ID: "u1", UserName: "carol", Active: true}); err != nil { t.Fatal(err) }
	if err := s.DeleteUser("org-1", "u1"); err != nil { t.Fatal(err) }

	_, err := s.GetUser("org-1", "u1")
	if err == nil {
		t.Fatal("expected not found after delete")
	}
}

func TestDuplicateUser_Rejected(t *testing.T) {
	s := NewStore()
	if err := s.CreateUser("org-1", &User{ID: "u1", UserName: "alice"}); err != nil { t.Fatal(err) }
	err := s.CreateUser("org-1", &User{ID: "u1", UserName: "alice-dup"})
	if err == nil {
		t.Fatal("expected duplicate rejection")
	}
}

func TestCreateGroup(t *testing.T) {
	s := NewStore()
	err := s.CreateGroup("org-1", &Group{ID: "g1", DisplayName: "Engineering", Members: []string{"u1"}})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCrossOrg_Isolated(t *testing.T) {
	s := NewStore()
	if err := s.CreateUser("org-a", &User{ID: "u1", UserName: "alice"}); err != nil { t.Fatal(err) }
	if err := s.CreateUser("org-b", &User{ID: "u1", UserName: "bob"}); err != nil { t.Fatal(err) }

	ua, _ := s.GetUser("org-a", "u1")
	ub, _ := s.GetUser("org-b", "u1")
	if ua.UserName != "alice" || ub.UserName != "bob" {
		t.Fatal("cross-org isolation broken")
	}
}

func TestListUsers(t *testing.T) {
	s := NewStore()
	if err := s.CreateUser("org-1", &User{ID: "u1", UserName: "a"}); err != nil { t.Fatal(err) }
	if err := s.CreateUser("org-1", &User{ID: "u2", UserName: "b"}); err != nil { t.Fatal(err) }
	users := s.ListUsers("org-1")
	if len(users) != 2 {
		t.Fatalf("expected 2 users, got %d", len(users))
	}
}
