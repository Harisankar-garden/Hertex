// Package scim implements SCIM 2.0 user and group provisioning for
// enterprise identity providers (Okta, Azure AD, etc.).
package scim

import (
	"fmt"
	"sync"
	"time"
)

// User represents a SCIM 2.0 user resource.
type User struct {
	ID         string    `json:"id"`
	UserName   string    `json:"userName"`
	ExternalID string    `json:"externalId,omitempty"`
	Active     bool      `json:"active"`
	Groups     []string  `json:"groups,omitempty"`
	CreatedAt  time.Time `json:"createdAt"`
}

// Group represents a SCIM 2.0 group resource.
type Group struct {
	ID          string   `json:"id"`
	DisplayName string   `json:"displayName"`
	Members     []string `json:"members,omitempty"`
}

// Store manages SCIM users and groups per org.
type Store struct {
	mu     sync.RWMutex
	users  map[string]map[string]*User  // orgID -> userID -> User
	groups map[string]map[string]*Group // orgID -> groupID -> Group
}

// NewStore creates a SCIM store.
func NewStore() *Store {
	return &Store{
		users:  make(map[string]map[string]*User),
		groups: make(map[string]map[string]*Group),
	}
}

// CreateUser provisions a user from the identity provider.
func (s *Store) CreateUser(orgID string, user *User) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	orgUsers := s.users[orgID]
	if orgUsers == nil {
		orgUsers = make(map[string]*User)
		s.users[orgID] = orgUsers
	}
	if _, exists := orgUsers[user.ID]; exists {
		return fmt.Errorf("scim: user %s already exists", user.ID)
	}
	user.CreatedAt = time.Now().UTC()
	orgUsers[user.ID] = user
	return nil
}

// UpdateUser modifies a provisioned user (e.g., deactivation).
func (s *Store) UpdateUser(orgID string, user *User) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	orgUsers := s.users[orgID]
	if orgUsers == nil {
		return fmt.Errorf("scim: user %s not found", user.ID)
	}
	if _, exists := orgUsers[user.ID]; !exists {
		return fmt.Errorf("scim: user %s not found", user.ID)
	}
	orgUsers[user.ID] = user
	return nil
}

// DeleteUser deprovisions a user.
func (s *Store) DeleteUser(orgID, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	orgUsers := s.users[orgID]
	if orgUsers == nil {
		return fmt.Errorf("scim: user %s not found", userID)
	}
	delete(orgUsers, userID)
	return nil
}

// GetUser retrieves a user.
func (s *Store) GetUser(orgID, userID string) (*User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	orgUsers := s.users[orgID]
	if orgUsers == nil {
		return nil, fmt.Errorf("scim: user %s not found", userID)
	}
	u, ok := orgUsers[userID]
	if !ok {
		return nil, fmt.Errorf("scim: user %s not found", userID)
	}
	return u, nil
}

// CreateGroup provisions a group.
func (s *Store) CreateGroup(orgID string, group *Group) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	orgGroups := s.groups[orgID]
	if orgGroups == nil {
		orgGroups = make(map[string]*Group)
		s.groups[orgID] = orgGroups
	}
	if _, exists := orgGroups[group.ID]; exists {
		return fmt.Errorf("scim: group %s already exists", group.ID)
	}
	orgGroups[group.ID] = group
	return nil
}

// ListUsers returns all users in an org.
func (s *Store) ListUsers(orgID string) []*User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var result []*User
	for _, u := range s.users[orgID] {
		result = append(result, u)
	}
	return result
}
