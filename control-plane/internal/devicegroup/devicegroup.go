// Package devicegroup implements hierarchical device groups for policy
// targeting. Groups form a tree (parent → children), and the helpers below
// resolve a group's subtree and its path to the root.
//
// The hierarchy is stored in PostgreSQL. It used to live in the control
// plane's memory, which meant a fresh deployment started with an empty tree
// and every scoped policy looked broken.
//
// Policy targeting resolves through this tree. A policy or rule set assigned
// to a parent group reaches every device in its subtree; see
// db.GetDeviceGroupAncestors and db.GetAssignedPolicies.
package devicegroup

import (
	"context"
	"errors"
	"fmt"

	"control-plane/internal/db"
)

var (
	ErrGroupNotFound = errors.New("devicegroup: group not found")
	ErrCycleDetected = errors.New("devicegroup: cycle detected in hierarchy")
	ErrDuplicate     = errors.New("devicegroup: group already exists")
	ErrInvalid       = errors.New("devicegroup: invalid group")
	ErrHasChildren   = errors.New("devicegroup: group has children")
)

// Group represents a node in the device group hierarchy.
type Group struct {
	ID       string
	OrgID    string
	Name     string
	ParentID string // empty = root group
}

// Store opens org-scoped transactions. *db.DB satisfies it.
type Store interface {
	WithOrgTx(ctx context.Context, orgID string, fn func(db.Tx) error) error
}

// Service manages the group hierarchy per organisation.
type Service struct {
	store Store
}

// NewService creates a group service backed by the database.
func NewService(store Store) *Service {
	return &Service{store: store}
}

// Create adds a group. The parent must exist in the same organisation; the
// database enforces that, so a group can never be attached to another
// tenant's tree.
func (s *Service) Create(ctx context.Context, orgID, id, name, parentID string) error {
	if orgID == "" || id == "" || name == "" {
		return fmt.Errorf("%w: group id and name are required", ErrInvalid)
	}

	group := &db.DeviceGroup{
		OrgID:         orgID,
		GroupID:       id,
		Name:          name,
		ParentGroupID: parentID,
	}
	err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		return tx.CreateDeviceGroup(ctx, group)
	})
	if err != nil {
		switch {
		case errors.Is(err, db.ErrConflict):
			return fmt.Errorf("%w: %s", ErrDuplicate, id)
		case errors.Is(err, db.ErrNotFound):
			if parentID == "" {
				return fmt.Errorf("%w: organisation %s", ErrGroupNotFound, orgID)
			}
			return fmt.Errorf("%w: parent %s", ErrGroupNotFound, parentID)
		case errors.Is(err, db.ErrInvalidArgument):
			return fmt.Errorf("%w: %s", ErrInvalid, id)
		}
		return fmt.Errorf("devicegroup: create %s: %w", id, err)
	}
	return nil
}

// Get returns a group by ID within an org.
func (s *Service) Get(ctx context.Context, orgID, id string) (*Group, error) {
	var group *db.DeviceGroup
	err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var txErr error
		group, txErr = tx.GetDeviceGroup(ctx, orgID, id)
		return txErr
	})
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			return nil, fmt.Errorf("%w: %s", ErrGroupNotFound, id)
		}
		return nil, fmt.Errorf("devicegroup: get %s: %w", id, err)
	}
	return toGroup(group), nil
}

// List returns all groups in an org.
func (s *Service) List(ctx context.Context, orgID string) ([]*Group, error) {
	var records []*db.DeviceGroup
	err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var txErr error
		records, txErr = tx.ListDeviceGroups(ctx, orgID)
		return txErr
	})
	if err != nil {
		return nil, fmt.Errorf("devicegroup: list: %w", err)
	}

	groups := make([]*Group, 0, len(records))
	for _, record := range records {
		groups = append(groups, toGroup(record))
	}
	return groups, nil
}

// Delete removes a group that has no children.
func (s *Service) Delete(ctx context.Context, orgID, id string) error {
	err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		return tx.DeleteDeviceGroup(ctx, orgID, id)
	})
	if err != nil {
		switch {
		case errors.Is(err, db.ErrNotFound):
			return fmt.Errorf("%w: %s", ErrGroupNotFound, id)
		case errors.Is(err, db.ErrConflict):
			return fmt.Errorf("%w: %s", ErrHasChildren, id)
		}
		return fmt.Errorf("devicegroup: delete %s: %w", id, err)
	}
	return nil
}

// Descendants returns all group IDs in the subtree rooted at groupID
// (inclusive). Policy targeting uses the inverse path (ancestors) in the
// database; this helper remains for the console and administrative tooling.
func (s *Service) Descendants(ctx context.Context, orgID, groupID string) ([]string, error) {
	groups, err := s.List(ctx, orgID)
	if err != nil {
		return nil, err
	}
	result, err := Descendants(groups, groupID)
	if err != nil {
		return nil, err
	}
	return result, nil
}

// Ancestors returns the path from groupID up to the root (inclusive).
func (s *Service) Ancestors(ctx context.Context, orgID, groupID string) ([]string, error) {
	groups, err := s.List(ctx, orgID)
	if err != nil {
		return nil, err
	}
	result, err := Ancestors(groups, groupID)
	if err != nil {
		return nil, err
	}
	return result, nil
}

// Descendants returns all group IDs in the subtree rooted at groupID
// (inclusive). It is a pure function over the hierarchy, so it can be
// unit-tested without a database.
func Descendants(groups []*Group, groupID string) ([]string, error) {
	byID := make(map[string]*Group, len(groups))
	for _, group := range groups {
		byID[group.ID] = group
	}
	if _, ok := byID[groupID]; !ok {
		return nil, fmt.Errorf("%w: %s", ErrGroupNotFound, groupID)
	}

	// BFS to collect descendants.
	var result []string
	queue := []string{groupID}
	visited := make(map[string]bool)

	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		if visited[current] {
			continue
		}
		visited[current] = true
		result = append(result, current)

		for _, group := range groups {
			if group.ParentID == current && !visited[group.ID] {
				queue = append(queue, group.ID)
			}
		}
	}
	return result, nil
}

// Ancestors returns the path from groupID up to the root (inclusive). It is a
// pure function over the hierarchy, so it can be unit-tested without a
// database.
func Ancestors(groups []*Group, groupID string) ([]string, error) {
	byID := make(map[string]*Group, len(groups))
	for _, group := range groups {
		byID[group.ID] = group
	}

	var path []string
	current := groupID
	visited := make(map[string]bool)

	for current != "" {
		if visited[current] {
			return nil, ErrCycleDetected
		}
		visited[current] = true

		group, ok := byID[current]
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrGroupNotFound, current)
		}
		path = append(path, current)
		current = group.ParentID
	}
	return path, nil
}

// Depth returns how deep a group sits in the hierarchy (roots are 0). A group
// whose parent is missing is treated as a root, and a cycle is bounded so a
// corrupt hierarchy cannot spin forever.
func Depth(groups []*Group, groupID string) int {
	byID := make(map[string]*Group, len(groups))
	for _, group := range groups {
		byID[group.ID] = group
	}

	depth := 0
	current := groupID
	visited := make(map[string]bool)
	for i := 0; i < 64; i++ {
		group, ok := byID[current]
		if !ok || group.ParentID == "" {
			return depth
		}
		if visited[current] {
			return depth
		}
		visited[current] = true
		if _, parentExists := byID[group.ParentID]; !parentExists {
			// The parent row is gone: treat the group as a root rather than
			// reporting a depth that points at nothing.
			return depth
		}
		depth++
		current = group.ParentID
	}
	return depth
}

func toGroup(record *db.DeviceGroup) *Group {
	if record == nil {
		return nil
	}
	return &Group{
		ID:       record.GroupID,
		OrgID:    record.OrgID,
		Name:     record.Name,
		ParentID: record.ParentGroupID,
	}
}
