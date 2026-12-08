package main

// Coverage for the device-group endpoints. The group hierarchy is persisted
// (not in-memory), so the handler is exercised against a fake database
// transaction that behaves like the real table: unique per organisation, and
// a parent that must exist in the same organisation.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"control-plane/internal/db"
	"control-plane/internal/devicegroup"
	"control-plane/internal/gateway"
	"control-plane/internal/inventory"
)

// groupFakeTx implements the subset of db.Tx that the group endpoints use.
type groupFakeTx struct {
	db.Tx
	groups map[string]*db.DeviceGroup
}

func groupKey(orgID, groupID string) string {
	return orgID + "\x00" + groupID
}

func newGroupFakeTx() *groupFakeTx {
	return &groupFakeTx{groups: map[string]*db.DeviceGroup{}}
}

func (f *groupFakeTx) CreateDeviceGroup(_ context.Context, group *db.DeviceGroup) error {
	key := groupKey(group.OrgID, group.GroupID)
	if _, exists := f.groups[key]; exists {
		return db.ErrConflict
	}
	if group.ParentGroupID != "" {
		if _, exists := f.groups[groupKey(group.OrgID, group.ParentGroupID)]; !exists {
			return db.ErrNotFound
		}
	}
	stored := *group
	stored.ID = "row-" + group.GroupID
	f.groups[key] = &stored
	*group = stored
	return nil
}

func (f *groupFakeTx) GetDeviceGroup(_ context.Context, orgID, groupID string) (*db.DeviceGroup, error) {
	group, ok := f.groups[groupKey(orgID, groupID)]
	if !ok {
		return nil, db.ErrNotFound
	}
	copied := *group
	return &copied, nil
}

func (f *groupFakeTx) ListDeviceGroups(_ context.Context, orgID string) ([]*db.DeviceGroup, error) {
	groups := make([]*db.DeviceGroup, 0, len(f.groups))
	for _, group := range f.groups {
		if group.OrgID != orgID {
			continue
		}
		copied := *group
		groups = append(groups, &copied)
	}
	return groups, nil
}

func (f *groupFakeTx) DeleteDeviceGroup(_ context.Context, orgID, groupID string) error {
	return db.ErrNotFound
}

func (f *groupFakeTx) ListDevices(_ context.Context, _ string) ([]*db.Device, error) {
	return nil, nil
}

type groupFakeStore struct {
	tx *groupFakeTx
}

func (f *groupFakeStore) WithOrgTx(_ context.Context, _ string, fn func(db.Tx) error) error {
	return fn(f.tx)
}

func newGroupsHandler(t *testing.T) (http.Handler, *gateway.Signer) {
	t.Helper()
	signer, verifier := newTestVerifier(t)
	store := &groupFakeStore{tx: newGroupFakeTx()}
	svc := inventory.NewService(store, devicegroup.NewService(store))
	return newHandler(nil, verifier, svc), signer
}

func callGroups(t *testing.T, handler http.Handler, signer *gateway.Signer,
	method, body string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(method, "/v1/admin/groups", strings.NewReader(body))
	request.Header.Set(gateway.HeaderGatewayAssertion,
		signAssertion(t, signer, "org-1", gateway.RoleAdmin, "admin@acme.example"))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func TestGroupsEndpoint_CreateListAndStatusCodes(t *testing.T) {
	handler, signer := newGroupsHandler(t)

	// A valid group is created.
	response := callGroups(t, handler, signer, http.MethodPost,
		`{"id":"engineering","name":"Engineering"}`)
	if response.Code != http.StatusCreated {
		t.Fatalf("POST groups = %d, want 201 (%s)", response.Code, response.Body.String())
	}
	var created struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		ParentID string `json:"parent_id"`
		Depth    int    `json:"depth"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode group: %v", err)
	}
	if created.ID != "engineering" || created.Name != "Engineering" {
		t.Fatalf("unexpected group: %+v", created)
	}
	if created.Depth != 0 {
		t.Fatalf("a root group has depth 0, got %d", created.Depth)
	}

	// A child is created under it and reports its depth.
	response = callGroups(t, handler, signer, http.MethodPost,
		`{"id":"eng-laptops","name":"Eng Laptops","parent_id":"engineering"}`)
	if response.Code != http.StatusCreated {
		t.Fatalf("POST child = %d, want 201 (%s)", response.Code, response.Body.String())
	}
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode child: %v", err)
	}
	if created.ParentID != "engineering" {
		t.Fatalf("unexpected parent: %+v", created)
	}
	if created.Depth != 1 {
		t.Fatalf("child depth = %d, want 1", created.Depth)
	}

	// The listing returns the whole tree, parents first.
	response = callGroups(t, handler, signer, http.MethodGet, "")
	if response.Code != http.StatusOK {
		t.Fatalf("GET groups = %d, want 200 (%s)", response.Code, response.Body.String())
	}
	var listing struct {
		Groups []struct {
			ID       string `json:"id"`
			ParentID string `json:"parent_id"`
			Depth    int    `json:"depth"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &listing); err != nil {
		t.Fatalf("decode listing: %v", err)
	}
	if len(listing.Groups) != 2 {
		t.Fatalf("expected 2 groups, got %d: %+v", len(listing.Groups), listing.Groups)
	}
	if listing.Groups[0].ID != "engineering" || listing.Groups[1].ID != "eng-laptops" {
		t.Fatalf("the parent must come first: %+v", listing.Groups)
	}

	// A duplicate identifier is a conflict.
	response = callGroups(t, handler, signer, http.MethodPost,
		`{"id":"engineering","name":"Engineering again"}`)
	if response.Code != http.StatusConflict {
		t.Fatalf("POST duplicate = %d, want 409 (%s)", response.Code, response.Body.String())
	}

	// An invalid identifier is a bad request, not a server error.
	response = callGroups(t, handler, signer, http.MethodPost,
		`{"id":"not a valid id","name":"Bad"}`)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("POST invalid = %d, want 400 (%s)", response.Code, response.Body.String())
	}

	// An unknown parent is a bad request too.
	response = callGroups(t, handler, signer, http.MethodPost,
		`{"id":"orphan","name":"Orphan","parent_id":"missing"}`)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("POST unknown parent = %d, want 400 (%s)", response.Code, response.Body.String())
	}
}

func TestGroupsEndpoint_NormalisesTheIdentifier(t *testing.T) {
	handler, signer := newGroupsHandler(t)

	response := callGroups(t, handler, signer, http.MethodPost,
		`{"id":"Engineering","name":"Engineering"}`)
	if response.Code != http.StatusCreated {
		t.Fatalf("POST groups = %d, want 201 (%s)", response.Code, response.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode group: %v", err)
	}
	if created.ID != "engineering" {
		t.Fatalf("id = %q, want engineering", created.ID)
	}
}
