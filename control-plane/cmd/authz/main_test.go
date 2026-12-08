package main

import (
	"crypto/ed25519"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"control-plane/internal/gateway"
)

func TestLoadDeviceCAStore(t *testing.T) {
	dir := t.TempDir()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})

	orgID := "11111111-1111-4111-8111-111111111111"
	if err := os.WriteFile(filepath.Join(dir, orgID+".pem"), certPEM, 0o600); err != nil {
		t.Fatalf("write CA file: %v", err)
	}
	store, err := loadDeviceCAStore(dir)
	if err != nil {
		t.Fatalf("load device CA store: %v", err)
	}
	if store[orgID] == nil {
		t.Fatalf("store has no pool for %s", orgID)
	}

	if err := os.WriteFile(filepath.Join(dir, "not-a-uuid.pem"), certPEM, 0o600); err != nil {
		t.Fatalf("write invalid CA file: %v", err)
	}
	if _, err := loadDeviceCAStore(dir); err == nil {
		t.Fatal("invalid CA filename was accepted")
	}
}

func TestNewHandlerRoutes(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	signer, err := gateway.NewSignerFromSeed(seed, gateway.SignerOptions{})
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	middleware, err := gateway.New(gateway.Config{Signer: signer})
	if err != nil {
		t.Fatalf("new middleware: %v", err)
	}
	handler := newHandler(middleware)

	tests := []struct {
		name string
		path string
		want int
	}{
		{name: "health", path: "/healthz", want: http.StatusOK},
		{name: "device denies missing cert", path: "/authz/device/v1/device/policy", want: http.StatusForbidden},
		{name: "admin denies missing jwt", path: "/authz/admin/v1/admin/policies", want: http.StatusUnauthorized},
		{name: "unknown", path: "/unknown", want: http.StatusNotFound},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("status = %d, want %d", response.Code, test.want)
			}
		})
	}
}
