package main

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestDecodeMasterKey(t *testing.T) {
	raw := "0123456789abcdef0123456789abcdef" // 32 bytes
	cases := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"raw 32 bytes", raw, false},
		{"base64", base64.StdEncoding.EncodeToString([]byte(raw)), false},
		{"hex", hex.EncodeToString([]byte(raw)), false},
		{"empty", "", true},
		{"too short", "short", true},
		{"base64 of 31 bytes", base64.StdEncoding.EncodeToString([]byte(raw[:31])), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key, err := decodeMasterKey(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got key %x", key)
				}
				return
			}
			if err != nil {
				t.Fatalf("decodeMasterKey: %v", err)
			}
			if string(key) != raw {
				t.Fatalf("unexpected key: %q", key)
			}
		})
	}
}

func TestResolveMigrationsDir(t *testing.T) {
	dir := t.TempDir()
	migrations := filepath.Join(dir, "migrations")
	if err := os.Mkdir(migrations, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	got, err := resolveMigrationsDir(migrations)
	if err != nil {
		t.Fatalf("resolve absolute: %v", err)
	}
	if got != migrations {
		t.Fatalf("got %q, want %q", got, migrations)
	}

	if _, err := resolveMigrationsDir(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("expected missing migrations directory to fail")
	}
}

func TestConfigValidate(t *testing.T) {
	cases := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{
			name: "insecure pki software allowed",
			cfg:  Config{PKIBackend: "software", AllowInsecure: true},
		},
		{
			name: "tls requires all three files",
			cfg:  Config{PKIBackend: "software", TLSCertFile: "server.crt"},
			// Fails because key/ca are missing, not because TLS is disabled.
			wantErr: true,
		},
		{
			name:    "tls disabled without override",
			cfg:     Config{PKIBackend: "software"},
			wantErr: true,
		},
		{
			name:    "cloud kms not implemented",
			cfg:     Config{PKIBackend: "cloud-kms", AllowInsecure: true},
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.validate()
			if tc.wantErr && err == nil {
				t.Fatal("expected validation error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected validation error: %v", err)
			}
		})
	}
}

func TestLoadKeyWrapper(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "dek.key")
	key := "0123456789abcdef0123456789abcdef"
	if err := os.WriteFile(keyFile, []byte(key), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	wrapper, err := loadKeyWrapper(&Config{DEKMasterKeyFile: keyFile})
	if err != nil {
		t.Fatalf("load from file: %v", err)
	}
	if wrapper.KeyID() == "" {
		t.Fatal("wrapper has no key id")
	}

	t.Setenv("DEK_MASTER_KEY", base64.StdEncoding.EncodeToString([]byte(key)))
	wrapper, err = loadKeyWrapper(&Config{})
	if err != nil {
		t.Fatalf("load from env: %v", err)
	}
	if wrapper.KeyID() == "" {
		t.Fatal("wrapper has no key id")
	}

	t.Setenv("DEK_MASTER_KEY", "")
	if _, err := loadKeyWrapper(&Config{}); err == nil {
		t.Fatal("missing key should fail without the ephemeral override")
	}
}

func TestLoadKeyWrapper_AWS(t *testing.T) {
	if _, err := loadKeyWrapper(&Config{KMSBackend: "aws"}); err == nil {
		t.Fatal("AWS KMS without a key id should fail")
	}

	wrapper, err := loadKeyWrapper(&Config{
		KMSBackend:   "aws",
		KMSKeyID:     "alias/esp-org-deks",
		KMSRegion:    "us-east-1",
		KMSAccessKey: "test",
		KMSSecretKey: "test",
	})
	if err != nil {
		t.Fatalf("load AWS KMS wrapper: %v", err)
	}
	if wrapper.KeyID() != "alias/esp-org-deks" {
		t.Fatalf("KeyID = %q", wrapper.KeyID())
	}
}

func TestConfigValidate_KMSBackend(t *testing.T) {
	base := func() *Config {
		return &Config{PKIBackend: "software", AllowInsecure: true}
	}
	for _, backend := range []string{"", "local", "aws"} {
		cfg := base()
		cfg.KMSBackend = backend
		if err := cfg.validate(); err != nil {
			t.Fatalf("backend %q rejected: %v", backend, err)
		}
	}
	cfg := base()
	cfg.KMSBackend = "bogus"
	if err := cfg.validate(); err == nil {
		t.Fatal("an unknown KMS backend should be rejected")
	}
}
