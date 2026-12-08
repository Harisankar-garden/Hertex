// Package update publishes the signed agent-release manifest used by the
// endpoint auto-update channel. The control plane signs the manifest with the
// organisation's policy key so an agent that already trusts that key can
// verify a release without any additional bootstrap secret.
package update

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"

	"control-plane/internal/policy"
)

var (
	// ErrNotFound marks an organisation with no published update manifest.
	ErrNotFound = errors.New("update: no manifest published")
	// ErrInvalidManifest marks a manifest that cannot be served safely.
	ErrInvalidManifest = errors.New("update: invalid manifest")
)

const (
	maxNotesBytes   = 4 << 10
	maxDownloadSize = 4 << 30
)

var versionPattern = regexp.MustCompile(
	`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`,
)

var sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Manifest is one published agent release. It is stored as JSON on disk and is
// not itself signed; the service signs a canonical Document for each org.
type Manifest struct {
	Version        string `json:"version"`
	DownloadURL    string `json:"download_url"`
	SHA256         string `json:"sha256"`
	SizeBytes      uint64 `json:"size_bytes"`
	ReleasedAtUnix uint64 `json:"released_at_unix"`
	Mandatory      bool   `json:"mandatory"`
	Notes          string `json:"notes"`
}

// Document is the canonical, signable manifest payload. Its fixed field order
// makes the signed bytes deterministic.
type Document struct {
	OrgID          string `json:"org_id"`
	Version        string `json:"version"`
	DownloadURL    string `json:"download_url"`
	SHA256         string `json:"sha256"`
	SizeBytes      uint64 `json:"size_bytes"`
	ReleasedAtUnix uint64 `json:"released_at_unix"`
	Mandatory      bool   `json:"mandatory"`
	Notes          string `json:"notes"`
}

// Signed is a manifest ready for delivery to one organisation's devices.
type Signed struct {
	Manifest     *Manifest
	Payload      []byte
	Signature    []byte
	SigningKeyID string
}

// Signer signs the canonical payload. pki.PKIInterface satisfies it.
type Signer interface {
	SignPolicy(ctx context.Context, orgID string, payload []byte) ([]byte, error)
}

// Service signs the configured manifest for the requesting organisation.
// A nil or disabled service reports ErrNotFound.
type Service struct {
	signer   Signer
	manifest *Manifest
}

// NewService returns a service for the manifest. A nil manifest disables the
// channel and makes SignedManifest return ErrNotFound.
func NewService(signer Signer, manifest *Manifest) *Service {
	return &Service{signer: signer, manifest: manifest}
}

// LoadFile reads and validates a manifest JSON file.
func LoadFile(path string) (*Manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %v", ErrInvalidManifest, path, err)
	}
	var manifest Manifest
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return nil, fmt.Errorf("%w: decode %s: %v", ErrInvalidManifest, path, err)
	}
	if err := manifest.Validate(); err != nil {
		return nil, err
	}
	return &manifest, nil
}

// Validate rejects manifests that could mislead an agent or point at an
// unsafe download location.
func (m *Manifest) Validate() error {
	if m == nil {
		return fmt.Errorf("%w: manifest is nil", ErrInvalidManifest)
	}
	if !versionPattern.MatchString(m.Version) {
		return fmt.Errorf("%w: version %q is not semver (major.minor.patch)", ErrInvalidManifest, m.Version)
	}
	if err := validateDownloadURL(m.DownloadURL); err != nil {
		return err
	}
	normalised := strings.ToLower(m.SHA256)
	if !sha256Pattern.MatchString(normalised) {
		return fmt.Errorf("%w: sha256 must be 64 hex characters", ErrInvalidManifest)
	}
	m.SHA256 = normalised
	if m.SizeBytes == 0 || m.SizeBytes > maxDownloadSize {
		return fmt.Errorf("%w: size_bytes must be between 1 and %d", ErrInvalidManifest, maxDownloadSize)
	}
	if m.ReleasedAtUnix == 0 {
		return fmt.Errorf("%w: released_at_unix is required", ErrInvalidManifest)
	}
	if len(m.Notes) > maxNotesBytes {
		return fmt.Errorf("%w: notes exceed %d bytes", ErrInvalidManifest, maxNotesBytes)
	}
	return nil
}

func validateDownloadURL(raw string) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("%w: download_url: %v", ErrInvalidManifest, err)
	}
	if parsed.User != nil {
		return fmt.Errorf("%w: download_url must not contain credentials", ErrInvalidManifest)
	}
	if parsed.Host == "" {
		return fmt.Errorf("%w: download_url has no host", ErrInvalidManifest)
	}
	switch parsed.Scheme {
	case "https":
		return nil
	case "http":
		host := parsed.Hostname()
		if host == "localhost" {
			return nil
		}
		ip := net.ParseIP(host)
		if ip != nil && ip.IsLoopback() {
			return nil
		}
		return fmt.Errorf("%w: download_url must use https (http only for loopback)", ErrInvalidManifest)
	default:
		return fmt.Errorf("%w: download_url scheme %q is not supported", ErrInvalidManifest, parsed.Scheme)
	}
}

// SignedManifest returns the canonical payload and its signature for orgID.
func (s *Service) SignedManifest(ctx context.Context, orgID string) (*Signed, error) {
	if s == nil || s.manifest == nil {
		return nil, ErrNotFound
	}
	if strings.TrimSpace(orgID) == "" {
		return nil, fmt.Errorf("%w: org_id is required", ErrInvalidManifest)
	}
	if s.signer == nil {
		return nil, errors.New("update: signer is not configured")
	}

	manifest := *s.manifest
	if err := manifest.Validate(); err != nil {
		return nil, err
	}

	document := Document{
		OrgID:          orgID,
		Version:        manifest.Version,
		DownloadURL:    manifest.DownloadURL,
		SHA256:         manifest.SHA256,
		SizeBytes:      manifest.SizeBytes,
		ReleasedAtUnix: manifest.ReleasedAtUnix,
		Mandatory:      manifest.Mandatory,
		Notes:          manifest.Notes,
	}
	payload, err := json.Marshal(document)
	if err != nil {
		return nil, fmt.Errorf("update: encode manifest: %w", err)
	}
	signature, err := s.signer.SignPolicy(ctx, orgID, payload)
	if err != nil {
		return nil, fmt.Errorf("update: sign manifest: %w", err)
	}

	return &Signed{
		Manifest:     &manifest,
		Payload:      payload,
		Signature:    signature,
		SigningKeyID: policy.SigningKeyID(orgID),
	}, nil
}
