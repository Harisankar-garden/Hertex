// Package pki defines the PKI interface abstraction for certificate management
// and HSM/KMS integration. This interface is implemented by both SaaS (Cloud KMS)
// and Self-Hosted (Customer HSM) deployments.
package pki

import (
	"context"
	"crypto/x509"
	"time"
)

// CertificateProfile defines the X.509 certificate profiles used in the platform.
type CertificateProfile string

const (
	// ProfileRootCA - Platform Offline Root CA (SaaS) or Customer Root CA (Self-Hosted)
	ProfileRootCA CertificateProfile = "root-ca"
	// ProfileOrgIntermediateCA - Per-Cell/Per-Org Intermediate CA
	ProfileOrgIntermediateCA CertificateProfile = "org-intermediate-ca"
	// ProfileDeviceMTLS - Short-lived Device mTLS Certs (7-day TTL)
	ProfileDeviceMTLS CertificateProfile = "device-mtls"
	// ProfilePolicySigning - Ed25519 Policy Signing Key (not X.509)
	ProfilePolicySigning CertificateProfile = "policy-signing"
)

// KeyAlgorithm defines the supported key algorithms.
type KeyAlgorithm string

const (
	KeyAlgorithmECDSAP256 KeyAlgorithm = "ecdsa-p256"
	KeyAlgorithmECDSAP384 KeyAlgorithm = "ecdsa-p384"
	KeyAlgorithmRSA2048   KeyAlgorithm = "rsa-2048"
	KeyAlgorithmRSA3072   KeyAlgorithm = "rsa-3072"
	KeyAlgorithmEd25519   KeyAlgorithm = "ed25519"
)

// CertificateRequest represents a request to issue a certificate.
type CertificateRequest struct {
	Profile        CertificateProfile
	Subject        string
	SANs           []string // Subject Alternative Names (DNS, IP, URI)
	KeyAlgorithm   KeyAlgorithm
	TTL            time.Duration
	OrganisationID string
	DeviceID       string
	CSR            *x509.CertificateRequest // Optional: for CSR-based issuance
	Metadata       map[string]string
}

// IssuedCertificate represents a certificate issued by the PKI.
type IssuedCertificate struct {
	Certificate    *x509.Certificate
	CertificatePEM []byte
	PrivateKeyPEM  []byte // Only returned for non-HSM-backed keys
	SerialNumber   string
	ExpiresAt      time.Time
	Profile        CertificateProfile
}

// RevocationReason represents the reason for certificate revocation.
type RevocationReason int

const (
	RevocationReasonUnspecified RevocationReason = iota
	RevocationReasonKeyCompromise
	RevocationReasonCACompromise
	RevocationReasonAffiliationChanged
	RevocationReasonSuperseded
	RevocationReasonCessationOfOperation
	RevocationReasonCertificateHold
	RevocationReasonPrivilegeWithdrawn
	RevocationReasonAACompromise
)

// PKIInterface defines the contract for PKI operations.
// Implementations must be thread-safe.
type PKIInterface interface {
	// Initialize sets up the PKI backend (HSM connection, key loading, etc.)
	Initialize(ctx context.Context, config *PKIConfig) error

	// IssueCertificate issues a new certificate based on the request.
	// For device certificates, the CSR must prove hardware binding via TPM MakeCredential/ActivateCredential.
	IssueCertificate(ctx context.Context, req *CertificateRequest) (*IssuedCertificate, error)

	// RenewCertificate renews an existing certificate (e.g., 70% lifetime for device certs).
	RenewCertificate(ctx context.Context, serialNumber string, ttl time.Duration) (*IssuedCertificate, error)

	// RevokeCertificate revokes a certificate by serial number.
	RevokeCertificate(ctx context.Context, serialNumber string, reason RevocationReason) error

	// GetCertificate retrieves a certificate by serial number.
	GetCertificate(ctx context.Context, serialNumber string) (*x509.Certificate, error)

	// GetCACertificate returns the CA certificate for a given profile.
	GetCACertificate(ctx context.Context, profile CertificateProfile) (*x509.Certificate, error)

	// GenerateCRL generates a Certificate Revocation List for the given CA.
	GenerateCRL(ctx context.Context, profile CertificateProfile) ([]byte, error)

	// SignPolicy signs a policy bundle with the Ed25519 policy signing key.
	// This is a separate operation from X.509 certificate management.
	SignPolicy(ctx context.Context, orgID string, payload []byte) (signature []byte, err error)

	// VerifyPolicySignature verifies a policy signature.
	VerifyPolicySignature(ctx context.Context, orgID string, payload, signature []byte) error

	// GetPolicySigningPublicKey returns the Ed25519 public key for policy verification.
	GetPolicySigningPublicKey(ctx context.Context, orgID string) ([]byte, error)

	// HealthCheck verifies the PKI backend is operational.
	HealthCheck(ctx context.Context) error

	// Close releases any resources held by the PKI backend.
	Close() error
}

// PKIConfig holds configuration for the PKI backend.
type PKIConfig struct {
	// Backend type: "cloud-kms", "hsm", "software" (for testing only)
	Backend string
	// Cloud KMS configuration (AWS KMS, Azure Key Vault, GCP KMS)
	CloudKMS *CloudKMSConfig
	// HSM configuration (PKCS#11)
	HSM *HSMConfig
	// Software HSM configuration (for testing only)
	SoftwareHSM *SoftwareHSMConfig
	// Root CA configuration
	RootCA *RootCAConfig
	// Per-org Intermediate CA configuration
	IntermediateCA *IntermediateCAConfig
	// Policy signing key configuration
	PolicySigning *PolicySigningConfig
}

// CloudKMSConfig holds configuration for cloud KMS backends.
type CloudKMSConfig struct {
	Provider string // "aws", "azure", "gcp"
	Region   string
	KeyRing  string
	KeyName  string
	CredFile string // Path to credentials file
}

// HSMConfig holds configuration for PKCS#11 HSM.
type HSMConfig struct {
	LibraryPath string // Path to PKCS#11 library
	SlotID      int
	TokenLabel  string
	PIN         string // Should be loaded from secure secret store
}

// SoftwareHSMConfig holds configuration for software HSM (testing only).
type SoftwareHSMConfig struct {
	KeyDir string // Directory to store keys
}

// RootCAConfig holds configuration for the Root CA.
type RootCAConfig struct {
	Subject       string
	KeyAlgorithm  KeyAlgorithm
	ValidityYears int
	KeyID         string // KMS/HSM key ID
}

// IntermediateCAConfig holds configuration for Intermediate CAs.
type IntermediateCAConfig struct {
	KeyAlgorithm  KeyAlgorithm
	ValidityYears int
	// Per-org key ID template in KMS/HSM
	KeyIDTemplate string // e.g., "org-intermediate-{org_id}"
}

// PolicySigningConfig holds configuration for Ed25519 policy signing keys.
type PolicySigningConfig struct {
	// Per-org key ID template in KMS/HSM
	KeyIDTemplate string // e.g., "policy-signing-{org_id}"
}
