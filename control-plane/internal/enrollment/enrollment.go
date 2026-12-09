// Package enrollment implements CSR-bound device enrollment. A token is
// single-use unless it was issued as a reusable fleet key.
package enrollment

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	device "contracts.proto"
	"control-plane.pki"
	"control-plane/internal/db"
	"control-plane/internal/tpm"
)

var (
	// ErrInvalidRequest marks a malformed enrollment request.
	ErrInvalidRequest = errors.New("invalid enrollment request")
	// ErrDenied marks a failed token/identity check.
	ErrDenied = errors.New("enrollment denied")
	// ErrUnsupportedKey marks a CSR key that is not TPM-compatible.
	ErrUnsupportedKey = errors.New("unsupported device key")
)

var deviceIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// Store opens org-scoped transactions. *db.DB satisfies it.
type Store interface {
	WithOrgTx(ctx context.Context, orgID string, fn func(db.Tx) error) error
}

// Issuer is the PKI surface required for enrollment.
type Issuer interface {
	IssueCertificate(ctx context.Context, req *pki.CertificateRequest) (*pki.IssuedCertificate, error)
	RevokeCertificate(ctx context.Context, serialNumber string, reason pki.RevocationReason) error
}

// Service performs hardware-bound device enrollment.
type Service struct {
	store       Store
	issuer      Issuer
	tpmAttestor tpm.Attestor
	now         func() time.Time
	deviceTTL   time.Duration
}

// NewService creates an enrollment service.
func NewService(store Store, issuer Issuer) *Service {
	return &Service{
		store:     store,
		issuer:    issuer,
		now:       time.Now,
		deviceTTL: 7 * 24 * time.Hour,
	}
}

// WithTPMAttestor configures TPM attestation. When set and the enrollment
// request carries an ak_public_key, the CSR key must be bound to the device's
// TPM (MakeCredential/ActivateCredential) before a certificate is issued.
// Without a TPM attestor, enrollment accepts any CSR signed by a supported key
// (the CHUNK-0.4 behaviour).
func WithTPMAttestor(attestor tpm.Attestor) func(*Service) {
	return func(s *Service) {
		s.tpmAttestor = attestor
	}
}

// NewServiceWithTPM creates an enrollment service with TPM attestation enabled.
func NewServiceWithTPM(store Store, issuer Issuer, attestor tpm.Attestor) *Service {
	return &Service{
		store:       store,
		issuer:      issuer,
		tpmAttestor: attestor,
		now:         time.Now,
		deviceTTL:   7 * 24 * time.Hour,
	}
}

// Enroll validates a single-use token and a CSR, then issues and records an
// org-scoped device mTLS certificate. authenticatedOrgID is the org proven by
// an existing client certificate (empty during bootstrap enrollment).
func (s *Service) Enroll(ctx context.Context, req *device.EnrollmentRequest, authenticatedOrgID string) (*device.EnrollmentResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: request is required", ErrInvalidRequest)
	}

	orgID := strings.TrimSpace(req.GetOrgId())
	if _, err := uuid.Parse(orgID); err != nil {
		return nil, fmt.Errorf("%w: org_id must be a UUID", ErrInvalidRequest)
	}
	if authenticatedOrgID != "" && authenticatedOrgID != orgID {
		return nil, fmt.Errorf("%w: org_id does not match the client certificate", ErrDenied)
	}

	jti := strings.TrimSpace(req.GetJti())
	if jti == "" {
		return nil, fmt.Errorf("%w: jti is required", ErrInvalidRequest)
	}
	if len(jti) > 256 {
		return nil, fmt.Errorf("%w: jti is too long", ErrInvalidRequest)
	}

	csr, err := parseCSR(req.GetCsr())
	if err != nil {
		return nil, err
	}
	if err := validateCSR(csr); err != nil {
		return nil, err
	}

	var (
		response     *device.EnrollmentResponse
		issuedSerial string
	)

	txErr := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		token, err := tx.ConsumeEnrollmentToken(ctx, orgID, jti)
		if err != nil {
			if errors.Is(err, db.ErrTokenInvalid) {
				return fmt.Errorf("%w: token is invalid, expired, or already used", ErrDenied)
			}
			return err
		}

		deviceID, err := resolveDeviceID(token.DeviceIDHint, csr)
		if err != nil {
			return err
		}

		if s.tpmAttestor != nil {
			akPublicKey := req.GetAkPublicKey()
			if len(akPublicKey) == 0 {
				return fmt.Errorf("%w: ak_public_key is required for TPM attestation", ErrInvalidRequest)
			}
			credential, secret, attErr := s.tpmAttestor.Challenge(deviceID, akPublicKey)
			if attErr != nil {
				return fmt.Errorf("%w: TPM challenge failed: %v", ErrDenied, attErr)
			}
			if attErr = s.tpmAttestor.Verify(deviceID, credential, secret); attErr != nil {
				return fmt.Errorf("%w: TPM attestation failed: %v", ErrDenied, attErr)
			}
		}

		issued, err := s.issuer.IssueCertificate(ctx, &pki.CertificateRequest{
			Profile:        pki.ProfileDeviceMTLS,
			Subject:        commonName(deviceID),
			OrganisationID: orgID,
			DeviceID:       deviceID,
			CSR:            csr,
			KeyAlgorithm:   pki.KeyAlgorithmECDSAP256,
			TTL:            s.deviceTTL,
			Metadata: map[string]string{
				"enrollment_jti": jti,
				"token_id":       token.ID,
			},
		})
		if err != nil {
			return fmt.Errorf("issue device certificate: %w", err)
		}
		if issued == nil || issued.Certificate == nil || len(issued.CertificatePEM) == 0 {
			return errors.New("PKI returned an incomplete certificate")
		}
		issuedSerial = issued.SerialNumber

		record := &db.Device{
			OrgID:        orgID,
			DeviceID:     deviceID,
			Serial:       issued.SerialNumber,
			CommonName:   commonName(deviceID),
			Status:       "enrolled",
			EnrolledAt:   s.now().UTC(),
			CertNotAfter: issued.ExpiresAt,
			Metadata:     enrollmentMetadata(jti, token.GroupID),
		}
		if err := tx.UpsertDevice(ctx, record); err != nil {
			return err
		}

		deviceRowID := record.ID
		if err := tx.InsertCertificate(ctx, &db.Certificate{
			OrgID:        orgID,
			DeviceRowID:  &deviceRowID,
			SerialNumber: issued.SerialNumber,
			Profile:      string(pki.ProfileDeviceMTLS),
			Subject:      issued.Certificate.Subject.String(),
			NotBefore:    issued.Certificate.NotBefore,
			NotAfter:     issued.Certificate.NotAfter,
			Status:       "valid",
		}); err != nil {
			return err
		}

		epoch, err := tx.CurrentPolicyEpoch(ctx, orgID)
		if err != nil {
			return err
		}

		response = &device.EnrollmentResponse{
			DeviceCertificate: issued.CertificatePEM,
			VersionEpoch:      epoch,
		}
		return nil
	})
	if txErr != nil {
		// Best-effort compensation: never leave a usable cert for a failed
		// enrollment transaction.
		if issuedSerial != "" {
			_ = s.issuer.RevokeCertificate(context.Background(), issuedSerial, pki.RevocationReasonUnspecified)
		}
		return nil, txErr
	}

	return response, nil
}

// RenewCertificate issues a fresh certificate for an already enrolled device.
// Authentication comes from the existing mTLS certificate, so no new
// single-use token is needed. Requiring the CSR to contain the same public key
// keeps the credential bound to the original TPM key and prevents a stolen
// certificate from being used to enrol a replacement key.
func (s *Service) RenewCertificate(
	ctx context.Context,
	req *device.RenewCertificateRequest,
	orgID, deviceID string,
	currentCert *x509.Certificate,
) (*device.RenewCertificateResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: request is required", ErrInvalidRequest)
	}
	if orgID == "" || deviceID == "" || currentCert == nil {
		return nil, fmt.Errorf("%w: an authenticated device certificate is required", ErrDenied)
	}

	csr, err := parseCSR(req.GetCsr())
	if err != nil {
		return nil, err
	}
	if err := validateCSR(csr); err != nil {
		return nil, err
	}
	if !publicKeysEqual(currentCert.PublicKey, csr.PublicKey) {
		return nil, fmt.Errorf("%w: renewal CSR must use the existing device key", ErrDenied)
	}

	var (
		response     *device.RenewCertificateResponse
		issuedSerial string
	)

	txErr := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		record, err := tx.GetDevice(ctx, orgID, deviceID)
		if err != nil {
			if errors.Is(err, db.ErrDeviceNotFound) {
				return fmt.Errorf("%w: device is not enrolled", ErrDenied)
			}
			return err
		}

		issued, err := s.issuer.IssueCertificate(ctx, &pki.CertificateRequest{
			Profile:        pki.ProfileDeviceMTLS,
			Subject:        commonName(deviceID),
			OrganisationID: orgID,
			DeviceID:       deviceID,
			CSR:            csr,
			KeyAlgorithm:   pki.KeyAlgorithmECDSAP256,
			TTL:            s.deviceTTL,
			Metadata: map[string]string{
				"renewal_of": currentCert.SerialNumber.String(),
			},
		})
		if err != nil {
			return fmt.Errorf("renew device certificate: %w", err)
		}
		if issued == nil || issued.Certificate == nil || len(issued.CertificatePEM) == 0 {
			return errors.New("PKI returned an incomplete certificate")
		}
		issuedSerial = issued.SerialNumber

		// Preserve enrollment time and metadata; only certificate fields move.
		record.Serial = issued.SerialNumber
		record.CommonName = commonName(deviceID)
		record.CertNotAfter = issued.ExpiresAt
		record.Status = "enrolled"
		if err := tx.UpsertDevice(ctx, record); err != nil {
			return err
		}

		deviceRowID := record.ID
		if err := tx.InsertCertificate(ctx, &db.Certificate{
			OrgID:        orgID,
			DeviceRowID:  &deviceRowID,
			SerialNumber: issued.SerialNumber,
			Profile:      string(pki.ProfileDeviceMTLS),
			Subject:      issued.Certificate.Subject.String(),
			NotBefore:    issued.Certificate.NotBefore,
			NotAfter:     issued.Certificate.NotAfter,
			Status:       "valid",
		}); err != nil {
			return err
		}

		epoch, err := tx.CurrentPolicyEpoch(ctx, orgID)
		if err != nil {
			return err
		}
		response = &device.RenewCertificateResponse{
			DeviceCertificate: issued.CertificatePEM,
			VersionEpoch:      epoch,
		}
		return nil
	})
	if txErr != nil {
		if issuedSerial != "" {
			_ = s.issuer.RevokeCertificate(context.Background(), issuedSerial, pki.RevocationReasonUnspecified)
		}
		return nil, txErr
	}

	return response, nil
}

func publicKeysEqual(left, right any) bool {
	leftDER, leftErr := x509.MarshalPKIXPublicKey(left)
	rightDER, rightErr := x509.MarshalPKIXPublicKey(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftDER, rightDER)
}

func parseCSR(raw []byte) (*x509.CertificateRequest, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: csr is required", ErrInvalidRequest)
	}

	der := raw
	if block, _ := pem.Decode(raw); block != nil {
		if block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST" {
			return nil, fmt.Errorf("%w: unexpected PEM block %q", ErrInvalidRequest, block.Type)
		}
		der = block.Bytes
	}

	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, fmt.Errorf("%w: parse csr: %v", ErrInvalidRequest, err)
	}
	return csr, nil
}

func validateCSR(csr *x509.CertificateRequest) error {
	if err := csr.CheckSignature(); err != nil {
		return fmt.Errorf("%w: csr signature is invalid", ErrInvalidRequest)
	}
	switch pub := csr.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if pub.Curve != elliptic.P256() && pub.Curve != elliptic.P384() {
			return fmt.Errorf("%w: ECDSA curve must be P-256 or P-384", ErrUnsupportedKey)
		}
	case ed25519.PublicKey:
		// Ed25519 is accepted for TPMs exposing an EdDSA key.
	default:
		return fmt.Errorf("%w: device CSR must use an ECDSA or Ed25519 key", ErrUnsupportedKey)
	}
	return nil
}

func resolveDeviceID(hint string, csr *x509.CertificateRequest) (string, error) {
	if hint != "" {
		candidate := strings.TrimPrefix(hint, "device-")
		if !deviceIDPattern.MatchString(candidate) {
			return "", fmt.Errorf("%w: token device hint is not a valid device id", ErrInvalidRequest)
		}
		return candidate, nil
	}

	cn := strings.TrimSpace(csr.Subject.CommonName)
	if cn != "" {
		candidate := strings.TrimPrefix(cn, "device-")
		if deviceIDPattern.MatchString(candidate) {
			return candidate, nil
		}
	}

	return uuid.NewString(), nil
}

func commonName(deviceID string) string {
	if strings.HasPrefix(deviceID, "device-") {
		return deviceID
	}
	return "device-" + deviceID
}

// enrollmentMetadata records which token enrolled the device and, when the
// token carried one, the group the device joins. Device.Group() reads the
// "group" key, so a fleet key places every device in the selected group without
// a second admin call.
func enrollmentMetadata(jti, groupID string) []byte {
	metadata := map[string]string{"enrollment_jti": jti}
	if groupID != "" {
		metadata["group"] = groupID
	}
	encoded, err := json.Marshal(metadata)
	if err != nil {
		// json.Marshal cannot fail for a map[string]string; keep the caller's
		// transaction safe with the minimal metadata if it somehow does.
		return []byte(fmt.Sprintf(`{"enrollment_jti":%q}`, jti))
	}
	return encoded
}
