// Package grpc implements the DeviceService gRPC API. Handlers are thin: they
// verify transport identity, map domain errors to gRPC status codes, and
// delegate to the enrollment, policy, and audit services.
package grpc

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	device "contracts.proto"
	"control-plane/internal/audit"
	"control-plane/internal/auth"
	"control-plane/internal/connmgr"
	"control-plane/internal/db"
	"control-plane/internal/enrollment"
	"control-plane/internal/policy"
	"control-plane/internal/update"
)

// policyRefreshInterval bounds how long a connected agent waits for an edit
// made through the separate admin process. It is a variable so tests can
// shrink it.
var policyRefreshInterval = 30 * time.Second

// EnrollmentService is the enrollment surface used by the gRPC handler.
type EnrollmentService interface {
	Enroll(ctx context.Context, req *device.EnrollmentRequest, authenticatedOrgID string) (*device.EnrollmentResponse, error)
	RenewCertificate(ctx context.Context, req *device.RenewCertificateRequest, orgID, deviceID string, currentCert *x509.Certificate) (*device.RenewCertificateResponse, error)
}

// PolicyService is the policy distribution surface used by the gRPC handler.
type PolicyService interface {
	Get(ctx context.Context, orgID, policyID string, versionEpoch uint64) (*policy.Bundle, error)
	GetAssigned(ctx context.Context, orgID, deviceID, deviceGroup string, sinceEpoch uint64) ([]*policy.Bundle, error)
	// CompiledForDevice compiles the editable rules and per-device overrides
	// into the signed bundle the agent actually enforces.
	CompiledForDevice(ctx context.Context, orgID, deviceID string) (*policy.Bundle, error)
}

// AuditService is the audit ingestion surface used by the gRPC handler.
type AuditService interface {
	Submit(ctx context.Context, orgID, deviceID string, event *device.AuditEvent) (*device.AuditAck, error)
}

// UpdateService publishes the signed agent-release manifest.
type UpdateService interface {
	SignedManifest(ctx context.Context, orgID string) (*update.Signed, error)
}

// PresenceRecorder records device heartbeats so the admin portal can show
// which endpoints are currently online. It is optional: when nil the server
// simply skips heartbeat recording.
type PresenceRecorder interface {
	TouchDevice(ctx context.Context, orgID, deviceID string, seenAt time.Time) error
}

// DeviceServer implements DeviceService.
type DeviceServer struct {
	device.UnimplementedDeviceServiceServer
	enrollment EnrollmentService
	policy     PolicyService
	audit      AuditService
	updates    UpdateService
	hub        *connmgr.Hub
	presence   PresenceRecorder
}

// NewDeviceServer creates a DeviceServer.
func NewDeviceServer(enrollmentSvc EnrollmentService, policySvc PolicyService, auditSvc AuditService, hub *connmgr.Hub) *DeviceServer {
	return &DeviceServer{
		enrollment: enrollmentSvc,
		policy:     policySvc,
		audit:      auditSvc,
		hub:        hub,
	}
}

// WithPresence attaches a heartbeat recorder to the server. When attached,
// the policy stream records a heartbeat each time a device connects so the
// admin portal can distinguish online endpoints from stale ones.
func (s *DeviceServer) WithPresence(recorder PresenceRecorder) *DeviceServer {
	s.presence = recorder
	return s
}

// WithUpdates attaches the signed update-manifest publisher.
func (s *DeviceServer) WithUpdates(updates UpdateService) *DeviceServer {
	s.updates = updates
	return s
}

// Enroll handles bootstrap device enrollment. The enrollment token is the
// credential; a client certificate is optional but, when present, must belong
// to the same org as the token.
func (s *DeviceServer) Enroll(ctx context.Context, req *device.EnrollmentRequest) (*device.EnrollmentResponse, error) {
	authenticatedOrgID, _ := auth.ExtractOrgIDFromContext(ctx)
	resp, err := s.enrollment.Enroll(ctx, req, authenticatedOrgID)
	if err != nil {
		return nil, statusFromError("enroll", err)
	}
	return resp, nil
}

// RenewCertificate issues a replacement device certificate using the existing
// mTLS identity. Unlike bootstrap enrollment this RPC is never certificate-
// exempt: the caller must prove possession of the current device key.
func (s *DeviceServer) RenewCertificate(ctx context.Context, req *device.RenewCertificateRequest) (*device.RenewCertificateResponse, error) {
	orgID, deviceID, err := authenticatedIdentity(ctx)
	if err != nil {
		return nil, err
	}
	currentCert, err := auth.ExtractCertFromContext(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, "device certificate required for renewal")
	}

	resp, err := s.enrollment.RenewCertificate(ctx, req, orgID, deviceID, currentCert)
	if err != nil {
		return nil, statusFromError("renew_certificate", err)
	}
	return resp, nil
}

// GetUpdateManifest returns the signed agent release the organisation should
// run. Devices that are already current receive the same manifest and compare
// versions locally; the control plane does not track per-device versions.
func (s *DeviceServer) GetUpdateManifest(ctx context.Context, req *device.UpdateRequest) (*device.UpdateManifest, error) {
	orgID, _, err := authenticatedIdentity(ctx)
	if err != nil {
		return nil, err
	}
	if s.updates == nil {
		return nil, status.Error(codes.NotFound, "no update channel configured")
	}

	signed, err := s.updates.SignedManifest(ctx, orgID)
	if err != nil {
		return nil, statusFromError("get_update_manifest", err)
	}
	manifest := signed.Manifest
	return &device.UpdateManifest{
		Version:          manifest.Version,
		DownloadUrl:      manifest.DownloadURL,
		Sha256:           manifest.SHA256,
		SizeBytes:        manifest.SizeBytes,
		ReleasedAtUnix:   manifest.ReleasedAtUnix,
		Mandatory:        manifest.Mandatory,
		Notes:            manifest.Notes,
		Ed25519Signature: signed.Signature,
		SigningKeyId:     signed.SigningKeyID,
		Payload:          signed.Payload,
	}, nil
}

// GetPolicy returns a specific policy bundle for the authenticated org.
func (s *DeviceServer) GetPolicy(ctx context.Context, req *device.PolicyRequest) (*device.PolicyBundle, error) {
	orgID, err := auth.ExtractOrgIDFromContext(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, "org_id required")
	}
	if req.GetPolicyId() == "" {
		return nil, status.Error(codes.InvalidArgument, "policy_id required")
	}

	bundle, err := s.policy.Get(ctx, orgID, req.GetPolicyId(), req.GetVersionEpoch())
	if err != nil {
		return nil, statusFromError("get_policy", err)
	}
	return policyBundleProto(bundle), nil
}

// StreamPolicies streams all policy bundles assigned to the authenticated device.
// After sending the current assigned set, the stream stays open so the
// Connection Manager can push new bundles to the device in near real time
// (sub-60s). The handler owns the stream send loop; no goroutine may call
// stream.Send concurrently with it.
func (s *DeviceServer) StreamPolicies(req *device.PolicyStreamRequest, stream device.DeviceService_StreamPoliciesServer) error {
	orgID, err := auth.ExtractOrgIDFromContext(stream.Context())
	if err != nil {
		return status.Error(codes.Unauthenticated, "org_id required")
	}
	deviceID, err := auth.ExtractDeviceIDFromContext(stream.Context())
	if err != nil {
		return status.Error(codes.Unauthenticated, "device_id required")
	}

	// Deliver the compiled view of the editable rules plus this device's
	// overrides. A device that is already current receives nothing but keeps
	// the stream open for pushes.
	bundle, err := s.policy.CompiledForDevice(stream.Context(), orgID, deviceID)
	if err != nil {
		return statusFromError("stream_policies", err)
	}

	// Record a heartbeat for the connected device. A failure here must not
	// terminate the stream: presence tracking is advisory, and the device is
	// already authenticated and entitled to its policies.
	if s.presence != nil {
		if err := s.presence.TouchDevice(stream.Context(), orgID, deviceID, time.Now().UTC()); err != nil {
			log.Printf("presence: heartbeat for %s/%s failed: %v", orgID, deviceID, err)
		}
	}

	lastSentEpoch := req.GetLastVersionEpoch()
	if bundle != nil && bundle.VersionEpoch > lastSentEpoch {
		if err := stream.Send(policyBundleProto(bundle)); err != nil {
			return err
		}
		lastSentEpoch = bundle.VersionEpoch
	}

	// Rule edits live in a different process (the admin API), so this stream
	// cannot be woken by an in-process push. Poll the compiled revision and
	// resend when it advances; the connection-manager channel still handles
	// same-process pushes.
	refresh := time.NewTicker(policyRefreshInterval)
	defer refresh.Stop()

	var pushCh chan *policy.Bundle
	if s.hub != nil {
		pushCh = make(chan *policy.Bundle, 8)
		s.hub.Register(orgID, deviceID, pushCh)
		defer s.hub.UnregisterChannel(orgID, deviceID, pushCh)
	}

	for {
		select {
		case <-stream.Context().Done():
			return stream.Context().Err()
		case pushed := <-pushCh:
			if pushed == nil {
				continue
			}
			if err := stream.Send(policyBundleProto(pushed)); err != nil {
				return err
			}
			if pushed.VersionEpoch > lastSentEpoch {
				lastSentEpoch = pushed.VersionEpoch
			}
		case <-refresh.C:
			latest, err := s.policy.CompiledForDevice(stream.Context(), orgID, deviceID)
			if err != nil {
				// A transient database error must not drop the device off the
				// stream; keep the last good policy and retry on the next tick.
				log.Printf("grpc stream_policies refresh for %s/%s failed: %v", orgID, deviceID, err)
				continue
			}
			if latest == nil || latest.VersionEpoch <= lastSentEpoch {
				continue
			}
			if err := stream.Send(policyBundleProto(latest)); err != nil {
				return err
			}
			lastSentEpoch = latest.VersionEpoch
		}
	}
}

// PushBundle pushes a policy bundle to all connected devices in an org.
// Called when a new policy version is assigned.
func (s *DeviceServer) PushBundle(orgID string, bundle *policy.Bundle) {
	if s.hub != nil {
		s.hub.Notify(orgID, bundle)
	}
}

// SubmitAudit stores one audit event for the authenticated device. Request
// org_id/device_id fields are ignored to prevent cross-tenant spoofing.
func (s *DeviceServer) SubmitAudit(ctx context.Context, req *device.AuditEvent) (*device.AuditAck, error) {
	orgID, deviceID, err := authenticatedIdentity(ctx)
	if err != nil {
		return nil, err
	}

	ack, err := s.audit.Submit(ctx, orgID, deviceID, req)
	if err != nil {
		return nil, statusFromError("submit_audit", err)
	}
	return ack, nil
}

// StreamAudit ingests a client stream of audit events.
func (s *DeviceServer) StreamAudit(stream device.DeviceService_StreamAuditServer) error {
	orgID, deviceID, err := authenticatedIdentity(stream.Context())
	if err != nil {
		return err
	}

	var lastEventID string
	for {
		event, recvErr := stream.Recv()
		if errors.Is(recvErr, io.EOF) {
			return stream.SendAndClose(&device.AuditAck{
				EventId:  lastEventID,
				Accepted: true,
			})
		}
		if recvErr != nil {
			return recvErr
		}

		if _, err := s.audit.Submit(stream.Context(), orgID, deviceID, event); err != nil {
			return statusFromError("stream_audit", err)
		}
		lastEventID = event.GetEventId()
	}
}

func authenticatedIdentity(ctx context.Context) (string, string, error) {
	orgID, err := auth.ExtractOrgIDFromContext(ctx)
	if err != nil {
		return "", "", status.Error(codes.Unauthenticated, "org_id required")
	}
	deviceID, err := auth.ExtractDeviceIDFromContext(ctx)
	if err != nil {
		return "", "", status.Error(codes.Unauthenticated, "device_id required")
	}
	return orgID, deviceID, nil
}

func policyBundleProto(bundle *policy.Bundle) *device.PolicyBundle {
	return &device.PolicyBundle{
		PolicyId:         bundle.PolicyID,
		VersionEpoch:     bundle.VersionEpoch,
		Payload:          bundle.Payload,
		Ed25519Signature: bundle.Signature,
	}
}

// statusFromError maps domain errors to gRPC status without leaking database
// internals. The full error is logged server-side.
func statusFromError(operation string, err error) error {
	code := codes.Internal
	message := "internal error"

	switch {
	case errors.Is(err, enrollment.ErrInvalidRequest),
		errors.Is(err, policy.ErrInvalidRequest),
		errors.Is(err, audit.ErrInvalidRequest),
		errors.Is(err, update.ErrInvalidManifest),
		errors.Is(err, db.ErrInvalidArgument):
		code, message = codes.InvalidArgument, err.Error()

	case errors.Is(err, enrollment.ErrUnsupportedKey):
		code, message = codes.InvalidArgument, err.Error()

	case errors.Is(err, enrollment.ErrDenied),
		errors.Is(err, db.ErrUnauthenticated):
		code, message = codes.Unauthenticated, err.Error()

	case errors.Is(err, db.ErrNotFound), errors.Is(err, db.ErrDeviceNotFound), errors.Is(err, update.ErrNotFound):
		code, message = codes.NotFound, err.Error()

	case errors.Is(err, db.ErrConflict):
		code, message = codes.AlreadyExists, err.Error()

	case errors.Is(err, policy.ErrSignatureInvalid):
		code, message = codes.FailedPrecondition, "stored policy failed signature verification"

	case errors.Is(err, audit.ErrDeviceUnknown):
		code, message = codes.FailedPrecondition, err.Error()
	}

	log.Printf("grpc %s failed (%s): %v", operation, code, err)
	return status.Error(code, message)
}
