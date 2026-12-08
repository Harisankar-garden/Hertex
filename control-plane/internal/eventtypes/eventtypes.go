// Package eventtypes holds the vocabulary shared by the agent, the control
// plane and the console.
//
// These strings are a contract, not an implementation detail: the agent puts
// them on the events it submits, the control plane maps them onto the rows of
// the violations feed, and the console renders them. Keeping them in one leaf
// package means a rename cannot leave two halves of the system disagreeing.
package eventtypes

// The event types an endpoint agent submits.
const (
	// AgentEnrolled records a completed enrollment.
	AgentEnrolled = "agent.enrolled"
	// PolicyApplied records a policy bundle that was verified and committed.
	PolicyApplied = "policy.applied"
	// PolicyRejected records a bundle that failed verification.
	PolicyRejected = "policy.rejected"
	// PolicyExempt records an endpoint that is exempt from enforcement.
	PolicyExempt = "policy.exempt"
	// PolicyApplyFailed records an adapter failure and the rollback that followed.
	PolicyApplyFailed = "policy.apply_failed"
	// CertificateRenewed records a successful certificate renewal.
	CertificateRenewed = "certificate.renewed"
	// CertificateRenewalFailed records a failed certificate renewal.
	CertificateRenewalFailed = "certificate.renewal_failed"

	// DomainBlocked records a connection the network control refused.
	DomainBlocked = "domain.blocked"
	// ApplicationBlocked records an executable the application control refused.
	ApplicationBlocked = "application.blocked"
	// USBStorageDetected records a removable storage device the endpoint saw.
	USBStorageDetected = "usb.storage_detected"
)

// The actions an endpoint can take on a subject.
//
// The same pair is constrained by a CHECK constraint on app.violations.action,
// so the values are part of the database contract as well as the wire format.
const (
	// ActionBlocked means the control refused the subject.
	ActionBlocked = "blocked"
	// ActionAllowed means the control permitted the subject.
	ActionAllowed = "allowed"
)
