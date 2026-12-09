/** Shared API types. These mirror contracts/openapi/admin.yaml. */

/** Admin roles, ordered from least to most privileged. */
export type Role = 'viewer' | 'operator' | 'admin';

/** Fine-grained permissions returned by the session endpoint. */
export interface Permissions {
  'policies:view': boolean;
  'policies:create': boolean;
  'policies:push': boolean;
  'policies:delete': boolean;
  'devices:view': boolean;
  'devices:manage': boolean;
  'groups:view': boolean;
  'groups:manage': boolean;
  'groups:target': boolean;
  'audit:view': boolean;
  'tokens:manage': boolean;
  'org:manage': boolean;
}

/** The authenticated caller's session. */
export interface Session {
  org_id: string;
  role: Role;
  subject?: string;
  permissions: Permissions;
}

/** A policy version in the inventory listing. */
export interface PolicySummary {
  policy_id: string;
  version_epoch: number;
  description?: string;
  signing_key_id?: string;
  created_by?: string;
  payload_size: number;
  has_signature: boolean;
  status: 'active' | 'superseded';
}

/** A device in the inventory listing. */
export interface Device {
  device_id: string;
  common_name?: string;
  serial?: string;
  status: 'pending' | 'enrolled' | 'revoked' | 'decommissioned';
  presence: 'online' | 'offline' | 'unknown';
  group?: string;
  platform?: string;
  agent_version?: string;
  enrolled_at?: string;
  last_seen_at?: string;
  cert_not_after?: string;
  certificate_expiring: boolean;
  /** True when the certificate expires within 48 hours. */
  certificate_expiry_urgent?: boolean;
  /** True when the agent does not enforce policy on this device. */
  exempt?: boolean;
  /** Blocked attempts recorded for this device. */
  violation_count?: number;
}

/** An application allow/block rule. */
export interface ApplicationRule {
  id: string;
  name: string;
  process?: string;
  category?: string;
  allowed: boolean;
  /**
   * Code-signing publisher name. Together with `product` and `file_name` it
   * forms a WDAC publisher rule, which is far stronger than the process name
   * because a process name can be spoofed by any executable.
   */
  publisher?: string;
  /** Optional product name that narrows a publisher rule. */
  product?: string;
  /** Optional executable name that narrows a publisher rule. */
  file_name?: string;
  /** SHA-256 digest of the executable, lower-case hex. */
  hash?: string;
}

/** A removable-device allow/block rule. */
export interface ExternalDeviceRule {
  id: string;
  name: string;
  detail?: string;
  allowed: boolean;
}

/** A domain allow/block rule. Anything not listed is blocked by default. */
export interface DomainRule {
  domain: string;
  allowed: boolean;
  include_subdomains: boolean;
  note?: string;
}

/** The editable policy rules shown on the Policies page. */
export interface PolicyRules {
  revision: number;
  updated_at: string;
  default_domain_action: 'block' | 'allow';
  /**
   * When true the endpoints evaluate application control without blocking:
   * they report what they would have blocked and nothing stops. This is how a
   * new application-control policy is rolled out before it is enforced.
   */
  audit_only?: boolean;
  applications: ApplicationRule[];
  external_devices: ExternalDeviceRule[];
  domains: DomainRule[];
  /** The scope this document applies to ("global" or a device-group id). */
  scope?: string;
  /** True when the scope has no own document and inherits the global one. */
  inherited?: boolean;
}

/** A service from the built-in domain catalogue, with resolved states. */
export interface DomainCatalogEntry {
  id: string;
  name: string;
  category: string;
  domains: Array<{ domain: string; allowed: boolean; overridden: boolean }>;
}

/** A blocked (or allowed) attempt reported by an agent. */
export interface Violation {
  id: string;
  device_id: string;
  kind: 'domain' | 'application' | 'external_device';
  target: string;
  action: 'blocked' | 'allowed';
  timestamp: string;
  policy?: string;
}

/** Violation totals used by the dashboard and device report. */
export interface ViolationCounts {
  total: number;
  last_24h: number;
  domain: number;
  application: number;
  external_device: number;
}

/** Per-device policy overrides. */
export interface DevicePolicy {
  device_id: string;
  exempt: boolean;
  exempt_reason: string;
  domain_overrides: Record<string, boolean>;
}

/** The human-readable device report shown after clicking a device. */
export interface DeviceReport {
  device: Device;
  policy: DevicePolicy;
  violations: Violation[];
  counts: ViolationCounts;
  allowed_domains: string[];
  summary: string;
}

/** The severity levels an audit event can carry. */
export type AuditSeverity = 'info' | 'warning' | 'critical';

/** One immutable audit event with its tamper-evidence fields. */
export interface AuditEvent {
  event_id: string;
  device_id: string;
  event_type: string;
  timestamp: string;
  severity: AuditSeverity;
  summary: string;
  /** The human or service that caused the event. */
  actor?: string;
  /** The policy that was triggered. */
  policy?: string;
  /** The object the event acted on (domain, process, device). */
  target?: string;
  /** Hardware serial number for USB events. */
  serial_number?: string;
  /** What the endpoint did: "blocked" or "allowed". Enforcement events only. */
  action?: 'blocked' | 'allowed';
  /** Additional structured data (e.g. USB vendor/model for usb.* events). */
  metadata?: Record<string, unknown>;
  /** SHA-256 hash of the event payload. */
  event_hash?: string;
  /** Hash of the preceding event in the chain. */
  previous_hash?: string;
  /** The Merkle anchor root that currently covers the chain. */
  merkle_root?: string;
}

/** The response of the enrollment-token endpoint. */
export interface EnrollmentToken {
  jti: string;
  org_id: string;
  /** Device group the token places a newly enrolled device in. */
  group_id?: string;
  /** True for a reusable fleet deployment key. */
  reusable?: boolean;
  /** Maximum redemptions for a fleet key; omitted means unlimited. */
  max_uses?: number | null;
  /** Redemptions so far. */
  uses?: number;
  /** The single-line command the operator runs on the new endpoint. */
  command?: string;
  /** ISO timestamp after which the token expires. */
  expires_at?: string;
  /**
   * PEM Ed25519 policy-signing public key, returned with the token so the
   * console can embed it in the join code without a second round trip.
   */
  policy_signing_public_key?: string;
}

/** Material a join code needs to boot the agent with full verification. */
export interface EnrollmentConfig {
  org_id: string;
  /** PEM Ed25519 public key used to verify signed policy bundles. */
  policy_public_key: string;
  /** PEM CA bundle the agent pins instead of the system trust store. */
  server_ca_pem: string;
  /** Hex SHA-256 of one certificate in {@link server_ca_pem}. */
  server_ca_fingerprint: string;
  /** Non-fatal problems the console should show next to the command. */
  warnings: string[];
}

/** Lifecycle state of an enrollment token. */
export type EnrollmentTokenState =
  | 'active'
  | 'used'
  | 'expired'
  | 'revoked'
  | 'exhausted';

/** Poll result for an enrollment token. */
export interface EnrollmentTokenStatus {
  jti: string;
  org_id: string;
  status: EnrollmentTokenState;
  reusable?: boolean;
  max_uses?: number | null;
  uses?: number;
  group_id?: string;
  expires_at?: string;
  used_at?: string;
  last_used_at?: string;
  revoked_at?: string;
  /** The device that consumed the token, once one has. */
  device_id?: string;
  device_common_name?: string;
  device_group?: string;
}

/** The newest signed Merkle root that covers the organisation's audit chain. */
export interface AuditAnchor {
  /** Monotonic sequence number of the anchor. */
  seq: number;
  /** Hex-encoded Merkle root. */
  root: string;
  /** Hex-encoded signature over the root, when one was produced. */
  signature?: string;
  /** ISO timestamp of the anchor. */
  created_at: string;
}

/** The audit log response: the events plus the anchor that covers them. */
export interface AuditLog {
  events: AuditEvent[];
  /** The newest anchor root, or null when nothing has been anchored yet. */
  anchor?: AuditAnchor | null;
}

/** A node in the hierarchical device-group tree. */
export interface DeviceGroup {
  id: string;
  name: string;
  parent_id?: string;
  device_count: number;
  depth: number;
}

/** The lifecycle state of a registered storage device. */
export type USBStatus = 'pending' | 'approved' | 'blocked';

/** Where an approval applies: the whole org, one endpoint or one group. */
export type USBScope = 'global' | 'device' | 'group';

/** The access an approved drive receives. */
export type USBAccessMode = 'read_only' | 'read_write';

/**
 * A USB / external storage device in the approval registry.
 *
 * The hardware serial number is the identity: the same drive plugged into a
 * different endpoint is the same entry, so an admin approves it once.
 */
export interface USBDevice {
  id: string;
  /** The hardware serial number reported by the agent. */
  serial_number: string;
  vendor: string;
  model: string;
  capacity: string;
  /** Friendly name chosen by an admin. */
  label: string;
  access_mode: USBAccessMode;
  scope: USBScope;
  /** Device id or group id, depending on the scope. */
  scope_target: string;
  status: USBStatus;
  /** The endpoint the drive was first detected on. */
  detected_device_id: string;
  detected_at: string;
  decided_at: string;
  decided_by: string;
}

/** The registry listing plus its per-status counters. */
export interface USBDeviceList {
  devices: USBDevice[];
  counts: {
    pending: number;
    approved: number;
    blocked: number;
  };
}

/** One default peripheral rule (USB class behaviour). */
export interface PeripheralRule {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
}

/** The payload used to pre-register a serial number. */
export interface USBRegistration {
  serial_number: string;
  label?: string;
  access_mode?: USBAccessMode;
  scope?: USBScope;
  scope_target?: string;
  vendor?: string;
  model?: string;
  capacity?: string;
}

/** Aggregate dashboard figures. */
export interface Stats {
  total_devices: number;
  online_devices: number;
  offline_devices: number;
  total_policies: number;
  active_policies: number;
  total_groups: number;
  expiring_certificates: number;
  urgent_certificates?: number;
  device_presence: Record<string, number>;
  policy_status: Record<string, number>;
  latest_heartbeat?: string;
  violations_24h?: number;
  violations_total?: number;
  exempt_devices?: number;
}
