import { request, type RequestOptions } from './client';
import type {
  AuditLog,
  Device,
  DeviceGroup,
  DevicePolicy,
  DeviceReport,
  DomainCatalogEntry,
  EnrollmentConfig,
  EnrollmentToken,
  EnrollmentTokenStatus,
  PeripheralRule,
  PolicyRules,
  PolicySummary,
  Session,
  Stats,
  USBAccessMode,
  USBDevice,
  USBDeviceList,
  USBRegistration,
  USBScope,
  Violation,
  ViolationCounts,
} from './types';

/**
 * Endpoint bindings for the admin API.
 *
 * Every function takes an optional AbortSignal so React effects can cancel
 * in-flight requests when the component unmounts or the filters change.
 */

/** Fetches the caller's session and effective permissions. */
export function fetchSession(options: RequestOptions = {}): Promise<Session> {
  return request<Session>('/session', options);
}

/** Fetches aggregate dashboard figures. */
export function fetchStats(options: RequestOptions = {}): Promise<Stats> {
  return request<Stats>('/stats', options);
}

/** Fetches every policy version for the organisation. */
export async function fetchPolicies(
  options: RequestOptions = {},
): Promise<PolicySummary[]> {
  const body = await request<{ policies: PolicySummary[] }>('/policies', options);
  return body.policies ?? [];
}

/** Fetches a single policy version. */
export function fetchPolicy(
  policyId: string,
  versionEpoch?: number,
  options: RequestOptions = {},
): Promise<PolicySummary> {
  const suffix = versionEpoch ? `/${versionEpoch}` : '';
  return request<PolicySummary>(
    `/policies/${encodeURIComponent(policyId)}${suffix}`,
    options,
  );
}

/** Fetches every enrolled device for the organisation. */
export async function fetchDevices(options: RequestOptions = {}): Promise<Device[]> {
  const body = await request<{ devices: Device[] }>('/devices', options);
  return body.devices ?? [];
}

/** Fetches the hierarchical device groups for the organisation. */
export async function fetchGroups(
  options: RequestOptions = {},
): Promise<DeviceGroup[]> {
  const body = await request<{ groups: DeviceGroup[] }>('/groups', options);
  return body.groups ?? [];
}

/** The scope a rule document applies to. "global" is the organisation default. */
export const GLOBAL_SCOPE = 'global';

/**
 * Fetches the editable policy rules for one scope.
 *
 * A device-group scope inherits the global document until it has its own.
 */
export function fetchPolicyRules(
  scope: string = GLOBAL_SCOPE,
  options: RequestOptions = {},
): Promise<PolicyRules> {
  return request<PolicyRules>(
    `/policy-rules?scope=${encodeURIComponent(scope)}`,
    options,
  );
}

/** Saves the full policy rules document for one scope. */
export function savePolicyRules(
  scope: string,
  rules: Pick<
    PolicyRules,
    | 'applications'
    | 'external_devices'
    | 'domains'
    | 'default_domain_action'
    | 'audit_only'
  >,
  options: RequestOptions = {},
): Promise<PolicyRules> {
  return request<PolicyRules>(
    `/policy-rules?scope=${encodeURIComponent(scope)}`,
    {
      ...options,
      method: 'PUT',
      body: rules,
    },
  );
}

/** Searches the built-in domain catalogue (e.g. "whatsapp"). */
export async function searchDomains(
  query: string,
  options: RequestOptions & { scope?: string } = {},
): Promise<DomainCatalogEntry[]> {
  const { scope = GLOBAL_SCOPE, ...requestOptions } = options;
  const params = new URLSearchParams({ q: query, scope });
  const body = await request<{ services: DomainCatalogEntry[] }>(
    `/domain-catalog?${params.toString()}`,
    requestOptions,
  );
  return body.services ?? [];
}

/** Fetches recent policy violations. */
export async function fetchViolations(
  filters: { deviceId?: string; limit?: number } = {},
  options: RequestOptions = {},
): Promise<{ violations: Violation[]; counts: ViolationCounts }> {
  const params = new URLSearchParams();
  if (filters.deviceId) params.set('device_id', filters.deviceId);
  if (filters.limit) params.set('limit', String(filters.limit));
  const suffix = params.toString() ? `?${params.toString()}` : '';
  return request<{ violations: Violation[]; counts: ViolationCounts }>(
    `/violations${suffix}`,
    options,
  );
}

/** Fetches the readable report for a single device. */
export function fetchDeviceReport(
  deviceId: string,
  options: RequestOptions = {},
): Promise<DeviceReport> {
  return request<DeviceReport>(
    `/devices/${encodeURIComponent(deviceId)}/report`,
    options,
  );
}

/** Saves a device's exemption flag and per-device domain overrides. */
export function saveDevicePolicy(
  deviceId: string,
  policy: Pick<DevicePolicy, 'exempt' | 'exempt_reason' | 'domain_overrides'>,
  options: RequestOptions = {},
): Promise<DevicePolicy> {
  return request<DevicePolicy>(
    `/devices/${encodeURIComponent(deviceId)}/policy`,
    { ...options, method: 'PUT', body: policy },
  );
}

/** Fetches the immutable audit trail and the newest Merkle anchor. */
export async function fetchAudit(options: RequestOptions = {}): Promise<AuditLog> {
  const body = await request<AuditLog>('/audit', options);
  return { events: body.events ?? [], anchor: body.anchor ?? null };
}

/** Issues a single-use enrollment token for a new endpoint. */
/** Creates an enrollment token (single-use or a reusable fleet key). */
export function createEnrollmentToken(
  payload: {
    device_hint?: string;
    ttl_seconds?: number;
    group_id?: string;
    reusable?: boolean;
    max_uses?: number;
  } = {},
  options: RequestOptions = {},
): Promise<EnrollmentToken> {
  return request<EnrollmentToken>('/enrollment-tokens', {
    ...options,
    method: 'POST',
    body: { jti: generateJTI(), ttl_seconds: 900, ...payload },
  });
}

/** Fetches the policy key and CA a join code must carry. */
export function fetchEnrollmentConfig(
  options: RequestOptions = {},
): Promise<EnrollmentConfig> {
  return request<EnrollmentConfig>('/enrollment-config', options);
}

/** Polls a token's lifecycle state and the device it enrolled. */
export function fetchEnrollmentTokenStatus(
  jti: string,
  options: RequestOptions = {},
): Promise<EnrollmentTokenStatus> {
  return request<EnrollmentTokenStatus>(`/enrollment-tokens/${encodeURIComponent(jti)}`, options);
}

/** Revokes a token immediately, including a reusable fleet key. */
export function revokeEnrollmentToken(
  jti: string,
  options: RequestOptions = {},
): Promise<{ jti: string; status: string }> {
  return request<{ jti: string; status: string }>(
    `/enrollment-tokens/${encodeURIComponent(jti)}/revoke`,
    { ...options, method: 'POST' },
  );
}

/** Creates a device group. */
export function createGroup(
  group: { id: string; name: string; parent_id?: string },
  options: RequestOptions = {},
): Promise<DeviceGroup> {
  return request<DeviceGroup>('/groups', {
    ...options,
    method: 'POST',
    body: group,
  });
}

/**
 * Fetches the USB / external storage registry with its status counters.
 *
 * The registry is the source of truth for approvals: an entry is created when
 * an agent reports a new hardware serial number and is decided by an admin.
 */
export async function fetchUSBDevices(
  options: RequestOptions = {},
): Promise<USBDeviceList> {
  const body = await request<USBDeviceList>('/usb-devices', options);
  return {
    devices: body.devices ?? [],
    counts: body.counts ?? { pending: 0, approved: 0, blocked: 0 },
  };
}

/** Pre-registers a hardware serial number so it can be approved later. */
export function createUSBDevice(
  registration: USBRegistration,
  options: RequestOptions = {},
): Promise<USBDevice> {
  return request<USBDevice>('/usb-devices', {
    ...options,
    method: 'POST',
    body: registration,
  });
}

/** Approves a serial number, optionally narrowing the scope or access mode. */
export function approveUSBDevice(
  id: string,
  decision: {
    access_mode?: USBAccessMode;
    scope?: USBScope;
    scope_target?: string;
  } = {},
  options: RequestOptions = {},
): Promise<USBDevice> {
  return request<USBDevice>(
    `/usb-devices/${encodeURIComponent(id)}/approve`,
    { ...options, method: 'POST', body: decision },
  );
}

/** Blocks a serial number. */
export function blockUSBDevice(
  id: string,
  options: RequestOptions = {},
): Promise<USBDevice> {
  return request<USBDevice>(
    `/usb-devices/${encodeURIComponent(id)}/block`,
    { ...options, method: 'POST', body: {} },
  );
}

/** Revokes a previous approval, sending the drive back to pending. */
export function revokeUSBDevice(
  id: string,
  options: RequestOptions = {},
): Promise<USBDevice> {
  return request<USBDevice>(
    `/usb-devices/${encodeURIComponent(id)}/revoke`,
    { ...options, method: 'POST', body: {} },
  );
}

/** Fetches the default peripheral rules (USB class behaviour). */
export async function fetchPeripheralRules(
  options: RequestOptions = {},
): Promise<PeripheralRule[]> {
  const body = await request<{ rules: PeripheralRule[] }>(
    '/peripheral-rules',
    options,
  );
  return body.rules ?? [];
}

/** Saves the default peripheral rules. */
export async function savePeripheralRules(
  rules: PeripheralRule[],
  options: RequestOptions = {},
): Promise<PeripheralRule[]> {
  const body = await request<{ rules: PeripheralRule[] }>('/peripheral-rules', {
    ...options,
    method: 'PUT',
    body: { rules },
  });
  return body.rules ?? [];
}

/**
 * Generates the random identifier used as the one-time enrollment token.
 *
 * The token is a bearer secret for a single enrollment, so it is generated in
 * the browser and never reused.
 */
function generateJTI(): string {
  const random = Math.random().toString(36).slice(2, 10);
  const time = Date.now().toString(36).toUpperCase();
  return `ESP-${time}-${random.toUpperCase()}`;
}
