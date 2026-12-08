#!/usr/bin/env node
/**
 * Development mock for the control-plane admin API.
 *
 * It implements the read-only endpoints consumed by the admin portal with
 * deterministic, realistic data so the UI can be developed and reviewed
 * without a running PostgreSQL instance or gateway.
 *
 * Usage:
 *   node mock-server.mjs [--port 8080]
 *
 * The Vite dev server proxies /v1/admin to this server (see vite.config.ts).
 * It is a development aid only — never expose it outside localhost.
 */
import { createServer } from 'node:http';
import { randomUUID } from 'node:crypto';

const portArgument = process.argv.indexOf('--port');
const PORT = portArgument > -1 ? Number(process.argv[portArgument + 1]) : 8080;
const ORG_ID = '11111111-1111-4111-8111-111111111111';

const minutesAgo = (minutes) =>
  new Date(Date.now() - minutes * 60_000).toISOString();
const daysAgo = (days) => new Date(Date.now() - days * 86_400_000).toISOString();

const POLICIES = [
  {
    policy_id: 'baseline-security',
    version_epoch: 7,
    description: 'Baseline endpoint hardening profile',
    signing_key_id: 'policy-signing-acme',
    created_by: 'admin@acme.example',
    payload_size: 4096,
    has_signature: true,
    status: 'active',
  },
  {
    policy_id: 'baseline-security',
    version_epoch: 6,
    description: 'Baseline endpoint hardening profile',
    signing_key_id: 'policy-signing-acme',
    created_by: 'admin@acme.example',
    payload_size: 3968,
    has_signature: true,
    status: 'superseded',
  },
  {
    policy_id: 'network-allowlist',
    version_epoch: 12,
    description: 'Permitted egress destinations',
    signing_key_id: 'policy-signing-acme',
    created_by: 'ops@acme.example',
    payload_size: 8192,
    has_signature: true,
    status: 'active',
  },
  {
    policy_id: 'usb-write-protect',
    version_epoch: 3,
    description: 'Block removable storage writes',
    signing_key_id: 'policy-signing-acme',
    created_by: 'ops@acme.example',
    payload_size: 2048,
    has_signature: true,
    status: 'active',
  },
  {
    policy_id: 'wdac-app-control',
    version_epoch: 5,
    description: 'Windows Defender Application Control policy',
    signing_key_id: 'policy-signing-acme',
    created_by: 'security@acme.example',
    payload_size: 16384,
    has_signature: true,
    status: 'active',
  },
  {
    policy_id: 'legacy-dlp',
    version_epoch: 2,
    description: 'Retired data-loss prevention profile',
    signing_key_id: 'policy-signing-legacy',
    created_by: 'security@acme.example',
    payload_size: 1024,
    has_signature: false,
    status: 'superseded',
  },
];

const DEVICES = [
  {
    device_id: 'LAPTOP-DEV-042',
    common_name: 'dev-042.acme.example',
    serial: 'CN-DEV-042',
    status: 'enrolled',
    presence: 'online',
    group: 'eng-laptops',
    platform: 'Windows 11 23H2',
    agent_version: '1.4.0',
    enrolled_at: daysAgo(240),
    last_seen_at: minutesAgo(1),
    cert_not_after: daysAgo(-300),
    certificate_expiring: false,
    certificate_expiry_urgent: false,
  },
  {
    device_id: 'DESKTOP-FIN-019',
    common_name: 'fin-019.acme.example',
    serial: 'CN-FIN-019',
    status: 'enrolled',
    presence: 'online',
    group: 'finance',
    platform: 'Windows 11 23H2',
    agent_version: '1.4.0',
    enrolled_at: daysAgo(180),
    last_seen_at: minutesAgo(3),
    cert_not_after: daysAgo(-42),
    certificate_expiring: true,
    certificate_expiry_urgent: false,
  },
  {
    device_id: 'LAPTOP-ENG-108',
    common_name: 'eng-108.acme.example',
    serial: 'CN-ENG-108',
    status: 'enrolled',
    presence: 'offline',
    group: 'engineering',
    platform: 'Windows 10 22H2',
    agent_version: '1.3.2',
    enrolled_at: daysAgo(410),
    last_seen_at: minutesAgo(9),
    cert_not_after: daysAgo(-120),
    certificate_expiring: false,
    certificate_expiry_urgent: false,
  },
  {
    device_id: 'SERVER-PROD-003',
    common_name: 'prod-003.acme.example',
    serial: 'CN-PROD-003',
    status: 'enrolled',
    presence: 'online',
    group: 'infrastructure',
    platform: 'Windows Server 2022',
    agent_version: '1.4.0',
    enrolled_at: daysAgo(520),
    last_seen_at: minutesAgo(0),
    cert_not_after: daysAgo(-1),
    certificate_expiring: true,
    certificate_expiry_urgent: true,
  },
  {
    device_id: 'LAPTOP-SALES-077',
    common_name: 'sales-077.acme.example',
    serial: 'CN-SALES-077',
    status: 'enrolled',
    presence: 'unknown',
    group: 'sales',
    platform: 'Windows 11 24H2',
    agent_version: '1.2.9',
    enrolled_at: daysAgo(95),
    last_seen_at: daysAgo(2),
    cert_not_after: daysAgo(-200),
    certificate_expiring: false,
    certificate_expiry_urgent: false,
  },
  {
    device_id: 'KIOSK-REC-011',
    common_name: 'rec-011.acme.example',
    serial: 'CN-REC-011',
    status: 'pending',
    presence: 'unknown',
    group: '',
    platform: '',
    agent_version: '',
    enrolled_at: daysAgo(1),
    last_seen_at: '',
    cert_not_after: '',
    certificate_expiring: false,
    certificate_expiry_urgent: false,
  },
];

const GROUPS = [
  { id: 'root', name: 'All Devices', parent_id: '', device_count: 0, depth: 0 },
  { id: 'engineering', name: 'Engineering', parent_id: 'root', device_count: 1, depth: 1 },
  { id: 'eng-laptops', name: 'Eng Laptops', parent_id: 'engineering', device_count: 1, depth: 2 },
  { id: 'eng-desktops', name: 'Eng Desktops', parent_id: 'engineering', device_count: 0, depth: 2 },
  { id: 'finance', name: 'Finance', parent_id: 'root', device_count: 1, depth: 1 },
  { id: 'sales', name: 'Sales', parent_id: 'root', device_count: 1, depth: 1 },
  { id: 'infrastructure', name: 'Infrastructure', parent_id: 'root', device_count: 1, depth: 1 },
];

const PERMISSIONS = {
  viewer: {
    'policies:view': true,
    'policies:create': false,
    'policies:push': false,
    'policies:delete': false,
    'devices:view': true,
    'devices:manage': false,
    'groups:view': true,
    'groups:manage': false,
    'groups:target': false,
    'audit:view': true,
    'tokens:manage': false,
    'org:manage': false,
  },
  operator: {
    'policies:view': true,
    'policies:create': true,
    'policies:push': true,
    'policies:delete': false,
    'devices:view': true,
    'devices:manage': true,
    'groups:view': true,
    'groups:manage': true,
    'groups:target': true,
    'audit:view': true,
    'tokens:manage': false,
    'org:manage': false,
  },
  admin: {
    'policies:view': true,
    'policies:create': true,
    'policies:push': true,
    'policies:delete': true,
    'devices:view': true,
    'devices:manage': true,
    'groups:view': true,
    'groups:manage': true,
    'groups:target': true,
    'audit:view': true,
    'tokens:manage': true,
    'org:manage': true,
  },
};

/** The newest signed Merkle root that covers the audit chain. */
const AUDIT_ANCHOR = {
  seq: 42,
  root: '8f14e45fceea167a5a36dedd4bea2543f8b9a3f2c1d0e6b7a8c9d0e1f2a3b4c5',
  signature:
    'ed25519:3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b',
  created_at: minutesAgo(12),
};

const AUDIT_EVENTS = [
  {
    event_id: 'evt-01J8Z9K2',
    device_id: 'SERVER-PROD-003',
    event_type: 'tamper.binary_hash_mismatch',
    timestamp: minutesAgo(2),
    severity: 'critical',
    summary: 'Tamper alert: protected binary hash mismatch',
    actor: 'endpoint-agent',
    policy: 'wdac-app-control',
    target: 'C:\\Program Files\\Acme\\guard.exe',
    event_hash: 'a3f1c8e29b7d40561fa8c3d9e2b47f0851c6a2d3e4f5b6c7d8e9f0a1b2c3d4e5',
    previous_hash: 'b4e2d9f30c8e51672fb9d4eaf3c58f1962d7b3e4f5a6c7d8e9f0a1b2c3d4e5f6',
    merkle_root: AUDIT_ANCHOR.root,
  },
  {
    event_id: 'evt-01J8Z9K1',
    device_id: 'DESKTOP-FIN-019',
    event_type: 'enforcement.usb_write_blocked',
    timestamp: minutesAgo(7),
    severity: 'warning',
    summary: 'USB write operation blocked by policy',
    actor: 'endpoint-agent',
    policy: 'usb-write-protect',
    target: 'USB mass storage (SanDisk 32GB)',
    event_hash: 'c5d3e9f41d9f62783a0c5e4fb0d69f2073e8c4f5a6b7c8d9e0f1a2b3c4d5e6f7',
    previous_hash: 'd6e4f0a52e0a73894b1d6f50c1e7a3084f9d5a6b7c8d9e0f1a2b3c4d5e6f7a8',
    merkle_root: AUDIT_ANCHOR.root,
  },
  {
    event_id: 'evt-01J8Z9JZ',
    device_id: 'LAPTOP-DEV-042',
    event_type: 'policy.applied',
    timestamp: minutesAgo(14),
    severity: 'info',
    summary: 'Policy baseline-security v7 applied',
    actor: 'admin@acme.example',
    policy: 'baseline-security',
    target: 'LAPTOP-DEV-042',
    event_hash: 'e7f5a1b63f1b849a5c2e7f61d2f8b4195a0e6b7c8d9e0f1a2b3c4d5e6f7a8b9',
    previous_hash: 'f8a6b2c74a2c95ab6d3f8072e3a9c520a6b1f7c8d9e0f1a2b3c4d5e6f7a8b9c0',
    merkle_root: AUDIT_ANCHOR.root,
  },
  {
    event_id: 'evt-01J8Z9KA',
    device_id: 'DESKTOP-FIN-019',
    event_type: 'usb.storage_detected',
    timestamp: minutesAgo(15),
    severity: 'info',
    summary: 'USB storage 4C530001290814112345 detected',
    actor: 'endpoint-agent',
    policy: 'usb-registry',
    target: '4C530001290814112345',
    serial_number: '4C530001290814112345',
    metadata: { vendor: 'SanDisk', model: 'Ultra USB 3.0', capacity: '32 GB' },
    event_hash: 'a91d7c42e5b6083f1a2d4c6b8e0f2a4c6d8e0f2a4c6d8e0f2a4c6d8e0f2a4c6d',
    previous_hash: 'b02e8d53f6c71940b1b3e5d7c9f1a3b5d7e9f1a3b5d7e9f1a3b5d7e9f1a3b5d7e',
    merkle_root: AUDIT_ANCHOR.root,
  },
  {
    event_id: 'evt-01J8Z9JY',
    device_id: 'SERVER-PROD-003',
    event_type: 'certificate.renewed',
    timestamp: minutesAgo(31),
    severity: 'info',
    summary: 'Device certificate renewed',
    actor: 'endpoint-agent',
    policy: 'device-mtls',
    target: 'SERVER-PROD-003',
    event_hash: '09b7c3d85b3da6bc7e4a9183f4bad631b7c2a8d9e0f1a2b3c4d5e6f7a8b9c0d1',
    previous_hash: '1ac8d4e96c4eb7cd8f5b0294a5cbe742c8d3b9e0f1a2b3c4d5e6f7a8b9c0d1e2',
    merkle_root: AUDIT_ANCHOR.root,
  },
  {
    event_id: 'evt-01J8Z9JX',
    device_id: 'LAPTOP-SALES-077',
    event_type: 'agent.offline_ttl_warning',
    timestamp: minutesAgo(58),
    severity: 'warning',
    summary: 'Offline policy TTL below 14 days',
    actor: 'control-plane',
    policy: 'baseline-security',
    target: 'LAPTOP-SALES-077',
    event_hash: '2bd9e5fa7d5fc8de906c13a5b6df853d9e4c0f1a2b3c4d5e6f7a8b9c0d1e2f3',
    previous_hash: '3ceaf60b8e60d9efa17d24b6c7e0964aeaf5d1a2b3c4d5e6f7a8b9c0d1e2f304',
    merkle_root: AUDIT_ANCHOR.root,
  },
];

/**
 * A small built-in catalogue of popular services and their related domains.
 * Default-deny means an admin only has to allow the services a team needs.
 */
const DOMAIN_CATALOG = [
  { id: 'whatsapp', name: 'WhatsApp', category: 'Messaging', domains: ['whatsapp.com', 'web.whatsapp.com', 'whatsapp.net', 'static.whatsapp.net', 'mmg.whatsapp.net', 'whatsapp.org'] },
  { id: 'telegram', name: 'Telegram', category: 'Messaging', domains: ['telegram.org', 'web.telegram.org', 't.me', 'telegram.me'] },
  { id: 'discord', name: 'Discord', category: 'Messaging', domains: ['discord.com', 'discord.gg', 'discordapp.com', 'discordapp.net'] },
  { id: 'facebook', name: 'Facebook', category: 'Social', domains: ['facebook.com', 'www.facebook.com', 'm.facebook.com', 'messenger.com', 'fbcdn.net'] },
  { id: 'instagram', name: 'Instagram', category: 'Social', domains: ['instagram.com', 'www.instagram.com', 'cdninstagram.com', 'ig.me'] },
  { id: 'tiktok', name: 'TikTok', category: 'Social', domains: ['tiktok.com', 'www.tiktok.com', 'tiktokcdn.com', 'tiktokv.com'] },
  { id: 'youtube', name: 'YouTube', category: 'Video', domains: ['youtube.com', 'www.youtube.com', 'm.youtube.com', 'youtu.be', 'googlevideo.com', 'ytimg.com'] },
  { id: 'netflix', name: 'Netflix', category: 'Video', domains: ['netflix.com', 'www.netflix.com', 'nflxvideo.net', 'nflximg.net'] },
  { id: 'spotify', name: 'Spotify', category: 'Music', domains: ['spotify.com', 'open.spotify.com', 'scdn.co', 'spotifycdn.com'] },
  { id: 'twitter', name: 'X (Twitter)', category: 'Social', domains: ['x.com', 'twitter.com', 't.co', 'twimg.com'] },
  { id: 'gmail', name: 'Gmail', category: 'Productivity', domains: ['gmail.com', 'mail.google.com', 'googlemail.com'] },
  { id: 'github', name: 'GitHub', category: 'Development', domains: ['github.com', 'api.github.com', 'githubusercontent.com', 'githubassets.com'] },
  { id: 'chatgpt', name: 'ChatGPT', category: 'AI tools', domains: ['chatgpt.com', 'chat.openai.com', 'openai.com', 'oaistatic.com', 'oaiusercontent.com'] },
  { id: 'zoom', name: 'Zoom', category: 'Meetings', domains: ['zoom.us', 'zoom.com', 'zoomgov.com'] },
  { id: 'teams', name: 'Microsoft Teams', category: 'Meetings', domains: ['teams.microsoft.com', 'teams.live.com'] },
  { id: 'steam', name: 'Steam', category: 'Gaming', domains: ['steampowered.com', 'store.steampowered.com', 'steamcommunity.com', 'steamstatic.com'] },
];

/** Mutable policy rules. The portal edits these through PUT /policy-rules. */
const POLICY_RULES = {
  revision: 12,
  updated_at: minutesAgo(35),
  default_domain_action: 'block',
  applications: [
    { id: 'chrome', name: 'Google Chrome', process: 'chrome.exe', category: 'Browser', allowed: true },
    { id: 'edge', name: 'Microsoft Edge', process: 'msedge.exe', category: 'Browser', allowed: true },
    { id: 'teams', name: 'Microsoft Teams', process: 'Teams.exe', category: 'Meetings', allowed: true },
    { id: 'vscode', name: 'Visual Studio Code', process: 'Code.exe', category: 'Development', allowed: true },
    { id: 'whatsapp-desktop', name: 'WhatsApp Desktop', process: 'WhatsApp.exe', category: 'Messaging', allowed: false },
    { id: 'telegram-desktop', name: 'Telegram Desktop', process: 'Telegram.exe', category: 'Messaging', allowed: false },
    { id: 'qbittorrent', name: 'qBittorrent', process: 'qbittorrent.exe', category: 'File sharing', allowed: false },
    { id: 'steam', name: 'Steam', process: 'steam.exe', category: 'Gaming', allowed: false },
  ],
  external_devices: [
    { id: 'usb-storage', name: 'USB flash drives', detail: 'Mass storage devices', allowed: false },
    { id: 'usb-write', name: 'USB write access', detail: 'Writes to removable media', allowed: false },
    { id: 'usb-keyboard', name: 'USB keyboards', detail: 'HID input devices', allowed: true },
    { id: 'usb-printer', name: 'USB printers', detail: 'Printers and scanners', allowed: true },
    { id: 'bluetooth', name: 'Bluetooth transfers', detail: 'File transfer over Bluetooth', allowed: false },
    { id: 'optical', name: 'Optical drives', detail: 'CD/DVD writers', allowed: true },
  ],
  domains: [
    { domain: 'google.com', allowed: true, include_subdomains: true, note: 'Search and Workspace' },
    { domain: 'microsoft.com', allowed: true, include_subdomains: true, note: 'Microsoft 365' },
    { domain: 'github.com', allowed: true, include_subdomains: true, note: 'Source control' },
    { domain: 'slack.com', allowed: true, include_subdomains: true, note: 'Team chat' },
    { domain: 'zoom.us', allowed: true, include_subdomains: true, note: 'Meetings' },
    { domain: 'whatsapp.com', allowed: false, include_subdomains: true, note: 'Blocked by security team' },
    { domain: 'tiktok.com', allowed: false, include_subdomains: true, note: 'Blocked by security team' },
    { domain: 'facebook.com', allowed: false, include_subdomains: true, note: 'Blocked by security team' },
  ],
};

/**
 * Rule documents saved for a device-group scope.
 *
 * A group without its own document inherits the global one, exactly like the
 * control plane does.
 */
const SCOPED_RULES = {};

/** The rule document that applies to a scope. */
function rulesFor(scope = 'global') {
  const own = SCOPED_RULES[scope];
  if (own) return { ...own, scope, inherited: false };
  return { ...POLICY_RULES, scope, inherited: scope !== 'global' };
}

/** Per-device overrides. `exempt` means the agent does not enforce policy. */
const DEVICE_POLICIES = {
  'LAPTOP-DEV-042': { device_id: 'LAPTOP-DEV-042', exempt: false, exempt_reason: '', domain_overrides: {} },
  'DESKTOP-FIN-019': { device_id: 'DESKTOP-FIN-019', exempt: false, exempt_reason: '', domain_overrides: { 'whatsapp.com': true } },
  'LAPTOP-ENG-108': { device_id: 'LAPTOP-ENG-108', exempt: false, exempt_reason: '', domain_overrides: { 'github.com': true, 'stackoverflow.com': true } },
  'SERVER-PROD-003': { device_id: 'SERVER-PROD-003', exempt: true, exempt_reason: 'Administrator workstation', domain_overrides: {} },
  'LAPTOP-SALES-077': { device_id: 'LAPTOP-SALES-077', exempt: false, exempt_reason: '', domain_overrides: {} },
  'KIOSK-REC-011': { device_id: 'KIOSK-REC-011', exempt: false, exempt_reason: '', domain_overrides: {} },
};

/** Blocked attempts reported by agents. */
const VIOLATIONS = [
  { id: 'vio-1001', device_id: 'LAPTOP-DEV-042', kind: 'domain', target: 'web.whatsapp.com', action: 'blocked', timestamp: minutesAgo(4), policy: 'restricted-domains' },
  { id: 'vio-1002', device_id: 'LAPTOP-DEV-042', kind: 'domain', target: 'www.tiktok.com', action: 'blocked', timestamp: minutesAgo(12), policy: 'restricted-domains' },
  { id: 'vio-1003', device_id: 'DESKTOP-FIN-019', kind: 'external_device', target: 'USB mass storage (SanDisk 32GB)', action: 'blocked', timestamp: minutesAgo(7), policy: 'usb-write-protect' },
  { id: 'vio-1004', device_id: 'LAPTOP-ENG-108', kind: 'application', target: 'Telegram.exe', action: 'blocked', timestamp: minutesAgo(21), policy: 'application-control' },
  { id: 'vio-1005', device_id: 'DESKTOP-FIN-019', kind: 'domain', target: 'www.facebook.com', action: 'blocked', timestamp: minutesAgo(28), policy: 'restricted-domains' },
  { id: 'vio-1006', device_id: 'LAPTOP-SALES-077', kind: 'domain', target: 'web.telegram.org', action: 'blocked', timestamp: minutesAgo(35), policy: 'restricted-domains' },
  { id: 'vio-1007', device_id: 'LAPTOP-DEV-042', kind: 'application', target: 'qbittorrent.exe', action: 'blocked', timestamp: minutesAgo(44), policy: 'application-control' },
  { id: 'vio-1008', device_id: 'LAPTOP-ENG-108', kind: 'external_device', target: 'Bluetooth transfer from Pixel 8', action: 'blocked', timestamp: minutesAgo(58), policy: 'external-devices' },
  { id: 'vio-1009', device_id: 'DESKTOP-FIN-019', kind: 'domain', target: 'static.whatsapp.net', action: 'blocked', timestamp: minutesAgo(66), policy: 'restricted-domains' },
  { id: 'vio-1010', device_id: 'LAPTOP-SALES-077', kind: 'application', target: 'Steam.exe', action: 'blocked', timestamp: minutesAgo(90), policy: 'application-control' },
  { id: 'vio-1011', device_id: 'LAPTOP-DEV-042', kind: 'domain', target: 'discord.com', action: 'blocked', timestamp: minutesAgo(130), policy: 'restricted-domains' },
  { id: 'vio-1012', device_id: 'DESKTOP-FIN-019', kind: 'external_device', target: 'USB mass storage (Kingston 64GB)', action: 'blocked', timestamp: minutesAgo(180), policy: 'usb-write-protect' },
  { id: 'vio-1013', device_id: 'LAPTOP-DEV-042', kind: 'domain', target: 'cdninstagram.com', action: 'blocked', timestamp: minutesAgo(240), policy: 'restricted-domains' },
  { id: 'vio-1014', device_id: 'LAPTOP-ENG-108', kind: 'domain', target: 'www.youtube.com', action: 'allowed', timestamp: minutesAgo(300), policy: 'restricted-domains' },
];

/** USB / External Storage Registry */
const USB_DEVICES = [
  {
    id: 'usb-001',
    serial_number: '4C530001290814112345',
    vendor: 'SanDisk',
    model: 'Ultra USB 3.0',
    capacity: '32 GB',
    label: 'SanDisk Ultra USB 3.0 · 32GB',
    access_mode: 'read_only',
    scope: 'global',
    scope_target: '',
    status: 'pending',
    detected_device_id: 'DESKTOP-FIN-019',
    detected_at: minutesAgo(15),
    decided_at: '',
    decided_by: '',
  },
  {
    id: 'usb-002',
    serial_number: 'S4EWNX0R123456',
    vendor: 'Samsung',
    model: 'T7 Portable SSD',
    capacity: '1 TB',
    label: 'Samsung T7 Portable SSD · 1TB',
    access_mode: 'read_write',
    scope: 'global',
    scope_target: '',
    status: 'pending',
    detected_device_id: 'LAPTOP-DEV-042',
    detected_at: minutesAgo(45),
    decided_at: '',
    decided_by: '',
  },
  {
    id: 'usb-003',
    serial_number: 'E0D55EA6F1A2B3C4',
    vendor: 'Kingston',
    model: 'DataTraveler',
    capacity: '64 GB',
    label: 'Kingston DataTraveler · 64GB',
    access_mode: 'read_only',
    scope: 'global',
    scope_target: '',
    status: 'approved',
    detected_device_id: 'LAPTOP-ENG-108',
    detected_at: minutesAgo(120),
    decided_at: minutesAgo(100),
    decided_by: 'admin@acme.example',
  },
  {
    id: 'usb-004',
    serial_number: 'NA8XLHAB',
    vendor: 'Seagate',
    model: 'Expansion',
    capacity: '2 TB',
    label: 'Seagate Expansion · 2TB',
    access_mode: 'read_write',
    scope: 'device',
    scope_target: 'LAPTOP-DEV-042',
    status: 'approved',
    detected_device_id: 'LAPTOP-DEV-042',
    detected_at: minutesAgo(200),
    decided_at: minutesAgo(180),
    decided_by: 'admin@acme.example',
  },
  {
    id: 'usb-005',
    serial_number: '61D40F1B7A2C',
    vendor: 'Crucial',
    model: 'X6',
    capacity: '1 TB',
    label: 'Crucial X6 · 1TB',
    access_mode: 'read_only',
    scope: 'group',
    scope_target: 'eng-laptops',
    status: 'approved',
    detected_device_id: 'LAPTOP-ENG-108',
    detected_at: minutesAgo(300),
    decided_at: minutesAgo(250),
    decided_by: 'admin@acme.example',
  },
  {
    id: 'usb-006',
    serial_number: 'WD2024X99',
    vendor: 'Western Digital',
    model: 'My Passport',
    capacity: '2 TB',
    label: 'WD My Passport · 2TB',
    access_mode: 'read_write',
    scope: 'global',
    scope_target: '',
    status: 'approved',
    detected_device_id: 'DESKTOP-FIN-019',
    detected_at: minutesAgo(400),
    decided_at: minutesAgo(350),
    decided_by: 'ops@acme.example',
  },
  {
    id: 'usb-007',
    serial_number: '1122334455667788',
    vendor: 'Transcend',
    model: 'JetFlash',
    capacity: '128 GB',
    label: 'Transcend JetFlash · 128GB',
    access_mode: 'read_only',
    scope: 'global',
    scope_target: '',
    status: 'blocked',
    detected_device_id: 'LAPTOP-SALES-077',
    detected_at: minutesAgo(500),
    decided_at: minutesAgo(450),
    decided_by: 'admin@acme.example',
  },
];

/** Default peripheral rules (USB class behaviour) */
const PERIPHERAL_RULES = [
  {
    id: 'block-unknown-usb',
    name: 'Block Unknown USB Storage by Default',
    description: 'Removable storage is blocked until an admin approves its serial number.',
    enabled: true,
  },
  {
    id: 'allow-write-on-approved',
    name: 'Allow Write Access on Approved Drives',
    description: 'Approved drives are mounted read/write instead of read-only.',
    enabled: false,
  },
  {
    id: 'hid-devices',
    name: 'USB Keyboards & Mice (HID)',
    description: 'Human interface devices are always permitted.',
    enabled: true,
  },
  {
    id: 'printers-scanners',
    name: 'USB Printers & Scanners',
    description: 'Printing and imaging devices are always permitted.',
    enabled: true,
  },
  {
    id: 'bluetooth-transfer',
    name: 'Bluetooth File Transfers',
    description: 'File transfer over Bluetooth is blocked.',
    enabled: false,
  },
  {
    id: 'optical-drives',
    name: 'Optical Drives',
    description: 'CD and DVD writers are permitted.',
    enabled: true,
  },
];

const roleCan = (role, permission) => Boolean(PERMISSIONS[role]?.[permission]);

const byNewest = (left, right) => Date.parse(right.timestamp) - Date.parse(left.timestamp);

function devicePolicy(deviceId) {
  return (
    DEVICE_POLICIES[deviceId] ?? {
      device_id: deviceId,
      exempt: false,
      exempt_reason: '',
      domain_overrides: {},
    }
  );
}

function deviceViolations(deviceId) {
  return VIOLATIONS.filter((violation) => violation.device_id === deviceId).sort(byNewest);
}

function enrichDevice(device) {
  const policy = devicePolicy(device.device_id);
  return {
    ...device,
    exempt: policy.exempt,
    violation_count: deviceViolations(device.device_id).length,
  };
}

/** Resolves a domain against the explicit rules and the default action. */
function domainAllowed(domain, rules = POLICY_RULES) {
  const normalised = domain.toLowerCase();
  const exact = rules.domains.find((entry) => entry.domain === normalised);
  if (exact) return exact.allowed;
  const parent = rules.domains.find(
    (entry) =>
      entry.include_subdomains &&
      normalised.endsWith(`.${entry.domain}`),
  );
  if (parent) return parent.allowed;
  return rules.default_domain_action === 'allow';
}

/** Resolves the allowed domains for one device (global rules + overrides). */
function allowedDomainsFor(deviceId) {
  const policy = devicePolicy(deviceId);
  if (policy.exempt) return [];

  const allowed = new Set(
    POLICY_RULES.domains.filter((entry) => entry.allowed).map((entry) => entry.domain),
  );
  for (const [domain, isAllowed] of Object.entries(policy.domain_overrides)) {
    if (isAllowed) allowed.add(domain);
    else allowed.delete(domain);
  }
  return [...allowed].sort();
}

function violationCounts(list) {
  const dayAgo = Date.now() - 86_400_000;
  return {
    total: list.length,
    last_24h: list.filter((violation) => Date.parse(violation.timestamp) >= dayAgo).length,
    domain: list.filter((violation) => violation.kind === 'domain').length,
    application: list.filter((violation) => violation.kind === 'application').length,
    external_device: list.filter((violation) => violation.kind === 'external_device').length,
  };
}

/** Reads and parses a JSON request body. */
function readJson(request) {
  return new Promise((resolve, reject) => {
    let raw = '';
    request.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 1_000_000) {
        reject(new Error('request body too large'));
        request.destroy();
      }
    });
    request.on('end', () => {
      try {
        resolve(raw.length ? JSON.parse(raw) : {});
      } catch {
        reject(new Error('invalid JSON body'));
      }
    });
    request.on('error', reject);
  });
}

/** Writes a JSON response with the given status. */
function send(response, status, body) {
  const payload = JSON.stringify(body);
  response.writeHead(status, {
    'Content-Type': 'application/json',
    'Cache-Control': 'no-store',
    'Access-Control-Allow-Origin': '*',
  });
  response.end(payload);
}

/** Generates a SHA-256 hash for audit event chaining. */
async function hashEvent(payload) {
  const encoder = new TextEncoder();
  const data = encoder.encode(JSON.stringify(payload));
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  return Buffer.from(hashBuffer).toString('hex');
}

/** Appends a new audit event to the chain. */
async function appendAuditEvent(event) {
  const previousHash = AUDIT_EVENTS.length > 0 ? AUDIT_EVENTS[0].event_hash : '0'.repeat(64);
  const eventHash = await hashEvent({ ...event, previous_hash: previousHash });
  const newEvent = {
    ...event,
    event_id: `evt-${randomUUID().slice(0, 8)}`,
    event_hash: eventHash,
    previous_hash: previousHash,
    merkle_root: AUDIT_ANCHOR.root,
  };
  AUDIT_EVENTS.unshift(newEvent);
  return newEvent;
}

const server = createServer(async (request, response) => {
  const url = new URL(request.url ?? '/', `http://${request.headers.host}`);
  const path = url.pathname.replace(/^\/v1\/admin/, '') || '/';

  if (path === '/healthz') {
    return send(response, 200, { status: 'ok' });
  }

  // The mock accepts any bearer token; the role is derived from the token
  // text so every role can be previewed without a real IdP.
  const authorization = request.headers.authorization ?? '';
  const token = authorization.replace(/^Bearer\s+/i, '');
  const role = ['viewer', 'operator', 'admin'].includes(token)
    ? token
    : 'admin';

  const forbidden = (permission) =>
    send(response, 403, {
      error: 'forbidden',
      message: `Role '${role}' lacks the '${permission}' permission`,
    });

  try {
    switch (path) {
      case '/session':
        return send(response, 200, {
          org_id: ORG_ID,
          role,
          subject: `${role}@acme.example`,
          permissions: PERMISSIONS[role],
        });

      case '/stats': {
        const presence = { online: 0, offline: 0, unknown: 0 };
        for (const device of DEVICES) presence[device.presence] += 1;
        const policyStatus = { active: 0, superseded: 0 };
        for (const policy of POLICIES) policyStatus[policy.status] += 1;
        const counts = violationCounts(VIOLATIONS);
        return send(response, 200, {
          total_devices: DEVICES.length,
          online_devices: presence.online,
          offline_devices: presence.offline,
          total_policies: POLICIES.length,
          active_policies: policyStatus.active,
          total_groups: GROUPS.length,
          expiring_certificates: DEVICES.filter((d) => d.certificate_expiring).length,
          urgent_certificates: DEVICES.filter((d) => d.certificate_expiry_urgent).length,
          device_presence: presence,
          policy_status: policyStatus,
          latest_heartbeat: minutesAgo(0),
          violations_24h: counts.last_24h,
          violations_total: counts.total,
          exempt_devices: DEVICES.filter((d) => devicePolicy(d.device_id).exempt).length,
        });
      }

      case '/policies':
        return send(response, 200, { policies: POLICIES });

      case '/devices':
        return send(response, 200, { devices: DEVICES.map(enrichDevice) });

      case '/groups': {
        if (request.method === 'GET') {
          return send(response, 200, { groups: GROUPS });
        }
        if (request.method === 'POST') {
          if (!roleCan(role, 'groups:manage')) return forbidden('groups:manage');
          const body = await readJson(request);
          const id = String(body.id ?? '').trim().toLowerCase();
          const name = String(body.name ?? '').trim();
          if (!id || !name) {
            return send(response, 400, {
              error: 'invalid_request',
              message: 'id and name are required',
            });
          }
          if (GROUPS.some((group) => group.id === id)) {
            return send(response, 409, {
              error: 'invalid_request',
              message: `group ${id} already exists`,
            });
          }
          const parent = String(body.parent_id ?? 'root');
          const parentGroup = GROUPS.find((group) => group.id === parent);
          const group = {
            id,
            name,
            parent_id: parent,
            device_count: 0,
            depth: (parentGroup?.depth ?? 0) + 1,
          };
          GROUPS.push(group);
          return send(response, 201, group);
        }
        return send(response, 405, { error: 'method_not_allowed' });
      }

      case '/tokens': {
        if (request.method !== 'POST') {
          return send(response, 405, { error: 'method_not_allowed' });
        }
        if (!roleCan(role, 'tokens:manage')) return forbidden('tokens:manage');
        const body = await readJson(request);
        const jti = String(body.jti ?? '').trim() || `ESP-${Date.now().toString(36).toUpperCase()}`;
        const hint = String(body.device_hint ?? '').trim() || 'NEW-PC';
        const ttl = Number(body.ttl_seconds ?? 900);
        return send(response, 201, {
          jti,
          org_id: ORG_ID,
          // There is no `endpoint-agent enroll` CLI. The installer writes
          // appsettings.json from these parameters.
          command:
            'EndpointSecurityAgentSetup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART ' +
            `/CPADDRESS=https://<control-plane>:50051 /ORGID=${ORG_ID} /JTI=${jti}`,
          device_hint: hint,
          expires_at: new Date(Date.now() + ttl * 1000).toISOString(),
        });
      }

      case '/audit':
        return send(response, 200, {
          events: AUDIT_EVENTS,
          anchor: AUDIT_ANCHOR,
        });

      case '/policy-rules': {
        const scope = url.searchParams.get('scope') ?? 'global';
        if (request.method === 'GET') {
          if (!roleCan(role, 'policies:view')) return forbidden('policies:view');
          return send(response, 200, rulesFor(scope));
        }

        if (request.method === 'PUT') {
          if (!roleCan(role, 'policies:create')) return forbidden('policies:create');
          const body = await readJson(request);
          const current = rulesFor(scope);
          const next = {
            ...current,
            applications: Array.isArray(body.applications)
              ? body.applications
              : current.applications,
            external_devices: Array.isArray(body.external_devices)
              ? body.external_devices
              : current.external_devices,
            domains: Array.isArray(body.domains) ? body.domains : current.domains,
            default_domain_action:
              body.default_domain_action === 'allow' || body.default_domain_action === 'block'
                ? body.default_domain_action
                : current.default_domain_action,
          };
          next.revision = (current.revision ?? 0) + 1;
          next.updated_at = new Date().toISOString();
          next.scope = scope;
          next.inherited = false;
          if (scope === 'global') {
            Object.assign(POLICY_RULES, next);
          } else {
            SCOPED_RULES[scope] = next;
          }
          return send(response, 200, next);
        }

        return send(response, 405, { error: 'method_not_allowed' });
      }

      case '/domain-catalog': {
        if (!roleCan(role, 'policies:view')) return forbidden('policies:view');
        const term = (url.searchParams.get('q') ?? '').trim().toLowerCase();
        const scope = url.searchParams.get('scope') ?? 'global';
        const rules = rulesFor(scope);
        const services = DOMAIN_CATALOG.filter(
          (service) =>
            !term ||
            service.name.toLowerCase().includes(term) ||
            service.domains.some((domain) => domain.includes(term)),
        ).map((service) => ({
          ...service,
          domains: service.domains.map((domain) => ({
            domain,
            allowed: domainAllowed(domain, rules),
            overridden: rules.domains.some((entry) => entry.domain === domain),
          })),
        }));
        return send(response, 200, {
          services,
          total: services.length,
          scope,
          default_domain_action: rules.default_domain_action,
        });
      }

      case '/violations': {
        if (!roleCan(role, 'devices:view')) return forbidden('devices:view');
        const deviceId = url.searchParams.get('device_id') ?? '';
        const limit = Number(url.searchParams.get('limit') ?? 100);
        const list = VIOLATIONS.filter(
          (violation) => !deviceId || violation.device_id === deviceId,
        ).sort(byNewest);
        return send(response, 200, {
          violations: list.slice(0, Number.isFinite(limit) ? limit : 100),
          counts: violationCounts(list),
        });
      }

      // USB Devices Registry
      case '/usb-devices': {
        if (request.method === 'GET') {
          if (!roleCan(role, 'devices:view')) return forbidden('devices:view');
          const counts = {
            pending: USB_DEVICES.filter((d) => d.status === 'pending').length,
            approved: USB_DEVICES.filter((d) => d.status === 'approved').length,
            blocked: USB_DEVICES.filter((d) => d.status === 'blocked').length,
          };
          return send(response, 200, { devices: USB_DEVICES, counts });
        }

        if (request.method === 'POST') {
          if (!roleCan(role, 'devices:manage')) return forbidden('devices:manage');
          let body;
          try {
            body = await readJson(request);
          } catch {
            return send(response, 400, {
              error: 'invalid_request',
              message: 'malformed request body',
            });
          }
          const serial = String(body.serial_number ?? '').trim();
          if (!serial) {
            return send(response, 400, {
              error: 'invalid_request',
              message: 'serial_number is required',
            });
          }
          if (serial.length < 4 || serial.length > 128) {
            return send(response, 400, {
              error: 'invalid_request',
              message: 'serial_number must contain between 4 and 128 characters',
            });
          }
          if (USB_DEVICES.some((d) => d.serial_number === serial)) {
            return send(response, 409, {
              error: 'conflict',
              message: `Serial number ${serial} already registered`,
            });
          }
          const accessMode = body.access_mode === undefined || body.access_mode === null || body.access_mode === ''
            ? 'read_write'
            : String(body.access_mode).trim();
          if (!['read_only', 'read_write'].includes(accessMode)) {
            return send(response, 400, {
              error: 'invalid_request',
              message: 'access_mode must be read_only or read_write',
            });
          }
          const scope = body.scope === undefined || body.scope === null || body.scope === ''
            ? 'global'
            : String(body.scope).trim();
          if (!['global', 'device', 'group'].includes(scope)) {
            return send(response, 400, {
              error: 'invalid_request',
              message: 'scope must be global, device or group',
            });
          }
          const scopeTarget = scope === 'global' ? '' : String(body.scope_target ?? '').trim();
          if (scope !== 'global' && !scopeTarget) {
            return send(response, 400, {
              error: 'invalid_request',
              message: `scope_target is required when scope is ${scope}`,
            });
          }
          const now = new Date().toISOString();
          const device = {
            id: `usb-${randomUUID().slice(0, 8)}`,
            serial_number: serial,
            vendor: String(body.vendor ?? '').trim(),
            model: String(body.model ?? '').trim(),
            capacity: String(body.capacity ?? '').trim(),
            label: String(body.label ?? '').trim(),
            access_mode: accessMode,
            scope,
            scope_target: scopeTarget,
            status: 'pending',
            detected_device_id: '',
            detected_at: now,
            decided_at: '',
            decided_by: '',
          };
          USB_DEVICES.unshift(device);
          // Audit event for registration
          await appendAuditEvent({
            device_id: '',
            event_type: 'usb.serial_registered',
            timestamp: now,
            severity: 'info',
            summary: `USB serial pre-registered: ${serial}`,
            actor: `${role}@acme.example`,
            policy: 'usb-registry',
            target: serial,
            serial_number: serial,
            metadata: { label: device.label, access_mode: device.access_mode, scope: device.scope, scope_target: device.scope_target },
          });
          return send(response, 201, device);
        }

        return send(response, 405, { error: 'method_not_allowed' });
      }

      // Peripheral Rules
      case '/peripheral-rules': {
        if (request.method === 'GET') {
          if (!roleCan(role, 'devices:view')) return forbidden('devices:view');
          return send(response, 200, { rules: PERIPHERAL_RULES });
        }

        if (request.method === 'PUT') {
          if (!roleCan(role, 'devices:manage')) return forbidden('devices:manage');
          const body = await readJson(request);
          if (!Array.isArray(body.rules)) {
            return send(response, 400, {
              error: 'invalid_request',
              message: 'rules array is required',
            });
          }
          // Validate each rule has required fields and preserve ids
          const validRules = body.rules.map((rule) => ({
            id: String(rule.id ?? '').trim(),
            name: String(rule.name ?? '').trim(),
            description: String(rule.description ?? '').trim(),
            enabled: Boolean(rule.enabled),
          })).filter((rule) => rule.id && rule.name);
          if (validRules.length !== body.rules.length) {
            return send(response, 400, {
              error: 'invalid_request',
              message: 'Each rule must have id and name',
            });
          }
          // Preserve order, replace the array
          PERIPHERAL_RULES.length = 0;
          PERIPHERAL_RULES.push(...validRules);
          return send(response, 200, { rules: PERIPHERAL_RULES });
        }

        return send(response, 405, { error: 'method_not_allowed' });
      }

      default:
        break;
    }

    // USB device action endpoints: /usb-devices/{id}/approve|block|revoke
    const usbActionMatch = path.match(/^\/usb-devices\/([^/]+)\/(approve|block|revoke)$/);
    if (usbActionMatch && request.method === 'POST') {
      if (!roleCan(role, 'devices:manage')) return forbidden('devices:manage');
      const deviceId = decodeURIComponent(usbActionMatch[1]);
      const action = usbActionMatch[2];
      const deviceIndex = USB_DEVICES.findIndex((d) => d.id === deviceId);
      if (deviceIndex === -1) {
        return send(response, 404, { error: 'not_found', message: 'USB device not found' });
      }
      const device = USB_DEVICES[deviceIndex];
      const now = new Date().toISOString();

      let eventType;
      let severity;
      let summary;
      let metadata = {};

      switch (action) {
        case 'approve': {
          let body;
          try {
            body = await readJson(request);
          } catch {
            return send(response, 400, {
              error: 'invalid_request',
              message: 'malformed request body',
            });
          }
          const accessMode = body.access_mode === undefined || body.access_mode === null || body.access_mode === ''
            ? device.access_mode
            : String(body.access_mode).trim();
          if (!['read_only', 'read_write'].includes(accessMode)) {
            return send(response, 400, {
              error: 'invalid_request',
              message: 'access_mode must be read_only or read_write',
            });
          }
          const scope = body.scope === undefined || body.scope === null || body.scope === ''
            ? device.scope
            : String(body.scope).trim();
          if (!['global', 'device', 'group'].includes(scope)) {
            return send(response, 400, {
              error: 'invalid_request',
              message: 'scope must be global, device or group',
            });
          }
          let scopeTarget;
          if (scope === 'global') {
            scopeTarget = '';
          } else if (body.scope_target !== undefined && body.scope_target !== null && String(body.scope_target).trim()) {
            scopeTarget = String(body.scope_target).trim();
          } else if (scope !== device.scope) {
            // The scope changed, so the previous target no longer applies.
            scopeTarget = '';
          } else {
            scopeTarget = device.scope_target;
          }
          if (scope !== 'global' && !scopeTarget) {
            return send(response, 400, {
              error: 'invalid_request',
              message: `scope_target is required when scope is ${scope}`,
            });
          }
          eventType = 'usb.serial_approved';
          severity = 'info';
          summary = `USB serial approved: ${device.serial_number}`;
          USB_DEVICES[deviceIndex] = {
            ...device,
            status: 'approved',
            access_mode: accessMode,
            scope,
            scope_target: scopeTarget,
            decided_at: now,
            decided_by: `${role}@acme.example`,
          };
          metadata = { access_mode: accessMode, scope, scope_target: scopeTarget };
          break;
        }
        case 'block': {
          eventType = 'usb.serial_blocked';
          severity = 'warning';
          summary = `USB serial blocked: ${device.serial_number}`;
          USB_DEVICES[deviceIndex] = {
            ...device,
            status: 'blocked',
            decided_at: now,
            decided_by: `${role}@acme.example`,
          };
          break;
        }
        case 'revoke': {
          if (device.status !== 'approved' && device.status !== 'blocked') {
            return send(response, 400, {
              error: 'invalid_request',
              message: 'only an approved or blocked USB serial can be revoked',
            });
          }
          eventType = 'usb.serial_revoked';
          severity = 'warning';
          summary = `USB serial decision revoked: ${device.serial_number}`;
          USB_DEVICES[deviceIndex] = {
            ...device,
            status: 'pending',
            decided_at: '',
            decided_by: '',
          };
          break;
        }
      }

      // Audit event for the action
      await appendAuditEvent({
        device_id: device.detected_device_id,
        event_type: eventType,
        timestamp: now,
        severity,
        summary,
        actor: `${role}@acme.example`,
        policy: 'usb-registry',
        target: device.serial_number,
        serial_number: device.serial_number,
        metadata,
      });

      return send(response, 200, USB_DEVICES[deviceIndex]);
    }

    const reportMatch = path.match(/^\/devices\/([^/]+)\/report$/);
    if (reportMatch && request.method === 'GET') {
      if (!roleCan(role, 'devices:view')) return forbidden('devices:view');
      const deviceId = decodeURIComponent(reportMatch[1]);
      const device = DEVICES.find((candidate) => candidate.device_id === deviceId);
      if (!device) return send(response, 404, { error: 'not_found', message: 'Unknown device' });

      const policy = devicePolicy(deviceId);
      const violations = deviceViolations(deviceId);
      const counts = violationCounts(violations);
      const allowedDomains = allowedDomainsFor(deviceId);
      const summary = policy.exempt
        ? `${deviceId} is exempt from enforcement (${policy.exempt_reason || 'administrator device'}). No rules are applied.`
        : `${deviceId} is ${device.presence}. ${allowedDomains.length} domain${allowedDomains.length === 1 ? '' : 's'} allowed; every other domain is blocked. ${counts.last_24h} violation${counts.last_24h === 1 ? '' : 's'} in the last 24 hours.`;

      return send(response, 200, {
        device: enrichDevice(device),
        policy,
        violations,
        counts,
        allowed_domains: allowedDomains,
        summary,
      });
    }

    const devicePolicyMatch = path.match(/^\/devices\/([^/]+)\/policy$/);
    if (devicePolicyMatch && request.method === 'PUT') {
      if (!roleCan(role, 'devices:manage')) return forbidden('devices:manage');
      const deviceId = decodeURIComponent(devicePolicyMatch[1]);
      const device = DEVICES.find((candidate) => candidate.device_id === deviceId);
      if (!device) return send(response, 404, { error: 'not_found', message: 'Unknown device' });

      const body = await readJson(request);
      const next = devicePolicy(deviceId);
      next.exempt = Boolean(body.exempt);
      next.exempt_reason = next.exempt
        ? String(body.exempt_reason ?? 'Administrator device')
        : '';
      if (body.domain_overrides && typeof body.domain_overrides === 'object') {
        next.domain_overrides = body.domain_overrides;
      }
      DEVICE_POLICIES[deviceId] = next;
      return send(response, 200, next);
    }

    if (path.startsWith('/policies/')) {
      const policyId = decodeURIComponent(path.slice('/policies/'.length));
      const policy = POLICIES.find((candidate) => candidate.policy_id === policyId);
      if (!policy) return send(response, 404, { error: 'not_found' });
      return send(response, 200, policy);
    }

    return send(response, 404, { error: 'not_found', message: `Unknown path ${path}` });
  } catch (error) {
    return send(response, 400, {
      error: 'bad_request',
      message: error instanceof Error ? error.message : 'Invalid request',
    });
  }
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`admin-portal mock API listening on http://127.0.0.1:${PORT}/v1/admin`);
  console.log('Sign in with the bearer token "admin", "operator" or "viewer".');
});