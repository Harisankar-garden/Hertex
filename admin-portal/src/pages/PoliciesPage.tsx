import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Check, ChevronDown, Globe2, Loader2, Plus, RefreshCw, Search, ShieldCheck, X } from 'lucide-react';

import {
  GLOBAL_SCOPE,
  fetchGroups,
  fetchPolicyRules,
  savePolicyRules,
  searchDomains,
} from '../api/admin';
import type {
  ApplicationRule,
  DomainCatalogEntry,
  PolicyRules,
} from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import { Badge } from '../components/ui/Badge';
import {
  Card,
  CardHeader,
  ErrorState,
  PageHeader,
} from '../components/ui/Card';
import { Modal } from '../components/ui/Modal';
import { Toggle } from '../components/ui/Toggle';
import { useToast } from '../components/ui/Toast';
import { useAsyncData } from '../hooks/useAsyncData';
import {
  normaliseDomain,
  resolveDomain,
  rulePayload,
  setDomainRule,
  setServiceRule,
  slugify,
} from '../lib/rules';

/** The two policy tabs. */
type RuleTab = 'applications' | 'domains';

/** The save state shown in the scope bar. */
type SaveState = 'synced' | 'saving' | 'error';

/** The values collected by the "add application" dialog. */
interface NewApplication {
  name: string;
  process: string;
  category: string;
  publisher: string;
  hash: string;
}

/** A SHA-256 digest is 64 lower-case hex characters. */
const SHA256_PATTERN = /^[0-9a-f]{64}$/;

/** True when the value looks like a SHA-256 digest. */
function isSha256(value: string): boolean {
  return SHA256_PATTERN.test(value.trim().toLowerCase());
}

/**
 * The policy editor.
 *
 * Two tabs share one scope bar: the rule set that is being edited is
 * either the global default or the policy of one device group. Changes save
 * automatically and the scope bar reports the sync state.
 */
export function PoliciesPage() {
  const { can } = useAuth();
  const { push } = useToast();
  const [searchParams, setSearchParams] = useSearchParams();
  const [tab, setTab] = useState<RuleTab>('applications');

  // The scope lives in the URL so a policy view is always shareable.
  const scopeParam = searchParams.get('scope');
  const scope =
    scopeParam && scopeParam.trim().length > 0 ? scopeParam : GLOBAL_SCOPE;

  const [draft, setDraft] = useState<PolicyRules | null>(null);
  const draftRef = useRef<PolicyRules | null>(null);
  const [saveState, setSaveState] = useState<SaveState>('synced');
  const [saveError, setSaveError] = useState<string | null>(null);
  const [addAppOpen, setAddAppOpen] = useState(false);

  const groups = useAsyncData((signal) => fetchGroups({ signal }));
  const rules = useAsyncData(
    async (signal) => {
      const data = await fetchPolicyRules(scope, { signal });
      // The scope is stamped onto the payload so a late response for a scope
      // that is no longer selected can never overwrite the current draft.
      return { scope, data };
    },
    { deps: [scope] },
  );

  // Every in-flight save is tagged with a sequence number. A response that is
  // no longer the newest one is ignored, and a scope switch invalidates all
  // pending saves for the previous scope.
  const saveSeq = useRef(0);
  const saveChain = useRef<Promise<unknown>>(Promise.resolve());

  useEffect(() => {
    saveSeq.current += 1;
    draftRef.current = null;
    setDraft(null);
    setSaveState('synced');
    setSaveError(null);
  }, [scope]);

  useEffect(() => {
    if (!rules.data || rules.data.scope !== scope) return;
    draftRef.current = rules.data.data;
    setDraft(rules.data.data);
    setSaveState('synced');
    setSaveError(null);
  }, [rules.data, scope]);

  const editable = can('policies:create');

  const scopeOptions = useMemo(() => {
    const options = [
      { id: GLOBAL_SCOPE, name: 'All Devices (Global Default)', depth: 0 },
      ...(groups.data ?? [])
        .filter((group) => group.id !== 'root')
        .map((group) => ({ id: group.id, name: group.name, depth: group.depth })),
    ];
    // The global scope is always first; drop the synthetic root entry.
    return options;
  }, [groups.data]);

  const scopeLabel =
    scopeOptions.find((option) => option.id === scope)?.name ?? 'All Devices (Global Default)';

  const allowedDomains = useMemo(
    () =>
      (draft?.domains ?? [])
        .filter((rule) => rule.allowed)
        .sort((left, right) => left.domain.localeCompare(right.domain)),
    [draft],
  );

  /** Persists a rule document, optimistically updating the editor first. */
  const persist = useCallback(
    (next: PolicyRules) => {
      const previous = draftRef.current;
      draftRef.current = next;
      setDraft(next);
      setSaveState('saving');
      setSaveError(null);

      const seq = ++saveSeq.current;
      const scopeAtSave = scope;

      saveChain.current = saveChain.current
        .catch(() => undefined)
        .then(() => savePolicyRules(scopeAtSave, rulePayload(next)))
        .then((saved) => {
          if (seq !== saveSeq.current) return;
          const merged: PolicyRules = {
            ...next,
            revision: saved.revision,
            updated_at: saved.updated_at,
          };
          draftRef.current = merged;
          setDraft(merged);
          setSaveState('synced');
        })
        .catch((error: unknown) => {
          if (seq !== saveSeq.current) return;
          if (previous) {
            draftRef.current = previous;
            setDraft(previous);
          }
          setSaveState('error');
          setSaveError(
            error instanceof Error ? error.message : 'Could not save the policy',
          );
          push({
            title: 'Could not save the policy',
            description:
              error instanceof Error ? error.message : 'The control plane rejected the change.',
            tone: 'danger',
          });
        });
    },
    [scope, push],
  );

  const setScope = (nextScope: string) => {
    setSearchParams(
      (current) => {
        const params = new URLSearchParams(current);
        params.set('scope', nextScope);
        return params;
      },
      { replace: true },
    );
  };

  const toggleApplication = (id: string, allowed: boolean) => {
    const current = draftRef.current;
    if (!current) return;
    persist({
      ...current,
      applications: current.applications.map((rule) =>
        rule.id === id ? { ...rule, allowed } : rule,
      ),
    });
  };

  /**
   * Switches application control between enforcing and audit-only mode.
   *
   * Audit-only mode evaluates the application rules and reports what it would
   * have blocked without blocking anything. It is how a new application-control
   * policy is observed before it is allowed to stop work.
   */
  const setAuditOnly = (auditOnly: boolean) => {
    const current = draftRef.current;
    if (!current) return;
    persist({ ...current, audit_only: auditOnly });
  };

  const setDomain = (domain: string, allowed: boolean) => {
    const current = draftRef.current;
    if (!current) return;
    persist(setDomainRule(current, domain, allowed));
  };

  const setService = (domains: string[], allowed: boolean) => {
    const current = draftRef.current;
    if (!current) return;
    persist(setServiceRule(current, domains, allowed));
  };

  const setDomains = (entries: Array<{ domain: string; allowed: boolean }>) => {
    const current = draftRef.current;
    if (!current) return;
    const next = entries.reduce(
      (document, entry) => setDomainRule(document, entry.domain, entry.allowed),
      current,
    );
    persist(next);
  };

  if (rules.error && !draft) {
    return (
      <div>
        <PageHeader title="Policies" description="Application and domain rules." />
        <ErrorState message={rules.error} offline={rules.offline} onRetry={rules.refresh} />
      </div>
    );
  }

  return (
    <div>
      <PageHeader
        title="Policies"
        description={`${scopeLabel} — everything is blocked unless it is allowed here.`}
        actions={
          <button
            type="button"
            onClick={rules.refresh}
            className="btn-secondary btn-sm"
            disabled={rules.loading}
            aria-label="Refresh policy rules"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${rules.loading ? 'animate-spin' : ''}`} />
          </button>
        }
      />

      {/* Shared scope bar for both tabs */}
      <div className="mb-5 flex flex-wrap items-center gap-3 rounded-card border border-white/[0.08] bg-white px-4 py-3 dark:border-white/[0.08] dark:bg-[#111113]">
        <div className="flex min-w-0 items-center gap-2">
          <span className="shrink-0 text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400">
            Policy Scope
          </span>
          <div className="relative min-w-0">
            <select
              value={scope}
              onChange={(event) => setScope(event.target.value)}
              aria-label="Policy scope"
              className="input w-auto min-w-[220px] appearance-none pr-9 font-medium"
            >
              {scopeOptions.map((option) => (
                <option key={option.id} value={option.id}>
                  {option.depth > 1 ? `${'· '.repeat(option.depth - 1)}${option.name}` : option.name}
                </option>
              ))}
            </select>
            <ChevronDown className="pointer-events-none absolute right-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-400" />
          </div>
        </div>

        <div className="ml-auto flex items-center gap-2">
          {draft?.inherited ? (
            <span className="text-xs text-zinc-500 dark:text-zinc-400">inherits global default</span>
          ) : null}
          <div className="flex items-center gap-2 border-l border-white/[0.08] pl-3 dark:border-white/[0.08]">
            <span className="text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400">
              Audit only
            </span>
            <Toggle
              checked={draft?.audit_only === true}
              onChange={() => setAuditOnly(!(draft?.audit_only === true))}
              disabled={!editable || !draft}
              tone="amber"
              label={
                draft?.audit_only === true
                  ? 'Application control is in audit-only mode: report blocked applications without blocking them'
                  : 'Application control is enforcing: blocked applications are stopped'
              }
            />
          </div>
          <Badge tone={saveState === 'error' ? 'danger' : saveState === 'saving' ? 'info' : 'success'}>
            {saveState === 'saving' ? (
              <Loader2 className="h-3 w-3 animate-spin" />
            ) : saveState === 'error' ? (
              <X className="h-3 w-3" />
            ) : !draft ? (
              <Loader2 className="h-3 w-3 animate-spin" />
            ) : (
              <Check className="h-3 w-3" />
            )}
            {saveState === 'saving'
              ? 'Saving…'
              : saveState === 'error'
                ? 'Save failed'
                : !draft
                  ? 'Loading…'
                  : `Synced · Ruleset v${draft.revision}`}
          </Badge>
        </div>
        {saveError ? (
          <p className="w-full text-xs text-rose-400">{saveError}</p>
        ) : null}
      </div>

      <div
        className="mb-5 flex flex-wrap items-center gap-2 rounded-card border border-white/[0.08] bg-white p-1 dark:border-white/[0.08] dark:bg-[#111113]"
        role="tablist"
        aria-label="Policy sections"
      >
        {(
          [
            ['applications', 'Applications', ShieldCheck],
            ['domains', 'Restricted Domains', Globe2],
          ] as const
        ).map(([value, label, Icon]) => (
          <button
            key={value}
            type="button"
            role="tab"
            aria-selected={tab === value}
            onClick={() => setTab(value)}
            className={`inline-flex items-center gap-2 rounded-control px-3.5 py-2 text-sm font-medium transition-colors ${
              tab === value
                ? 'bg-brand-600 text-white shadow-sm'
                : 'text-zinc-600 hover:bg-zinc-100 dark:text-zinc-300 dark:hover:bg-white/[0.06]'
            }`}
          >
            <Icon className="h-4 w-4" />
            {label}
          </button>
        ))}
        {/* Shortcut to the USB approvals page, which owns external devices. */}
        <Link
          to="/usb-approvals"
          className="ml-auto inline-flex items-center gap-1.5 rounded-control px-3 py-2 text-xs font-medium text-brand-600 hover:underline dark:text-brand-400"
        >
          Managing USB drives? Go to USB Approvals →
        </Link>
      </div>

      {!draft ? (
        <div className="card h-72" />
      ) : tab === 'applications' ? (
        <ApplicationsTab
          rules={draft}
          editable={editable}
          onToggle={toggleApplication}
          onAdd={() => setAddAppOpen(true)}
        />
      ) : (
        <DomainsTab
          rules={draft}
          editable={editable}
          scope={scope}
          allowedDomains={allowedDomains}
          onSetDomain={setDomain}
          onSetService={setService}
          onSetDomains={setDomains}
        />
      )}

      <AddApplicationModal
        open={addAppOpen}
        onClose={() => setAddAppOpen(false)}
        onAdd={(values) => {
          const current = draftRef.current;
          if (!current) return;
          const base = slugify(values.name) || 'application';
          const taken = new Set(current.applications.map((rule) => rule.id));
          let id = `custom-${base}`;
          let suffix = 2;
          while (taken.has(id)) {
            id = `custom-${base}-${suffix}`;
            suffix += 1;
          }
          const rule: ApplicationRule = {
            id,
            name: values.name,
            process: values.process,
            category: values.category,
            allowed: true,
          };
          // The signing identity is only attached to an allowed rule: WDAC
          // enforces an allow-list, so a blocked rule cannot carry one.
          if (values.publisher) rule.publisher = values.publisher;
          if (values.hash) rule.hash = values.hash;
          persist({
            ...current,
            applications: [...current.applications, rule],
          });
          setAddAppOpen(false);
          push({
            title: 'Application added',
            description: `${rule.name} is now allowed in this scope.`,
            tone: 'success',
          });
        }}
      />
    </div>
  );
}

/** The applications tab: searchable allow-list with an add dialog. */
function ApplicationsTab({
  rules,
  editable,
  onToggle,
  onAdd,
}: {
  rules: PolicyRules;
  editable: boolean;
  onToggle: (id: string, allowed: boolean) => void;
  onAdd: () => void;
}) {
  const { push } = useToast();
  const [search, setSearch] = useState('');
  const term = search.trim().toLowerCase();

  const visible = rules.applications.filter(
    (rule) =>
      term.length === 0 ||
      rule.name.toLowerCase().includes(term) ||
      rule.process?.toLowerCase().includes(term) ||
      rule.publisher?.toLowerCase().includes(term) ||
      rule.category?.toLowerCase().includes(term),
  );

  return (
    <Card>
      <CardHeader
        title="Applications"
        subtitle={`${rules.applications.filter((rule) => rule.allowed).length} of ${rules.applications.length} applications allowed`}
        icon={<ShieldCheck className="h-4 w-4" />}
        actions={
          <>
            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-400" />
              <input
                type="search"
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="Search applications…"
                aria-label="Search applications"
                className="input w-full pl-9 sm:w-56"
              />
            </div>
            <button
              type="button"
              onClick={onAdd}
              disabled={!editable}
              className="btn-primary btn-sm"
              title={editable ? 'Add an application' : 'Your role cannot change policies'}
            >
              <Plus className="h-3.5 w-3.5" />
              Add Application
            </button>
          </>
        }
      />

      {visible.length === 0 ? (
        <p className="px-5 py-10 text-center text-sm text-zinc-500 dark:text-zinc-400">
          No application matches “{search}”.
        </p>
      ) : (
        <ul className="divide-y divide-zinc-100 dark:divide-white/[0.08]">
          {visible.map((rule: ApplicationRule) => (
            <li key={rule.id} className="flex items-center gap-4 px-5 py-3.5">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-medium text-zinc-900 dark:text-white">
                    {rule.name}
                  </span>
                  {rule.category ? <Badge tone="neutral">{rule.category}</Badge> : null}
                  {rule.publisher ? (
                    <span title="Enforced by publisher signature">
                      <Badge tone="info">{rule.publisher}</Badge>
                    </span>
                  ) : null}
                  {rule.hash ? (
                    <span title="Enforced by SHA-256 digest">
                      <Badge tone="info">sha256</Badge>
                    </span>
                  ) : null}
                </div>
                <div className="mt-0.5 break-all font-mono text-xs text-zinc-500 dark:text-zinc-400">
                  {rule.process ?? rule.id}
                </div>
              </div>
              <Toggle
                checked={rule.allowed}
                onChange={() => {
                  const nextAllowed = !rule.allowed;
                  onToggle(rule.id, nextAllowed);
                  push({
                    title: nextAllowed ? 'Application allowed' : 'Application blocked',
                    description: rule.name,
                    tone: nextAllowed ? 'success' : 'warning',
                    action: {
                      label: 'Undo',
                      onClick: () => onToggle(rule.id, !nextAllowed),
                    },
                  });
                }}
                disabled={!editable}
                label={`${rule.allowed ? 'Block' : 'Allow'} ${rule.name}`}
              />
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

/** The restricted-domains tab: catalogue on the left, allow list on the right. */
function DomainsTab({
  rules,
  editable,
  scope,
  allowedDomains,
  onSetDomain,
  onSetService,
  onSetDomains,
}: {
  rules: PolicyRules;
  editable: boolean;
  scope: string;
  allowedDomains: PolicyRules['domains'];
  onSetDomain: (domain: string, allowed: boolean) => void;
  onSetService: (domains: string[], allowed: boolean) => void;
  onSetDomains: (entries: Array<{ domain: string; allowed: boolean }>) => void;
}) {
  const { push } = useToast();
  const [search, setSearch] = useState('');
  const [debounced, setDebounced] = useState('');
  const [customDomain, setCustomDomain] = useState('');
  const [expandedService, setExpandedService] = useState<string | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => setDebounced(search.trim()), 250);
    return () => window.clearTimeout(timer);
  }, [search]);

  const catalog = useAsyncData(
    (signal) => searchDomains(debounced, { scope, signal }),
    { deps: [debounced, scope] },
  );

  const services = useMemo(() => catalog.data ?? [], [catalog.data]);
  const query = search.trim();

  const addCustomDomain = () => {
    const domain = normaliseDomain(customDomain);
    if (!domain || !domain.includes('.')) {
      push({
        title: 'Enter a valid domain',
        description: 'For example: notion.so',
        tone: 'warning',
      });
      return;
    }
    onSetDomain(domain, true);
    push({
      title: 'Domain allowed',
      description: domain,
      tone: 'success',
      action: {
        label: 'Undo',
        onClick: () => onSetDomain(domain, false),
      },
    });
    setCustomDomain('');
  };

  return (
    <div className="grid gap-5 xl:grid-cols-[65fr_35fr]">
      <div className="space-y-4">
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative min-w-0 flex-1 sm:max-w-sm">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-400" />
            <input
              type="search"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Search a service or domain — try “whatsapp”…"
              aria-label="Search domains"
              className="input pl-9"
            />
          </div>
        </div>

        <Card>
          <CardHeader
            title={query ? `Results for “${query}”` : 'Service catalogue'}
            subtitle={
              catalog.loading
                ? 'Searching…'
                : `${services.length} service${services.length === 1 ? '' : 's'} · toggle one service or open its domains`
            }
            icon={<Globe2 className="h-4 w-4" />}
          />
          {catalog.error ? (
            <ErrorState message={catalog.error} onRetry={catalog.refresh} />
          ) : services.length === 0 ? (
            <p className="px-5 py-10 text-center text-sm text-zinc-500 dark:text-zinc-400">
              No service matched “{query}”. Add the domain on the right instead.
            </p>
          ) : (
            <div className="grid gap-3 p-4 sm:grid-cols-2">
              {services.map((service: DomainCatalogEntry) => {
                const resolved = service.domains.map((entry) => ({
                  ...entry,
                  effective: resolveDomain(rules, entry.domain),
                }));
                const allowedCount = resolved.filter((entry) => entry.effective).length;
                const expanded = expandedService === service.id;
                const allAllowed = resolved.length > 0 && allowedCount === resolved.length;
                const partial = allowedCount > 0 && !allAllowed;

                return (
                  <div
                    key={service.id}
                    className="rounded-control border border-zinc-200 bg-white p-3.5 dark:border-white/[0.08] dark:bg-white/[0.04]"
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-semibold text-zinc-900 dark:text-white">
                            {service.name}
                          </span>
                          <Badge tone="neutral">{service.category}</Badge>
                        </div>
                        <button
                          type="button"
                          onClick={() => setExpandedService(expanded ? null : service.id)}
                          aria-expanded={expanded}
                          className="mt-1 inline-flex items-center gap-1 text-xs text-brand-600 hover:underline dark:text-brand-400"
                        >
                          <ChevronDown
                            className={`h-3 w-3 transition-transform ${expanded ? 'rotate-180' : ''}`}
                          />
                          Domains ({allowedCount}/{resolved.length})
                        </button>
                      </div>
                      <span className="relative inline-flex shrink-0">
                        <Toggle
                          checked={allAllowed}
                          disabled={!editable}
                          onChange={() => {
                            const nextAllowed = !allAllowed;
                            const previous = resolved.map((entry) => ({
                              domain: entry.domain,
                              allowed: entry.effective,
                            }));
                            onSetService(
                              resolved.map((entry) => entry.domain),
                              nextAllowed,
                            );
                            push({
                              title: nextAllowed
                                ? `${service.name} allowed`
                                : `${service.name} blocked`,
                              description: `${resolved.length} domain${
                                resolved.length === 1 ? '' : 's'
                              } updated`,
                              tone: nextAllowed ? 'success' : 'warning',
                              action: {
                                label: 'Undo',
                                onClick: () => onSetDomains(previous),
                              },
                            });
                          }}
                          label={`${allAllowed ? 'Block' : 'Allow'} ${service.name}`}
                        />
                        {partial ? (
                          <span
                            aria-hidden="true"
                            className="pointer-events-none absolute left-1/2 top-1/2 h-[2px] w-3 -translate-x-1/2 -translate-y-1/2 rounded-full bg-white/80"
                          />
                        ) : null}
                      </span>
                    </div>

                    {expanded ? (
                      <ul className="mt-3 divide-y divide-zinc-100 border-t border-zinc-100 pt-1 dark:divide-white/[0.06] dark:border-white/[0.08]">
                        {resolved.map((entry) => (
                          <li key={entry.domain} className="flex items-center justify-between gap-3 py-1.5">
                            <span className="min-w-0 break-all font-mono text-[11px] text-zinc-600 dark:text-zinc-300">
                              {entry.domain}
                            </span>
                            <Toggle
                              checked={entry.effective}
                              disabled={!editable}
                              onChange={() => {
                                const nextAllowed = !entry.effective;
                                onSetDomain(entry.domain, nextAllowed);
                                push({
                                  title: nextAllowed ? 'Domain allowed' : 'Domain blocked',
                                  description: entry.domain,
                                  tone: nextAllowed ? 'success' : 'warning',
                                  action: {
                                    label: 'Undo',
                                    onClick: () => onSetDomain(entry.domain, !nextAllowed),
                                  },
                                });
                              }}
                              label={`${entry.effective ? 'Block' : 'Allow'} ${entry.domain}`}
                            />
                          </li>
                        ))}
                      </ul>
                    ) : null}
                  </div>
                );
              })}
            </div>
          )}
        </Card>
      </div>

      <div className="sticky top-4 self-start">
        <Card>
          <CardHeader
            title="Active allow list"
            subtitle="Only these domains can be reached"
            icon={<ShieldCheck className="h-4 w-4" />}
            actions={<Badge tone="success">{allowedDomains.length}</Badge>}
          />
          <div className="border-b border-zinc-200 p-4 dark:border-white/[0.08]">
            <div className="flex gap-2">
              <input
                type="text"
                value={customDomain}
                onChange={(event) => setCustomDomain(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === 'Enter') addCustomDomain();
                }}
                placeholder="e.g. notion.so"
                aria-label="Add a domain to the allow list"
                disabled={!editable}
                className="input"
              />
              <button
                type="button"
                onClick={addCustomDomain}
                disabled={!editable || customDomain.trim().length === 0}
                className="btn-primary btn-sm shrink-0"
                aria-label="Add domain"
              >
                <Plus className="h-4 w-4" />
              </button>
            </div>
          </div>

          {allowedDomains.length === 0 ? (
            <p className="px-5 py-8 text-center text-sm text-zinc-500 dark:text-zinc-400">
              The allow list is empty. Every domain is blocked.
            </p>
          ) : (
            <ul className="flex flex-wrap gap-2 p-4">
              {allowedDomains.map((rule) => (
                <li key={rule.domain}>
                  <span className="inline-flex items-center gap-1.5 rounded-full border border-success-500/30 bg-success-50 py-1 pl-2.5 pr-1 text-xs font-medium text-success-700 dark:bg-success-500/15 dark:text-success-200">
                    {rule.domain}
                    <button
                      type="button"
                      disabled={!editable}
                      onClick={() => {
                        onSetDomain(rule.domain, false);
                        push({
                          title: 'Domain blocked',
                          description: rule.domain,
                          tone: 'warning',
                          action: {
                            label: 'Undo',
                            onClick: () => onSetDomain(rule.domain, true),
                          },
                        });
                      }}
                      aria-label={`Block ${rule.domain}`}
                      className="rounded-full p-0.5 text-success-700/70 hover:bg-success-200/60 disabled:opacity-40 dark:text-success-200/70"
                    >
                      <X className="h-3 w-3" />
                    </button>
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
    </div>
  );
}

/** The "add application" dialog. */
function AddApplicationModal({
  open,
  onClose,
  onAdd,
}: {
  open: boolean;
  onClose: () => void;
  onAdd: (values: NewApplication) => void;
}) {
  const [name, setName] = useState('');
  const [process, setProcess] = useState('');
  const [category, setCategory] = useState('Business');
  const [publisher, setPublisher] = useState('');
  const [hash, setHash] = useState('');

  useEffect(() => {
    if (open) {
      setName('');
      setProcess('');
      setCategory('Business');
      setPublisher('');
      setHash('');
    }
  }, [open]);

  const trimmedHash = hash.trim().toLowerCase();
  const hashInvalid = trimmedHash.length > 0 && !isSha256(trimmedHash);

  const submit = () => {
    const display = name.trim();
    if (!display || hashInvalid) return;
    const executable =
      process.trim() || `${(slugify(display) || 'application').replace(/-/g, '')}.exe`;
    onAdd({
      name: display,
      process: executable,
      category: category.trim() || 'Business',
      publisher: publisher.trim(),
      hash: trimmedHash,
    });
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Add Application"
      description="Allow an executable on the endpoints in this scope."
      width="md"
      footer={
        <>
          <button type="button" onClick={onClose} className="btn-secondary btn-sm">
            Cancel
          </button>
          <button
            type="button"
            onClick={submit}
            disabled={name.trim().length === 0 || hashInvalid}
            className="btn-primary btn-sm"
          >
            Add Application
          </button>
        </>
      }
    >
      <div className="space-y-4">
        <div>
          <label
            htmlFor="app-name"
            className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400"
          >
            Display name
          </label>
          <input
            id="app-name"
            value={name}
            onChange={(event) => setName(event.target.value)}
            placeholder="Slack"
            className="input"
          />
        </div>
        <div>
          <label
            htmlFor="app-process"
            className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400"
          >
            Executable name
          </label>
          <input
            id="app-process"
            value={process}
            onChange={(event) => setProcess(event.target.value)}
            placeholder="slack.exe"
            className="input font-mono"
          />
        </div>
        <div>
          <label
            htmlFor="app-category"
            className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400"
          >
            Category
          </label>
          <input
            id="app-category"
            value={category}
            onChange={(event) => setCategory(event.target.value)}
            placeholder="Business"
            className="input"
          />
        </div>
        <div>
          <label
            htmlFor="app-publisher"
            className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400"
          >
            Publisher (optional)
          </label>
          <input
            id="app-publisher"
            value={publisher}
            onChange={(event) => setPublisher(event.target.value)}
            placeholder="Contoso Ltd"
            className="input"
          />
          <p className="mt-1.5 text-xs text-zinc-500 dark:text-zinc-400">
            The code-signing publisher. A publisher rule cannot be spoofed by
            renaming an executable.
          </p>
        </div>
        <div>
          <label
            htmlFor="app-hash"
            className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400"
          >
            SHA-256 (optional)
          </label>
          <input
            id="app-hash"
            value={hash}
            onChange={(event) => setHash(event.target.value)}
            placeholder="64 hex characters"
            className="input font-mono"
            aria-invalid={hashInvalid}
          />
          {hashInvalid ? (
            <p className="mt-1.5 text-xs text-rose-400">
              A SHA-256 digest is exactly 64 hexadecimal characters.
            </p>
          ) : (
            <p className="mt-1.5 text-xs text-zinc-500 dark:text-zinc-400">
              The digest of the signed executable. Stronger than the publisher
              rule and independent of the file name.
            </p>
          )}
        </div>
      </div>
    </Modal>
  );
}
