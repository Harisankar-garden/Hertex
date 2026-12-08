import type { PolicyRules, Violation } from '../api/types';

/**
 * Helpers shared by the policy editor and the quick "Allow" actions.
 *
 * They operate on a plain rule document so the same logic works for the
 * global scope, a group scope and the mock API.
 */

/** Normalises a domain the same way the control plane does. */
export function normaliseDomain(value: string): string {
  let domain = value.trim().toLowerCase();
  domain = domain.replace(/^https?:\/\//, '');
  domain = domain.replace(/[/?#].*$/, '');
  domain = domain.replace(/:\d+$/, '');
  domain = domain.replace(/\.$/, '');
  domain = domain.replace(/^www\./, '');
  return domain;
}

/** Turns a free-text label into a stable rule id. */
export function slugify(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

/**
 * Resolves whether a domain is reachable under a rule document.
 *
 * The lookup is exact first, then the longest matching parent rule that
 * includes sub-domains, then the default action.
 */
export function resolveDomain(rules: PolicyRules, domain: string): boolean {
  const value = normaliseDomain(domain);
  const exact = rules.domains.find((rule) => rule.domain === value);
  if (exact) return exact.allowed;

  let match: PolicyRules['domains'][number] | undefined;
  for (const rule of rules.domains) {
    if (!rule.include_subdomains) continue;
    if (!value.endsWith(`.${rule.domain}`)) continue;
    if (!match || rule.domain.length > match.domain.length) match = rule;
  }
  if (match) return match.allowed;

  return rules.default_domain_action === 'allow';
}

/** Adds or updates one domain rule in a document. */
export function setDomainRule(
  rules: PolicyRules,
  domain: string,
  allowed: boolean,
): PolicyRules {
  const value = normaliseDomain(domain);
  if (!value) return rules;

  const existing = rules.domains.find((rule) => rule.domain === value);
  if (existing) {
    return {
      ...rules,
      domains: rules.domains.map((rule) =>
        rule.domain === value ? { ...rule, allowed } : rule,
      ),
    };
  }
  return {
    ...rules,
    domains: [
      ...rules.domains,
      { domain: value, allowed, include_subdomains: true },
    ],
  };
}

/** Applies every domain of a service to a document. */
export function setServiceRule(
  rules: PolicyRules,
  domains: string[],
  allowed: boolean,
): PolicyRules {
  return domains.reduce(
    (current, domain) => setDomainRule(current, domain, allowed),
    rules,
  );
}

/** The external-device rule that matches a violation policy, if any. */
export function externalDeviceRuleFor(
  rules: PolicyRules,
  violation: Violation,
): PolicyRules['external_devices'][number] | undefined {
  const policy = (violation.policy ?? '').toLowerCase();
  const byHint = rules.external_devices.find((rule) => {
    const id = rule.id.toLowerCase();
    return policy.includes(id.replace(/-/g, '_')) || policy.includes(id);
  });
  if (byHint) return byHint;

  const blocked = rules.external_devices.find((rule) => !rule.allowed);
  return blocked;
}

/**
 * Produces the document that allows the target of a blocked attempt.
 *
 * Domain violations get an explicit allow rule, application violations flip
 * the matching executable rule, and external-device violations relax the
 * matching peripheral class.
 */
export function allowViolation(rules: PolicyRules, violation: Violation): PolicyRules {
  if (violation.kind === 'domain') {
    return setDomainRule(rules, violation.target, true);
  }

  if (violation.kind === 'application') {
    const target = violation.target.toLowerCase();
    const match = rules.applications.find(
      (rule) =>
        rule.process?.toLowerCase() === target ||
        rule.name.toLowerCase() === target ||
        rule.id.toLowerCase() === target,
    );
    if (match) {
      return {
        ...rules,
        applications: rules.applications.map((rule) =>
          rule.id === match.id ? { ...rule, allowed: true } : rule,
        ),
      };
    }
    const name = violation.target.replace(/\.exe$/i, '');
    return {
      ...rules,
      applications: [
        ...rules.applications,
        {
          id: slugify(name) || `app-${rules.applications.length + 1}`,
          name,
          process: violation.target,
          category: 'Custom',
          allowed: true,
        },
      ],
    };
  }

  const match = externalDeviceRuleFor(rules, violation);
  if (!match) return rules;
  return {
    ...rules,
    external_devices: rules.external_devices.map((rule) =>
      rule.id === match.id ? { ...rule, allowed: true } : rule,
    ),
  };
}

/** The editable part of a rule document, used when saving. */
export function rulePayload(rules: PolicyRules) {
  return {
    applications: rules.applications,
    external_devices: rules.external_devices,
    domains: rules.domains,
    default_domain_action: rules.default_domain_action,
    // Audit mode belongs to the document, not to one rule, so it is saved
    // with the rest of the editable scope.
    audit_only: rules.audit_only === true,
  };
}
