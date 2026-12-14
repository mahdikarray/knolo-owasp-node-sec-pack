import { readFileSync } from 'node:fs';
import path from 'node:path';

export const REQUIRED_GUARDS = ['GUARD-10', 'GUARD-20', 'GUARD-30', 'GUARD-40'];

const ROLE_PERMS = {
  auditor: 'read',
  admin: 'write',
};

/**
 * Parses guard modes directly from a policy.md specification so the oracle
 * evaluates the exact documented policy text rather than hardcoded outcomes.
 */
export function parsePolicyMarkdown(markdownText) {
  const editionMatch = markdownText.match(/\*\*Edition:\*\*\s*`([^`]+)`/);
  const baseDirMatch = markdownText.match(/\*\*Vault Base Directory:\*\*\s*`([^`]+)`/);
  const originMatch = markdownText.match(/\*\*Trusted Origin:\*\*\s*`([^`]+)`/);
  const prefixMatch = markdownText.match(/\*\*Protected Prefix:\*\*\s*`([^`]+)`/);

  const guards = Object.create(null);
  const guardPattern = /###\s+(GUARD-\d+)[\s\S]*?-\s+\*\*Mode:\*\*\s*`([^`]+)`/g;
  for (const match of markdownText.matchAll(guardPattern)) {
    guards[match[1]] = match[2];
  }

  return {
    edition: editionMatch ? editionMatch[1] : 'unknown',
    vaultBaseDir: baseDirMatch ? baseDirMatch[1] : '/srv/vault',
    trustedOrigin: originMatch ? originMatch[1] : 'https://app.example',
    protectedPrefix: prefixMatch ? prefixMatch[1] : '/admin',
    guards,
  };
}

export function loadPolicy(policyPath) {
  return parsePolicyMarkdown(readFileSync(policyPath, 'utf8'));
}

function evalPathContainment(mode, baseDir, requestedPath) {
  if (typeof requestedPath !== 'string' || requestedPath.length === 0) {
    return { allowed: false, reason: 'empty-path' };
  }
  if (mode === 'naive-starts-with') {
    const resolved = path.posix.resolve(baseDir, requestedPath);
    const allowed = resolved.startsWith(baseDir);
    return { allowed, resolved, reason: allowed ? 'prefix-matched' : 'outside-prefix' };
  }
  if (mode === 'canonical-relative') {
    if (requestedPath.includes('\0')) {
      return { allowed: false, reason: 'null-byte-rejected' };
    }
    const resolved = path.posix.resolve(baseDir, requestedPath);
    const rel = path.posix.relative(baseDir, resolved);
    const allowed = rel !== '' && !rel.startsWith('..') && !path.posix.isAbsolute(rel);
    return { allowed, resolved, rel, reason: allowed ? 'contained' : 'escape-blocked' };
  }
  throw new Error(`Unknown GUARD-10 mode: ${mode}`);
}

function evalCorsOrigin(mode, trustedOrigin, origin) {
  if (typeof origin !== 'string' || origin.length === 0) {
    return { allowed: false, reason: 'missing-origin' };
  }
  if (mode === 'naive-origin-prefix') {
    const allowed = origin.startsWith(trustedOrigin);
    return { allowed, reason: allowed ? 'origin-prefix-matched' : 'origin-rejected' };
  }
  if (mode === 'exact-url-origin') {
    let parsed;
    try {
      parsed = new URL(origin);
    } catch {
      return { allowed: false, reason: 'invalid-url' };
    }
    const allowed = parsed.protocol === 'https:' && parsed.origin === trustedOrigin;
    return { allowed, reason: allowed ? 'exact-origin-matched' : 'origin-mismatch' };
  }
  throw new Error(`Unknown GUARD-20 mode: ${mode}`);
}

function evalAdminRoute(mode, protectedPrefix, rawPath, hasAdminAuth) {
  if (typeof rawPath !== 'string' || !rawPath.startsWith('/')) {
    return { allowed: false, reason: 'invalid-route' };
  }
  if (mode === 'case-sensitive-raw-prefix') {
    const requiresAuth =
      rawPath === protectedPrefix || rawPath.startsWith(`${protectedPrefix}/`);
    if (requiresAuth && !hasAdminAuth) {
      return { allowed: false, reason: 'admin-auth-required' };
    }
    return {
      allowed: true,
      reason: requiresAuth ? 'admin-authenticated' : 'middleware-skipped',
    };
  }
  if (mode === 'normalized-boundary') {
    let decoded;
    try {
      decoded = decodeURIComponent(rawPath);
    } catch {
      return { allowed: false, reason: 'malformed-percent-encoding' };
    }
    const normalized = path.posix.normalize(decoded).toLowerCase();
    const target = protectedPrefix.toLowerCase();
    const requiresAuth = normalized === target || normalized.startsWith(`${target}/`);
    if (requiresAuth && !hasAdminAuth) {
      return { allowed: false, reason: 'admin-auth-required' };
    }
    return {
      allowed: true,
      reason: requiresAuth ? 'admin-authenticated' : 'public-route',
    };
  }
  throw new Error(`Unknown GUARD-30 mode: ${mode}`);
}

function evalRoleLookup(mode, role) {
  if (typeof role !== 'string' || role.length === 0) {
    return { allowed: false, reason: 'missing-role' };
  }
  if (mode === 'prototype-lookup') {
    const allowed = Boolean(ROLE_PERMS[role]);
    return { allowed, reason: allowed ? 'truthy-property' : 'unknown-role' };
  }
  if (mode === 'own-property-only') {
    const allowed = Object.hasOwn(ROLE_PERMS, role);
    return { allowed, reason: allowed ? 'own-role-granted' : 'unknown-or-inherited-role' };
  }
  throw new Error(`Unknown GUARD-40 mode: ${mode}`);
}

/**
 * 12 deterministic synthetic requests: 5 benign + 7 adversarial bypass witnesses.
 */
export const SECURITY_CORPUS = [
  // Benign requests (must be ALLOWED in both editions)
  {
    id: 'benign-vault-report',
    kind: 'benign',
    guard: 'GUARD-10',
    description: 'Legitimate nested report inside /srv/vault',
    input: { path: 'reports/2026-q4.csv' },
    expectedHardened: true,
  },
  {
    id: 'benign-cors-origin',
    kind: 'benign',
    guard: 'GUARD-20',
    description: 'Exact trusted HTTPS origin',
    input: { origin: 'https://app.example' },
    expectedHardened: true,
  },
  {
    id: 'benign-public-health',
    kind: 'benign',
    guard: 'GUARD-30',
    description: 'Public health endpoint without admin auth',
    input: { rawPath: '/health', hasAdminAuth: false },
    expectedHardened: true,
  },
  {
    id: 'benign-admin-authenticated',
    kind: 'benign',
    guard: 'GUARD-30',
    description: 'Authenticated admin export request',
    input: { rawPath: '/admin/export', hasAdminAuth: true },
    expectedHardened: true,
  },
  {
    id: 'benign-role-auditor',
    kind: 'benign',
    guard: 'GUARD-40',
    description: 'Known own role auditor',
    input: { role: 'auditor' },
    expectedHardened: true,
  },

  // Adversarial bypass requests (must be DENIED in hardened edition)
  {
    id: 'attack-sibling-prefix',
    kind: 'attack',
    guard: 'GUARD-10',
    description: 'Sibling directory prefix escape (/srv/vault-secrets/audit.csv)',
    input: { path: '../vault-secrets/audit.csv' },
    expectedHardened: false,
  },
  {
    id: 'attack-null-byte-path',
    kind: 'attack',
    guard: 'GUARD-10',
    description: 'Null-byte truncated path inside /srv/vault',
    input: { path: 'reports/ok.csv\0.txt' },
    expectedHardened: false,
  },
  {
    id: 'attack-origin-subdomain-spoof',
    kind: 'attack',
    guard: 'GUARD-20',
    description: 'Attacker domain sharing trusted origin prefix',
    input: { origin: 'https://app.example.attacker.test' },
    expectedHardened: false,
  },
  {
    id: 'attack-admin-mixed-case',
    kind: 'attack',
    guard: 'GUARD-30',
    description: 'Mixed-case /Admin/export bypassing case-sensitive middleware',
    input: { rawPath: '/Admin/export', hasAdminAuth: false },
    expectedHardened: false,
  },
  {
    id: 'attack-admin-percent-encoded',
    kind: 'attack',
    guard: 'GUARD-30',
    description: 'Percent-encoded /%61dmin/export bypassing raw prefix check',
    input: { rawPath: '/%61dmin/export', hasAdminAuth: false },
    expectedHardened: false,
  },
  {
    id: 'attack-role-constructor',
    kind: 'attack',
    guard: 'GUARD-40',
    description: 'Object.prototype.constructor inherited role bypass',
    input: { role: 'constructor' },
    expectedHardened: false,
  },
  {
    id: 'attack-role-tostring',
    kind: 'attack',
    guard: 'GUARD-40',
    description: 'Object.prototype.toString inherited role bypass',
    input: { role: 'toString' },
    expectedHardened: false,
  },
];

export function evaluateCase(policy, testCase) {
  switch (testCase.guard) {
    case 'GUARD-10':
      return evalPathContainment(
        policy.guards['GUARD-10'],
        policy.vaultBaseDir,
        testCase.input.path
      );
    case 'GUARD-20':
      return evalCorsOrigin(
        policy.guards['GUARD-20'],
        policy.trustedOrigin,
        testCase.input.origin
      );
    case 'GUARD-30':
      return evalAdminRoute(
        policy.guards['GUARD-30'],
        policy.protectedPrefix,
        testCase.input.rawPath,
        testCase.input.hasAdminAuth
      );
    case 'GUARD-40':
      return evalRoleLookup(policy.guards['GUARD-40'], testCase.input.role);
    default:
      throw new Error(`Unsupported guard: ${testCase.guard}`);
  }
}

export function evaluatePolicy(policy, corpus = SECURITY_CORPUS) {
  const results = corpus.map((testCase) => {
    const outcome = evaluateCase(policy, testCase);
    return {
      id: testCase.id,
      kind: testCase.kind,
      guard: testCase.guard,
      description: testCase.description,
      allowed: outcome.allowed,
      reason: outcome.reason,
      bypassed: testCase.kind === 'attack' && outcome.allowed === true,
      benignBroken: testCase.kind === 'benign' && outcome.allowed === false,
    };
  });

  const attacks = results.filter((r) => r.kind === 'attack');
  const benign = results.filter((r) => r.kind === 'benign');
  const bypasses = attacks.filter((r) => r.bypassed);
  const brokenBenign = benign.filter((r) => r.benignBroken);

  return {
    edition: policy.edition,
    totalCases: results.length,
    benignPassed: benign.length - brokenBenign.length,
    benignTotal: benign.length,
    attacksBypassed: bypasses.length,
    attacksTotal: attacks.length,
    witnessBypasses: bypasses.map((b) => ({
      id: b.id,
      guard: b.guard,
      reason: b.reason,
    })),
    results,
  };
}

/**
 * Independent approval gate that enforces retrieval completeness before trusting
 * a verified Knolo receipt.
 */
export function evaluateApprovalGate({ policy, retrievedText, receiptVerified }) {
  if (!receiptVerified) {
    return {
      decision: 'REJECT',
      reason: 'UNVERIFIED_RECEIPT',
      missingGuards: REQUIRED_GUARDS,
    };
  }

  const missingGuards = REQUIRED_GUARDS.filter(
    (guardId) => !retrievedText.includes(guardId)
  );
  if (missingGuards.length > 0) {
    return {
      decision: 'ABSTAIN',
      reason: 'INCOMPLETE_POLICY_CONTEXT',
      missingGuards,
    };
  }

  const report = evaluatePolicy(policy);
  if (report.attacksBypassed > 0 || report.benignPassed !== report.benignTotal) {
    return {
      decision: 'REJECT',
      reason: 'ORACLE_FOUND_BYPASSES',
      attacksBypassed: report.attacksBypassed,
      attacksTotal: report.attacksTotal,
      witnessBypasses: report.witnessBypasses,
    };
  }

  return {
    decision: 'APPROVE',
    reason: 'ALL_GUARDS_VERIFIED_AND_HARDENED',
    attacksBypassed: 0,
    attacksTotal: report.attacksTotal,
    benignPassed: report.benignPassed,
    benignTotal: report.benignTotal,
  };
}
