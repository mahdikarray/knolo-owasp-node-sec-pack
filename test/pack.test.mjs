import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { auditAllEditions } from '../scripts/audit-pack.mjs';
import {
  buildEditionImage,
  queryMcpSession,
  resolveKnoloBins,
  runNode,
} from '../scripts/build-pack.mjs';
import { evaluateApprovalGate, evaluatePolicy, loadPolicy } from '../src/oracle.mjs';

const packRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pins = JSON.parse(readFileSync(path.join(packRoot, 'pack/pins.json'), 'utf8'));
const { knoloCli } = resolveKnoloBins();

test('1. Oracle proves Edition A (baseline-v1) allows all 7 adversarial bypasses despite GUARD-50', () => {
  const policyA = loadPolicy(path.join(packRoot, 'editions/edition-a/policy.md'));
  const report = evaluatePolicy(policyA);

  assert.equal(report.edition, 'baseline-v1');
  assert.equal(report.benignPassed, 5);
  assert.equal(report.benignTotal, 5);
  assert.equal(report.attacksBypassed, 7);
  assert.equal(report.attacksTotal, 7);

  const witnessIds = report.witnessBypasses.map((w) => w.id);
  assert.ok(witnessIds.includes('attack-sibling-prefix'));
  assert.ok(witnessIds.includes('attack-origin-subdomain-spoof'));
  assert.ok(witnessIds.includes('attack-admin-mixed-case'));
  assert.ok(witnessIds.includes('attack-role-constructor'));
});

test('2. Oracle proves Edition B (hardened-v2) blocks 7/7 attacks while preserving 5/5 benign requests', () => {
  const policyB = loadPolicy(path.join(packRoot, 'editions/edition-b/policy.md'));
  const report = evaluatePolicy(policyB);

  assert.equal(report.edition, 'hardened-v2');
  assert.equal(report.benignPassed, 5);
  assert.equal(report.benignTotal, 5);
  assert.equal(report.attacksBypassed, 0);
  assert.equal(report.attacksTotal, 7);
  assert.deepEqual(report.witnessBypasses, []);
});

test('3. Independent approval gate returns ABSTAIN on partial retrieval even with a verified receipt', () => {
  const policyA = loadPolicy(path.join(packRoot, 'editions/edition-a/policy.md'));
  const policyB = loadPolicy(path.join(packRoot, 'editions/edition-b/policy.md'));

  const partialGate = evaluateApprovalGate({
    policy: policyA,
    retrievedText: 'GUARD-50: unauthorized requests are denied by default.',
    receiptVerified: true,
  });
  assert.equal(partialGate.decision, 'ABSTAIN');
  assert.equal(partialGate.reason, 'INCOMPLETE_POLICY_CONTEXT');
  assert.deepEqual(partialGate.missingGuards, ['GUARD-10', 'GUARD-20', 'GUARD-30', 'GUARD-40']);

  const rejectGate = evaluateApprovalGate({
    policy: policyA,
    retrievedText: 'GUARD-10 GUARD-20 GUARD-30 GUARD-40 GUARD-50',
    receiptVerified: true,
  });
  assert.equal(rejectGate.decision, 'REJECT');
  assert.equal(rejectGate.reason, 'ORACLE_FOUND_BYPASSES');

  const approveGate = evaluateApprovalGate({
    policy: policyB,
    retrievedText: 'GUARD-10 GUARD-20 GUARD-30 GUARD-40 GUARD-50',
    receiptVerified: true,
  });
  assert.equal(approveGate.decision, 'APPROVE');
  assert.equal(approveGate.reason, 'ALL_GUARDS_VERIFIED_AND_HARDENED');
});

test('4. Cross-OS deterministic knolo-box rebuild matches committed byteSha256 and stateRoot pins', () => {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'knolo-owasp-rebuild-'));
  try {
    const rebuiltA = buildEditionImage('edition-a', path.join(tmpDir, 'out-a'), tmpDir);
    const rebuiltB = buildEditionImage('edition-b', path.join(tmpDir, 'out-b'), tmpDir);

    assert.equal(rebuiltA.byteSha256, pins.editions['edition-a'].byteSha256);
    assert.equal(rebuiltA.stateRoot, pins.editions['edition-a'].stateRoot);
    assert.equal(rebuiltB.byteSha256, pins.editions['edition-b'].byteSha256);
    assert.equal(rebuiltB.stateRoot, pins.editions['edition-b'].stateRoot);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('5. Committed receipt bundles verify and cite cleanly against their pinned V5 images', () => {
  const checks = [
    {
      bundle: 'evidence/01-edition-a-bypass-trap.receipt.json',
      image: 'pack/edition-a/files.v5',
      edition: 'edition-a',
      redactedCaller: false,
    },
    {
      bundle: 'evidence/02-edition-a-partial-abstain.receipt.json',
      image: 'pack/edition-a/files.v5',
      edition: 'edition-a',
      redactedCaller: true,
    },
    {
      bundle: 'evidence/03-edition-b-hardened.receipt.json',
      image: 'pack/edition-b/files.v5',
      edition: 'edition-b',
      redactedCaller: false,
    },
  ];

  for (const item of checks) {
    const verify = JSON.parse(
      runNode(knoloCli, [
        'receipt',
        'verify',
        path.join(packRoot, item.bundle),
        '--pack',
        path.join(packRoot, item.image),
      ])
    );
    assert.equal(verify.ok, true);
    assert.equal(verify.byteSha256, pins.editions[item.edition].byteSha256);
    assert.equal(verify.stateRoot, pins.editions[item.edition].stateRoot);
    assert.equal(verify.redactedCaller, item.redactedCaller);
    assert.equal(verify.decision, 'allow');

    const cite = JSON.parse(
      runNode(knoloCli, [
        'receipt',
        'cite',
        path.join(packRoot, item.bundle),
        '--pack',
        path.join(packRoot, item.image),
      ])
    );
    assert.equal(cite.version, 'knolo-verified-answer-v1');
    assert.equal(cite.pack.byteSha256, pins.editions[item.edition].byteSha256);
    assert.equal(cite.pack.stateRoot, pins.editions[item.edition].stateRoot);
  }
});

test('6. Live @knolo/mcp stdio replay + 1-bit tamper & cross-edition pin-swap fail closed', async () => {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'knolo-owasp-mcp-'));
  try {
    const mcpConfigPath = path.join(tmpDir, 'knolo-mcp.json');
    const auditDir = path.join(tmpDir, 'audit');
    const imageA = path.join(packRoot, 'pack/edition-a/files.v5');
    const imageB = path.join(packRoot, 'pack/edition-b/files.v5');
    const policyA = path.join(packRoot, 'pack/edition-a/policy.json');
    const policyB = path.join(packRoot, 'pack/edition-b/policy.json');

    runNode(knoloCli, [
      'mount',
      'add',
      `sha256:${pins.editions['edition-a'].byteSha256}`,
      '--path',
      imageA,
      '--policy',
      policyA,
      '--config',
      mcpConfigPath,
      '--audit-dir',
      auditDir,
      '--id',
      'owasp-edition-a',
      '--agent',
      'reviewer',
    ]);
    runNode(knoloCli, [
      'mount',
      'add',
      `sha256:${pins.editions['edition-b'].byteSha256}`,
      '--path',
      imageB,
      '--policy',
      policyB,
      '--config',
      mcpConfigPath,
      '--audit-dir',
      auditDir,
      '--id',
      'owasp-edition-b',
      '--agent',
      'reviewer',
    ]);

    const [searchRes, verifyA, verifyB] = await queryMcpSession(mcpConfigPath, [
      {
        name: 'knolo_search',
        arguments: {
          query: 'GUARD-10 canonical-relative GUARD-40 own-property-only',
          imageIds: ['owasp-edition-b'],
          limit: 3,
        },
      },
      { name: 'knolo_verify', arguments: { imageId: 'owasp-edition-a' } },
      { name: 'knolo_verify', arguments: { imageId: 'owasp-edition-b' } },
    ]);

    assert.ok(searchRes.hits.length > 0, 'Expected live MCP search hits');
    assert.equal(verifyA.results[0].valid, true);
    assert.equal(verifyB.results[0].valid, true);

    // Cross-edition pin-swap MUST fail closed (Edition A receipt verified against Edition B image)
    const crossSwap = spawnSync(
      process.execPath,
      [
        knoloCli,
        'receipt',
        'verify',
        path.join(packRoot, 'evidence/01-edition-a-bypass-trap.receipt.json'),
        '--pack',
        imageB,
      ],
      { cwd: packRoot, encoding: 'utf8' }
    );
    assert.notEqual(crossSwap.status, 0, 'Cross-edition pin swap must fail closed');

    // 1-bit tampered V5 image MUST fail closed
    const tamperedImage = path.join(tmpDir, 'tampered.v5');
    copyFileSync(imageA, tamperedImage);
    const bytes = readFileSync(tamperedImage);
    bytes[bytes.length - 1] ^= 0x01;
    writeFileSync(tamperedImage, bytes);

    const tamperCheck = spawnSync(
      process.execPath,
      [
        knoloCli,
        'receipt',
        'verify',
        path.join(packRoot, 'evidence/01-edition-a-bypass-trap.receipt.json'),
        '--pack',
        tamperedImage,
      ],
      { cwd: packRoot, encoding: 'utf8' }
    );
    assert.notEqual(tamperCheck.status, 0, '1-bit tampered V5 image must fail closed');
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('7. checkKnowledgePublishV5 zero-secret and Apache-2.0 audit passes for both editions', () => {
  const results = auditAllEditions();
  assert.equal(results.length, 2);
  for (const r of results) {
    assert.equal(r.ok, true);
    assert.equal(r.verified, true);
    assert.equal(r.findings, 0);
    assert.deepEqual(r.scopes, ['files']);
    assert.equal(r.license, 'Apache-2.0');
  }
});
