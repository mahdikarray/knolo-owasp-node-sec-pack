import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkKnowledgePublishV5 } from '@knolo/core';

const packRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const EDITIONS = [
  { id: 'edition-a', label: 'Edition A (baseline-v1)', imagePath: 'pack/edition-a/files.v5' },
  { id: 'edition-b', label: 'Edition B (hardened-v2)', imagePath: 'pack/edition-b/files.v5' },
];

export function auditAllEditions() {
  const results = [];
  for (const edition of EDITIONS) {
    const absPath = path.join(packRoot, edition.imagePath);
    const bytes = new Uint8Array(readFileSync(absPath));
    const report = checkKnowledgePublishV5(bytes, {
      license: 'Apache-2.0',
      allowPrivate: false,
    });
    assert.equal(report.ok, true, `${edition.label} failed publish check`);
    assert.equal(report.verified, true, `${edition.label} failed verification`);
    assert.equal(report.findings.length, 0, `${edition.label} had publish findings`);
    assert.deepEqual(report.scopes, ['files'], `${edition.label} must contain only files scope`);
    results.push({
      edition: edition.id,
      image: edition.imagePath,
      ok: report.ok,
      verified: report.verified,
      findings: report.findings.length,
      scopes: report.scopes,
      chunks: report.chunks,
      license: report.license,
      byteSha256: report.sha256,
      stateRoot: report.stateRoot,
    });
  }
  return results;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const results = auditAllEditions();
  console.log(JSON.stringify({ ok: true, editions: results }, null, 2));
}
