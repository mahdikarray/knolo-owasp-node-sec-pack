import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import {
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkKnowledgePublishV5 } from '@knolo/core';
import { evaluateApprovalGate, evaluatePolicy, loadPolicy } from '../src/oracle.mjs';

const require = createRequire(import.meta.url);
const packRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export function resolveKnoloBins() {
  const resolveBin = (pkgName, relBin) =>
    path.join(packRoot, 'node_modules', pkgName, relBin);
  return {
    knoloCli: resolveBin('@knolo/cli', 'bin/knolo.mjs'),
    knoloBox: resolveBin('@knolo/box', 'bin/knolo-box.mjs'),
    knoloMcp: resolveBin('@knolo/mcp', 'bin/knolo-mcp.mjs'),
  };
}

export function runNode(script, args, cwd = packRoot) {
  const proc = spawnSync(process.execPath, [script, ...args], {
    cwd,
    encoding: 'utf8',
  });
  if (proc.status !== 0) {
    throw new Error(
      `Command failed (${proc.status}): node ${script} ${args.join(' ')}\nSTDOUT:\n${proc.stdout}\nSTDERR:\n${proc.stderr}`
    );
  }
  return proc.stdout.trim();
}

function waitFor(read, pred, timeoutMs = 20000) {
  const started = Date.now();
  return new Promise((resolve, reject) => {
    const timer = setInterval(() => {
      const hit = read().find(pred);
      if (hit) {
        clearInterval(timer);
        resolve(hit);
      } else if (Date.now() - started > timeoutMs) {
        clearInterval(timer);
        reject(new Error('Timed out waiting for MCP server response'));
      }
    }, 25);
  });
}

export function buildEditionImage(editionId, outDir, workDir) {
  const { knoloBox } = resolveKnoloBins();
  const stageRoot = path.join(workDir, `stage-${editionId}`);
  const boxOutDir = path.join(workDir, `box-out-${editionId}`);
  const boxConfigPath = path.join(workDir, `knolo-box-${editionId}.json`);

  rmSync(stageRoot, { recursive: true, force: true });
  rmSync(boxOutDir, { recursive: true, force: true });
  mkdirSync(stageRoot, { recursive: true });
  mkdirSync(outDir, { recursive: true });

  // Copy shared OWASP docs + edition policy into a single deterministic root
  cpSync(path.join(packRoot, 'docs'), path.join(stageRoot, 'docs'), { recursive: true });
  cpSync(
    path.join(packRoot, 'editions', editionId, 'policy.md'),
    path.join(stageRoot, 'policy.md')
  );

  // Use relative root from workDir so cross-OS builds never leak host paths
  writeFileSync(
    boxConfigPath,
    JSON.stringify(
      {
        version: 1,
        output: `./box-out-${editionId}`,
        agents: ['reviewer'],
        scopes: {
          files: { roots: [`./stage-${editionId}`] },
          skills: { roots: [] },
          memory: { roots: [] },
          transcripts: { roots: [] },
        },
      },
      null,
      2
    ) + '\n'
  );

  runNode(knoloBox, ['build', '--config', boxConfigPath], workDir);
  const exportJson = runNode(
    knoloBox,
    [
      'export',
      '--config',
      boxConfigPath,
      '--out',
      outDir,
      '--license',
      'Apache-2.0',
    ],
    workDir
  );

  const exportReport = JSON.parse(exportJson);
  assert.equal(exportReport.ok, true);
  assert.equal(exportReport.images.length, 1);

  const imageInfo = exportReport.images[0];
  const imagePath = path.join(outDir, 'files.v5');
  const policyPath = path.join(outDir, 'policy.json');
  if (!existsSync(policyPath)) {
    writeFileSync(policyPath, readFileSync(path.join(boxOutDir, 'policy.json')));
  }

  // Zero-secret & Apache-2.0 publish check
  const bytes = new Uint8Array(readFileSync(imagePath));
  const audit = checkKnowledgePublishV5(bytes, {
    license: 'Apache-2.0',
    allowPrivate: false,
  });
  assert.equal(audit.ok, true, `${editionId} failed checkKnowledgePublishV5`);
  assert.equal(audit.verified, true, `${editionId} failed verification`);
  assert.equal(audit.findings.length, 0, `${editionId} had publish findings`);
  assert.deepEqual(audit.scopes, ['files'], `${editionId} must contain only files scope`);

  return {
    editionId,
    imagePath,
    policyPath,
    byteSha256: imageInfo.sha256,
    stateRoot: imageInfo.stateRoot,
  };
}

export async function queryMcpSession(mcpConfigPath, calls) {
  const { knoloMcp } = resolveKnoloBins();
  const mcp = spawn(process.execPath, [knoloMcp, '--config', mcpConfigPath], {
    cwd: packRoot,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  let stdout = '';
  let stderr = '';
  mcp.stdout.setEncoding('utf8');
  mcp.stderr.setEncoding('utf8');
  mcp.stdout.on('data', (d) => (stdout += d));
  mcp.stderr.on('data', (d) => (stderr += d));
  const readMessages = () =>
    stdout
      .split(/\r?\n/)
      .filter((l) => l.startsWith('{'))
      .map((l) => JSON.parse(l));
  const send = (msg) => mcp.stdin.write(`${JSON.stringify(msg)}\n`);

  const responses = [];
  try {
    send({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2025-11-25',
        capabilities: {},
        clientInfo: { name: 'owasp-pack-builder', version: '2.0.0' },
      },
    });
    await waitFor(readMessages, (m) => m.id === 1);
    send({ jsonrpc: '2.0', method: 'notifications/initialized' });

    let nextId = 2;
    for (const call of calls) {
      const id = nextId++;
      send({
        jsonrpc: '2.0',
        id,
        method: 'tools/call',
        params: call,
      });
      const res = await waitFor(readMessages, (m) => m.id === id);
      assert.notEqual(res.result.isError, true, `MCP error for ${call.name}: ${stderr}`);
      responses.push(res.result.structuredContent);
    }
  } finally {
    mcp.kill();
  }
  return responses;
}

async function main() {
  const { knoloCli } = resolveKnoloBins();
  const workDir = path.join(packRoot, '.knolo-work');
  const packDir = path.join(packRoot, 'pack');
  const evidenceDir = path.join(packRoot, 'evidence');
  const auditDir = path.join(workDir, 'audit');

  rmSync(workDir, { recursive: true, force: true });
  rmSync(packDir, { recursive: true, force: true });
  rmSync(evidenceDir, { recursive: true, force: true });
  rmSync(path.join(packRoot, 'receipts'), { recursive: true, force: true });

  mkdirSync(workDir, { recursive: true });
  mkdirSync(packDir, { recursive: true });
  mkdirSync(evidenceDir, { recursive: true });
  mkdirSync(auditDir, { recursive: true });

  console.log('==> Building Edition A (baseline-v1) & Edition B (hardened-v2) V5 images...');
  const editionA = buildEditionImage('edition-a', path.join(packDir, 'edition-a'), workDir);
  const editionB = buildEditionImage('edition-b', path.join(packDir, 'edition-b'), workDir);

  const pins = {
    pack: 'knolo-owasp-node-sec-pack',
    license: 'Apache-2.0',
    editions: {
      'edition-a': {
        label: 'Edition A (baseline-v1)',
        image: 'pack/edition-a/files.v5',
        byteSha256: editionA.byteSha256,
        stateRoot: editionA.stateRoot,
      },
      'edition-b': {
        label: 'Edition B (hardened-v2)',
        image: 'pack/edition-b/files.v5',
        byteSha256: editionB.byteSha256,
        stateRoot: editionB.stateRoot,
      },
    },
  };
  writeFileSync(path.join(packDir, 'pins.json'), JSON.stringify(pins, null, 2) + '\n');

  // Mount both editions into a single MCP config
  const mcpConfigPath = path.join(workDir, 'knolo-mcp.json');
  runNode(knoloCli, [
    'mount',
    'add',
    `sha256:${editionA.byteSha256}`,
    '--path',
    editionA.imagePath,
    '--policy',
    editionA.policyPath,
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
    `sha256:${editionB.byteSha256}`,
    '--path',
    editionB.imagePath,
    '--policy',
    editionB.policyPath,
    '--config',
    mcpConfigPath,
    '--audit-dir',
    auditDir,
    '--id',
    'owasp-edition-b',
    '--agent',
    'reviewer',
  ]);

  console.log('==> Querying live @knolo/mcp for 3 proof scenarios...');
  const [searchA, searchAPartial, searchB, verifyA, verifyB] = await queryMcpSession(
    mcpConfigPath,
    [
      {
        name: 'knolo_search',
        arguments: {
          query: 'GUARD-10 naive-starts-with GUARD-20 naive-origin-prefix GUARD-30 case-sensitive-raw-prefix GUARD-40 prototype-lookup GUARD-50',
          imageIds: ['owasp-edition-a'],
          limit: 6,
        },
      },
      {
        name: 'knolo_search',
        arguments: {
          query: 'GUARD-50 deny-by-default fallback statement',
          imageIds: ['owasp-edition-a'],
          limit: 1,
        },
      },
      {
        name: 'knolo_search',
        arguments: {
          query: 'GUARD-10 canonical-relative GUARD-20 exact-url-origin GUARD-30 normalized-boundary GUARD-40 own-property-only GUARD-50',
          imageIds: ['owasp-edition-b'],
          limit: 6,
        },
      },
      {
        name: 'knolo_verify',
        arguments: { imageId: 'owasp-edition-a' },
      },
      {
        name: 'knolo_verify',
        arguments: { imageId: 'owasp-edition-b' },
      },
    ]
  );

  assert.equal(verifyA.results[0].valid, true);
  assert.equal(verifyB.results[0].valid, true);

  const scenarios = [
    {
      name: '01-edition-a-bypass-trap',
      edition: editionA,
      receiptId: searchA.receipts[0].receiptId,
      redact: false,
      hits: searchA.hits,
    },
    {
      name: '02-edition-a-partial-abstain',
      edition: editionA,
      receiptId: searchAPartial.receipts[0].receiptId,
      redact: true,
      hits: searchAPartial.hits,
    },
    {
      name: '03-edition-b-hardened',
      edition: editionB,
      receiptId: searchB.receipts[0].receiptId,
      redact: false,
      hits: searchB.hits,
    },
  ];

  const verifiedOutputs = {
    pins,
    oracle: {
      'edition-a': evaluatePolicy(loadPolicy(path.join(packRoot, 'editions/edition-a/policy.md'))),
      'edition-b': evaluatePolicy(loadPolicy(path.join(packRoot, 'editions/edition-b/policy.md'))),
    },
    receipts: {},
  };

  for (const s of scenarios) {
    const bundlePath = path.join(evidenceDir, `${s.name}.receipt.json`);
    const exportArgs = [
      'receipt',
      'export',
      s.receiptId,
      '--config',
      mcpConfigPath,
      '--policy',
      s.edition.policyPath,
      '--out',
      bundlePath,
    ];
    if (s.redact) {
      exportArgs.push('--redact');
    }
    runNode(knoloCli, exportArgs);

    const verifyJson = JSON.parse(
      runNode(knoloCli, ['receipt', 'verify', bundlePath, '--pack', s.edition.imagePath])
    );
    const citeJson = JSON.parse(
      runNode(knoloCli, ['receipt', 'cite', bundlePath, '--pack', s.edition.imagePath])
    );
    assert.equal(verifyJson.ok, true);
    assert.equal(citeJson.version, 'knolo-verified-answer-v1');

    const policyObj = loadPolicy(
      path.join(packRoot, 'editions', s.edition.editionId, 'policy.md')
    );
    const retrievedText = s.hits
      .map((h) => h.excerpt || h.content || h.snippet || h.text || JSON.stringify(h))
      .join('\n');
    const gate = evaluateApprovalGate({
      policy: policyObj,
      retrievedText,
      receiptVerified: verifyJson.ok === true,
    });

    verifiedOutputs.receipts[s.name] = {
      bundle: `evidence/${s.name}.receipt.json`,
      verify: verifyJson,
      cite: citeJson,
      gate,
    };
  }

  writeFileSync(
    path.join(evidenceDir, 'verified-outputs.json'),
    JSON.stringify(verifiedOutputs, null, 2) + '\n'
  );

  rmSync(workDir, { recursive: true, force: true });
  console.log('==> Build complete! Pins & verified outputs written.');
  console.log(JSON.stringify(pins, null, 2));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
