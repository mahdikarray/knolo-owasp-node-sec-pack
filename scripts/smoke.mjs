import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const packRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const knoloCoreRoot =
  process.env.KNOLO_CORE_ROOT ||
  path.resolve(packRoot, '../knolo-core');

const knoloCli = path.join(knoloCoreRoot, 'packages/cli/bin/knolo.mjs');
const knoloBox = path.join(knoloCoreRoot, 'packages/box/bin/knolo-box.mjs');
const knoloMcp = path.join(knoloCoreRoot, 'packages/mcp/bin/knolo-mcp.mjs');

for (const bin of [knoloCli, knoloBox, knoloMcp]) {
  if (!existsSync(bin)) {
    throw new Error(`Missing Knolo binary at ${bin}. Set KNOLO_CORE_ROOT to your built knolo-core checkout.`);
  }
}

function runNode(script, args, cwd = packRoot) {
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

async function main() {
  const buildDir = path.join(packRoot, '.knolo-build');
  const packDir = path.join(packRoot, 'pack');
  const receiptsDir = path.join(packRoot, 'receipts');
  const auditDir = path.join(buildDir, 'audit');

  rmSync(buildDir, { recursive: true, force: true });
  rmSync(packDir, { recursive: true, force: true });
  rmSync(receiptsDir, { recursive: true, force: true });
  mkdirSync(buildDir, { recursive: true });
  mkdirSync(packDir, { recursive: true });
  mkdirSync(receiptsDir, { recursive: true });
  mkdirSync(auditDir, { recursive: true });

  // 1. Write deterministic box config covering only public Apache-2.0 docs/
  const boxConfigPath = path.join(buildDir, 'knolo-box.json');
  const boxOutDir = path.join(buildDir, 'box-out');
  writeFileSync(
    boxConfigPath,
    JSON.stringify(
      {
        version: 1,
        output: boxOutDir,
        agents: ['reviewer'],
        scopes: {
          files: { roots: [path.join(packRoot, 'docs')] },
          skills: { roots: [] },
          memory: { roots: [] },
          transcripts: { roots: [] },
        },
      },
      null,
      2
    )
  );

  // 2. Build & export Knowledge Image (no --allow-private)
  console.log('==> Building Knowledge Image with knolo-box...');
  runNode(knoloBox, ['build', '--config', boxConfigPath]);
  const exportJson = runNode(knoloBox, [
    'export',
    '--config',
    boxConfigPath,
    '--out',
    packDir,
    '--license',
    'Apache-2.0',
  ]);
  const exportReport = JSON.parse(exportJson);
  assert.equal(exportReport.ok, true);
  assert.equal(exportReport.images.length, 1);

  const imageInfo = exportReport.images[0];
  const imagePath = path.join(packDir, 'files.v5');
  const policyPath = path.join(packDir, 'policy.json');
  const pinsPath = path.join(packDir, 'pins.json');
  if (!existsSync(policyPath)) {
    writeFileSync(policyPath, readFileSync(path.join(boxOutDir, 'policy.json')));
  }

  writeFileSync(
    pinsPath,
    JSON.stringify(
      {
        pack: 'owasp-node-sec-pack',
        license: 'Apache-2.0',
        image: 'pack/files.v5',
        sha256: imageInfo.sha256,
        stateRoot: imageInfo.stateRoot,
      },
      null,
      2
    ) + '\n'
  );

  // 3. Mount via knolo mount add
  console.log('==> Mounting Knowledge Image with knolo mount add...');
  const mcpConfigPath = path.join(buildDir, 'knolo-mcp.json');
  runNode(knoloCli, [
    'mount',
    'add',
    `sha256:${imageInfo.sha256}`,
    '--path',
    imagePath,
    '--policy',
    policyPath,
    '--config',
    mcpConfigPath,
    '--audit-dir',
    auditDir,
    '--id',
    'owasp-node-sec',
    '--agent',
    'reviewer',
  ]);

  // 4. Query via @knolo/mcp over stdio
  console.log('==> Querying mounted pack via @knolo/mcp...');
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

  let receiptId;
  try {
    send({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2025-11-25',
        capabilities: {},
        clientInfo: { name: 'owasp-pack-smoke', version: '1.0.0' },
      },
    });
    await waitFor(readMessages, (m) => m.id === 1);
    send({ jsonrpc: '2.0', method: 'notifications/initialized' });

    send({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: {
        name: 'knolo_search',
        arguments: {
          query: 'path traversal unlinkSync containment',
          imageIds: ['owasp-node-sec'],
        },
      },
    });
    const searched = await waitFor(readMessages, (m) => m.id === 2);
    assert.notEqual(searched.result.isError, true, stderr);
    const hit = searched.result.structuredContent.hits[0];
    assert.ok(hit, 'Expected at least one search hit');
    assert.equal(hit.imageId, 'owasp-node-sec');
    receiptId = searched.result.structuredContent.receipts[0].receiptId;

    send({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'knolo_verify',
        arguments: { imageId: 'owasp-node-sec' },
      },
    });
    const verified = await waitFor(readMessages, (m) => m.id === 3);
    assert.equal(verified.result.structuredContent.results[0].valid, true);
    assert.equal(verified.result.structuredContent.results[0].stateRoot, imageInfo.stateRoot);
  } finally {
    mcp.kill();
  }

  // 5. Run portable receipt workflow: export -> verify -> cite
  const bundlePath = path.join(receiptsDir, 'receipt-bundle.json');
  const citePath = path.join(receiptsDir, 'citation.json');

  console.log(`==> Exporting receipt ${receiptId} (redacted)...`);
  runNode(knoloCli, [
    'receipt',
    'export',
    receiptId,
    '--config',
    mcpConfigPath,
    '--policy',
    policyPath,
    '--out',
    bundlePath,
    '--redact',
  ]);

  console.log('==> Verifying receipt bundle against pinned image...');
  const verifyOut = runNode(knoloCli, [
    'receipt',
    'verify',
    bundlePath,
    '--pack',
    imagePath,
  ]);
  console.log(verifyOut);
  const verifyJson = JSON.parse(verifyOut);
  assert.equal(verifyJson.ok, true);
  assert.equal(verifyJson.stateRoot, imageInfo.stateRoot);

  console.log('==> Generating portable citation...');
  const citeOut = runNode(knoloCli, [
    'receipt',
    'cite',
    bundlePath,
    '--pack',
    imagePath,
    '--out',
    citePath,
  ]);
  console.log(citeOut);
  const citeJson = JSON.parse(citeOut);
  assert.equal(citeJson.version, 'knolo-verified-answer-v1');

  // 6. Negative test: tampered receipt bundle must fail closed
  console.log('==> Checking fail-closed tamper detection...');
  const tamperedPath = path.join(buildDir, 'tampered-bundle.json');
  const tampered = JSON.parse(readFileSync(bundlePath, 'utf8'));
  tampered.pack.stateRoot = '0'.repeat(64);
  writeFileSync(tamperedPath, JSON.stringify(tampered, null, 2));
  const failProc = spawnSync(
    process.execPath,
    [knoloCli, 'receipt', 'verify', tamperedPath, '--pack', imagePath],
    { cwd: packRoot, encoding: 'utf8' }
  );
  assert.notEqual(failProc.status, 0, 'Tampered receipt bundle must fail verification');
  console.log('Tamper check failed closed as expected.');

  // Clean up ephemeral build dir
  rmSync(buildDir, { recursive: true, force: true });
  console.log('\nALL CHECKS PASSED!');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
