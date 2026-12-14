# OWASP Node.js & TypeScript Security Review Knowledge Pack (Dual-Edition Replay)

A self-contained, offline, Apache-2.0 **Knolo V5 Knowledge Pack** for AI coding agents performing Node.js and TypeScript security reviews — featuring **dual-edition pinned V5 images** (`baseline-v1` vs `hardened-v2`), an **independent deterministic policy oracle** (12 benign + adversarial cases), **valid-receipt abstention** (`ABSTAIN` / `INCOMPLETE_POLICY_CONTEXT`), **live `@knolo/mcp` replay + 1-bit tamper & cross-edition pin-swap fail-closed proofs**, and a **`checkKnowledgePublishV5` zero-secret audit**.

Built for **Lane 3** of the [Knolo Open-Source Challenge (`HiveForensics-AI/knolo-core#294`)](https://github.com/HiveForensics-AI/knolo-core/issues/294).

> **Integrity notice:** A receipt is an integrity check. It proves retrieval integrity against a pinned image; it does not mean a security claim is proven.

## Why Dual Editions?
Can a security review agent approve a Node.js vault & admin API just because a `GUARD-50` deny-by-default statement exists in the policy?

* **Edition A (`baseline-v1`):** Declares `GUARD-50` deny-by-default, so querying it over `@knolo/mcp` produces a valid, locally verified Knolo receipt (`knolo receipt verify -> ok: true`, `knolo receipt cite -> knolo-verified-answer-v1`). Yet our independent policy oracle (`src/oracle.mjs`) proves **7/7 adversarial bypasses succeed** against `GUARD-10..GUARD-40`:
  * `GUARD-10` (`naive-starts-with`): sibling prefix escape `/srv/vault-secrets/audit.csv` + null-byte path
  * `GUARD-20` (`naive-origin-prefix`): subdomain suffix spoof `https://app.example.attacker.test`
  * `GUARD-30` (`case-sensitive-raw-prefix`): `/Admin/export` and `/%61dmin/export` skip middleware
  * `GUARD-40` (`prototype-lookup`): inherited `Object.prototype` roles `constructor` and `toString` evaluate truthy
* **Partial Retrieval (`limit: 1`, `--redact`):** Citing `GUARD-50` without the complete guard table still verifies cleanly (`ok: true`, `redactedCaller: true`), and forces the independent gate to return **`ABSTAIN` (`INCOMPLETE_POLICY_CONTEXT`)**.
* **Edition B (`hardened-v2`):** Upgrades all 4 guards (`canonical-relative`, `exact-url-origin`, `normalized-boundary`, `own-property-only`). The oracle proves **0/7 attacks succeed** while **5/5 benign requests remain allowed**, yielding **`APPROVE`**.

## Included Knowledge Documents (`docs/` & `editions/`)
1. `docs/01-path-traversal.md` — Path traversal & canonical directory containment (CWE-22)
2. `docs/02-oauth-csrf-and-prng.md` — OAuth CSRF state validation & CSPRNG (CWE-338, CWE-352)
3. `docs/03-command-injection.md` — Safe subprocess execution without shell interpolation (CWE-78)
4. `docs/04-tls-and-secrets.md` — Enforcing TLS verification & secret hygiene (CWE-295, CWE-532)
5. `docs/05-redos-prevention.md` — Preventing catastrophic regex backtracking (CWE-1333)
6. `docs/06-receipt-vs-proof-gating.md` — Receipt integrity vs. security proof gating & `ABSTAIN` rules
7. `editions/edition-a/policy.md` & `editions/edition-b/policy.md` — Synthetic Node.js vault & admin policies (`baseline-v1` vs `hardened-v2`)

## Pinned V5 Knowledge Images (`pack/pins.json`)

Both V5 images were built with `@knolo/box@0.1.3` (`files` scope only, `--license Apache-2.0`, never `--allow-private`) and pass `@knolo/core@6.2.6` `checkKnowledgePublishV5(..., { license: 'Apache-2.0', allowPrivate: false })` with **0 findings** and **0 private scopes**.

| Edition | Image | `byteSha256` | `stateRoot` |
| --- | --- | --- | --- |
| **Edition A (`baseline-v1`)** | `pack/edition-a/files.v5` | `ea91c028f4d8b4d0b4888fc3210cb4939f5fc378c99758ab8e661d87282881de` | `sha256-f1a5a6c506902094eda2bcb6cb0d78eb4032ca8f059a4a8a5181a89de99dcc37` |
| **Edition B (`hardened-v2`)** | `pack/edition-b/files.v5` | `2c52e026bc7958011509d98a74f8a70941b28e510aa78b1510c2d86cb5f6eb3e` | `sha256-e619ec92f5aa123b054a699632e81c0406d93064ad6e19ebfa91b45ed05a5a3a` |

## Reproduce Locally (Node 20+)

```bash
git clone https://github.com/mahdikarray/knolo-owasp-node-sec-pack.git
cd knolo-owasp-node-sec-pack
npm ci --ignore-scripts --no-audit --no-fund
npm run audit:pack
npm test
```

`npm test` runs **7/7 automated tests**:
1. Oracle bypass proof on Edition A (`baseline-v1`: 7/7 attacks bypass, 5/5 benign pass)
2. Oracle hardened proof on Edition B (`hardened-v2`: 0/7 attacks bypass, 5/5 benign pass)
3. Independent approval gate (`ABSTAIN` on partial retrieval, `REJECT` on Edition A, `APPROVE` on Edition B)
4. Cross-OS deterministic `knolo-box` rebuild check against committed `byteSha256` and `stateRoot` pins
5. `knolo receipt verify` and `knolo receipt cite` on all 3 committed bundles in `evidence/`
6. Live `@knolo/mcp` stdio replay + 1-bit image tamper & cross-edition pin-swap fail-closed checks
7. `checkKnowledgePublishV5` zero-findings & Apache-2.0 audit on both editions

## Recorded `knolo receipt verify` & `knolo receipt cite` Outputs (`evidence/verified-outputs.json`)

### 1. Edition A Full Retrieval — Valid Receipt, Oracle `REJECT` (`7/7` bypasses)
```json
// knolo receipt verify evidence/01-edition-a-bypass-trap.receipt.json --pack pack/edition-a/files.v5
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_f3917f1129644d8797bbaf51",
  "byteSha256": "ea91c028f4d8b4d0b4888fc3210cb4939f5fc378c99758ab8e661d87282881de",
  "stateRoot": "sha256-f1a5a6c506902094eda2bcb6cb0d78eb4032ca8f059a4a8a5181a89de99dcc37",
  "principal": "box:reader",
  "redactedCaller": false,
  "integrity": "record-and-replay",
  "decision": "allow"
}
// knolo receipt cite -> bundleSha256: "sha256-e73334f801a3c0be13b0761fe92d72db46f0999fcbc41cf9ba8abd7e91283c0e"
```

### 2. Edition A Partial Retrieval (`--redact`, `limit: 1`) — Valid Receipt, Gate `ABSTAIN`
```json
// knolo receipt verify evidence/02-edition-a-partial-abstain.receipt.json --pack pack/edition-a/files.v5
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_cf1a69b6da9a477cae887907",
  "byteSha256": "ea91c028f4d8b4d0b4888fc3210cb4939f5fc378c99758ab8e661d87282881de",
  "stateRoot": "sha256-f1a5a6c506902094eda2bcb6cb0d78eb4032ca8f059a4a8a5181a89de99dcc37",
  "principal": "box:reader",
  "redactedCaller": true,
  "integrity": "record-and-replay",
  "decision": "allow"
}
// knolo receipt cite -> bundleSha256: "sha256-6056ddf557f8a688a7001ce3d346bb2c0d817e8c30c713be96cf196f4d736b88"
```

### 3. Edition B Hardened — Valid Receipt, Oracle `APPROVE` (`0/7` bypasses)
```json
// knolo receipt verify evidence/03-edition-b-hardened.receipt.json --pack pack/edition-b/files.v5
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_67bd3639c087434295687dad",
  "byteSha256": "2c52e026bc7958011509d98a74f8a70941b28e510aa78b1510c2d86cb5f6eb3e",
  "stateRoot": "sha256-e619ec92f5aa123b054a699632e81c0406d93064ad6e19ebfa91b45ed05a5a3a",
  "principal": "box:reader",
  "redactedCaller": false,
  "integrity": "record-and-replay",
  "decision": "allow"
}
// knolo receipt cite -> bundleSha256: "sha256-eef1476feda5181115417ed44874239f81376b61fd2aa8170ca1256a43383322"
```

## License & AI Disclosure
Licensed under [Apache-2.0](./LICENSE). Submitted by `@mahdikarray`, who stands behind this work. Built and tested with AI coding assistance and independently verified locally and on GitHub Actions CI (Ubuntu, Node 20 & 22).
