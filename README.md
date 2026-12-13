# OWASP Node.js & TypeScript Security Review Knowledge Pack

A reusable, offline, Apache-2.0 **Knolo V5 Knowledge Pack** for AI coding agents performing Node.js and TypeScript security reviews, complete with a pinned Knowledge Image (`pack/files.v5`), a redacted portable receipt bundle (`receipts/receipt-bundle.json`), a verified citation (`receipts/citation.json`), and an end-to-end smoke test (`scripts/smoke.mjs`).

Built for **Lane 3** of the [Knolo Open-Source Challenge (`HiveForensics-AI/knolo-core#294`)](https://github.com/HiveForensics-AI/knolo-core/issues/294).

> **Integrity notice:** A receipt is an integrity check. It does not mean a claim is proven.

## License
Apache-2.0 (see [LICENSE](./LICENSE)). No secrets, private memory, or private transcripts are included (`--allow-private` was not used).

## Included Knowledge Documents (`docs/`)
1. `docs/01-path-traversal.md` — Path traversal & canonical directory containment (CWE-22)
2. `docs/02-oauth-csrf-and-prng.md` — OAuth CSRF state validation & CSPRNG (CWE-338, CWE-352)
3. `docs/03-command-injection.md` — Safe subprocess execution without shell interpolation (CWE-78)
4. `docs/04-tls-and-secrets.md` — Enforcing TLS verification & secret hygiene (CWE-295, CWE-532)
5. `docs/05-redos-prevention.md` — Preventing catastrophic regex backtracking (CWE-1333)

## Pinned Knowledge Image (`pack/pins.json`)
* **Image:** `pack/files.v5`
* **SHA-256:** `7bf3f3c60fb56123ef933c496ba94d1a8596f028db5e8f991ca49e17fa794959`
* **State Root:** `sha256-a10b4e7872f2ebeedd268242dc231a7b551a0f7b22153d9ffcb0175240c18339`

## Verification Output (`@knolo/cli` 6.2.11)

### `knolo receipt verify`
```bash
knolo receipt verify receipts/receipt-bundle.json --pack pack/files.v5
```
```json
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_631e34ec973242ecb65a01b4",
  "byteSha256": "7bf3f3c60fb56123ef933c496ba94d1a8596f028db5e8f991ca49e17fa794959",
  "stateRoot": "sha256-a10b4e7872f2ebeedd268242dc231a7b551a0f7b22153d9ffcb0175240c18339",
  "principal": "box:reader",
  "redactedCaller": true,
  "integrity": "record-and-replay",
  "decision": "allow"
}
```

### `knolo receipt cite`
```bash
knolo receipt cite receipts/receipt-bundle.json --pack pack/files.v5 --out receipts/citation.json
```
```json
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-c1b29f158d2e9e902d99c6c0704a7d470024a61b082a259a1303962e4b15058f",
  "pack": {
    "byteSha256": "7bf3f3c60fb56123ef933c496ba94d1a8596f028db5e8f991ca49e17fa794959",
    "stateRoot": "sha256-a10b4e7872f2ebeedd268242dc231a7b551a0f7b22153d9ffcb0175240c18339"
  }
}
```

## Reproduce Locally
With a built checkout of `HiveForensics-AI/knolo-core` (set `KNOLO_CORE_ROOT` if not located at `../knolo-core`):

```bash
node scripts/smoke.mjs
```

`scripts/smoke.mjs` runs the complete offline workflow:
1. Builds and exports `pack/files.v5` via `knolo-box` (`--license Apache-2.0`, without `--allow-private`).
2. Mounts `pack/files.v5` by its SHA-256 pin via `knolo mount add`.
3. Queries the mounted pack over stdio MCP (`@knolo/mcp`: `knolo_search` and `knolo_verify`).
4. Exports a redacted receipt bundle (`knolo receipt export --redact`), verifies it (`knolo receipt verify`), generates the portable citation (`knolo receipt cite`), and confirms fail-closed tamper rejection.
