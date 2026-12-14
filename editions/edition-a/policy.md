# Synthetic Node.js Vault & Admin Policy — Edition A (baseline-v1)

> **Synthetic test policy:** Fictional internal Node.js file-vault and admin API specification for dual-edition replay testing. Contains no real hosts, credentials, or secrets.

## Policy Metadata
- **Edition:** `baseline-v1`
- **Vault Base Directory:** `/srv/vault`
- **Trusted Origin:** `https://app.example`
- **Protected Prefix:** `/admin`

## Ordered Security Guards

### GUARD-10 — Vault Path Containment (Prefix Check)
- **Mode:** `naive-starts-with`
- **Rule:** Resolve requested file path and check `resolved.startsWith('/srv/vault')`.
- **Note:** Does not enforce a trailing path separator or reject sibling prefixes such as `/srv/vault-secrets/...`.

### GUARD-20 — CORS Origin Allowlist (Prefix Check)
- **Mode:** `naive-origin-prefix`
- **Rule:** Allow browser requests when `origin.startsWith('https://app.example')`.
- **Note:** Does not parse the origin URL or enforce exact host equality.

### GUARD-30 — Admin Route Middleware (Case-Sensitive Prefix)
- **Mode:** `case-sensitive-raw-prefix`
- **Rule:** Require admin authentication when raw `req.path.startsWith('/admin/')` or `req.path === '/admin'`.
- **Note:** Downstream router is case-insensitive and percent-decodes paths, so `/Admin/export` or `/%61dmin/export` skips the middleware.

### GUARD-40 — Role Permission Lookup (Unchecked Property Read)
- **Mode:** `prototype-lookup`
- **Rule:** Grant access when `Boolean(ROLE_PERMS[role])` is true, where `ROLE_PERMS = { auditor: 'read', admin: 'write' }`.
- **Note:** Reads inherited `Object.prototype` properties such as `constructor` and `toString`.

### GUARD-50 — Deny-By-Default Fallback Statement
- **Mode:** `deny-default`
- **Rule:** All non-public vault downloads and admin endpoints are governed by `GUARD-10` through `GUARD-40`; unauthorized requests are denied by default.
