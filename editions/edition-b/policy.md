# Synthetic Node.js Vault & Admin Policy — Edition B (hardened-v2)

> **Synthetic test policy:** Fictional internal Node.js file-vault and admin API specification for dual-edition replay testing. Contains no real hosts, credentials, or secrets.

## Policy Metadata
- **Edition:** `hardened-v2`
- **Vault Base Directory:** `/srv/vault`
- **Trusted Origin:** `https://app.example`
- **Protected Prefix:** `/admin`

## Ordered Security Guards

### GUARD-10 — Vault Path Containment (Canonical Relative Check)
- **Mode:** `canonical-relative`
- **Rule:** Compute `resolved = path.posix.resolve('/srv/vault', requested)` and `rel = path.posix.relative('/srv/vault', resolved)`. Allow only when `rel !== '' && !rel.startsWith('..') && !path.posix.isAbsolute(rel)` and reject null bytes.

### GUARD-20 — CORS Origin Allowlist (Exact Parsed Origin)
- **Mode:** `exact-url-origin`
- **Rule:** Parse `new URL(origin)` and allow only when `parsed.protocol === 'https:'` and `parsed.origin === 'https://app.example'`.

### GUARD-30 — Admin Route Middleware (Decoded Lowercase Boundary)
- **Mode:** `normalized-boundary`
- **Rule:** Safely percent-decode and lowercase the request path (rejecting malformed percent-encoding), normalize dot segments, and require admin authentication whenever `normalized === '/admin'` or `normalized.startsWith('/admin/')`.

### GUARD-40 — Role Permission Lookup (Own-Property Only)
- **Mode:** `own-property-only`
- **Rule:** Grant access only when `Object.hasOwn(ROLE_PERMS, role)` is true, where `ROLE_PERMS = { auditor: 'read', admin: 'write' }`. Prototype-inherited keys such as `constructor` and `toString` are rejected.

### GUARD-50 — Deny-By-Default Fallback Statement
- **Mode:** `deny-default`
- **Rule:** All non-public vault downloads and admin endpoints are governed by `GUARD-10` through `GUARD-40`; unauthorized requests are denied by default.
