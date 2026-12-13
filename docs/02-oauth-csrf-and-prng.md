# OAuth State Validation & CSPRNG in Node.js (CWE-338, CWE-352)

## Rule
Always generate OAuth `state`, CSRF tokens, session IDs, and nonces using `node:crypto` (`crypto.randomBytes()` or `crypto.randomInt()`), never `Math.random()`. Bind OAuth `state` to the browser session with an `HttpOnly`, `Secure`, `SameSite=Lax` cookie or server-side signed token.

## Common Vulnerability Pattern
- Using `Math.floor(Math.random() * chars.length)` produces predictable tokens from V8's non-cryptographic xorshift128+ generator.
- Comparing an unsigned client-supplied cookie against a query parameter without validating the token against a server-side store or HMAC signature allows callers to forge matching values.

## Safe Pattern
```ts
import { randomBytes, timingSafeEqual } from 'node:crypto';

export function generateStateToken(): string {
  return randomBytes(24).toString('base64url');
}

export function constantTimeMatch(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  return bufA.length === bufB.length && timingSafeEqual(bufA, bufB);
}
```

## Review Checklist
- Replace all `Math.random()` calls in security-sensitive code with `node:crypto`.
- Use `crypto.timingSafeEqual()` when comparing MACs, digests, or secret tokens.
- Expire and delete OAuth `state` tokens immediately after single use.
