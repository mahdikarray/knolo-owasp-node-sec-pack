# TLS Verification & Secret Hygiene (CWE-295, CWE-532)

## Rule
Keep TLS certificate and hostname verification enabled by default on every outbound HTTPS/WSS request. Never serialize API keys, bearer tokens, or `Authorization` headers into logs, telemetry payloads, or public state exports.

## Common Vulnerability Pattern
- Hardcoding `rejectUnauthorized: false` (Node.js) or `verify=False` (Python `requests`) disables certificate validation for every user, exposing credentials and payloads to active on-path interception.
- Calling generic `.to_dict()` or `JSON.stringify()` on SDK client objects leaks `api_key` or `default_headers` into debug logs and observability spans.

## Safe Pattern
- Default TLS verification to `true`; if custom CAs are needed, accept an explicit CA bundle path instead of disabling verification.
- Expose a dedicated non-sensitive metadata/payload serializer (excluding `api_key`, `token`, and auth headers) for logging and tracing.
- Enforce secret scanning at build/export time so private credentials and transcripts never enter shared Knowledge Packs.
