# Safe Subprocess Execution in Node.js (CWE-78)

## Rule
Pass arguments as an explicit array to `execFile`, `execFileSync`, `spawn`, or `spawnSync` with `shell: false` (the default). Never interpolate untrusted strings into `exec()` or `execSync()` shell command lines.

## Common Vulnerability Pattern
- Constructing shell command strings with template literals allows command injection via `;`, `|`, `&&`, backticks, or `$()`.
- Setting `shell: true` with an argument array on Node.js triggers `DEP0190` and concatenates arguments without escaping.

## Safe Pattern
```ts
import { execFileSync } from 'node:child_process';

export function inspectArchive(archiveName: string, cwd: string): string {
  if (!/^[A-Za-z0-9._-]+$/.test(archiveName)) {
    throw new Error('Invalid archive filename');
  }
  return execFileSync('tar', ['-tzf', archiveName], {
    cwd,
    encoding: 'utf8',
    shell: false,
  });
}
```

## Review Checklist
- Avoid `exec()` and `execSync()` whenever an argument array can be passed to `execFile()` or `spawn()`.
- Validate filenames and flags against an allowlist before passing them to external binaries.
- Use `--` to separate flags from positional arguments when invoking CLI tools.
