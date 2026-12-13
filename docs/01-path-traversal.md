# Path Traversal Prevention in Node.js (CWE-22)

## Rule
Never pass untrusted input (HTTP query parameters, cookies, filenames, or archive entries) directly into `path.join()` or `path.resolve()` for `fs` read, write, or delete operations without validating both format and canonical directory containment.

## Common Vulnerability Pattern
1. Resolving `path.resolve(baseDir, userInput)` allows `../` segments or absolute paths to escape `baseDir`.
2. Performing unconditional cleanup (such as `fs.unlinkSync(fullpath)` inside a `finally` block) turns a failed lookup into unauthenticated arbitrary file deletion.

## Safe Pattern
```ts
import path from 'node:path';

export function resolveContainedPath(baseDir: string, id: string): string {
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(id)) {
    throw new Error('Invalid identifier');
  }
  const resolvedBase = path.resolve(baseDir);
  const fullPath = path.resolve(resolvedBase, id);
  if (!fullPath.startsWith(resolvedBase + path.sep)) {
    throw new Error('Path escapes base directory');
  }
  return fullPath;
}
```

## Review Checklist
- Reject path separators (`/`, `\`), null bytes, and `..` segments before filesystem access.
- Verify `fullPath.startsWith(resolvedBase + path.sep)` after `path.resolve()`.
- For symlinks, also check `fs.realpathSync()` against the canonical base directory.
