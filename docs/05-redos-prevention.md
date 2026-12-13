# Preventing Regular Expression Denial of Service (CWE-1333)

## Rule
Avoid nested quantifiers and chained unconstrained wildcards (`.*?`, `.+`) in regular expressions that run on untrusted or LLM-generated text. Prefer negated character classes or structured parsers with linear O(N) worst-case time.

## Common Vulnerability Pattern
- Chaining multiple lazy wildcards such as `"(.*?)".*?"(.*?)".*?"(.*?)"` on an unanchored regex causes polynomial or exponential backtracking when an input repeats partial prefixes without a matching closing delimiter.
- Combining `re.DOTALL` / `/s` with `(.+)\n+` creates cubic O(N^3) backtracking on runs of newlines.

## Safe Pattern
- Replace `"(.*?)"` with `"([^"\n]*)"` so captures cannot cross quote or line boundaries.
- Replace `\{(.*?)\}` with `\{([^{}\n]*)\}` for flat braced blocks.
- Use a real JSON/AST parser first, and bound fallback input length before invoking regexes.
