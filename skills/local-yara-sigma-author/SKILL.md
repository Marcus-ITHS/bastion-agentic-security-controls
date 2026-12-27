---
name: local-yara-sigma-author
description: Authors and validates YARA-X binary rules and Sigma/OpenSearch log rules. Use for detection engineering.
---

# Local YARA-X & Sigma Detection Authoring

## Workflow
1. Anchor every rule to verified artifacts (decoded strings, PE traits, Sysmon Event IDs, GrantedAccess masks, or command-line patterns) backed by `search_knowledge` when available.
2. For YARA-X rules, escape literal braces in regexes, keep base64 atoms at least 3 bytes, avoid wildcard rule-name references in `of` clauses, and require specific conditions rather than broad matches.
3. For Sigma rules, include `title`, `id`, `status: experimental`, `logsource`, precise `detection` selection + false-positive `filter`, `falsepositives`, `level`, and MITRE ATT&CK `tags`.
4. Always provide at least one positive test case and one benign false-positive control case to validate the rule locally before deployment.

## Guardrails
- Never weaken a rule to trivial always-true conditions just to make a test pass.
- Validate syntax with local CLI tools (`yr check` / `yr compile` or `sigma check`) before accepting edits.
