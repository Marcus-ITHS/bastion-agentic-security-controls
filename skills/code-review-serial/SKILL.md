---
name: code-review-serial
description: Sequential two-pass local code review for single-slot 16K inference with anti-recursion protection.
---

# Sequential Local Code Review (Single-Slot 16K)

**HARD CONSTRAINTS:**
- Execute strictly sequentially (**never** spawn parallel sub-agents; single-slot inference).
- **Anti-Recursion Guard:** Do not invoke `code-review-serial` recursively or delegate nested reviews.
- Use only local repository files (`docs/`, `specs/`, git diff); make zero external tracker or network calls.

## Pass 1 — Security & Engineering Standards
- Inspect the bounded diff (`<= 14 KB`) for injection sinks, symlink/path traversal, fail-open error handling, secret leakage, and dead code.
- Cite exact `file:line`, severity (`low|medium|high|critical`), and concrete fix.

## Pass 2 — Specification & Test Coverage
- Verify every requirement in the local task spec is met with both positive and negative tests.
- Emit concise, evidence-backed findings only; skip speculative nits.
