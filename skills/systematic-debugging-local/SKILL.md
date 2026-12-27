---
name: systematic-debugging-local
description: Four-phase offline root-cause debugging with deterministic reproducer, ShadowGitStore, and cleanup.
---

# Systematic Debugging (Local Offline)

## Phase 1 — Deterministic Reproduction
- Establish a single repeatable local command that reproduces the exact error before hypothesizing.
- Redact any secrets, tokens, or private paths before logging diagnostics.

## Phase 2 — Root-Cause Tracing
- Trace backward from the failure symptom to the first invalid state transition.
- Compare working vs. broken call paths; isolate one variable per experiment.

## Phase 3 — Hypothesis & Guarded Fix
- State one testable hypothesis citing exact `file:line`.
- Apply the minimal fix inside a guarded `ShadowGitStore` checkpoint; add a regression test covering the root cause.

## Phase 4 — Cleanup & Verification
- Remove all temporary `[DEBUG-*]` markers and verify both the reproducer and full local test suite exit `0`.
