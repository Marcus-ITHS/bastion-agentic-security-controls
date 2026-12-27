---
name: tdd-local
description: Vertical tracer-bullet TDD workflow for 16K local agents with public-seam tests and full-suite gate.
---

# TDD Local Workflow (16K Hardened)

1. Agree on the public interface seam and write **one** minimal failing test exercising observable behavior (never private internals or tautological mocks).
2. Run the targeted test and verify it fails for the expected reason.
3. Write the smallest production change to turn that single test green.
4. Repeat vertically one behavior slice at a time (no horizontal test-all-first batches).
5. **Mandatory Full-Suite Gate:** Before reporting done, run the full local project test suite (`pytest`, `npm test`, or `cargo test`) and confirm zero regressions.
