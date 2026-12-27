# BASTION — Reference Architecture & Trust Boundaries

> **Scope:** Sanitized architectural reference for a local-first, fail-closed AI-SecOps workstation. All hostnames, mesh IPs, hardware serials, and local filesystem paths have been replaced with generic placeholders.

## 1. Security Design Principles

1. **Zero-Leak Zone Segregation:** Sensitive local analysis artifacts (Zone 1 & Zone 3) are structurally isolated from external documentation and threat-intelligence lookups (Zone 4) via linear-time `RE2` egress scrubbing (`control_plane/egress_scrubber.py`) and allow-only public IOC validation (`zone4/zone4_ioc_gate.py`).
2. **Deterministic Runtime Enforcement (Never Trust Model Intent):** Prompt-injection defenses (`governance/ipi_policy_gate.py`) and code-integrity checks (`governance/shadow_edit_gate.py`) run deterministically outside the LLM. Active side-effect sinks are revoked upon the first untrusted read (PlanTERS Early Fence), forged provenance keys trigger immediate privilege demotion (FIDES), and an uncached kill-switch halts execution in `< 1 s`.
3. **Zero Plaintext Secrets on Disk:** Hardware-backed post-quantum `age` (`mlkem768p256tagv2`) + `sops` decryption (`governance/sops_memfd_broker.py`) binds PIN/touch prompts strictly to `/dev/tty` and injects decrypted payloads exclusively via `os.memfd_create` into read-only `0400` `bubblewrap` mounts.
4. **Kernel-Enforced Least Privilege:** Local tool execution runs inside non-setuid `bubblewrap` sandboxes with `--unshare-user --disable-userns --cap-drop ALL` and a 42-instruction `x86_64` cBPF `seccomp` filter (`governance/secops_seccomp.py`). Network-capable recon sandboxes (`governance/slirp_bwrap_net.py`) isolate egress behind rootless `slirp4netns` + atomic default-deny `nftables` rules blocking loopback, IMDS, CGNAT, and DNS-tunneling endpoints.
5. **Single-Slot Resource Governance:** `governance/lab_admission_gate.py` enforces strict RAM/VRAM budgets and mutual exclusion between heavy local MoE models and isolated VMware analysis sandboxes (`shell=False` broker invocation).

## 2. Threat Model Alignment

Controls in this repository map directly to:
- **OWASP Top 10 for Agentic Applications (2026):** `ASI01`–`ASI10` (Goal Hijack, Tool Misuse, Identity/Privilege Abuse, Supply Chain, RCE, Memory Poisoning, Cascading Failures, Rogue Agents).
- **OWASP MCP Top 10 (2025):** `MCP01:2025`–`MCP10:2025` (Token Mismanagement, Privilege Escalation, Tool Poisoning, Supply Chain, Command Injection, Context Over-Sharing).
- **MITRE ATLAS:** Indirect Prompt Injection (`AML.T0051.001`), Agent Tool Misuse, and Exfiltration controls.

## 3. Assurance & Continuous Verification

- **Portable CI Suite (`.github/workflows/ci.yml`):** Executes AST compilation, IPI Policy Gate self-tests, Shadow-Git anti-gaming & append-only SQLite ledger tests, RAM/VRAM admission policy tests, OWASP AST01–AST10 skill auditing across all 10 `SKILL.md` bundles, portable unit tests (`tests/ci_portable_tests.py`), and post-quantum Gitleaks scanning on every push.
- **Host Penetration-Test Suite (`tests/bastion_assurance_suite.py`):** Validates live Linux kernel boundaries (Landlock ABI v7, `openat2`, `bubblewrap` + cBPF `seccomp`, `slirp4netns` + `nftables`, SQLite WAL `recursive_triggers`, SOPS 8-case MAC fault-injection matrix) and emits machine-readable **JSON**, **OASIS SARIF v2.1.0**, and **Markdown** assurance reports at `0 MiB` VRAM.
