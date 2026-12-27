# BASTION — Agentic AI-SecOps Security Controls

[![BASTION CI](https://github.com/Marcus-ITHS/bastion-agentic-security-controls/actions/workflows/ci.yml/badge.svg)](https://github.com/Marcus-ITHS/bastion-agentic-security-controls/actions/workflows/ci.yml)

Deterministic, fail-closed security controls, Linux kernel sandboxing, and zero-VRAM assurance testing for local and hybrid AI-SecOps agent workstations.

Designed around **Zero-Leak** data boundaries, **OWASP ASI01–ASI10 (2026)**, **OWASP MCP01–MCP10 (2025)**, and **MITRE ATLAS**.

## Architecture Overview (4-Zone Defense-in-Depth)

```mermaid
flowchart LR
    subgraph Z1["Zone 1 — Local Control Plane & Inference"]
        OP["Operator / IDE"] --> GATE["ipi_policy_gate.py<br/>PlanTERS Early Fence + FIDES"]
        GATE --> EDIT["shadow_edit_gate.py<br/>Shadow-Git + Append-Only SQLite"]
        GATE --> ADM["lab_admission_gate.py<br/>RAM/VRAM & VM Broker Gate"]
        GATE --> LLM["Local LLM Router<br/>127.0.0.1:8090 (Bearer Auth)"]
    end

    subgraph Z2["Zone 2 — Hardware Secrets (Zero Plaintext on Disk)"]
        YK["YubiKey PIV (PQ age)"] -->|"stdin/stderr -> /dev/tty"| MEMFD["sops_memfd_broker.py<br/>os.memfd_create -> bwrap 0400 RO"]
    end

    subgraph Z3["Zone 3 — Air-Gapped / Restricted Execution"]
        SBX["secops_seccomp.py (42-instr cBPF)<br/>+ slirp_bwrap_net.py (0 caps + nftables)"]
        DFIR["Offline DFIR & Isolated VMware Sandbox<br/>(VMnet2 Host-Only)"]
    end

    subgraph Z4["Zone 4 — Scrubbed External CTI & Docs"]
        DLP["egress_scrubber.py (RE2 <2 ms)<br/>+ zone4_ioc_gate.py (Allow-Only)"] --> EXT["Public CTI / Docs<br/>(CVEDB, InternetDB, API Docs)"]
    end

    GATE --> SBX
    MEMFD -.->|"memfd FD only"| SBX
    SBX --> DFIR
    GATE -->|"Sanitized public IOCs only"| DLP
```

## Key Security Modules

| Module | Layer | CI Tested | Purpose |
| :--- | :--- | :---: | :--- |
| `governance/secops_seccomp.py` | Kernel / Syscall | Yes | 42-instruction `x86_64` cBPF `seccomp` filter (`AF_VSOCK`, `TIOCSTI`, `io_uring`, `CLONE_NEW*`, `ptrace`, `mount`, `bpf` blocked; `clone3 -> ENOSYS` for safe glibc thread fallback). |
| `governance/slirp_bwrap_net.py` | Network Sandbox | Policy | Rootless `unshare -Urn` + `slirp4netns` + atomic default-deny `nftables` + `bubblewrap` (`0` capabilities, blocks loopback/IMDS/CGNAT/DNS-tunneling & `nft flush`). |
| `governance/sops_memfd_broker.py` | Secrets / Hardware | Guards | Cold YubiKey (`age` PQ + `sops`) decryption bound to `/dev/tty` with secret injection strictly via `os.memfd_create` into `bwrap --perms 0400 --ro-bind-data` (zero plaintext on disk). |
| `governance/ipi_policy_gate.py` | Runtime IPI Gate | Yes | PlanTERS Early Fence (revokes active sinks on first untrusted read), FIDES label-forgery defense, CLI hyphen-flag guard, 3-strike circuit breaker, `<1s` kill-switch, and strict IPv4 scope check. |
| `control_plane/egress_scrubber.py` | Zone-4 DLP | Compile | Linear-time `RE2` egress scrubber blocking private IPs, secrets, PHI, `U+3002` dot-folding, triple-URL encoding, unpadded `base64url`, hex/octal/dword IPv4, and `%25` ReDoS bombs (`<2 ms`, 0 FP). |
| `governance/shadow_edit_gate.py` | Code Integrity | Yes | Bare Shadow-Git checkpoint/rollback store + append-only SQLite `eval_ledger` + zero-VRAM deterministic verifier (anti-gaming YARA/Python gate) + Victory Auditor. |
| `governance/skill_auditor.py` | Supply Chain | Yes | Static OWASP AST01–AST10 auditor (Unicode Tag/BiDi smuggling, AST dangerous-call checks, unpinned installs) + canonical SHA-256 `skills-lock.json` verifier. |
| `governance/audit_venvs_and_pth.py` | Python Hygiene | Yes | Audits Python 3.13 virtualenvs for unauthorized `.pth` exec hooks, `.start` files, and `sitecustomize.py`. |
| `governance/lab_admission_gate.py` | Resource & VM Gate | Yes | RAM/VRAM admission controller (`shell=False`) preventing OOM/VRAM thrashing between local LLM profiles and isolated VMware sandboxes. |
| `zone4/zone4_ioc_gate.py` | CTI Egress | Yes | Allow-only public IOC validator (CVE/EUVD/GHSA/public IP/FQDN/hash) with `<5,200`-char response bounding. |
| `governance/vault_lint.py` | Knowledge Hygiene | Yes | Deterministic offline linter for agent-authored Obsidian Markdown, Bases, and JSON Canvas files. |
| `tests/bastion_assurance_suite.py` | Assurance / Pen-Test | Host | Zero-VRAM, zero-residue local penetration-test suite emitting **JSON**, **OASIS SARIF v2.1.0**, and **Markdown** reports (`8/8` Linux + `7/7` Windows Host = `15/15 PASS`). |

## Repository Structure

```text
├── .github/workflows/ci.yml  # Automated GitHub Actions CI (9 module suites + Gitleaks PQ scan)
├── governance/               # Kernel seccomp, slirp4netns+nftables, SOPS memfd, IPI gate, Shadow-Git, auditors
├── control_plane/            # Linear-time RE2 Zone-4 egress scrubber & untrusted tool-output wrapper
├── zone4/                    # Allow-only public IOC egress validator
├── skills/                   # 10 offline, SHA-256-auditable local SKILL.md bundles (16K context)
├── tests/                    # Portable CI unit tests + full host OASIS SARIF v2.1.0 assurance suite
├── docs/                     # Full sanitized architecture reference (ARCHITECTURE.md)
└── .gitleaks.toml            # Post-quantum age & YubiKey secret-guard rules
```

## Quick Self-Tests (Zero-VRAM, Offline)

```bash
python3 governance/ipi_policy_gate.py self-test
python3 governance/shadow_edit_gate.py self-test
python3 governance/lab_admission_gate.py self-test
python3 governance/skill_auditor.py skills/
python3 tests/ci_portable_tests.py
```

> **Note:** Full workstation-level tests (`tests/bastion_assurance_suite.py`) validate live Linux namespaces, Landlock ABI v7, `slirp4netns` + `nftables`, `sops`/`age` PQ MAC matrices, and local inference auth on the workstation host (`15/15 PASS`). See `docs/ARCHITECTURE.md` for the complete baseline documentation.

## License

MIT — see [LICENSE](LICENSE).
