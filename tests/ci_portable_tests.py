#!/usr/bin/env python3
"""Portable, zero-VRAM CI unit tests for BASTION security controls (stdlib + optional PyYAML)."""
from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "governance"))
sys.path.insert(0, str(ROOT / "zone4"))

import audit_venvs_and_pth as pth_aud
import secops_seccomp as seccomp
import slirp_bwrap_net as net_sbx
import sops_memfd_broker as memfd_brk
import zone4_ioc_gate as z4


def test_seccomp_cbpf_compiler() -> None:
    bpf = seccomp.compile_x86_64_cbpf()
    assert len(bpf) % 8 == 0
    assert len(bpf) // 8 == 42, f"Expected 42 cBPF instructions, got {len(bpf) // 8}"
    print(f"[PASS] secops_seccomp: compiled {len(bpf)} bytes ({len(bpf) // 8} x86_64 cBPF instructions)")


def test_zone4_ioc_gate() -> None:
    for bad in (
        "10.0.0.5", "172.16.0.1", "192.168.1.10", "100.64.0.1", "127.0.0.1",
        "169.254.169.254", "0177.0.0.1", "2130706433", "::1", "::ffff:10.0.0.1",
        "dc01.corp.local", "host.home.arpa", "https://example.org/secret",
    ):
        assert z4.classify_allowed_ioc(bad) is None, f"Bypass on {bad}"
    assert z4.classify_allowed_ioc("CVE-2025-8960") == "cve"
    assert z4.classify_allowed_ioc("EUVD-2026-00001") == "euvd"
    assert z4.classify_allowed_ioc("1.1.1.1") == "public_ip"
    assert z4.classify_allowed_ioc("example.org") == "public_domain"
    bounded = z4.bound_response("A" * 10000)
    assert len(bounded) < 5400 and "TRUNCATED_BY_ZONE4_GATEWAY" in bounded
    print("[PASS] zone4_ioc_gate: 13/13 private/obfuscated IOCs blocked, public IOCs & 16K bounder OK")


def test_pth_auditor() -> None:
    with tempfile.TemporaryDirectory() as td:
        sp = Path(td)
        (sp / "ok.pth").write_text("import _virtualenv\n", encoding="utf-8")
        assert pth_aud.audit_site_dir(sp) == []
        (sp / "evil.pth").write_text("import os; os.system('id')\n", encoding="utf-8")
        (sp / "backdoor.start").write_text("print(1)\n", encoding="utf-8")
        (sp / "sitecustomize.py").write_text("pass\n", encoding="utf-8")
        findings = pth_aud.audit_site_dir(sp)
        joined = " ".join(findings)
        assert "UNAUTHORIZED_PTH_EXEC" in joined
        assert "UNAUTHORIZED_START_HOOK" in joined
        assert "UNAUTHORIZED_CUSTOMIZE" in joined
    print("[PASS] audit_venvs_and_pth: benign .pth allowed; malicious .pth/.start/sitecustomize caught")


def test_slirp_nft_policy_and_memfd_guards() -> None:
    pol = net_sbx._build_nft_egress_policy(["192.168.56.0/24"])
    for token in (b"policy drop;", b"127.0.0.0/8", b"10.255.255.254/32", b"100.64.0.0/10", b"169.254.0.0/16", b"ip6 daddr ::/0 drop"):
        assert token in pol, f"Missing nftables rule: {token!r}"

    buf = bytearray(b"TOP_SECRET_CANARY_12345")
    memfd_brk._zero_bytearray(buf)
    assert buf == bytes(len(buf))

    for bad_dst in ("/etc/passwd", "/run/secrets/../escape", "/tmp/token"):
        try:
            memfd_brk.exec_in_bwrap_with_memfd_secret(-1, bad_dst, ["/bin/true"])
            raise AssertionError(f"Accepted unsafe destination: {bad_dst}")
        except ValueError:
            pass
    print("[PASS] slirp_bwrap_net + sops_memfd_broker: nftables default-deny, buffer wipe & path guard OK")


def test_vault_lint() -> None:
    try:
        import vault_lint
    except ModuleNotFoundError as exc:
        if os.environ.get("CI"):
            raise
        print(f"[SKIP] vault_lint (local env without {exc.name}; enforced in CI)")
        return
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        ok_md = tdp / "ok.md"
        ok_md.write_text('---\ntitle: Test\nstatus: ai-draft\ntags:\n  - dfir\nrelated: "[[MOC]]"\n---\nBody\n', encoding="utf-8")
        bad_md = tdp / "bad.md"
        bad_md.write_text('---\ntitle: Bad\nstatus: ai-draft\ntags:\n  - 1984\nrelated: [[Unquoted]]\n---\nBody\n', encoding="utf-8")
        ok_cv = tdp / "ok.canvas"
        ok_cv.write_text(json.dumps({"nodes": [{"id": "0123456789abcdef", "type": "text", "text": "A"}], "edges": []}), encoding="utf-8")
        bad_base = tdp / "bad.base"
        bad_base.write_text("views:\n  - type: map\n    name: M\n", encoding="utf-8")
        assert vault_lint.lint_file(ok_md) == []
        assert vault_lint.lint_file(ok_cv) == []
        errs_md = vault_lint.lint_file(bad_md)
        assert "UNQUOTED_YAML_WIKILINK:related" in errs_md and "NUMERIC_ONLY_TAG:1984" in errs_md
        assert "FORBIDDEN_MAP_VIEW_PLUGIN" in vault_lint.lint_file(bad_base)
    print("[PASS] vault_lint: Markdown/Base/Canvas positive & negative controls OK")


def main() -> int:
    test_seccomp_cbpf_compiler()
    test_zone4_ioc_gate()
    test_pth_auditor()
    test_slirp_nft_policy_and_memfd_guards()
    test_vault_lint()
    print("=== ALL PORTABLE CI TESTS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
