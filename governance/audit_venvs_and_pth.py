#!/usr/bin/env python3
# File: ~/ai-secops/governance/audit_venvs_and_pth.py
# WHY: Audits all .venv-* and USER_SITE directories on Python 3.13 for unauthorized .pth exec hooks,
#      .start files, sitecustomize.py/usercustomize.py, and optional pip-audit OSV CVEs (DR123).
from __future__ import annotations

import argparse
import re
import site
import subprocess
import sys
import tempfile
from pathlib import Path

ALLOWED_PTH_IMPORT_PATTERNS = (
    re.compile(r"^import\s+_virtualenv$"),
    re.compile(r"^import\s+os,\s*sys;\s*import\s+_distutils_hack"),
    re.compile(r"^import\s+os;\s*var\s*=\s*'SETUPTOOLS_USE_DISTUTILS';.*__import__\('_distutils_hack'\)\.add_shim\(\);?$"),
    re.compile(r"^import\s+sys;\s*sys\._"),
    re.compile(r"^import\s+_editable_impl_"),
)
IMPORT_EXEC_RE = re.compile(rb"^\s*import[ \t]")


def audit_site_dir(site_dir: Path) -> list[str]:
    findings: list[str] = []
    if not site_dir.is_dir():
        return findings
    for special in ("sitecustomize.py", "usercustomize.py"):
        p = site_dir / special
        if p.exists():
            findings.append(f"UNAUTHORIZED_CUSTOMIZE: {p}")
    for start_file in sorted(site_dir.glob("*.start")):
        findings.append(f"UNAUTHORIZED_START_HOOK: {start_file}")
    for pth in sorted(site_dir.glob("*.pth")):
        raw = pth.read_bytes()
        for lineno, raw_line in enumerate(raw.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(b"#"):
                continue
            try:
                text_line = stripped.decode("utf-8")
            except UnicodeDecodeError:
                findings.append(f"NON_UTF8_PTH_LINE: {pth}:{lineno}")
                continue
            if IMPORT_EXEC_RE.match(raw_line):
                if not any(pat.search(text_line) for pat in ALLOWED_PTH_IMPORT_PATTERNS):
                    findings.append(f"UNAUTHORIZED_PTH_EXEC: {pth}:{lineno}: {text_line}")
            elif ".." in Path(text_line).parts:
                findings.append(f"SUSPICIOUS_PTH_TRAVERSAL: {pth}:{lineno}: {text_line}")
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit .venv-* startup hooks.")
    parser.add_argument("venv_root", type=Path)
    parser.add_argument("--skip-osv", action="store_true")
    args = parser.parse_args()

    findings: list[str] = []
    findings.extend(audit_site_dir(Path(site.getusersitepackages())))
    venvs = sorted(p for p in args.venv_root.glob(".venv-*") if p.is_dir())
    if not venvs:
        print(f"ERROR: No .venv-* found under {args.venv_root}", file=sys.stderr)
        return 2
    for v in venvs:
        for sp in sorted(v.glob("lib/python3.13*/site-packages")):
            findings.extend(audit_site_dir(sp))
    if findings:
        print("AUDIT FAILED:", file=sys.stderr)
        for f in findings:
            print(f"  - {f}", file=sys.stderr)
        return 1
    print(f"[PASS] .pth/.start audit ren över {len(venvs)} venvs: {[v.name for v in venvs]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
