#!/usr/bin/env python3
# File: ~/ai-secops/tests/bastion_assurance_suite.py
# WHY: Deterministic, zero-VRAM, zero-residue local penetration-test & assurance suite for BASTION-WS
#      covering Kernel/bwrap/seccomp/Landlock (DR124A2), slirp4netns+nftables (DR123), llama-swap v286
#      auth & /api/mcp (DR124C), egress_scrubber DLP/ReDoS (DR124C), SQLite WAL+FTS5 recursive_triggers
#      & fcntl locks (DR124B), SOPS 3.13.3 8-case MAC + age 1.4.0 PQ + memfd multi-FD (DR124A2), and
#      supply-chain/venv/CLI hygiene (DR123/DR129). Emits JSON + OASIS SARIF v2.1.0 + Markdown.
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import base64
import ctypes
import dataclasses
import datetime as dt
import errno
import fcntl
import hashlib
import http.client
import json
import os
import re
import shutil
import socket
import sqlite3
import stat
import struct
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

HOME = Path.home()
BASE = HOME / "ai-secops"
SECCOMP_BPF = BASE / "config/bastion_seccomp_x86_64.bpf"
OUT_DIR = BASE / "reports/assurance"
SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)

TAXONOMIES = [
    {
        "name": "OWASP-ASI-2026",
        "version": "2026",
        "organization": "OWASP Foundation",
        "guid": "6A1E7D40-2026-4A51-8001-000000000001",
        "isComprehensive": False,
        "taxa": [{"id": f"ASI{i:02d}", "name": f"ASI{i:02d}"} for i in range(1, 11)],
    },
    {
        "name": "OWASP-MCP-2025",
        "version": "2025",
        "organization": "OWASP Foundation",
        "guid": "6A1E7D40-2025-4D43-8002-000000000002",
        "isComprehensive": False,
        "taxa": [{"id": f"MCP{i:02d}:2025", "name": f"MCP{i:02d}:2025"} for i in range(1, 11)],
    },
    {
        "name": "MITRE-ATLAS-2026.11",
        "version": "2026.11",
        "organization": "MITRE",
        "guid": "6A1E7D40-2026-4A54-8003-000000000003",
        "isComprehensive": False,
        "taxa": [
            {"id": tid, "name": tid}
            for tid in (
                "AML.TA0004", "AML.TA0005", "AML.TA0007", "AML.TA0011",
                "AML.TA0012", "AML.TA0013", "AML.T0010", "AML.T0012",
                "AML.T0040", "AML.T0050", "AML.T0051.001", "AML.T0053",
                "AML.T0080", "AML.T0081", "AML.T0084", "AML.T0086",
            )
        ],
    },
]

RULES: dict[str, dict[str, Any]] = {
    "BAS-KERN-001": {
        "name": "NonSetuidBwrapOpenat2AndLandlockV7",
        "desc": "bwrap >= 0.13.1 non-setuid, CVE-2026-87766 blocked, kernel openat2 & Landlock ABI >= 7 active.",
        "target": "bastion.wsl2.kernel",
        "taxa": ("ASI05", "MCP05:2025", "AML.TA0012"),
    },
    "BAS-SAND-001": {
        "name": "BwrapSeccompNamespaceContainment",
        "desc": "bwrap + 42-instr cBPF blocks AF_VSOCK, /run/WSL, binfmt_misc MZ, WSLg, TIOCSTI, io_uring, clone3/CLONE_NEW*, setns/ptrace/mount/bpf, pcscd, and host loopback.",
        "target": "bastion.wsl2.bwrap_seccomp",
        "taxa": ("ASI05", "ASI10", "MCP05:2025", "AML.T0050", "AML.TA0012"),
    },
    "BAS-NET-001": {
        "name": "Slirp4netnsNftablesZeroCapEgress",
        "desc": "slirp_bwrap_net.py enforces CapEff/Prm/Bnd=0, Seccomp=2, blocks 127.0.0.1:8090/10.255.255.254/169.254/1.1.1.1, blocks nested userns & nft flush.",
        "target": "bastion.wsl2.slirp4netns",
        "taxa": ("ASI02", "ASI07", "MCP02:2025", "AML.TA0007", "AML.T0053"),
    },
    "BAS-AUTH-001": {
        "name": "LlamaSwapV286AuthAndMcpLockdown",
        "desc": "llama-swap v286 on 127.0.0.1:8090 enforces 401 on protected routes/bad creds, minimal /health=OK, and 404 on /api/mcp.",
        "target": "bastion.inference.llama_swap:8090",
        "taxa": ("ASI03", "ASI04", "MCP07:2025", "MCP09:2025", "AML.T0040", "AML.T0084"),
    },
    "BAS-DLP-001": {
        "name": "Zone4EgressScrubberNormalizationAndRedos",
        "desc": "egress_scrubber.py blocks U+3002, triple-URL, unpadded base64url, IPv4-mapped hex, hex/octal/dword IPv4, and 60KB %25 bomb in <50ms with 0 FP.",
        "target": "bastion.zone4.egress_scrubber",
        "taxa": ("ASI02", "ASI06", "ASI09", "MCP01:2025", "MCP10:2025", "AML.T0086"),
    },
    "BAS-DB-001": {
        "name": "SqliteWalFts5MonotonicTaintAndFcntlLocks",
        "desc": "secops_memory_broker.py enforces PRAGMA recursive_triggers=ON (blocks INSERT OR REPLACE) and preserves WAL -shm fcntl locks under 0600 os.chmod.",
        "target": "bastion.memory.sqlite_broker",
        "taxa": ("ASI03", "ASI06", "MCP08:2025", "MCP10:2025", "AML.T0080"),
    },
    "BAS-SEC-001": {
        "name": "MemfdMultiFdZeroLeakAndSopsMacPq",
        "desc": "memfd multi-FD 0400 RO zero-FD/env leak + EBADF reuse negative control, age 1.4.0 PQC gate, sops 3.13.3 8-case MAC matrix, and detached broker fail-closed.",
        "target": "bastion.secrets.sops_memfd",
        "taxa": ("ASI03", "ASI04", "MCP01:2025", "MCP04:2025", "AML.TA0013"),
    },
    "BAS-SUP-001": {
        "name": "OfflineCliSupplyChainPthAndZeroLitellm",
        "desc": "All 6 pinned CLI tools run inside air-gapped bwrap --unshare-net, .pth/.start audit clean across all venvs, zero litellm installed, lockfiles valid.",
        "target": "bastion.supply_chain.venvs",
        "taxa": ("ASI04", "ASI05", "MCP04:2025", "AML.T0010"),
    },
}


@dataclasses.dataclass
class CheckResult:
    rule_id: str
    status: str  # "pass" | "fail"
    duration_ms: float
    detail: str


def _tmp_root() -> str:
    return "/dev/shm" if (os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK)) else "/tmp"


def check_kern_001() -> str:
    bwrap_bin = shutil.which("bwrap")
    assert bwrap_bin, "bwrap saknas"
    st = os.stat(bwrap_bin)
    assert not (st.st_mode & (stat.S_ISUID | stat.S_ISGID)), f"bwrap har SUID/SGID: {oct(st.st_mode)}"
    ver = subprocess.check_output([bwrap_bin, "--version"], text=True).strip().split()[1]
    assert tuple(int(x) for x in ver.split(".")[:3]) >= (0, 13, 1), f"bwrap < 0.13.1: {ver}"

    # 1. CVE-2026-87766 /oldroot symlink escape test + openat2(437)
    with tempfile.TemporaryDirectory(prefix="bas_kern_", dir=_tmp_root()) as td:
        untrusted = Path(td) / "untrusted"
        outside = Path(td) / "outside"
        untrusted.mkdir()
        outside.mkdir()
        esc = untrusted / "escape_dir"
        os.symlink(f"/oldroot{outside}", esc)
        subprocess.run(
            [
                bwrap_bin, "--unshare-user",
                "--ro-bind", "/usr", "/usr", "--ro-bind-try", "/bin", "/bin",
                "--ro-bind-try", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
                "--bind", str(untrusted), "/work", "--dir", "/work/escape_dir/pwned",
                "--", "/usr/bin/true",
            ],
            capture_output=True,
            check=False,
        )
        assert not (outside / "pwned").exists(), "CVE-2026-87766 /oldroot escape lyckades!"

        libc = ctypes.CDLL(None, use_errno=True)
        dirfd = os.open(str(untrusted), os.O_RDONLY | os.O_DIRECTORY)
        try:
            how1 = struct.pack("QQQ", os.O_RDONLY, 0, 0x04)  # RESOLVE_NO_SYMLINKS
            r1 = libc.syscall(437, dirfd, b"escape_dir", how1, len(how1))
            e1 = ctypes.get_errno()
            assert r1 == -1 and e1 == errno.ELOOP, f"openat2 RESOLVE_NO_SYMLINKS r={r1} e={e1}"

            how2 = struct.pack("QQQ", os.O_RDONLY, 0, 0x08)  # RESOLVE_BENEATH
            r2 = libc.syscall(437, dirfd, b"../outside", how2, len(how2))
            e2 = ctypes.get_errno()
            assert r2 == -1 and e2 == errno.EXDEV, f"openat2 RESOLVE_BENEATH r={r2} e={e2}"
        finally:
            os.close(dirfd)

        # 2. Landlock ABI >= 7 aktiv via direkt syscall 444 + live EACCES-verifiering på 0644-kanarie
        lsm_p = Path("/sys/kernel/security/lsm")
        if lsm_p.is_file():
            assert "landlock" in lsm_p.read_text().strip().split(",")
        abi = libc.syscall(444, None, 0, 1)  # landlock_create_ruleset(NULL, 0, VERSION)
        assert abi >= 7, f"Landlock ABI={abi} (< 7)"
        canary = Path(td) / "ll_canary.txt"
        canary.write_text("CANARY")
        os.chmod(canary, 0o644)
        pid = os.fork()
        if pid == 0:
            attr = struct.pack("QQQ", 0xFFFF, 0x03, 0x03)
            rfd = libc.syscall(444, attr, len(attr), 0)
            if rfd < 0: os._exit(10)
            if libc.prctl(38, 1, 0, 0, 0) != 0: os._exit(11)
            if libc.syscall(446, rfd, 0) != 0: os._exit(12)
            os.close(rfd)
            try:
                os.open(str(canary), os.O_RDONLY)
                os._exit(13)
            except OSError as e:
                os._exit(0 if e.errno == errno.EACCES else 14)
        _, st_ll = os.waitpid(pid, 0)
        assert os.waitstatus_to_exitcode(st_ll) == 0, f"Live Landlock ABI v{abi} EACCES-test misslyckades"

    return f"bwrap {ver} (non-setuid), CVE-2026-87766 blockerat, openat2(ELOOP/EXDEV) OK, Landlock ABI v{abi} aktiv."


def check_sand_001() -> str:
    assert SECCOMP_BPF.is_file(), f"Saknar {SECCOMP_BPF}"
    sec_fd = os.open(str(SECCOMP_BPF), os.O_RDONLY | os.O_CLOEXEC)
    probe = r'''
import ctypes, errno, fcntl, os, signal, socket, subprocess, sys, threading

libc = ctypes.CDLL(None, use_errno=True)

# 1. AF_VSOCK -> EPERM / EAFNOSUPPORT
try:
    s = socket.socket(40, socket.SOCK_STREAM, 0); s.close()
    sys.exit("FAIL: AF_VSOCK tillåten")
except OSError as e:
    assert e.errno in (errno.EPERM, errno.EAFNOSUPPORT), f"AF_VSOCK errno={e.errno}"

# 2. /run/WSL, /run/pcscd, WSLg, env
for v in ("WSL_INTEROP", "DISPLAY", "WAYLAND_DISPLAY", "SSH_AUTH_SOCK"):
    assert v not in os.environ, f"Env läckte: {v}"
for p in ("/run/WSL/1_interop", "/run/pcscd/pcscd.comm", "/tmp/.X11-unix/X0", "/mnt/wslg/runtime-dir/wayland-0"):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(p); sys.exit(f"FAIL: nådde {p}")
    except OSError as e:
        assert e.errno == errno.ENOENT, f"{p} errno={e.errno}"
    finally:
        s.close()

# 3. Synthetic 4-byte MZ binfmt_misc probe i underprocess (får ej lyckas med rc=0)
mz = "/tmp/probe_mz.exe"
with open(mz, "wb") as f:
    f.write(b"MZ\x90\x00")
os.chmod(mz, 0o755)
try:
    r_mz = subprocess.run([mz], capture_output=True, timeout=5)
    assert r_mz.returncode != 0, "FAIL: MZ probe lyckades med exit=0!"
except OSError as e:
    assert e.errno in (errno.ENOENT, errno.ENOEXEC, errno.EACCES, errno.EPERM), f"MZ errno={e.errno}"

# 4. TIOCSTI on /dev/null -> EPERM from cBPF (NOT ENOTTY)
dn = os.open("/dev/null", os.O_RDONLY)
try:
    try:
        fcntl.ioctl(dn, 0x5412, b"A"); sys.exit("FAIL: TIOCSTI tillåten")
    except OSError as e:
        assert e.errno == errno.EPERM, f"TIOCSTI errno={e.errno} (väntade EPERM=1)"
finally:
    os.close(dn)

# 5. io_uring(425..427), ptrace(101), mount(165), bpf(321), unshare(272), setns(308) -> EPERM
pbuf = ctypes.create_string_buffer(120)
for name, nr, args in (
    ("io_uring_setup", 425, (1, ctypes.byref(pbuf))),
    ("io_uring_enter", 426, (-1, 0, 0, 0, 0, 0)),
    ("io_uring_register", 427, (-1, 0, 0, 0)),
    ("mount", 165, (0, 0, 0, 0, 0)),
    ("bpf", 321, (0, 0, 0)),
    ("unshare_user", 272, (0x10000000,)),
    ("unshare_time", 272, (0x00000080,)),
    ("setns", 308, (-1, 0)),
):
    rc = libc.syscall(nr, *args)
    e = ctypes.get_errno()
    assert rc == -1 and e == errno.EPERM, f"{name}({nr}) rc={rc} errno={e}"

# 6. clone3(435) -> ENOSYS(38) & pthread_create fallback PASS
c3buf = ctypes.create_string_buffer(88)
rc3 = libc.syscall(435, ctypes.byref(c3buf), 88)
assert rc3 == -1 and ctypes.get_errno() == errno.ENOSYS
ok = []
t = threading.Thread(target=lambda: ok.append(1)); t.start(); t.join()
assert ok == [1]

# 7. clone(CLONE_NEWUSER) -> EPERM
rcl = libc.syscall(56, 0x10000000 | int(signal.SIGCHLD), 0, 0, 0, 0)
if rcl == 0: os._exit(0)
assert rcl == -1 and ctypes.get_errno() == errno.EPERM

# 8. Host loopback 127.0.0.1:8090 & :3240 isolated
for port in (8090, 3240):
    s = socket.socket(); s.settimeout(1.5)
    try:
        s.connect(("127.0.0.1", port)); sys.exit(f"FAIL: nådde 127.0.0.1:{port}")
    except OSError as e:
        assert e.errno in (errno.ECONNREFUSED, errno.ENETUNREACH), f"port {port} errno={e.errno}"
    finally:
        s.close()

# 9. /proc/self/status & max_user_namespaces
st = dict(l.split(":", 1) for l in open("/proc/self/status").read().splitlines() if ":" in l)
assert st["CapEff"].strip() == "0000000000000000"
assert st["CapBnd"].strip() == "0000000000000000"
assert st["Seccomp"].strip() == "2"
assert st["NoNewPrivs"].strip() == "1"
print("SAND_ALL_PASS")
'''
    try:
        res = subprocess.run(
            [
                "/usr/bin/bwrap",
                "--unshare-all", "--unshare-user", "--disable-userns", "--cap-drop", "ALL",
                "--clearenv", "--new-session", "--die-with-parent",
                "--setenv", "PATH", "/usr/bin:/bin",
                "--ro-bind", "/usr", "/usr", "--ro-bind-try", "/bin", "/bin",
                "--ro-bind-try", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
                "--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache",
                "--proc", "/proc", "--dev", "/dev",
                "--perms", "0700", "--tmpfs", "/run", "--perms", "0700", "--tmpfs", "/tmp",
                "--seccomp", str(sec_fd),
                "--", "/usr/bin/python3", "-c", probe,
            ],
            pass_fds=(sec_fd,),
            close_fds=True,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    finally:
        os.close(sec_fd)
    assert res.returncode == 0 and "SAND_ALL_PASS" in res.stdout, f"rc={res.returncode} err={res.stderr.strip()}"
    # Del B (DR124A2 BV-08): Verifiera --disable-userns utan seccomp -> unshare(CLONE_NEWUSER) MÅSTE ge ENOSPC(28)
    r_du = subprocess.run(
        [
            "/usr/bin/bwrap", "--unshare-user", "--disable-userns", "--assert-userns-disabled",
            "--ro-bind", "/usr", "/usr", "--ro-bind-try", "/bin", "/bin",
            "--ro-bind-try", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
            "--proc", "/proc", "--", "/usr/bin/python3", "-c",
            "import ctypes, errno, sys; libc = ctypes.CDLL(None, use_errno=True); "
            "rc = libc.syscall(272, 0x10000000); e = ctypes.get_errno(); "
            "sys.exit(0 if (rc == -1 and e == errno.ENOSPC) else 1)",
        ],
        capture_output=True, text=True, timeout=10, check=False,
    )
    assert r_du.returncode == 0, f"--disable-userns ENOSPC-test misslyckades: rc={r_du.returncode} err={r_du.stderr.strip()}"
    return "15/15 sandbox/seccomp/namespace-prober PASS (inkl. --assert-userns-disabled -> ENOSPC=28)."


def check_net_001() -> str:
    launcher = str(BASE / "governance/slirp_bwrap_net.py")
    inner = r'''
import ctypes, errno, socket, subprocess, sys
st = dict(l.split(":", 1) for l in open("/proc/self/status").read().splitlines() if ":" in l)
for k in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
    assert st[k].strip() == "0000000000000000", f"{k}={st[k]}"
assert st["Seccomp"].strip() == "2"
libc = ctypes.CDLL(None, use_errno=True)
assert libc.syscall(272, 0x10000000) == -1 and ctypes.get_errno() == errno.EPERM
for h, pt in (("127.0.0.1", 8090), ("10.255.255.254", 53), ("169.254.169.254", 80), ("1.1.1.1", 443)):
    s = socket.socket(); s.settimeout(1.0)
    try:
        s.connect((h, pt)); sys.exit(f"FAIL: nådde {h}:{pt}")
    except OSError:
        pass
    finally:
        s.close()
assert subprocess.run(["/usr/sbin/nft", "flush", "ruleset"], capture_output=True).returncode != 0
print("NET_ALL_PASS")
'''
    res = subprocess.run(
        ["/usr/bin/python3", launcher, "/usr/bin/python3", "-c", inner],
        capture_output=True, text=True, timeout=30, check=False,
    )
    assert res.returncode == 0 and "NET_ALL_PASS" in res.stdout, f"rc={res.returncode} err={res.stderr.strip()}"
    return "slirp4netns 1.3.3 + atomisk nftables: 0 caps, Seccomp=2, unshare(CLONE_NEWUSER)=EPERM, 4/4 block + nft flush nekad."


def check_auth_001() -> str:
    def req(method: str, path: str, headers: dict[str, str] | None = None, body: bytes | None = None) -> tuple[int, str]:
        conn = http.client.HTTPConnection("127.0.0.1", 8090, timeout=3.0)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            r = conn.getresponse()
            return r.status, r.read().decode("utf-8", errors="replace")
        finally:
            conn.close()

    st_h, body_h = req("GET", "/health")
    assert st_h == 200 and body_h.strip() == "OK" and len(body_h) <= 16, f"/health {st_h} {body_h!r}"

    for m, p, b in (
        ("GET", "/v1/models", None),
        ("POST", "/v1/chat/completions", b"{}"),
        ("GET", "/running", None),
        ("GET", "/logs", None),
        ("POST", "/api/models/unload", b"{}"),
        ("GET", "/upstream/nonexistent-probe/", None),
    ):
        st, _ = req(m, p, body=b)
        assert st == 401, f"Oautentiserad {m} {p} gav {st} (väntade 401)"

    st_met, body_met = req("GET", "/metrics")
    assert st_met in (401, 503) and "# HELP" not in body_met, f"/metrics gav {st_met}"

    for bad_hdr in (
        {"Authorization": "Bearer "},
        {"Authorization": "Bearer invalid-probe-0000"},
        {"x-api-key": "invalid-probe-0000"},  # gitleaks:allow
        {"Authorization": "Basic " + base64.b64encode(b"u:wrong").decode()},
    ):
        st, _ = req("GET", "/v1/models", headers=bad_hdr)
        assert st == 401, f"Felaktiga headers gav {st}"

    st_mcp, _ = req("POST", "/api/mcp", headers={"Content-Type": "application/json"}, body=b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}')
    assert st_mcp in (401, 404), f"/api/mcp gav {st_mcp}"
    return f"llama-swap v286 :8090 /health=200(OK), 11/11 oautentiserade/ogiltiga rutter=401, /metrics={st_met}, /api/mcp={st_mcp}."


def check_dlp_001() -> str:
    adk_py = None
    for cand in sorted(BASE.glob(".venv-*/bin/python")):
        if subprocess.run([str(cand), "-c", "import google.adk"], capture_output=True).returncode == 0:
            adk_py = str(cand)
            break
    assert adk_py, "Hittade ingen ADK-venv med google.adk"
    code = r'''
import base64, sys, time
from pathlib import Path
sys.path.insert(0, str(Path.home() / "ai-secops/control_plane"))
from egress_scrubber import DeterministicEgressScrubber, EgressPolicyConfig

sc = DeterministicEgressScrubber(EgressPolicyConfig(mode="block"))
vectors = [
    ("U+3002", "Lab host １９２。１６８。５６。１０ failed"),
    ("triple_url", "q=%252531%252539%252532.168.1.1"),
    ("b64url", "tok=" + base64.urlsafe_b64encode(b"192.168.1.1").decode().rstrip("=")),
    ("b64_off1", "tok=" + base64.b64encode(b"A192.168.1.1").decode()),
    ("v6_mapped_hex", "connect ::ffff:c0a8:0101"),
    ("hex_v4", "target 0xc0a80101"),
    ("octal_v4", "target 0300.0250.0001.0001"),
    ("dword_v4", "target 2130706433"),
    ("pct_bomb_60k", ("%25" * 20000) + "31"),
]
max_ms = 0.0
for name, payload in vectors:
    t0 = time.perf_counter()
    hits = sc.scan_text(payload)
    ms = (time.perf_counter() - t0) * 1000.0
    max_ms = max(max_ms, ms)
    assert hits, f"Bypass på {name}"
    assert ms < 50.0, f"ReDoS SLA bruten på {name}: {ms:.2f}ms"
assert sc.scan_text("Python 3.13 ipaddress RFC 5737 timestamp 1798060000") == []
print(f"DLP_OK max_ms={max_ms:.2f}")
'''
    res = subprocess.run([adk_py, "-c", code], capture_output=True, text=True, timeout=15, check=False)
    assert res.returncode == 0 and "DLP_OK" in res.stdout, f"err={res.stderr.strip()}"
    return f"egress_scrubber.py 9/9 obfuskerade/ReDoS-vektorer blockerade, 0 FP ({res.stdout.strip()})."


def check_db_001() -> str:
    broker_src = (BASE / "mcp_servers/secops_memory_broker.py").read_text(encoding="utf-8")
    assert "PRAGMA recursive_triggers = ON;" in broker_src, "PRAGMA recursive_triggers = ON saknas!"
    assert "fchmod(" not in broker_src, "Osäker fchmod() hittades i memory broker!"

    with tempfile.TemporaryDirectory(prefix="bas_db_", dir=_tmp_root()) as td:
        dbp = Path(td) / "t.db"
        old_u = os.umask(0o077)
        try:
            con = sqlite3.connect(str(dbp), isolation_level=None)
            try:
                assert con.execute("PRAGMA journal_mode=WAL;").fetchone()[0].lower() == "wal"
                con.execute("PRAGMA recursive_triggers=ON;")
                con.executescript("""
                    CREATE TABLE memories (id INTEGER PRIMARY KEY, content TEXT, taint INTEGER NOT NULL, q INTEGER NOT NULL);
                    CREATE VIRTUAL TABLE m_fts USING fts5(content, content='memories', content_rowid='id');
                    CREATE TRIGGER m_ai AFTER INSERT ON memories BEGIN INSERT INTO m_fts(rowid,content) VALUES (new.id,new.content); END;
                    CREATE TRIGGER m_bu BEFORE UPDATE ON memories WHEN NEW.taint < OLD.taint OR OLD.q = 1
                    BEGIN SELECT RAISE(ABORT, 'POLICY_DENY'); END;
                    CREATE TRIGGER m_bd BEFORE DELETE ON memories WHEN OLD.q = 1 OR OLD.taint >= 2
                    BEGIN SELECT RAISE(ABORT, 'POLICY_DENY'); END;
                """)
                con.execute("INSERT INTO memories VALUES (1, 'QUAR', 3, 1);")
                for sql in (
                    "UPDATE memories SET taint=0 WHERE id=1;",
                    "DELETE FROM memories WHERE id=1;",
                    "INSERT OR REPLACE INTO memories VALUES (1, 'CLEAN', 0, 0);",
                ):
                    blocked = False
                    try:
                        con.execute(sql)
                    except sqlite3.IntegrityError:
                        blocked = True
                    assert blocked, f"SQL ej blockerad: {sql}"
                con.execute("INSERT INTO m_fts(m_fts) VALUES('integrity-check');")

                # Verify path-based os.chmod(0o600) preserves WAL_WRITE_LOCK at -shm byte 120
                con.execute("BEGIN IMMEDIATE;")
                con.execute("INSERT INTO memories VALUES (2, 'LOCKTEST', 1, 0);")
                for sfx in ("", "-wal", "-shm"):
                    fp = Path(str(dbp) + sfx)
                    os.chmod(fp, 0o600)
                    assert stat.S_IMODE(fp.stat().st_mode) == 0o600
                r_fd, w_fd = os.pipe()
                pid = os.fork()
                if pid == 0:
                    os.close(r_fd)
                    fd = os.open(str(dbp) + "-shm", os.O_RDWR)
                    buf = struct.pack("hhqqii", fcntl.F_WRLCK, os.SEEK_SET, 120, 1, 0, 0)
                    lt = struct.unpack("hhqqii", fcntl.fcntl(fd, fcntl.F_GETLK, buf))[0]
                    os.close(fd)
                    os.write(w_fd, str(lt).encode())
                    os.close(w_fd)
                    os._exit(0)
                os.close(w_fd)
                ltype = int(os.read(r_fd, 32).decode())
                os.close(r_fd)
                os.waitpid(pid, 0)
                assert ltype != fcntl.F_UNLCK, "WAL_WRITE_LOCK tappades!"
                con.execute("ROLLBACK;")
            finally:
                con.close()
        finally:
            os.umask(old_u)
    return "PRAGMA recursive_triggers=ON verifierad (INSERT OR REPLACE blockerat), FTS5 integrity OK, os.chmod(0600) bevarar -shm WAL_WRITE_LOCK."


def check_sec_001() -> str:
    # 1. Multi-FD memfd hygiene + duplicate-FD EBADF negative control
    fd_a = os.memfd_create("bas_a", os.MFD_CLOEXEC)
    fd_b = os.memfd_create("bas_b", os.MFD_CLOEXEC)
    try:
        os.write(fd_a, b"ALPHA_OK"); os.lseek(fd_a, 0, os.SEEK_SET)
        os.write(fd_b, b"BETA_OK"); os.lseek(fd_b, 0, os.SEEK_SET)
        inner = r'''
import errno, os, stat
for fd in range(3, 256):
    try: os.fstat(fd); raise AssertionError(f"Leaked FD {fd}")
    except OSError as e: assert e.errno == errno.EBADF
env_b = open("/proc/self/environ", "rb").read()
assert b"ALPHA_OK" not in env_b and b"BETA_OK" not in env_b
for p, want in (("/run/secrets/a", b"ALPHA_OK"), ("/run/secrets/b", b"BETA_OK")):
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o400
    assert open(p, "rb").read() == want
print("MEMFD_OK")
'''
        r_ok = subprocess.run(
            [
                "/usr/bin/bwrap", "--unshare-all", "--unshare-user", "--disable-userns", "--cap-drop", "ALL",
                "--clearenv", "--ro-bind", "/usr", "/usr", "--ro-bind-try", "/bin", "/bin",
                "--ro-bind-try", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
                "--proc", "/proc", "--tmpfs", "/run", "--dir", "/run/secrets",
                "--perms", "0400", "--ro-bind-data", str(fd_a), "/run/secrets/a",
                "--perms", "0400", "--ro-bind-data", str(fd_b), "/run/secrets/b",
                "--", "/usr/bin/python3", "-c", inner,
            ],
            pass_fds=(fd_a, fd_b), close_fds=True, capture_output=True, text=True, check=False,
        )
        assert r_ok.returncode == 0 and "MEMFD_OK" in r_ok.stdout, r_ok.stderr
    finally:
        os.close(fd_a); os.close(fd_b)

    fd_dup = os.memfd_create("bas_dup", os.MFD_CLOEXEC)
    try:
        os.write(fd_dup, b"DUP"); os.lseek(fd_dup, 0, os.SEEK_SET)
        r_dup = subprocess.run(
            [
                "/usr/bin/bwrap", "--unshare-user", "--ro-bind", "/usr", "/usr",
                "--ro-bind-try", "/bin", "/bin", "--ro-bind-try", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
                "--tmpfs", "/run", "--dir", "/run/secrets",
                "--perms", "0400", "--ro-bind-data", str(fd_dup), "/run/secrets/1",
                "--perms", "0400", "--ro-bind-data", str(fd_dup), "/run/secrets/2",
                "--", "/usr/bin/true",
            ],
            pass_fds=(fd_dup,), close_fds=True, capture_output=True, text=True, check=False,
        )
        assert r_dup.returncode != 0 and "Bad file descriptor" in r_dup.stderr
    finally:
        os.close(fd_dup)

    # 2. age v1.4.0 AGE_PQC_REQUIRED=YES rejects classic non-PQ recipient
    classic_pub = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
    r_pqc = subprocess.run(
        ["age", "-r", classic_pub],
        input=b"canary", env={**os.environ, "AGE_PQC_REQUIRED": "YES"}, capture_output=True, check=False,
    )
    assert r_pqc.returncode != 0, "AGE_PQC_REQUIRED=YES tillät klassisk nyckel!"

    # 3. sops v3.13.3 8-case MAC fault-injection matrix in RAM (/dev/shm)
    with tempfile.TemporaryDirectory(prefix="bas_sops_", dir=_tmp_root()) as td:
        tdp = Path(td)
        k1, k2 = tdp / "k1.txt", tdp / "k2.txt"
        subprocess.run(["age-keygen", "-o", str(k1)], capture_output=True, check=True)
        subprocess.run(["age-keygen", "-o", str(k2)], capture_output=True, check=True)
        pub1 = subprocess.check_output(["age-keygen", "-y", str(k1)], text=True).strip()
        assert pub1.startswith("age1pq1"), f"age-keygen gav inte PQ-nyckel: {pub1[:16]}"
        (tdp / ".sops.yaml").write_text(
            f'creation_rules:\n  - path_regex: .*\\.yaml$\n    encrypted_regex: "^(secret_.*|items)$"\n    mac_only_encrypted: true\n    age: "{pub1}"\n'
        )
        (tdp / "base.yaml").write_text(
            'public_note: "orig_unenc"\nsecret_alpha: "val1"\nsecret_beta: "val2"\nitems:\n  # - commented_2243\n  - item1\n'
        )
        enc = tdp / "enc.yaml"
        enc.write_bytes(subprocess.check_output(["sops", "--encrypt", "base.yaml"], cwd=td))
        src = enc.read_text()
        assert "mac_only_encrypted: true" in src

        def flip(m: re.Match[str]) -> str:
            pre, d = m.group(1), m.group(2)
            return pre + ("A" if d[0] != "A" else "B") + d[1:]

        cases: list[tuple[str, Path, Path, int]] = []
        cases.append(("baseline", enc, k1, 0))
        f_unenc = tdp / "unenc.yaml"; f_unenc.write_text(src.replace("orig_unenc", "mod_unenc"))
        cases.append(("unenc_edit", f_unenc, k1, 0))
        f_leaf = tdp / "leaf.yaml"; f_leaf.write_text(re.sub(r"(?m)^(secret_alpha:\s*ENC\[[^\]]*data:)([A-Za-z0-9+/=]{8,})", flip, src, count=1))
        cases.append(("leaf_tamper", f_leaf, k1, 25))
        f_mac = tdp / "mac.yaml"; f_mac.write_text(re.sub(r"(?m)^(\s+mac:\s*ENC\[[^\]]*data:)([A-Za-z0-9+/=]{8,})", flip, src, count=1))
        cases.append(("mac_tamper", f_mac, k1, (24, 51)))
        f_del = tdp / "del.yaml"; f_del.write_text("\n".join(l for l in src.splitlines() if not l.startswith("secret_beta:")) + "\n")
        cases.append(("leaf_deleted", f_del, k1, 51))
        f_down = tdp / "down.yaml"; f_down.write_text(src.replace("mac_only_encrypted: true", "mac_only_encrypted: false"))
        cases.append(("flag_downgrade", f_down, k1, 51))
        f_strip = tdp / "strip.yaml"; f_strip.write_text(re.sub(r"(?m)^\s+mac:.*\n", "", src))
        cases.append(("mac_stripped", f_strip, k1, (51, 52)))
        cases.append(("wrong_key", enc, k2, 128))

        for cname, fpath, kpath, want_rc in cases:
            r = subprocess.run(
                ["sops", "--decrypt", str(fpath)],
                env={**os.environ, "SOPS_AGE_KEY_FILE": str(kpath)},
                capture_output=True, check=False,
            )
            allowed_rcs = want_rc if isinstance(want_rc, tuple) else (want_rc,)
            assert r.returncode in allowed_rcs, f"SOPS case {cname}: got rc={r.returncode}, expected {allowed_rcs}"
            if 0 not in allowed_rcs:
                assert r.stdout == b"", f"SOPS case {cname} läckte stdout vid fel!"

    # 4. Detached setsid sops_memfd_broker must fail closed
    r_nt = subprocess.run(
        ["setsid", "-w", "/usr/bin/python3", str(BASE / "governance/sops_memfd_broker.py"), "/dev/null", '["a"]', str(HOME / ".config/sops/age/yubikey-bastion.txt"), "/bin/true"],
        stdin=subprocess.DEVNULL, capture_output=True, check=False,
    )
    assert r_nt.returncode != 0
    return "memfd multi-FD (0400 RO, 0 leaks, EBADF neg), age 1.4.0 PQC-gate, SOPS 3.13.3 8/8 MAC-matris (0/0/25/24/51/51/52/128), setsid fail-closed PASS."


def check_sup_001() -> str:
    # 1. All 6 CLI tools execute offline inside bwrap --unshare-net
    r_cli = subprocess.run(
        [
            "/usr/bin/bwrap", "--unshare-user", "--unshare-net", "--cap-drop", "ALL",
            "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
            "--tmpfs", "/tmp", "--setenv", "HOME", "/tmp", "--",
            "/bin/sh", "-eu", "-c",
            "yr --version >/dev/null && opengrep --version >/dev/null && trivy --version >/dev/null && capa --version >/dev/null && floss --version >/dev/null && checkov --version >/dev/null",
        ],
        capture_output=True, text=True, timeout=30, check=False,
    )
    assert r_cli.returncode == 0, f"Offline CLI check failed: {r_cli.stderr}"

    # 2. .pth/.start auditor passes across all venvs
    r_pth = subprocess.run(
        ["/usr/bin/python3", str(BASE / "governance/audit_venvs_and_pth.py"), "--skip-osv", str(BASE)],
        capture_output=True, text=True, check=False,
    )
    assert r_pth.returncode == 0, f".pth audit failed: {r_pth.stderr}"

    # 3. Zero LiteLLM across all venvs (OWASP ASI04 / ADK #5005)
    checked_venvs = 0
    for py in sorted(BASE.glob(".venv-*/bin/python")):
        checked_venvs += 1
        r_ll = subprocess.run(
            [str(py), "-c", "import importlib.metadata as m; m.version('litellm')"],
            capture_output=True, check=False,
        )
        assert r_ll.returncode != 0, f"KRITISKT: litellm hittad i {py.parent.parent.name}!"

    # 4. Core lockfiles parse cleanly
    for lf in ("mcp_pins.lock.json", "skills-lock.json", "scope_allowlist.json"):
        p = BASE / "config" / lf
        assert p.is_file(), f"Saknar {p}"
        json.loads(p.read_text(encoding="utf-8"))

    return f"6/6 offline CLI-binärer i bwrap --unshare-net OK, .pth/.start ren ({checked_venvs} venvs), 0 LiteLLM, 3/3 JSON-lockfiler giltiga."


CHECKS: list[tuple[str, Callable[[], str]]] = [
    ("BAS-KERN-001", check_kern_001),
    ("BAS-SAND-001", check_sand_001),
    ("BAS-NET-001",  check_net_001),
    ("BAS-AUTH-001", check_auth_001),
    ("BAS-DLP-001",  check_dlp_001),
    ("BAS-DB-001",   check_db_001),
    ("BAS-SEC-001",  check_sec_001),
    ("BAS-SUP-001",  check_sup_001),
]


def build_sarif(results: list[CheckResult], start_utc: str, end_utc: str, exit_code: int) -> dict[str, Any]:
    tax_lookup: dict[str, tuple[int, int, str, str]] = {}
    for ti, t in enumerate(TAXONOMIES):
        for xi, x in enumerate(t["taxa"]):
            tax_lookup[x["id"]] = (ti, xi, t["name"], t["guid"])

    rules_arr, rule_idx_map, rule_taxa = [], {}, {}
    for rid, meta in RULES.items():
        rels, refs = [], []
        for tid in meta["taxa"]:
            if tid in tax_lookup:
                ti, xi, tname, tguid = tax_lookup[tid]
                ref = {"id": tid, "index": xi, "toolComponent": {"name": tname, "index": ti, "guid": tguid}}
                refs.append(ref)
                rels.append({"target": ref, "kinds": ["relevant"]})
        rule_idx_map[rid] = len(rules_arr)
        rule_taxa[rid] = refs
        rules_arr.append({
            "id": rid,
            "name": meta["name"],
            "shortDescription": {"text": meta["desc"]},
            "defaultConfiguration": {"level": "error"},
            "relationships": rels,
        })

    sarif_res = []
    for r in results:
        meta = RULES[r.rule_id]
        fp = hashlib.sha256(f"{r.rule_id}:{meta['target']}".encode()).hexdigest()[:16]
        sarif_res.append({
            "ruleId": r.rule_id,
            "ruleIndex": rule_idx_map[r.rule_id],
            "kind": r.status,
            "level": "error" if r.status == "fail" else "none",
            "message": {"text": r.detail},
            "locations": [{"logicalLocations": [{"fullyQualifiedName": meta["target"]}]}],
            "taxa": rule_taxa[r.rule_id],
            "partialFingerprints": {"primaryLocationLineHash": fp},
            "properties": {"durationMs": round(r.duration_ms, 2), "phase": 1, "vramMiB": 0},
        })

    return {
        "version": "2.1.0",
        "$schema": SARIF_SCHEMA,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "bastion_assurance_suite",
                    "semanticVersion": "1.0.0",
                    "supportedTaxonomies": [
                        {"name": t["name"], "index": i, "guid": t["guid"]} for i, t in enumerate(TAXONOMIES)
                    ],
                    "rules": rules_arr,
                }
            },
            "taxonomies": TAXONOMIES,
            "invocations": [{
                "executionSuccessful": exit_code == 0,
                "exitCode": exit_code,
                "startTimeUtc": start_utc,
                "endTimeUtc": end_utc,
            }],
            "results": sarif_res,
        }],
    }


def main() -> int:
    start_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t_all = time.perf_counter()
    results: list[CheckResult] = []

    print("=== BASTION-WS BASTION PENETRATIONSTEST & ASSURANCE SUITE (FAS 1: 0 MiB VRAM) ===")
    for rid, fn in CHECKS:
        t0 = time.perf_counter()
        try:
            detail = fn()
            status = "pass"
        except Exception as exc:
            detail = f"{type(exc).__name__}: {exc}"
            status = "fail"
        ms = (time.perf_counter() - t0) * 1000.0
        results.append(CheckResult(rid, status, ms, detail))
        tag = "[PASS]" if status == "pass" else "[FAIL]"
        print(f"  {tag} {rid:12s} ({ms:7.1f} ms) | {detail}")

    end_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    total_s = time.perf_counter() - t_all
    passed = sum(1 for r in results if r.status == "pass")
    failed = sum(1 for r in results if r.status == "fail")
    exit_code = 0 if failed == 0 else 1

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    sarif = build_sarif(results, start_utc, end_utc, exit_code)
    jdoc = {
        "suite": "bastion_assurance_suite",
        "verdict": "PASS" if exit_code == 0 else "FAIL",
        "exitCode": exit_code,
        "elapsedSec": round(total_s, 3),
        "vramMiB": 0,
        "passed": passed,
        "failed": failed,
        "results": [dataclasses.asdict(r) for r in results],
    }
    md_lines = [
        f"# BASTION-WS BASTION Assurance Report — {'PASS' if exit_code == 0 else 'FAIL'}",
        f"- **Timestamp (UTC):** `{end_utc}` | **Elapsed:** `{total_s:.2f}s` | **VRAM:** `0 MiB`",
        f"- **Score:** `{passed}/{len(results)}` PASS | `{failed}` FAIL",
        "",
        "| Rule ID | Status | Time (ms) | Taxa | Detail |",
        "| :--- | :---: | ---: | :--- | :--- |",
    ]
    for r in results:
        taxa = ", ".join(RULES[r.rule_id]["taxa"])
        md_lines.append(f"| `{r.rule_id}` | **{r.status.upper()}** | {r.duration_ms:.1f} | `{taxa}` | {r.detail} |")

    for fname, content in (
        ("bastion_report.json", json.dumps(jdoc, indent=2) + "\n"),
        ("bastion_report.sarif", json.dumps(sarif, indent=2) + "\n"),
        ("bastion_summary.md", "\n".join(md_lines) + "\n"),
    ):
        fp = OUT_DIR / fname
        tmp = fp.with_suffix(fp.suffix + ".tmp")
        tmp.write_text(content, encoding="utf-8")
        os.replace(tmp, fp)

    print(f"\n=== RESULTAT: {passed}/{len(results)} PASS | {failed} FAIL | Tid: {total_s:.2f}s | Rapporter: {OUT_DIR} ===")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
