#!/usr/bin/env python3
# File: ~/ai-secops/governance/secops_seccomp.py
# WHY: Reusable 42-instruction x86_64 cBPF seccomp filter (clone3->ENOSYS for safe pthread fallback, CLONE_NEW*->EPERM) and OVP-04 live harness for bubblewrap 0.13.1+ MCP sandboxes (DR121).
from __future__ import annotations

import argparse
import errno
import os
import struct
import subprocess
import sys
from pathlib import Path

BPF_LD, BPF_W, BPF_ABS = 0x00, 0x00, 0x20
BPF_JMP, BPF_JEQ, BPF_JSET, BPF_K, BPF_RET = 0x05, 0x10, 0x40, 0x00, 0x06
SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_ALLOW = 0x7FFF0000

AUDIT_ARCH_X86_64 = 0xC000003E
TIOCSTI, TIOCLINUX = 0x5412, 0x541C
AF_VSOCK = 40
CLONE_NS_MASK = 0x7E020080

DENY_EPERM = [
    101, 310, 311,                                    # ptrace, process_vm_readv/writev
    165, 166, 155, 428, 429, 430, 431, 432, 433, 442, # mount/umount2/pivot_root/modern mount API
    272, 308,                                         # unshare, setns
    321, 298, 323, 246, 320,                          # bpf, perf_event_open, userfaultfd, kexec*
    425, 426, 427,                                    # io_uring_setup/enter/register
]


def compile_x86_64_cbpf() -> bytes:
    body: list[tuple] = []
    stmt = lambda c, k: body.append(("stmt", c, 0, 0, k))
    jmp = lambda c, t, f, k: body.append(("jmp", c, t, f, k))
    lbl = lambda n: body.append(("label", n))

    # 1. Pin x86_64 ABI; kill on 32-bit compat or x32 ABI bit
    stmt(BPF_LD | BPF_W | BPF_ABS, 4)
    jmp(BPF_JMP | BPF_JEQ | BPF_K, "load_nr", "ret_kill", AUDIT_ARCH_X86_64)
    lbl("load_nr")
    stmt(BPF_LD | BPF_W | BPF_ABS, 0)
    jmp(BPF_JMP | BPF_JSET | BPF_K, "ret_kill", "chk_clone3", 0x40000000)

    # 2. clone3 (435) -> ENOSYS so glibc/OpenMP/Tokio fall back to clone(56) where CLONE_NS_MASK is enforced
    lbl("chk_clone3")
    jmp(BPF_JMP | BPF_JEQ | BPF_K, "ret_enosys", "deny_0", 435)

    # 3. Unconditional syscall denylist -> EPERM
    for i, nr in enumerate(DENY_EPERM):
        lbl(f"deny_{i}")
        nxt = f"deny_{i + 1}" if i + 1 < len(DENY_EPERM) else "chk_ioctl"
        jmp(BPF_JMP | BPF_JEQ | BPF_K, "ret_eperm", nxt, nr)

    # 4. ioctl(fd, TIOCSTI | TIOCLINUX) -> EPERM
    lbl("chk_ioctl")
    jmp(BPF_JMP | BPF_JEQ | BPF_K, "insp_ioctl", "chk_sock", 16)
    lbl("insp_ioctl")
    stmt(BPF_LD | BPF_W | BPF_ABS, 24)
    jmp(BPF_JMP | BPF_JEQ | BPF_K, "ret_eperm", "chk_tioclinux", TIOCSTI)
    lbl("chk_tioclinux")
    jmp(BPF_JMP | BPF_JEQ | BPF_K, "ret_eperm", "ret_allow", TIOCLINUX)

    # 5. socket(AF_VSOCK, ...) -> EPERM
    lbl("chk_sock")
    jmp(BPF_JMP | BPF_JEQ | BPF_K, "insp_sock", "chk_clone", 41)
    lbl("insp_sock")
    stmt(BPF_LD | BPF_W | BPF_ABS, 16)
    jmp(BPF_JMP | BPF_JEQ | BPF_K, "ret_eperm", "ret_allow", AF_VSOCK)

    # 6. clone(flags & CLONE_NS_MASK) -> EPERM (normal pthread_create allowed)
    lbl("chk_clone")
    jmp(BPF_JMP | BPF_JEQ | BPF_K, "insp_clone", "ret_allow", 56)
    lbl("insp_clone")
    stmt(BPF_LD | BPF_W | BPF_ABS, 16)
    jmp(BPF_JMP | BPF_JSET | BPF_K, "ret_eperm", "ret_allow", CLONE_NS_MASK)

    lbl("ret_allow")
    stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    lbl("ret_eperm")
    stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | errno.EPERM)
    lbl("ret_enosys")
    stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | errno.ENOSYS)
    lbl("ret_kill")
    stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)

    labels: dict[str, int] = {}
    pc = 0
    for item in body:
        if item[0] == "label":
            labels[item[1]] = pc
        else:
            pc += 1

    raw = bytearray()
    pc = 0
    for item in body:
        if item[0] == "label":
            continue
        if item[0] == "stmt":
            raw += struct.pack("<HBBI", item[1], 0, 0, item[4])
        else:
            jt = labels[item[2]] - (pc + 1)
            jf = labels[item[3]] - (pc + 1)
            assert 0 <= jt <= 255 and 0 <= jf <= 255, f"Jump out of range: jt={jt}, jf={jf}"
            raw += struct.pack("<HBBI", item[1], jt, jf, item[4])
        pc += 1
    return bytes(raw)


PROBE_INNER = r"""
import ctypes, errno, fcntl, os, socket, sys, termios, threading

libc = ctypes.CDLL(None, use_errno=True)

def must_errno(name, expected_errno, fn):
    rc = fn()
    e = ctypes.get_errno() if rc == -1 else 0
    assert rc == -1 and e == expected_errno, f"{name}: expected {expected_errno}, got rc={rc} errno={e}"
    print(f"[PASS] blocked {name:20s} -> errno={e}")

must_errno("ptrace(TRACEME)",  errno.EPERM,  lambda: libc.syscall(101, 0, 0, 0, 0))
must_errno("unshare(NEWUSER)", errno.EPERM,  lambda: libc.syscall(272, 0x10000000))
must_errno("mount()",          errno.EPERM,  lambda: libc.syscall(165, b"none", b"/tmp", b"tmpfs", 0, None))
must_errno("fsopen(9p)",       errno.EPERM,  lambda: libc.syscall(430, b"9p", 0))
must_errno("bpf()",            errno.EPERM,  lambda: libc.syscall(321, 0, None, 0))
must_errno("io_uring_setup()", errno.EPERM,  lambda: libc.syscall(425, 1, None))
must_errno("clone3()",         errno.ENOSYS, lambda: libc.syscall(435, None, 0))
must_errno("clone(NEWUSER)",   errno.EPERM,  lambda: libc.syscall(56, 0x10000000, 0, 0, 0, 0))

# Positive test: normal threading (glibc fallback clone3 ENOSYS -> clone) MUST work!
ran = []
t = threading.Thread(target=lambda: ran.append(True))
t.start()
t.join(timeout=5)
assert ran == [True], "FAIL: normal pthread_create broken under seccomp!"
print("[PASS] normal pthread_create        -> ALLOWED (clone3 ENOSYS -> clone fallback OK)")

m_fd, s_fd = os.openpty()
try:
    try:
        fcntl.ioctl(s_fd, termios.TIOCSTI, b"A")
        sys.exit("FAIL: ioctl(TIOCSTI) allowed")
    except OSError as exc:
        assert exc.errno == errno.EPERM, f"TIOCSTI unexpected errno={exc.errno}"
        print("[PASS] blocked ioctl(TIOCSTI)       -> EPERM")
finally:
    os.close(m_fd)
    os.close(s_fd)

try:
    socket.socket(40, socket.SOCK_STREAM)
    sys.exit("FAIL: AF_VSOCK allowed")
except OSError as exc:
    assert exc.errno == errno.EPERM, f"AF_VSOCK unexpected errno={exc.errno}"
    print("[PASS] blocked socket(AF_VSOCK)     -> EPERM")

for hidden in ("/mnt/c", "/run/WSL", "/init", "/tmp/.X11-unix"):
    assert not os.path.exists(hidden), f"FAIL: {hidden} visible inside bwrap!"
print("[PASS] hidden host/WSLg paths       -> /mnt/c, /run/WSL, /init, /tmp/.X11-unix absent")
print("=== ALLA 15 SECCOMP + THREAD + NAMESPACE-TESTER PASSERADE ===")
"""


def run_ovp04() -> int:
    bpf_bytes = compile_x86_64_cbpf()
    print(f"[OK] Kompilerade x86_64 cBPF-filter: {len(bpf_bytes)} bytes ({len(bpf_bytes)//8} instruktioner)")
    fd = os.memfd_create("bastion-seccomp", os.MFD_CLOEXEC)
    os.write(fd, bpf_bytes)
    os.lseek(fd, 0, os.SEEK_SET)
    os.set_inheritable(fd, True)
    cmd = [
        "bwrap",
        "--unshare-all", "--unshare-user", "--disable-userns",
        "--cap-drop", "ALL", "--new-session", "--die-with-parent", "--clearenv",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind-try", "/bin", "/bin",
        "--ro-bind-try", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache",
        "--proc", "/proc", "--dev", "/dev",
        "--tmpfs", "/tmp", "--tmpfs", "/run",
        "--setenv", "PATH", "/usr/bin:/bin",
        "--setenv", "HOME", "/tmp",
        "--seccomp", str(fd),
        sys.executable, "-c", PROBE_INNER,
    ]
    try:
        return subprocess.run(cmd, pass_fds=(fd,), close_fds=True).returncode
    finally:
        os.close(fd)


def main() -> int:
    ap = argparse.ArgumentParser(description="Bastion cBPF seccomp filter generator & OVP-04 verifier")
    ap.add_argument("--write-bpf", type=Path, default=None)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.write_bpf:
        data = compile_x86_64_cbpf()
        args.write_bpf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        args.write_bpf.write_bytes(data)
        os.chmod(args.write_bpf, 0o600)
        print(f"[OK] Skrev {args.write_bpf} ({len(data)} bytes, 0600)")
    if args.self_test:
        return run_ovp04()
    if not args.write_bpf and not args.self_test:
        ap.error("Ange --write-bpf PATH och/eller --self-test")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
