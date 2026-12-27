#!/usr/bin/env python3
# File: ~/ai-secops/governance/sops_memfd_broker.py
# WHY: Deterministically decrypts a single SOPS secret on a cold YubiKey 5C NFC session
#      (age v1.4.0 + age-plugin-yubikey v0.6.0 + sops v3.13.3) by binding stdin & stderr
#      to /dev/tty for PIN+touch prompts while capturing ONLY stdout into os.memfd_create
#      for bwrap 0.13.1 --perms 0400 --ro-bind-data + 42-instr cBPF seccomp (DR123).
from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Sequence

DEFAULT_AGE_KEY_FILE = Path.home() / ".config/sops/age/yubikey-bastion.txt"
DEFAULT_SECCOMP_BPF = Path.home() / "ai-secops/config/bastion_seccomp_x86_64.bpf"


def _zero_bytearray(buf: bytearray) -> None:
    if not buf:
        return
    addr = ctypes.addressof((ctypes.c_char * len(buf)).from_buffer(buf))
    ctypes.memset(addr, 0, len(buf))


def decrypt_sops_extract_to_memfd(
    sops_file: Path,
    extract_expr: str,
    age_key_file: Path = DEFAULT_AGE_KEY_FILE,
    *,
    timeout_sec: int = 90,
) -> int:
    if not sops_file.is_file():
        raise FileNotFoundError(f"SOPS file not found: {sops_file}")
    if not age_key_file.is_file():
        raise FileNotFoundError(f"Host YubiKey identity stub not found: {age_key_file}")
    if shutil.which("age-plugin-tagpq") is None:
        raise RuntimeError("age-plugin-tagpq symlink missing from PATH")

    try:
        tty_fd = os.open("/dev/tty", os.O_RDWR | os.O_CLOEXEC)
    except OSError as exc:
        raise RuntimeError(
            "FAIL-CLOSED: No controlling /dev/tty available for cold YubiKey PIN/touch prompt."
        ) from exc

    env = os.environ.copy()
    env["SOPS_AGE_KEY_FILE"] = str(age_key_file)
    env.pop("SOPS_AGE_KEY", None)
    env.pop("SOPS_AGE_KEY_CMD", None)

    cmd = ["sops", "decrypt", "--extract", extract_expr, str(sops_file)]
    secret_buf: bytearray | None = None
    memfd: int | None = None
    try:
        proc = subprocess.run(
            cmd,
            stdin=tty_fd,
            stdout=subprocess.PIPE,
            stderr=tty_fd,
            env=env,
            timeout=timeout_sec,
            check=False,
            start_new_session=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"sops decrypt failed (exit={proc.returncode}); re-run with AGEDEBUG=plugin to inspect."
            )
        secret_buf = bytearray(proc.stdout)
        if not secret_buf:
            raise RuntimeError("sops decrypt returned empty payload")

        memfd = os.memfd_create("bastion-sops-sec", os.MFD_CLOEXEC)
        view = memoryview(secret_buf)
        written = 0
        try:
            while written < len(secret_buf):
                n = os.write(memfd, view[written:])
                if n <= 0:
                    raise OSError("Short write to memfd")
                written += n
        finally:
            view.release()
        os.lseek(memfd, 0, os.SEEK_SET)
        return memfd
    except Exception:
        if memfd is not None:
            os.close(memfd)
        raise
    finally:
        os.close(tty_fd)
        if secret_buf is not None:
            _zero_bytearray(secret_buf)


def exec_in_bwrap_with_memfd_secret(
    secret_memfd: int,
    sandbox_secret_path: str,
    target_cmd: Sequence[str],
    *,
    seccomp_bpf: Path | None = DEFAULT_SECCOMP_BPF,
    timeout_sec: float = 30.0,
) -> subprocess.CompletedProcess[bytes]:
    if not sandbox_secret_path.startswith("/run/secrets/") or ".." in sandbox_secret_path:
        raise ValueError(f"Unsafe sandbox secret destination: {sandbox_secret_path!r}")

    pass_fds: list[int] = [secret_memfd]
    seccomp_fd: int | None = None
    bwrap_cmd: list[str] = [
        "/usr/bin/bwrap",
        "--unshare-all", "--unshare-user", "--disable-userns", "--unshare-net",
        "--cap-drop", "ALL", "--new-session", "--die-with-parent", "--clearenv",
        "--setenv", "PATH", "/usr/bin:/bin",
        "--setenv", "LANG", "C.UTF-8",
        "--setenv", "HOME", "/tmp",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind-try", "/bin", "/bin",
        "--ro-bind-try", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache",
        "--proc", "/proc", "--dev", "/dev",
        "--perms", "0700", "--tmpfs", "/tmp",
        "--perms", "0700", "--tmpfs", "/run",
        "--perms", "0500", "--dir", "/run/secrets",
        "--perms", "0400", "--ro-bind-data", str(secret_memfd), sandbox_secret_path,
    ]
    try:
        if seccomp_bpf is not None and seccomp_bpf.is_file():
            seccomp_fd = os.open(str(seccomp_bpf), os.O_RDONLY | os.O_CLOEXEC)
            pass_fds.append(seccomp_fd)
            bwrap_cmd.extend(["--seccomp", str(seccomp_fd)])
        bwrap_cmd.extend(["--chdir", "/tmp", "--", *target_cmd])
        return subprocess.run(
            bwrap_cmd,
            pass_fds=tuple(pass_fds),
            close_fds=True,
            timeout=timeout_sec,
            check=False,
        )
    finally:
        os.close(secret_memfd)
        if seccomp_fd is not None:
            os.close(seccomp_fd)


def main(argv: Sequence[str]) -> int:
    if len(argv) < 5:
        print(
            "Usage: sops_memfd_broker.py <sops.enc.yaml> <extract_expr> <age_key_file> <cmd...>",
            file=sys.stderr,
        )
        return 2
    memfd = decrypt_sops_extract_to_memfd(Path(argv[1]), argv[2], Path(argv[3]))
    res = exec_in_bwrap_with_memfd_secret(memfd, "/run/secrets/token", argv[4:])
    return res.returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
