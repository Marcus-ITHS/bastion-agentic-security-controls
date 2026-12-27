#!/usr/bin/env python3
# File: ~/ai-secops/governance/slirp_bwrap_net.py
# WHY: Zero-capability network-isolated sandbox (unshare -Urn -> slirp4netns 1.3.3 -> atomic
#      nftables egress allowlist -> setpriv drop all caps -> bwrap 0.13.1 --unshare-user
#      --disable-userns --cap-drop ALL --seccomp). Eliminates nsenter userns pitfalls while
#      blocking 127.0.0.1:8090, 10.255.255.254, 100.64.0.0/10, and 169.254.0.0/16 (DR123).
from __future__ import annotations

import os
import select
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Sequence

ALLOWED_LAB_CIDRS = (
    "192.168.56.0/24",
    "192.168.145.0/24",
    "192.168.181.0/24",
    "10.99.0.0/16",
)
DEFAULT_SECCOMP_BPF = Path.home() / "ai-secops/config/bastion_seccomp_x86_64.bpf"


def _build_nft_egress_policy(allowed_cidrs: Sequence[str]) -> bytes:
    cidr_set = ", ".join(allowed_cidrs)
    return f"""flush ruleset
table inet bastion_egress {{
    chain output {{
        type filter hook output priority 0; policy drop;
        oifname "lo" accept
        ct state established,related accept
        ip daddr {{ 127.0.0.0/8, 10.0.2.2/32, 10.0.2.3/32, 10.255.255.254/32, 100.64.0.0/10, 169.254.0.0/16 }} drop
        ip6 daddr ::/0 drop
        oifname "tap0" ip daddr {{ {cidr_set} }} meta l4proto {{ tcp, udp }} accept
    }}
    chain input {{
        type filter hook input priority 0; policy drop;
        iifname "lo" accept
        ct state established,related accept
    }}
    chain forward {{
        type filter hook forward priority 0; policy drop;
    }}
}}
""".encode("ascii")


def _read_pipe_with_timeout(fd: int, timeout_sec: float) -> bytes:
    ready, _, _ = select.select([fd], [], [], timeout_sec)
    if not ready:
        raise TimeoutError(f"Timed out waiting on fd {fd}")
    return os.read(fd, 4096)


def run_isolated_recon(
    target_cmd: Sequence[str],
    *,
    seccomp_bpf_path: Path | None = DEFAULT_SECCOMP_BPF,
    allowed_cidrs: Sequence[str] = ALLOWED_LAB_CIDRS,
    enable_slirp_seccomp: bool = True,
    timeout_sec: int = 60,
) -> subprocess.CompletedProcess[bytes]:
    child_ready_r, child_ready_w = os.pipe()
    go_r, go_w = os.pipe()
    sync_r, sync_w = os.pipe()
    slirp_ready_r, slirp_ready_w = os.pipe()

    nft_memfd = os.memfd_create("nft-policy", os.MFD_CLOEXEC)
    os.write(nft_memfd, _build_nft_egress_policy(allowed_cidrs))
    os.lseek(nft_memfd, 0, os.SEEK_SET)

    resolv_memfd = os.memfd_create("empty-resolv", os.MFD_CLOEXEC)
    os.write(resolv_memfd, b"# DNS disabled inside recon sandbox\n")
    os.lseek(resolv_memfd, 0, os.SEEK_SET)

    seccomp_fd: int | None = None
    unshare_proc: subprocess.Popen[bytes] | None = None
    slirp_proc: subprocess.Popen[bytes] | None = None

    try:
        bwrap_cmd = [
            "/usr/bin/bwrap",
            "--unshare-user", "--disable-userns",
            "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup-try",
            "--cap-drop", "ALL", "--new-session", "--die-with-parent",
            "--sync-fd", str(sync_w),
            "--ro-bind", "/usr", "/usr",
            "--ro-bind-try", "/bin", "/bin",
            "--ro-bind-try", "/lib", "/lib",
            "--ro-bind-try", "/lib64", "/lib64",
            "--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
            "--ro-bind-try", "/etc/services", "/etc/services",
            "--ro-bind-try", "/etc/protocols", "/etc/protocols",
            "--perms", "0444", "--ro-bind-data", str(resolv_memfd), "/etc/resolv.conf",
            "--proc", "/proc", "--dev", "/dev",
            "--perms", "0700", "--tmpfs", "/tmp",
            "--perms", "0700", "--tmpfs", "/run",
            "--clearenv", "--setenv", "PATH", "/usr/sbin:/usr/bin:/bin",
            "--setenv", "HOME", "/tmp",
        ]
        pass_fds = [child_ready_w, go_r, sync_w, nft_memfd, resolv_memfd]
        if seccomp_bpf_path is not None and seccomp_bpf_path.is_file():
            seccomp_fd = os.open(str(seccomp_bpf_path), os.O_RDONLY | os.O_CLOEXEC)
            bwrap_cmd.extend(["--seccomp", str(seccomp_fd)])
            pass_fds.append(seccomp_fd)
        bwrap_cmd.extend(["--", *target_cmd])

        bwrap_quoted = " ".join(shlex.quote(x) for x in bwrap_cmd)
        # Inside unshare -Urn: 1) signal host, 2) wait for slirp4netns tap0, 3) load nftables,
        # 4) drop ALL bounding/inherited/ambient caps via setpriv, 5) exec bwrap in child userns
        stage_script = (
            f"set -euo pipefail; "
            f"printf '1' >&{child_ready_w}; exec {child_ready_w}>&-; "
            f"read -r -n 1 _ <&{go_r}; exec {go_r}<&-; "
            f"/usr/sbin/nft -f /dev/fd/{nft_memfd}; exec {nft_memfd}<&-; "
            f"exec {bwrap_quoted}"
        )

        unshare_proc = subprocess.Popen(
            ["/usr/bin/unshare", "-U", "-r", "-n", "/bin/bash", "-c", stage_script],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            pass_fds=tuple(pass_fds), close_fds=True,
        )
        for fd in (child_ready_w, go_r, sync_w, nft_memfd, resolv_memfd):
            os.close(fd)
        child_ready_w = go_r = sync_w = nft_memfd = resolv_memfd = -1
        if seccomp_fd is not None:
            os.close(seccomp_fd)
            seccomp_fd = None

        if b"1" not in _read_pipe_with_timeout(child_ready_r, 10.0):
            _, err = unshare_proc.communicate(timeout=5)
            raise RuntimeError(f"unshare stage failed: {err.decode(errors='replace')}")

        slirp_cmd = [
            "/usr/bin/slirp4netns", "--configure", "--mtu=1500",
            "--disable-host-loopback", "--enable-sandbox",
            f"--ready-fd={slirp_ready_w}", f"--exit-fd={sync_r}",
        ]
        if enable_slirp_seccomp:
            slirp_cmd.append("--enable-seccomp")
        slirp_cmd.extend([str(unshare_proc.pid), "tap0"])

        slirp_proc = subprocess.Popen(
            slirp_cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            pass_fds=(slirp_ready_w, sync_r), close_fds=True,
        )
        os.close(slirp_ready_w)
        os.close(sync_r)
        slirp_ready_w = sync_r = -1

        if b"1" not in _read_pipe_with_timeout(slirp_ready_r, 10.0):
            s_err = slirp_proc.stderr.read().decode(errors="replace") if slirp_proc.stderr else ""
            raise RuntimeError(f"slirp4netns readiness failed: {s_err}")

        # Release unshare stage to load nftables -> drop all caps -> exec bwrap
        os.write(go_w, b"1")
        os.close(go_w)
        go_w = -1

        out, err = unshare_proc.communicate(timeout=timeout_sec)
        return subprocess.CompletedProcess(target_cmd, unshare_proc.returncode, out, err)
    finally:
        for fd in (child_ready_r, child_ready_w, go_r, go_w, sync_r, sync_w, slirp_ready_r, slirp_ready_w, nft_memfd, resolv_memfd):
            if fd >= 0:
                try: os.close(fd)
                except OSError: pass
        if seccomp_fd is not None:
            try: os.close(seccomp_fd)
            except OSError: pass
        if unshare_proc is not None and unshare_proc.poll() is None:
            unshare_proc.kill(); unshare_proc.wait(timeout=5)
        if slirp_proc is not None:
            try: slirp_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                slirp_proc.kill(); slirp_proc.wait(timeout=5)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: slirp_bwrap_net.py <cmd> [args...]", file=sys.stderr)
        raise SystemExit(2)
    res = run_isolated_recon(sys.argv[1:])
    sys.stdout.buffer.write(res.stdout)
    sys.stderr.buffer.write(res.stderr)
    raise SystemExit(res.returncode)
