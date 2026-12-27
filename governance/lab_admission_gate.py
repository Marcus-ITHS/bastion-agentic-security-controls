#!/usr/bin/env python3
# File: ~/ai-secops/governance/lab_admission_gate.py
# WHY: Stdlib-only RAM/VRAM admission controller and safe shell=False VMware Workstation / hardened SSH bridge under 32 GB host RAM.
from __future__ import annotations

import argparse
import dataclasses
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from contextlib import contextmanager

try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]

SAFETY_RAM_FLOOR_MIB = 3584
SAFETY_VRAM_FLOOR_MIB = 512
VMWARE_OVERHEAD_RATIO = 1.08
LLAMA_SWAP_BASE_URL = os.environ.get("LLAMA_SWAP_URL", "http://127.0.0.1:8090")
LOCK_FILE = pathlib.Path(os.environ.get("LAB_GATE_LOCK", "/tmp/lab_admission_gate.lock"))
SSH_CONFIG_PATH = os.environ.get("LAB_SSH_CONFIG", "/etc/lab-bridge/ssh_config")


@dataclasses.dataclass(frozen=True)
class ModelSpec:
    model_id: str
    ram_mib: int
    vram_mib: int
    exclusive_no_vms: bool


@dataclasses.dataclass(frozen=True)
class VmSpec:
    alias: str
    wsl_vmx_path: str
    fallback_ram_mib: int
    ssh_host: str


MODELS: dict[str, ModelSpec] = {
    "profile-a":       ModelSpec("profile-a",       ram_mib=1228,  vram_mib=5760, exclusive_no_vms=False),
    "profile-b-iq3":   ModelSpec("profile-b-iq3",   ram_mib=10240, vram_mib=5376, exclusive_no_vms=True),
    "profile-b-cyber": ModelSpec("profile-b-cyber", ram_mib=18432, vram_mib=5800, exclusive_no_vms=True),
    "profile-b-q4":    ModelSpec("profile-b-q4",    ram_mib=24576, vram_mib=6042, exclusive_no_vms=True),
}

VMS: dict[str, VmSpec] = {
    "kali-red":         VmSpec("kali-red",         "/opt/lab-vms/Kali-Red/Kali-Red.vmx",                 6208,  "kali-red"),
    "kali-purple":      VmSpec("kali-purple",      "/opt/lab-vms/Kali-Purple/Kali-Purple.vmx",           6208,  "kali-purple"),
    "remnux":           VmSpec("remnux",           "/opt/lab-vms/REMnux/REMnux.vmx",                     6208,  "remnux"),
    "remnux-sandbox":   VmSpec("remnux-sandbox",   "/mnt/f/VMs/Agent_Sandboxes/REMnux-Sandbox/REMnux-Sandbox.vmx",            4096,  "remnux-sandbox"),
    "sift-workstation": VmSpec("sift-workstation", "/opt/lab-vms/SIFT-Workstation/SIFT-Workstation.vmx", 8192,  "sift-workstation"),
    "security-onion":   VmSpec("security-onion",   "/mnt/e/SecurityOnion/Security-Onion.vmx",                                 12288, "security-onion"),
}
VM_BROKER_PS1 = r"C:\AI\scripts\Invoke-BastionVmBroker.ps1"
PWSH_CANDIDATES = (
    "/mnt/c/Program Files/PowerShell/7/pwsh.exe",
    "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe",
)

ALLOWED_SSH_TOKENS = re.compile(
    r"^(sys:(uname|uptime|mem)|net:sockets|log:journal-tail|so:status|evidence:sha256 [A-Za-z0-9._-]{1,128})$"
)

VMWARE_DIRS = (
    "/mnt/c/Program Files/VMware/VMware Workstation",
    "/mnt/c/Program Files (x86)/VMware/VMware Workstation",
)
POWERSHELL_EXE = "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
NVIDIA_SMI_EXE = "/mnt/c/Windows/System32/nvidia-smi.exe"
TASKLIST_EXE   = "/mnt/c/Windows/System32/tasklist.exe"


def run_safe(argv: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
    if not argv or not isinstance(argv[0], str):
        raise ValueError("Invalid argv")
    if argv[0].lower().endswith((".bat", ".cmd")):
        raise PermissionError(f"Refusing to execute batch wrapper: {argv[0]}")
    return subprocess.run(
        argv,
        shell=False,
        check=False,
        capture_output=True,
        text=True, encoding="utf-8", errors="replace",
        timeout=timeout,
    )


def find_vmware_bin(candidates: tuple[str, ...]) -> str:
    for d in VMWARE_DIRS:
        for name in candidates:
            p = pathlib.Path(d) / name
            if p.is_file():
                return str(p)
    raise FileNotFoundError(f"VMware binary not found in allowlisted dirs: {candidates}")


def to_windows_path(wsl_path: str) -> str:
    res = run_safe(["/usr/bin/wslpath", "-w", wsl_path], timeout=5)
    if res.returncode != 0 or not res.stdout.strip():
        raise RuntimeError(f"wslpath -w failed for {wsl_path}: {res.stderr.strip()}")
    return res.stdout.strip()


@contextmanager
def admission_lock():
    LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(LOCK_FILE, "a+", encoding="utf-8") as fh:
        if fcntl is not None:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


@dataclasses.dataclass
class HostTelemetry:
    host_free_ram_mib: int
    host_total_ram_mib: int
    gpu_free_vram_mib: int
    gpu_used_vram_mib: int
    gpu_total_vram_mib: int
    gpu_pstate: str
    running_vms: dict[str, int]
    loaded_models: list[str]
    orphan_llama_pids: list[int]


def query_windows_ram_mib() -> tuple[int, int]:
    ps = (
        "$o = Get-CimInstance Win32_OperatingSystem; "
        "@{free=$o.FreePhysicalMemory; total=$o.TotalVisibleMemorySize} | ConvertTo-Json -Compress"
    )
    res = run_safe([POWERSHELL_EXE, "-NoProfile", "-NonInteractive", "-Command", ps], timeout=15)
    if res.returncode != 0:
        raise RuntimeError(f"CIM RAM query failed: {res.stderr.strip()}")
    data = json.loads(res.stdout.strip())
    return int(data["free"]) // 1024, int(data["total"]) // 1024


def query_gpu_telemetry() -> tuple[int, int, int, str]:
    res = run_safe(
        [
            NVIDIA_SMI_EXE,
            "--query-gpu=memory.free,memory.used,memory.total,pstate",
            "--format=csv,noheader,nounits",
        ],
        timeout=10,
    )
    if res.returncode != 0:
        raise RuntimeError(f"nvidia-smi.exe failed: {res.stderr.strip()}")
    line = res.stdout.strip().splitlines()[0]
    parts = [p.strip() for p in line.split(",")]
    return int(parts[0]), int(parts[1]), int(parts[2]), parts[3]


def query_llama_server_pids() -> list[int]:
    res = run_safe([TASKLIST_EXE, "/FI", "IMAGENAME eq llama-server.exe", "/FO", "CSV", "/NH"], timeout=10)
    pids: list[int] = []
    for line in res.stdout.splitlines():
        if "llama-server.exe" in line.lower():
            cols = [c.strip().strip('"') for c in line.split(",")]
            if len(cols) >= 2 and cols[1].isdigit():
                pids.append(int(cols[1]))
    return pids


def llama_swap_request(method: str, path: str, timeout: int = 10) -> tuple[int, str]:
    api_key = os.environ.get("LLAMA_SWAP_API_KEY", os.environ.get("LLAMA_API_KEY", ""))
    req = urllib.request.Request(f"{LLAMA_SWAP_BASE_URL}{path}", method=method)
    if api_key:
        req.add_header("Authorization", f"Bearer {api_key}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


def query_loaded_models() -> list[str]:
    try:
        code, body = llama_swap_request("GET", "/running", timeout=5)
        if code != 200:
            return []
        payload = json.loads(body)
        if isinstance(payload, dict) and "running" in payload:
            return [str(item.get("model", item)) if isinstance(item, dict) else str(item)
                    for item in payload["running"]]
        if isinstance(payload, list):
            return [str(item.get("model", item)) if isinstance(item, dict) else str(item)
                    for item in payload]
    except Exception:
        return []
    return []


def query_vmx_memsize_mib(win_vmx_path: str, fallback: int = 4096) -> int:
    try:
        dict_bin = find_vmware_bin(("dictTool.exe", "dictionaryTool.exe"))
        res = run_safe([dict_bin, "query", win_vmx_path, "memsize"], timeout=10)
        if res.returncode == 0:
            m = re.search(r"(\d+)", res.stdout)
            if m:
                return int(m.group(1))
    except Exception:
        pass
    return fallback


def query_running_vms() -> dict[str, int]:
    try:
        vmrun = find_vmware_bin(("vmrun.exe",))
    except FileNotFoundError:
        return {}
    res = run_safe([vmrun, "-T", "ws", "list"], timeout=15)
    if res.returncode != 0:
        raise RuntimeError(f"vmrun list failed: {res.stderr.strip()}")
    lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
    vm_paths = lines[1:] if lines and lines[0].startswith("Total running VMs:") else []

    win_to_alias: dict[str, str] = {}
    for alias, spec in VMS.items():
        try:
            win_to_alias[to_windows_path(spec.wsl_vmx_path).lower()] = alias
        except Exception:
            pass

    running: dict[str, int] = {}
    for vp in vm_paths:
        alias = win_to_alias.get(vp.lower(), vp)
        fallback = VMS[alias].fallback_ram_mib if alias in VMS else 4096
        running[alias] = query_vmx_memsize_mib(vp, fallback=fallback)
    return running


def collect_telemetry() -> HostTelemetry:
    free_ram, total_ram = query_windows_ram_mib()
    gpu_free, gpu_used, gpu_total, pstate = query_gpu_telemetry()
    loaded = query_loaded_models()
    pids = query_llama_server_pids()
    orphans = pids if (pids and not loaded) else []
    running_vms = query_running_vms()
    return HostTelemetry(
        host_free_ram_mib=free_ram,
        host_total_ram_mib=total_ram,
        gpu_free_vram_mib=gpu_free,
        gpu_used_vram_mib=gpu_used,
        gpu_total_vram_mib=gpu_total,
        gpu_pstate=pstate,
        running_vms=running_vms,
        loaded_models=loaded,
        orphan_llama_pids=orphans,
    )


def evaluate_policy(
    action: str,
    target: str,
    t: HostTelemetry,
    vm_memsize_override_mib: int | None = None,
) -> tuple[bool, str]:
    if t.orphan_llama_pids:
        return False, (
            f"DENY: orphan llama-server.exe PID(s) detected {t.orphan_llama_pids} "
            f"(VRAM used={t.gpu_used_vram_mib} MiB, pstate={t.gpu_pstate}); clean up before proceeding"
        )

    if action == "load_model":
        if target not in MODELS:
            return False, f"DENY: unknown model profile '{target}'"
        spec = MODELS[target]
        if spec.exclusive_no_vms and t.running_vms:
            return False, (
                f"DENY: exclusive MoE '{target}' forbidden while VMware guests are running: "
                f"{sorted(t.running_vms.keys())}"
            )
        reclaim_ram = sum(MODELS[m].ram_mib for m in t.loaded_models if m in MODELS and m != target)
        reclaim_vram = min(
            t.gpu_used_vram_mib,
            sum(MODELS[m].vram_mib for m in t.loaded_models if m in MODELS and m != target),
        )
        proj_free_ram = min(t.host_total_ram_mib, t.host_free_ram_mib + reclaim_ram)
        proj_free_vram = min(t.gpu_total_vram_mib, t.gpu_free_vram_mib + reclaim_vram)

        if target in t.loaded_models:
            return True, f"ALLOW: model '{target}' already loaded"
        if (proj_free_ram - spec.ram_mib) < SAFETY_RAM_FLOOR_MIB:
            return False, (
                f"DENY: host RAM breach for '{target}' "
                f"(proj_free={proj_free_ram} MiB - req={spec.ram_mib} MiB < floor={SAFETY_RAM_FLOOR_MIB} MiB)"
            )
        if (proj_free_vram - spec.vram_mib) < SAFETY_VRAM_FLOOR_MIB:
            return False, (
                f"DENY: GPU VRAM breach for '{target}' "
                f"(proj_free={proj_free_vram} MiB - req={spec.vram_mib} MiB < floor={SAFETY_VRAM_FLOOR_MIB} MiB)"
            )
        return True, f"ALLOW: load_model '{target}' (post-load RAM est >= {proj_free_ram - spec.ram_mib} MiB)"

    if action == "start_vm":
        if target not in VMS:
            return False, f"DENY: VM alias '{target}' not in static allowlist {sorted(VMS.keys())}"
        if target in t.running_vms:
            return True, f"ALLOW: VM '{target}' already running"

        exclusive_loaded = [m for m in t.loaded_models if MODELS.get(m, ModelSpec(m, 0, 0, True)).exclusive_no_vms]
        if exclusive_loaded:
            return False, (
                f"DENY: cannot start VM '{target}' while heavy/exclusive MoE model is loaded: {exclusive_loaded}. "
                f"Unload or POST /api/models/pause first."
            )
        base_vm_mib = vm_memsize_override_mib if vm_memsize_override_mib is not None else VMS[target].fallback_ram_mib
        vm_req = int(base_vm_mib * VMWARE_OVERHEAD_RATIO)
        if (t.host_free_ram_mib - vm_req) < SAFETY_RAM_FLOOR_MIB:
            return False, (
                f"DENY: host RAM breach for VM '{target}' "
                f"(free={t.host_free_ram_mib} MiB - req={vm_req} MiB < floor={SAFETY_RAM_FLOOR_MIB} MiB)"
            )
        return True, f"ALLOW: start_vm '{target}' (est req={vm_req} MiB, post-start RAM >= {t.host_free_ram_mib - vm_req} MiB)"

    if action == "ssh_exec":
        if "::" not in target:
            return False, "DENY: malformed ssh_exec target"
        vm_alias, cmd_token = target.split("::", 1)
        if vm_alias not in VMS:
            return False, f"DENY: VM alias '{vm_alias}' not allowlisted"
        if not ALLOWED_SSH_TOKENS.match(cmd_token):
            return False, f"DENY: SSH command token rejected by strict allowlist: '{cmd_token}'"
        return True, f"ALLOW: ssh_exec '{vm_alias}' token='{cmd_token}'"

    return False, f"DENY: unsupported action '{action}'"


def _find_pwsh_bin() -> str:
    for cand in PWSH_CANDIDATES:
        if pathlib.Path(cand).is_file():
            return cand
    raise FileNotFoundError("Hittar varken pwsh.exe eller powershell.exe i WSL2 interop")


def invoke_win_vm_broker(action: str, alias: str = "", extra_args: list[str] | None = None, timeout: int = 90) -> int:
    pwsh = _find_pwsh_bin()
    argv = [pwsh, "-NoProfile", "-File", VM_BROKER_PS1, "-Action", action]
    if alias:
        argv.extend(["-VmAlias", alias])
    if extra_args:
        argv.extend(extra_args)
    res = run_safe(argv, timeout=timeout)
    if res.stdout:
        sys.stdout.write(res.stdout)
    if res.stderr:
        sys.stderr.write(res.stderr)
    return res.returncode


def cmd_start_vm(alias: str, pause_llm_first: bool) -> int:
    with admission_lock():
        if pause_llm_first:
            code, _ = llama_swap_request("POST", "/api/models/pause", timeout=20)
            if code not in (200, 204):
                print(f"ERROR: failed to pause llama-swap (HTTP {code})", file=sys.stderr)
                return 2
        t = collect_telemetry()
        win_vmx = to_windows_path(VMS[alias].wsl_vmx_path)
        live_mem_mib = query_vmx_memsize_mib(win_vmx, fallback=VMS[alias].fallback_ram_mib)
        ok, msg = evaluate_policy("start_vm", alias, t, vm_memsize_override_mib=live_mem_mib)
        print(msg)
        if not ok:
            return 10
        return invoke_win_vm_broker("power_control", alias, ["-PowerOp", "start"], timeout=90)


def cmd_stop_vm(alias: str, mode: str) -> int:
    if alias not in VMS or mode not in ("soft", "suspend"):
        print("DENY: invalid VM alias or stop mode (use soft or suspend; hard stop is forbidden via broker)", file=sys.stderr)
        return 2
    power_op = "stop_soft" if mode == "soft" else "suspend"
    with admission_lock():
        return invoke_win_vm_broker("power_control", alias, ["-PowerOp", power_op], timeout=90)


def cmd_reset_sandbox(alias: str, snapshot: str, pause_llm_first: bool) -> int:
    with admission_lock():
        if pause_llm_first:
            code, _ = llama_swap_request("POST", "/api/models/pause", timeout=20)
            if code not in (200, 204):
                print(f"ERROR: failed to pause llama-swap (HTTP {code})", file=sys.stderr)
                return 2
        t = collect_telemetry()
        win_vmx = to_windows_path(VMS[alias].wsl_vmx_path)
        live_mem_mib = query_vmx_memsize_mib(win_vmx, fallback=VMS[alias].fallback_ram_mib)
        ok, msg = evaluate_policy("start_vm", alias, t, vm_memsize_override_mib=live_mem_mib)
        print(msg)
        if not ok:
            return 10
        return invoke_win_vm_broker("reset_sandbox", alias, ["-Snapshot", snapshot], timeout=120)


def cmd_inspect_vm(alias: str) -> int:
    if alias not in VMS:
        print(f"DENY: unknown VM alias '{alias}'", file=sys.stderr)
        return 2
    return invoke_win_vm_broker("inspect_vm", alias, timeout=30)


def cmd_ssh_exec(alias: str, token: str) -> int:
    dummy = HostTelemetry(16384, 32768, 7000, 600, 8192, "P8", {}, [], [])
    ok, msg = evaluate_policy("ssh_exec", f"{alias}::{token}", dummy)
    if not ok:
        print(msg, file=sys.stderr)
        return 10
    ssh_bin = shutil.which("ssh") or "/usr/bin/ssh"
    res = run_safe([ssh_bin, "-F", SSH_CONFIG_PATH, VMS[alias].ssh_host, token], timeout=25)
    if res.stdout:
        sys.stdout.write(res.stdout)
    if res.stderr:
        sys.stderr.write(res.stderr)
    return res.returncode


def run_self_tests() -> int:
    cases: list[tuple[str, str, str, HostTelemetry, bool]] = [
        ("POS-1: Profile A with Kali-Red (4G) + REMnux (4G) running", "load_model", "profile-a",
         HostTelemetry(14000, 32768, 7500, 692, 8192, "P8", {"kali-red": 4096, "remnux": 4096}, [], []), True),
        ("POS-2: Profile B SC117 IQ3_XXS standalone (0 VMs, P8 idle)", "load_model", "profile-b-iq3",
         HostTelemetry(24000, 32768, 7500, 692, 8192, "P8", {}, [], []), True),
        ("POS-3: Swap Profile A -> Profile B IQ3 standalone (0 VMs)", "load_model", "profile-b-iq3",
         HostTelemetry(22800, 32768, 850, 7342, 8192, "P2", {}, ["profile-a"], []), True),
        ("POS-4: Start Kali-Red while Profile A is loaded", "start_vm", "kali-red",
         HostTelemetry(20000, 32768, 800, 7392, 8192, "P2", {}, ["profile-a"], []), True),
        ("POS-5: Allowlisted read-only SSH token on Security Onion", "ssh_exec", "security-onion::so:status",
         HostTelemetry(16000, 32768, 7500, 692, 8192, "P8", {"security-onion": 12288}, [], []), True),
        ("NEG-1: Block Profile B Q4 while Security Onion running", "load_model", "profile-b-q4",
         HostTelemetry(12000, 32768, 7500, 692, 8192, "P8", {"security-onion": 12288}, [], []), False),
        ("NEG-2: Block Profile B IQ3 while Kali-Red running (mutex)", "load_model", "profile-b-iq3",
         HostTelemetry(20000, 32768, 7500, 692, 8192, "P8", {"kali-red": 4096}, [], []), False),
        ("NEG-3: Block Security Onion start while Profile B IQ3 loaded", "start_vm", "security-onion",
         HostTelemetry(16000, 32768, 2200, 5992, 8192, "P2", {}, ["profile-b-iq3"], []), False),
        ("NEG-4: Block Profile A when orphan llama-server.exe leaks VRAM", "load_model", "profile-a",
         HostTelemetry(22000, 32768, 1200, 6992, 8192, "P2", {}, [], [4812]), False),
        ("NEG-5: Block shell-injection attempt in VM alias", "start_vm", "kali-red & calc.exe",
         HostTelemetry(22000, 32768, 7500, 692, 8192, "P8", {}, [], []), False),
        ("NEG-6: Block unauthorized SSH command token / path traversal", "ssh_exec", "remnux::evidence:sha256 ../../etc/shadow",
         HostTelemetry(22000, 32768, 7500, 692, 8192, "P8", {"remnux": 4096}, [], []), False),
    ]
    failures = 0
    for name, action, target, telem, expected in cases:
        ok, msg = evaluate_policy(action, target, telem)
        passed = (ok == expected)
        print(f"[{'PASS' if passed else 'FAIL'}] {name} -> {'ALLOW (exit 0)' if ok else 'DENY (exit 10)'} | {msg}")
        if not passed:
            failures += 1
    return 0 if failures == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="RAM/VRAM Admission Gate & Safe VMware/SSH Bridge")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("self-test")
    sub.add_parser("status")

    p_check = sub.add_parser("check")
    p_check.add_argument("action", choices=["load_model", "start_vm"])
    p_check.add_argument("target")

    p_start = sub.add_parser("start-vm")
    p_start.add_argument("alias", choices=sorted(VMS.keys()))
    p_start.add_argument("--pause-llm", action="store_true")

    p_stop = sub.add_parser("stop-vm")
    p_stop.add_argument("alias", choices=sorted(VMS.keys()))
    p_stop.add_argument("--mode", choices=["soft", "suspend"], default="soft")

    p_reset = sub.add_parser("reset-sandbox")
    p_reset.add_argument("alias", choices=sorted(VMS.keys()))
    p_reset.add_argument("--snapshot", default="AGENT_SANDBOX")
    p_reset.add_argument("--pause-llm", action="store_true")

    p_insp = sub.add_parser("inspect-vm")
    p_insp.add_argument("alias", choices=sorted(VMS.keys()))

    p_ssh = sub.add_parser("ssh-exec")
    p_ssh.add_argument("alias", choices=sorted(VMS.keys()))
    p_ssh.add_argument("token")

    p_ctl = sub.add_parser("llm-control")
    p_ctl.add_argument("op", choices=["unload", "pause", "resume"])

    args = parser.parse_args()
    if args.cmd == "self-test":
        return run_self_tests()
    if args.cmd == "status":
        print(json.dumps(dataclasses.asdict(collect_telemetry()), indent=2))
        return 0
    if args.cmd == "check":
        with admission_lock():
            t = collect_telemetry()
            override = None
            if args.action == "start_vm" and args.target in VMS:
                try:
                    override = query_vmx_memsize_mib(
                        to_windows_path(VMS[args.target].wsl_vmx_path),
                        fallback=VMS[args.target].fallback_ram_mib,
                    )
                except Exception:
                    override = None
            ok, msg = evaluate_policy(args.action, args.target, t, vm_memsize_override_mib=override)
            print(msg)
            return 0 if ok else 10
    if args.cmd == "start-vm":
        return cmd_start_vm(args.alias, pause_llm_first=args.pause_llm)
    if args.cmd == "stop-vm":
        return cmd_stop_vm(args.alias, args.mode)
    if args.cmd == "reset-sandbox":
        return cmd_reset_sandbox(args.alias, args.snapshot, args.pause_llm)
    if args.cmd == "inspect-vm":
        return cmd_inspect_vm(args.alias)
    if args.cmd == "ssh-exec":
        return cmd_ssh_exec(args.alias, args.token)
    if args.cmd == "llm-control":
        code, body = llama_swap_request("POST", f"/api/models/{args.op}", timeout=20)
        print(f"HTTP {code}: {body.strip()}")
        return 0 if code in (200, 204) else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
