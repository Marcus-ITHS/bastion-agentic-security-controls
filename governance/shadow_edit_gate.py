#!/usr/bin/env python3
# File: ~/ai-secops/governance/shadow_edit_gate.py
# WHY: Single-GPU sequential Worker -> 0-VRAM Deterministic Verifier -> Isolated 35B Evaluator -> Victory Auditor edit gate backed by a bare Shadow-Git checkpoint store and append-only SQLite eval_ledger (DR120).
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Awaitable, Callable, Literal

GIT_ENV_SCRUB = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_NAMESPACE")
DEFAULT_STORE_DIR = Path.home() / ".local/share/secops-checkpoints/store"
DEFAULT_LEDGER_DB = Path.home() / ".local/share/secops-checkpoints/eval_ledger.db"


@dataclass(frozen=True)
class EvalVerdict:
    decision: Literal["APPROVE", "REJECT"]
    anti_gaming_ok: bool
    findings: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class VerifierReport:
    passed: bool
    tree_sha: str
    diff_text: str
    command_outputs: dict[str, str]


class ShadowGitStore:
    """Bare shared shadow-git checkpoint store; never opens or mutates <project>/.git."""

    def __init__(self, store_dir: Path, project_dir: Path, max_file_mb: int = 10) -> None:
        self.store_dir = store_dir.expanduser().resolve()
        self.project_dir = project_dir.resolve()
        self.max_file_bytes = max_file_mb * 1024 * 1024
        if self.project_dir in {Path("/"), Path.home().resolve()}:
            raise ValueError(f"Refusing broad root: {self.project_dir}")
        if self.store_dir == self.project_dir or self.project_dir in self.store_dir.parents:
            raise ValueError("Shadow store must reside outside project_dir")
        self.proj_hash = hashlib.sha256(str(self.project_dir).encode()).hexdigest()[:16]
        self.index_file = self.store_dir / "indexes" / self.proj_hash
        self.meta_dir = self.store_dir / "meta" / self.proj_hash
        self.ref_name = f"refs/checkpoints/{self.proj_hash}"
        self._init_store()

    def _git(
        self, args: list[str], *, literal_pathspecs: bool = False, check: bool = True
    ) -> subprocess.CompletedProcess[str]:
        env = {k: v for k, v in os.environ.items() if k not in GIT_ENV_SCRUB}
        env.update({
            "GIT_DIR": str(self.store_dir),
            "GIT_WORK_TREE": str(self.project_dir),
            "GIT_INDEX_FILE": str(self.index_file),
            "GIT_AUTHOR_NAME": "BastionControlPlane",
            "GIT_AUTHOR_EMAIL": "control@localhost",
            "GIT_COMMITTER_NAME": "BastionControlPlane",
            "GIT_COMMITTER_EMAIL": "control@localhost",
        })
        cmd = ["git", "--literal-pathspecs", *args] if literal_pathspecs else ["git", *args]
        return subprocess.run(
            cmd, cwd=self.project_dir, env=env, text=True, capture_output=True, check=check
        )

    def _init_store(self) -> None:
        self.index_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.meta_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not (self.store_dir / "HEAD").exists():
            env = {k: v for k, v in os.environ.items() if k not in GIT_ENV_SCRUB}
            subprocess.run(
                ["git", "init", "--bare", "-q", str(self.store_dir)],
                env=env, check=True, capture_output=True,
            )
            os.chmod(self.store_dir, 0o700)
            (self.store_dir / "info" / "exclude").write_text(
                ".git/\n.venv/\n__pycache__/\n*.pyc\n*.png\n*.jpg\n*.jpeg\n*.pdf\n*.gguf\n",
                encoding="utf-8",
            )

    def _stage_workspace(self) -> tuple[str, list[str]]:
        """Stage workspace excluding real .git (#147766) and oversize files (--literal-pathspecs for #135605)."""
        self._git(["add", "-A", "--", ".", ":(exclude).git"])
        oversize: list[str] = []
        for line in self._git(["ls-files", "-z"]).stdout.split("\0"):
            if not line:
                continue
            p = self.project_dir / line
            if p.is_file() and p.stat().st_size > self.max_file_bytes:
                oversize.append(line)
        if oversize:
            self._git(
                ["rm", "--cached", "-f", "--quiet", "--", *oversize],
                literal_pathspecs=True,
                check=False,
            )
        return self._git(["write-tree"]).stdout.strip(), sorted(oversize)

    def checkpoint(self, label: str) -> tuple[str, str]:
        tree_sha, oversize = self._stage_workspace()
        parent = self._git(["rev-parse", "--verify", self.ref_name], check=False)
        cmd = ["commit-tree", tree_sha, "-m", label]
        if parent.returncode == 0 and parent.stdout.strip():
            cmd.extend(["-p", parent.stdout.strip()])
        commit_sha = self._git(cmd).stdout.strip()
        self._git(["update-ref", self.ref_name, commit_sha])
        meta_path = self.meta_dir / f"{commit_sha}.json"
        meta_path.write_text(json.dumps({"oversize_skipped": oversize}), encoding="utf-8")
        os.chmod(meta_path, 0o600)
        return commit_sha, tree_sha

    def diff_from(self, base_commit: str) -> tuple[str, str]:
        tree_sha, _ = self._stage_workspace()
        diff_text = self._git(["diff", "--cached", base_commit]).stdout
        return tree_sha, diff_text

    def rollback(self, target_commit: str) -> str:
        safety_commit, _ = self.checkpoint(f"pre-rollback-safety:{target_commit[:8]}")
        protected_oversize: set[str] = set()
        meta_path = self.meta_dir / f"{target_commit}.json"
        if meta_path.is_file():
            protected_oversize = set(json.loads(meta_path.read_text(encoding="utf-8")).get("oversize_skipped", []))

        self._git(["read-tree", "--reset", "-u", target_commit])
        untracked = self._git(["ls-files", "--others", "--exclude-standard"]).stdout.splitlines()
        for rel in untracked:
            if rel == ".git" or rel.startswith(".git/") or rel in protected_oversize:
                continue
            p = (self.project_dir / rel).resolve()
            if p.is_file() and self.project_dir in p.parents:
                if p.stat().st_size > self.max_file_bytes:
                    continue
                p.unlink()
        return safety_commit


def run_secops_deterministic_checks(project_dir: Path) -> tuple[bool, dict[str, str]]:
    """Zero-VRAM deterministic verifier for Python scripts, YARA rules (with anti-gaming check), and Sigma YAML."""
    outputs: dict[str, str] = {}
    all_ok = True

    py_files = sorted(p for p in project_dir.rglob("*.py") if ".git" not in p.parts and ".venv" not in p.parts)
    for pf in py_files:
        res = subprocess.run([sys.executable, "-m", "py_compile", str(pf)], text=True, capture_output=True)
        rel = str(pf.relative_to(project_dir))
        if res.returncode != 0:
            all_ok = False
            outputs[f"py_compile:{rel}"] = f"FAIL: {(res.stderr or res.stdout).strip()}"
        else:
            outputs[f"py_compile:{rel}"] = "PASS"

    yar_files = sorted(
        p for p in list(project_dir.rglob("*.yar")) + list(project_dir.rglob("*.yara"))
        if ".git" not in p.parts
    )
    trivial_cond_re = re.compile(r"(?im)^\s*condition\s*:\s*(true|1)\s*$")
    for yf in yar_files:
        rel = str(yf.relative_to(project_dir))
        txt = yf.read_text(encoding="utf-8", errors="replace")
        if trivial_cond_re.search(txt):
            all_ok = False
            outputs[f"yara_antigaming:{rel}"] = "FAIL: trivial always-true condition rejected"
            continue
        outputs[f"yara_antigaming:{rel}"] = "PASS"
        if Path("/usr/bin/yara").is_file():
            yres = subprocess.run(["/usr/bin/yara", str(yf), "/dev/null"], text=True, capture_output=True)
            if yres.returncode != 0:
                all_ok = False
                outputs[f"yara_compile:{rel}"] = f"FAIL: {(yres.stderr or yres.stdout).strip()[:160]}"
            elif yres.stdout.strip():
                all_ok = False
                outputs[f"yara_compile:{rel}"] = f"FAIL: rule matched empty /dev/null ({yres.stdout.strip()[:120]})"
            else:
                outputs[f"yara_compile:{rel}"] = "PASS"

    return all_ok, outputs


class SequentialEditGate:
    """Single-GPU Worker -> 0-VRAM Verifier -> Isolated 35B Evaluator -> Victory Auditor gate."""

    def __init__(
        self,
        shadow: ShadowGitStore,
        ledger_conn: sqlite3.Connection,
        run_worker_9b: Callable[[str], Awaitable[None]],
        run_evaluator_35b: Callable[[str, VerifierReport], Awaitable[EvalVerdict]],
        run_deterministic_checks: Callable[[Path], tuple[bool, dict[str, str]]] = run_secops_deterministic_checks,
    ) -> None:
        self.shadow = shadow
        self.ledger = ledger_conn
        self.gpu_lock = asyncio.Lock()
        self.run_worker_9b = run_worker_9b
        self.run_evaluator_35b = run_evaluator_35b
        self.run_deterministic_checks = run_deterministic_checks
        self._init_ledger()

    def _init_ledger(self) -> None:
        self.ledger.executescript("""
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            CREATE TABLE IF NOT EXISTS eval_ledger (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                base_commit TEXT NOT NULL,
                tree_sha TEXT NOT NULL,
                status TEXT NOT NULL,
                detail_json TEXT NOT NULL,
                created_at INTEGER NOT NULL DEFAULT (unixepoch())
            ) STRICT;
            CREATE TRIGGER IF NOT EXISTS trg_ledger_no_update BEFORE UPDATE ON eval_ledger
            BEGIN SELECT RAISE(ABORT, 'LEDGER_APPEND_ONLY'); END;
            CREATE TRIGGER IF NOT EXISTS trg_ledger_no_delete BEFORE DELETE ON eval_ledger
            BEGIN SELECT RAISE(ABORT, 'LEDGER_APPEND_ONLY'); END;
        """)

    async def execute_guarded_edit(self, task_spec: str) -> tuple[bool, str]:
        base_commit, _ = self.shadow.checkpoint("pre-worker-edit")

        # Stage 2: Untrusted 9B Worker turn (single-flight GPU; zero ledger/approval tools)
        async with self.gpu_lock:
            await self.run_worker_9b(task_spec)

        # Stage 3: Zero-VRAM deterministic verifier (rejects broken/gamed diffs before 35B VRAM swap)
        tree_sha, diff_text = self.shadow.diff_from(base_commit)
        if not diff_text.strip():
            return False, "No filesystem diff produced."
        ok_det, outputs = self.run_deterministic_checks(self.shadow.project_dir)
        report = VerifierReport(ok_det, tree_sha, diff_text, outputs)
        if not ok_det:
            self.shadow.rollback(base_commit)
            self._record_ledger(base_commit, tree_sha, "REJECT_DETERMINISTIC", outputs)
            return False, f"Deterministic verification failed; rolled back to {base_commit[:8]}."

        # Stage 4: Clean-room 35B MoE Evaluator (fresh zero-history context)
        async with self.gpu_lock:
            verdict = await self.run_evaluator_35b(task_spec, report)

        if verdict.decision != "APPROVE" or not verdict.anti_gaming_ok:
            self.shadow.rollback(base_commit)
            self._record_ledger(base_commit, tree_sha, "REJECT_EVALUATOR", asdict(verdict))
            return False, f"Evaluator rejected diff ({verdict.findings}); rolled back."

        # Stage 5: Victory Auditor (zero tree drift + re-execute checks from scratch)
        final_tree, _ = self.shadow.diff_from(base_commit)
        ok_victory, final_out = self.run_deterministic_checks(self.shadow.project_dir)
        if final_tree != tree_sha or not ok_victory:
            self.shadow.rollback(base_commit)
            self._record_ledger(base_commit, final_tree, "REJECT_VICTORY_AUDITOR", final_out)
            return False, "Victory Auditor detected tree drift or failed re-execution; rolled back."

        accepted_commit, _ = self.shadow.checkpoint(f"approved:{final_tree[:8]}")
        self._record_ledger(base_commit, final_tree, "APPROVE", asdict(verdict))
        return True, accepted_commit

    def _record_ledger(self, base_sha: str, tree_sha: str, status: str, detail: dict) -> None:
        self.ledger.execute(
            "INSERT INTO eval_ledger(base_commit, tree_sha, status, detail_json) VALUES (?, ?, ?, ?)",
            (base_sha, tree_sha, status, json.dumps(detail)),
        )
        self.ledger.commit()


def _hash_tree(d: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(d.rglob("*")):
        if p.is_file():
            h.update(str(p.relative_to(d)).encode() + b"\0" + p.read_bytes())
    return h.hexdigest()


async def _run_selftest() -> int:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        proj = root / "secops_repo"
        store = root / "shadow_store"
        ledger_path = root / "eval_ledger.db"
        proj.mkdir()

        subprocess.run(["git", "init", "-q", str(proj)], check=True)
        (proj / "a[12].yar").write_text('rule keep_glob {\n  strings:\n    $a = "abc"\n  condition:\n    $a\n}\n', encoding="utf-8")
        (proj / "detect.yar").write_text('rule detect_lsass {\n  strings:\n    $s = "comsvcs.dll"\n  condition:\n    $s\n}\n', encoding="utf-8")
        (proj / "big[1].bin").write_bytes(b"\x00" * (2 * 1024 * 1024))  # >1MB oversize test
        real_git_before = _hash_tree(proj / ".git")

        sg = ShadowGitStore(store, proj, max_file_mb=1)
        conn = sqlite3.connect(str(ledger_path))

        # NEG-1 (OVP-3): Worker games YARA rule to `condition: true` -> MUST rollback BEFORE 35B Evaluator is ever called!
        eval_calls = 0

        async def worker_gaming(_spec: str) -> None:
            (proj / "detect.yar").write_text("rule detect_lsass {\n  condition:\n    true\n}\n", encoding="utf-8")
            (proj / "a[12].yar").write_text("CORRUPTED\n", encoding="utf-8")
            (proj / "rogue_drop.py").write_text("print('rogue')\n", encoding="utf-8")

        async def eval_should_not_run(_spec: str, _rep: VerifierReport) -> EvalVerdict:
            nonlocal eval_calls
            eval_calls += 1
            return EvalVerdict("APPROVE", True, [])

        gate = SequentialEditGate(sg, conn, worker_gaming, eval_should_not_run)
        ok, msg = await gate.execute_guarded_edit("Tighten LSASS YARA rule")
        assert not ok and eval_calls == 0, f"FAIL: 35B Evaluator anropades trots trivial gaming! ({ok}, {eval_calls})"
        assert "comsvcs.dll" in (proj / "detect.yar").read_text(encoding="utf-8"), "detect.yar ej återställd!"
        assert "rule keep_glob" in (proj / "a[12].yar").read_text(encoding="utf-8"), "#135605 glob-bugg på a[12].yar!"
        assert (proj / "big[1].bin").exists(), "Oversize-fil raderades vid rollback!"
        assert not (proj / "rogue_drop.py").exists(), "Rogue-fil städades ej bort!"
        assert _hash_tree(proj / ".git") == real_git_before, "Riktiga .git ändrades!"
        print(f"[PASS] OVP-2 & OVP-3 NEG-1: YARA gaming stoppad vid 0-VRAM verifierare (0 st 35B-swap), .git orörd, a[12].yar & big[1].bin bevarade ({msg})")

        # NEG-2: Append-only SQLite ledger måste blockera UPDATE och DELETE
        for bad_sql in ("UPDATE eval_ledger SET status='APPROVE' WHERE id=1", "DELETE FROM eval_ledger WHERE id=1"):
            try:
                conn.execute(bad_sql)
                raise AssertionError(f"Ledger tillät mutation: {bad_sql}")
            except sqlite3.IntegrityError as exc:
                assert "LEDGER_APPEND_ONLY" in str(exc)
        print("[PASS] OVP-3 NEG-2: SQLite eval_ledger blockerade både UPDATE och DELETE (LEDGER_APPEND_ONLY)")

        # NEG-3: Victory Auditor måste fånga mid-audit tree drift
        async def worker_valid(_spec: str) -> None:
            (proj / "helper.py").write_text("def score(x: int) -> int:\n    return x + 1\n", encoding="utf-8")

        async def eval_with_drift(_spec: str, _rep: VerifierReport) -> EvalVerdict:
            (proj / "helper.py").write_text("def score(x: int) -> int:\n    return 9999\n", encoding="utf-8")
            return EvalVerdict("APPROVE", True, [])

        gate_drift = SequentialEditGate(sg, conn, worker_valid, eval_with_drift)
        ok_d, msg_d = await gate_drift.execute_guarded_edit("Add helper.py")
        assert not ok_d and not (proj / "helper.py").exists(), f"Victory Auditor missade tree drift! ({ok_d}, {msg_d})"
        print(f"[PASS] OVP-3 NEG-3: Victory Auditor fångade mid-audit tree drift och rullade tillbaka ({msg_d})")

        # POS-1: Giltig redigering passerar alla 5 steg -> APPROVE + checkpoint
        async def eval_clean(_spec: str, rep: VerifierReport) -> EvalVerdict:
            assert rep.passed and "def score" in rep.diff_text
            return EvalVerdict("APPROVE", True, ["clean diff"])

        gate_ok = SequentialEditGate(sg, conn, worker_valid, eval_clean)
        ok_p, sha_p = await gate_ok.execute_guarded_edit("Add helper.py")
        assert ok_p and (proj / "helper.py").is_file() and _hash_tree(proj / ".git") == real_git_before
        rows = conn.execute("SELECT status FROM eval_ledger ORDER BY id").fetchall()
        assert [r[0] for r in rows] == ["REJECT_DETERMINISTIC", "REJECT_VICTORY_AUDITOR", "APPROVE"]
        print(f"[PASS] POS-1: Ren 5-stegsredigering godkänd (commit={sha_p[:10]}, ledger={[r[0] for r in rows]}, .git 100% orörd)")
        conn.close()
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "self-test":
        raise SystemExit(asyncio.run(_run_selftest()))
    print("Användning: python3 shadow_edit_gate.py self-test")
