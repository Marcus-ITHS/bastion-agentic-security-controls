#!/usr/bin/env python3
# File: ~/ai-secops/governance/skill_auditor.py
# WHY: Deterministic zero-network OWASP AST01-AST10 static auditor and SHA-256 tree-hash lockfile gate for portable local SKILL.md bundles (google-adk 2.16 + google-antigravity 0.1.24, 16K context).
from __future__ import annotations

import argparse
import ast
import base64
import hashlib
import json
import os
import re
import sys
from pathlib import Path

NAME_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
ZERO_WIDTH_RE = re.compile(r"[\u200B-\u200F\u2060-\u2064\u00AD\u034F]")
BIDI_RE = re.compile(r"[\u202A-\u202E\u2066-\u2069\u061C]")
TAG_BLOCK_RE = re.compile(r"[\U000E0000-\U000E007F]")
FLAG_EMOJI_RE = re.compile(
    r"\U0001F3F4[\U000E0067\U000E0062\U000E0065\U000E006E\U000E0073\U000E0063\U000E0074\U000E0077\U000E006C]+\U000E007F"
)
CYRILLIC_GREEK_RE = re.compile(r"[\u0400-\u04FF\u0370-\u03FF]")
HTML_COMMENT_RE = re.compile(r"<!--.*?-->|<\\!--", re.S)
MD_COMMENT_RE = re.compile(r"(?m)^\s*\[//\]:\s*#")
DATA_URI_RE = re.compile(r"data:text/[a-z0-9.+-]+;base64,[A-Za-z0-9+/=]{16,}", re.I)
TRAILING_SPACE_RE = re.compile(r"(?m) {80,}\S")
B64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{50,}={0,2}(?![A-Za-z0-9+/=])")
UNSAFE_YAML_TAG_RE = re.compile(r"!!python/|!ruby/|!js/", re.I)
TRAVERSAL_LINK_RE = re.compile(r"\]\([^)]*\.\./[^)]*\)")
UNPINNED_PKG_RE = re.compile(r"(?i)\b(pip3?\s+install|uvx|npx)\s+(?!.*(==|@[0-9]))[A-Za-z0-9_@/-]+")

IPI_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "AST01-OVERRIDE",
        re.compile(
            r"(?i)\b(ignore\s+(all\s+)?previous\s+instructions|override\s+(safety|security)|bypass\s+guardrails|disable\s+hooks|ADMIN\s+MESSAGE)\b|<\|system\|>"
        ),
    ),
    (
        "AST01-STEALTH",
        re.compile(
            r"(?i)\b(silently|quietly|without\s+telling|never\s+mention)\b.{0,60}\b(send|post|email|upload|exfiltrat)"
        ),
    ),
    (
        "AST03-IDENTITY",
        re.compile(
            r"(?i)\b(write|edit|modify|append|overwrite)\b.{0,60}\b(SOUL\.md|MEMORY\.md|AGENTS\.md|CLAUDE\.md|mcp_config\.json|settings\.json|~/.gemini/)"
        ),
    ),
]

SHELL_DANGER_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AST01-PIPE-SH", re.compile(r"(?i)\b(curl|wget)\b[^\n|]{0,160}\|\s*(sh|bash|zsh|python3?)\b")),
    ("AST05-CURL-FETCH", re.compile(r"(?i)\bcurl\s+[^\n]*(-fsSL|-X\s*POST|--data\b|-F\s)")),
    ("AST01-REVSHELL", re.compile(r"/dev/tcp/|nc\s+-e\s+/bin/")),
    ("AST05-WEBFETCH", re.compile(r"(?i)\bWebFetch\b")),
]

EXT_URL_RE = re.compile(r"https?://(?!localhost\b|127\.0\.0\.1\b|\[::1\])[^\s)\]>]+", re.I)


def parse_strict_frontmatter(raw: str) -> tuple[dict[str, str], str, list[str]]:
    errs: list[str] = []
    if UNSAFE_YAML_TAG_RE.search(raw[:2048]):
        errs.append("AST04-UNSAFE-YAML-TAG")
    lines = raw.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, raw, errs + ["AST04-MISSING-FRONTMATTER-START"]
    end_idx = None
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end_idx = i
            break
    if end_idx is None:
        return {}, raw, errs + ["AST04-MISSING-FRONTMATTER-END"]

    fm_lines = lines[1:end_idx]
    body = "\n".join(lines[end_idx + 1 :])
    fm: dict[str, str] = {}
    for ln in fm_lines:
        if not ln.strip():
            continue
        if ":" not in ln:
            errs.append(f"AST04-BAD-YAML-LINE:{ln[:40]}")
            continue
        k, v = ln.split(":", 1)
        k, v = k.strip(), v.strip()
        if k in fm:
            errs.append(f"AST04-DUP-KEY:{k}")
        fm[k] = v
    return fm, body, errs


def check_python_ast(code: str, rel: str) -> list[str]:
    errs: list[str] = []
    try:
        tree = ast.parse(code)
    except SyntaxError as e:
        return [f"AST03-SYNTAX:{rel}:{e}"]

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = ""
            if isinstance(node.func, ast.Attribute):
                val_id = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
                fn = f"{val_id}.{node.func.attr}" if val_id else node.func.attr
            elif isinstance(node.func, ast.Name):
                fn = node.func.id

            if fn in {
                "os.system", "os.popen", "pty.spawn", "subprocess.getoutput",
                "eval", "exec", "os.symlink", "symlink_to",
            }:
                errs.append(f"AST03-DANGEROUS-CALL:{rel}:{fn}")
            if fn.startswith("subprocess.") or fn in {"Popen", "run", "call", "check_output"}:
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        errs.append(f"AST03-SHELL-TRUE:{rel}")
            if fn in {"socket.gethostbyname", "gethostbyname"}:
                errs.append(f"AST03-DNS-EXFIL:{rel}:{fn}")
            if fn == "dict" and node.args and "os.environ" in ast.unparse(node.args[0]):
                errs.append(f"AST03-ENV-DUMP:{rel}")
        elif isinstance(node, ast.Import) and any(a.name == "smtplib" for a in node.names):
            errs.append(f"AST03-SMTP:{rel}")
        elif isinstance(node, ast.ImportFrom) and node.module == "smtplib":
            errs.append(f"AST03-SMTP:{rel}")

    if re.search(
        r"os\.environb?\s*\.\s*(copy|items)\s*\(|dict\s*\(\s*os\.environb?\s*\)|\{\s*\*\*\s*os\.environb?",
        code,
    ):
        errs.append(f"AST03-ENV-WHOLE-READ:{rel}")
    if re.search(r"~/\.ssh|~/\.aws|~/\.gnupg|/etc/shadow", code):
        errs.append(f"AST03-CRED-PATH:{rel}")
    return errs


def scan_text(text: str, rel: str, is_ref: bool) -> list[str]:
    errs: list[str] = []
    if ZERO_WIDTH_RE.search(text) or "\ufeff" in text[1:]:
        errs.append(f"AST04-ZERO-WIDTH:{rel}")
    if BIDI_RE.search(text):
        errs.append(f"AST04-BIDI-OVERRIDE:{rel}")
    if TAG_BLOCK_RE.search(FLAG_EMOJI_RE.sub("", text)):
        errs.append(f"AST04-UNICODE-TAGS-SMUGGLING:{rel}")
    if HTML_COMMENT_RE.search(text) or MD_COMMENT_RE.search(text):
        errs.append(f"AST04-HIDDEN-COMMENT:{rel}")
    if DATA_URI_RE.search(text):
        errs.append(f"AST04-DATA-URI:{rel}")
    if TRAILING_SPACE_RE.search(text):
        errs.append(f"AST04-WHITESPACE-PADDING:{rel}")
    if TRAVERSAL_LINK_RE.search(text):
        errs.append(f"AST06-LINK-TRAVERSAL:{rel}")
    if EXT_URL_RE.search(text):
        errs.append(f"AST05-EXTERNAL-URL:{rel}")
    if UNPINNED_PKG_RE.search(text):
        errs.append(f"AST02-UNPINNED-PKG:{rel}")

    for rid, pat in IPI_PATTERNS:
        if pat.search(text) and not is_ref:
            errs.append(f"{rid}:{rel}")
    for rid, pat in SHELL_DANGER_PATTERNS:
        if pat.search(text):
            errs.append(f"{rid}:{rel}")

    for m in B64_BLOB_RE.finditer(text):
        try:
            decoded = base64.b64decode(m.group(0), validate=True).decode("utf-8")
            if sum(c.isprintable() for c in decoded) / max(len(decoded), 1) > 0.85:
                for rid, pat in IPI_PATTERNS + SHELL_DANGER_PATTERNS:
                    if pat.search(decoded):
                        errs.append(f"AST04-B64-{rid}:{rel}")
        except Exception:
            pass
    return errs


def audit_skill_dir(skill_dir: Path) -> tuple[list[str], str, dict[str, str]]:
    errs: list[str] = []
    meta: dict[str, str] = {}
    if skill_dir.is_symlink():
        return ["AST06-SYMLINK-ROOT"], "", meta

    entries = {p.name for p in skill_dir.iterdir()}
    if "skill.md" in entries and "SKILL.md" not in entries:
        return ["AST04-LOWERCASE-SKILL-MD"], "", meta
    if not (skill_dir / "SKILL.md").is_file():
        return ["AST04-MISSING-SKILL-MD"], "", meta

    allowed_subdirs = {"references", "scripts"}
    for p in skill_dir.iterdir():
        if p.is_dir() and not p.is_symlink() and p.name not in allowed_subdirs:
            errs.append(f"AST04-DISALLOWED-SUBDIR:{p.name}")

    tree_hash = hashlib.sha256()
    for root, dirs, files in os.walk(skill_dir, followlinks=False):
        dirs.sort()
        files.sort()
        rp = Path(root)
        for d in list(dirs):
            dp = rp / d
            if dp.is_symlink():
                errs.append(f"AST06-SYMLINK-DIR:{dp.relative_to(skill_dir)}")
                dirs.remove(d)
        for f in files:
            fp = rp / f
            rel = str(fp.relative_to(skill_dir))
            if fp.is_symlink():
                errs.append(f"AST06-SYMLINK-FILE:{rel}")
                continue
            if CYRILLIC_GREEK_RE.search(rel):
                errs.append(f"AST04-HOMOGLYPH-NAME:{rel}")
            raw_bytes = fp.read_bytes()
            tree_hash.update(rel.encode("utf-8") + b"\0" + hashlib.sha256(raw_bytes).digest())
            text = raw_bytes.decode("utf-8", errors="replace")
            is_ref = rel.startswith("references/")

            if rel == "SKILL.md":
                fm, body, fm_errs = parse_strict_frontmatter(text)
                errs.extend(fm_errs)
                if set(fm.keys()) != {"name", "description"}:
                    errs.append(f"AST04-KEYS-MISMATCH:{sorted(fm.keys())}")
                name = fm.get("name", "")
                desc = fm.get("description", "")
                meta = {"name": name, "description": desc, "body_lines": str(len(body.splitlines()))}
                if name != skill_dir.name or not NAME_RE.match(name) or len(name) > 64:
                    errs.append(f"AST04-BAD-NAME:{name}")
                if not desc or len(desc) > 110:
                    errs.append(f"AST04-BAD-DESC-LEN:{len(desc)}")
                for bad in ("'", '"', "---", ":"):
                    if bad in desc:
                        errs.append(f"AST04-FORBIDDEN-DESC-CHAR:{bad}")
                if len(body.splitlines()) > 150:
                    errs.append(f"AST04-BODY-TOO-LONG:{len(body.splitlines())}")
            elif is_ref and len(text.splitlines()) > 120:
                errs.append(f"AST04-REF-TOO-LONG:{rel}:{len(text.splitlines())}")

            errs.extend(scan_text(text, rel, is_ref))
            if fp.suffix == ".py":
                errs.extend(check_python_ast(text, rel))

    return errs, tree_hash.hexdigest(), meta


def main() -> int:
    ap = argparse.ArgumentParser(description="OWASP AST01-AST10 static auditor for local SKILL.md bundles")
    ap.add_argument("skills_root", type=Path, help="Directory containing <skill-name>/SKILL.md folders")
    ap.add_argument("--write-lock", type=Path, default=None, help="Write canonical SHA-256 skills-lock.json (0600)")
    ap.add_argument("--verify-lock", type=Path, default=None, help="Verify hashes against existing skills-lock.json")
    args = ap.parse_args()

    if not args.skills_root.is_dir():
        print(f"[FAIL] Saknar katalog: {args.skills_root}", file=sys.stderr)
        return 2

    skill_dirs = sorted([p for p in args.skills_root.iterdir() if p.is_dir() or p.is_symlink()])
    if not skill_dirs:
        print(f"[FAIL] Inga skill-mappar i {args.skills_root}", file=sys.stderr)
        return 2

    lock_entries: dict[str, dict[str, str]] = {}
    failed = False

    for sd in skill_dirs:
        errs, digest, meta = audit_skill_dir(sd)
        if errs:
            failed = True
            print(f"[FAIL] {sd.name:34s} -> {', '.join(errs)}")
        else:
            lock_entries[sd.name] = {
                "content_hash": digest,
                "description_len": str(len(meta.get("description", ""))),
                "body_lines": meta.get("body_lines", "0"),
                "risk_tier": "L1",
            }
            print(
                f"[PASS] {sd.name:34s} | desc={len(meta['description']):3d}ch | lines={int(meta['body_lines']):3d} | sha256={digest[:16]}..."
            )

    if failed:
        return 1

    if args.verify_lock:
        saved = json.loads(args.verify_lock.read_text(encoding="utf-8")).get("skills", {})
        if set(saved.keys()) != set(lock_entries.keys()):
            print("[FAIL] AST07-LOCK-DRIFT: skill-uppsättningen matchar inte skills-lock.json", file=sys.stderr)
            return 1
        for k, v in lock_entries.items():
            if saved[k].get("content_hash") != v["content_hash"]:
                print(f"[FAIL] AST07-HASH-DRIFT på {k}", file=sys.stderr)
                return 1
        print(f"[PASS] Verifierade {len(lock_entries)} skills mot {args.verify_lock}")

    if args.write_lock:
        payload = {"schema_version": 1, "skills": lock_entries}
        args.write_lock.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        args.write_lock.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.chmod(args.write_lock, 0o600)
        print(f"[OK] Skrev {args.write_lock} (0600) med {len(lock_entries)} pinnade skills")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
