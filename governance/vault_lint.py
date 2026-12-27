#!/usr/bin/env python3
# File: ~/ai-secops/governance/vault_lint.py
# WHY: Deterministic offline validator for agent-generated Obsidian .md, .base, and .canvas files (DR129).
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import yaml

HEX16_RE = re.compile(r"^[0-9a-f]{16}$")
NUMERIC_TAG_RE = re.compile(r"^\d+$")
BAD_DURATION_ROUND_RE = re.compile(r"\([^)]*-[^)]*\)\.(?:round|floor|ceil)\(")


def lint_markdown(path: Path) -> list[str]:
    errs: list[str] = []
    txt = path.read_text(encoding="utf-8")
    if not txt.startswith("---\n"):
        return ["MISSING_FRONTMATTER"]
    parts = txt.split("\n---\n", 1)
    if len(parts) != 2:
        return ["MALFORMED_FRONTMATTER"]
    fm = yaml.safe_load(parts[0][4:])
    if not isinstance(fm, dict):
        return ["FRONTMATTER_NOT_DICT"]
    if fm.get("status") != "ai-draft":
        errs.append("STATUS_MUST_BE_AI_DRAFT")
    for k, v in fm.items():
        if isinstance(v, list) and any(isinstance(item, list) for item in v):
            errs.append(f"UNQUOTED_YAML_WIKILINK:{k}")
    for tag in fm.get("tags") or []:
        if NUMERIC_TAG_RE.fullmatch(str(tag)):
            errs.append(f"NUMERIC_ONLY_TAG:{tag}")
    return errs


def lint_base(path: Path) -> list[str]:
    errs: list[str] = []
    raw = path.read_text(encoding="utf-8")
    doc = yaml.safe_load(raw)
    if not isinstance(doc, dict):
        return ["BASE_NOT_DICT"]
    for v in doc.get("views") or []:
        if isinstance(v, dict) and v.get("type") == "map":
            errs.append("FORBIDDEN_MAP_VIEW_PLUGIN")
    if BAD_DURATION_ROUND_RE.search(raw):
        errs.append("DURATION_ROUND_WITHOUT_UNIT")
    return errs


def lint_canvas(path: Path) -> list[str]:
    errs: list[str] = []
    raw = path.read_text(encoding="utf-8")
    if "\\\\n" in raw:
        errs.append("DOUBLE_ESCAPED_NEWLINE")
    doc = json.loads(raw)
    nodes = doc.get("nodes") or []
    edges = doc.get("edges") or []
    n_ids = [n.get("id", "") for n in nodes]
    e_ids = [e.get("id", "") for e in edges]
    if len(set(n_ids)) != len(n_ids) or len(set(e_ids)) != len(e_ids) or set(n_ids) & set(e_ids):
        errs.append("DUPLICATE_CANVAS_IDS")
    for cid in n_ids + e_ids:
        if not HEX16_RE.fullmatch(str(cid)):
            errs.append(f"NON_HEX16_ID:{cid}")
    n_set = set(n_ids)
    for e in edges:
        if e.get("fromNode") not in n_set or e.get("toNode") not in n_set:
            errs.append(f"DANGLING_EDGE:{e.get('id')}")
    return errs


def lint_file(path: Path) -> list[str]:
    if path.is_symlink():
        return ["SYMLINK_REJECTED"]
    ext = path.suffix.lower()
    if ext == ".md":
        return lint_markdown(path)
    if ext == ".base":
        return lint_base(path)
    if ext == ".canvas":
        return lint_canvas(path)
    return [f"UNSUPPORTED_EXT:{ext}"]


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("Usage: vault_lint.py <file.md|.base|.canvas> [...]")
    failed = False
    for arg in sys.argv[1:]:
        p = Path(arg)
        issues = lint_file(p)
        if issues:
            print(f"[FAIL] {p}: {issues}", file=sys.stderr)
            failed = True
        else:
            print(f"[PASS] {p}")
    raise SystemExit(1 if failed else 0)
