---
name: obsidian-vault-safe
description: Offline Obsidian Markdown, Bases, and JSON Canvas authoring under 4-zone read-only vault boundaries.
---

# Obsidian Vault Safe Authoring (Offline 4-Zone Policy)

## Mandatory Vault Boundaries
1. `.obsidian/**` and existing human folders (`00_MOCs/`, `10_DFIR/`, `20_Runbooks/`): **READ-ONLY**.
2. Write new drafts **only** as timestamped files (`YYYYMMDD-HHMM-<slug>.md|.base|.canvas`) in `90_AI_Staging/` (never overwrite existing files).
3. Validate every staged artifact with `~/ai-secops/governance/vault_lint.py` before promotion.

## Format Invariants
- **Markdown Frontmatter:** Quote every YAML wikilink (`related: "[[Target Note]]"`), include `status: ai-draft`, and never emit numeric-only tags (`#1984`). Escape table alias pipes as `[[Note\|Alias]]`.
- **Bases (`.base`):** Use `note.` prefix under `properties:`; extract numeric units before rounding date durations (`(now() - file.ctime).days.round(0)`); **never** emit `type: map`.
- **JSON Canvas (`.canvas`):** Emit strictly via `json.dumps()` with unique 16-char lowercase hex IDs for every node and edge and valid `fromNode`/`toNode` references.
