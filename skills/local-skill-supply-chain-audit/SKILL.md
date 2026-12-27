---
name: local-skill-supply-chain-audit
description: Audits local SKILL.md bundles with skill_auditor.py against OWASP AST10. Use before adding skills.
---

# Local Skill Supply-Chain Audit

## Workflow
1. Run `python3 ~/ai-secops/governance/skill_auditor.py ~/ai-secops/skills --verify-lock ~/ai-secops/config/skills-lock.json` before enabling any new or edited skill bundle.
2. Confirm every bundle uses uppercase `SKILL.md`, strict `name` + `description` frontmatter only, zero quotes or triple hyphens in `description`, and stays under 150 lines.
3. Reject any bundle containing symlinks, hidden Unicode/BiDi/Tags smuggling, external unpinned URLs, or unsafe Python AST calls.
4. Only after manual review of a clean diff, regenerate `~/ai-secops/config/skills-lock.json` with `--write-lock` and verify file mode `0600`.

## Guardrails
- Never load or execute unverified third-party skills directly into an agent session.
- Treat any failed hash check as a hard stop until the diff is explained.
