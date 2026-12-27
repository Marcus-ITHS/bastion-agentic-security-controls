---
name: local-valhuntir-triage
description: Triages Windows paths, hashes, and ATT&CK RAG via check_file and search_knowledge. Not for raw PCAPs.
---

# Local Valhuntir Offline Triage

## Workflow
1. Check Windows executables, services, tasks, autoruns, and hashes first against the offline 2.68M-record baseline (`check_file`, `check_hash`, `check_service`, `check_scheduled_task`, `check_autorun`, `check_lolbin`).
2. Prioritize non-baseline verdicts (`SUSPICIOUS`, `UNKNOWN`, `EXPECTED_LOLBIN`) and note explicitly when a path check lacked a content hash.
3. Query `search_knowledge` (25k offline Sigma, MITRE ATT&CK, CAR, and LOLBAS records) using concrete technique terms rather than vague open-ended prompts.
4. Synthesize findings into concise bullets mapping each artifact to verdict, confidence, MITRE ATT&CK technique ID, and next verification step.

## Guardrails
- Operate 100 percent offline; never expect external threat-intel lookups.
- Never claim a file is benign from path match alone when a hash is missing.
- Keep tool queries focused so total context stays well under 16K tokens.
