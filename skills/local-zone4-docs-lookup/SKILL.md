---
name: local-zone4-docs-lookup
description: Fetches library docs via scrubbed zone4_ctx7_client.py and Google DK. Use for public APIs. Not for IOCs.
---

# Segregated Zone-4 Documentation Lookup

## Workflow
1. Use Zone-4 lookup tools solely for public library documentation, SDK signatures, and language APIs (`zone4_ctx7_client.py` for Context7 and `dk_mcp_segregated_client.py` for Google APIs).
2. Formulate generic technical queries stripped of any local file paths, hostnames, internal IPs, sample hashes, or case details.
3. Extract only the verified API signature or configuration snippet needed and cite the exact package version.

## Guardrails
- Never mix Zone-4 cloud documentation sessions with local `/evidence` artifacts, Valhuntir cases, or active pentest data.
- Accept `exit 77` from `egress_scrubber.py` as a hard stop and rewrite the query generically rather than attempting workarounds.
