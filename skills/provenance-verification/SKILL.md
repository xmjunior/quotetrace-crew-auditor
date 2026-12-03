---
name: provenance-verification
description: Verify cryptographic integrity of procurement quote dossiers using SHA-256 manifests anchored to an independent external trust store.
---

# Provenance Verification Skill

## Mandatory Rules
1. Never accept a dossier solely because `manifest.json` matches the files inside the same directory.
2. Always require verification against an **independent external trust anchor** (`trusted_anchors.json` stored outside the dossier root, caller-pinned `expected_root_sha256`, or out-of-band HMAC-SHA256).
3. Reject dossiers containing unlisted/smuggled files, missing files, modified files, duplicate JSON keys, or symbolic links.
4. Never invoke or request sealing/signing utilities from the auditor role; sealing is strictly an offline administrative operation.

## Procedure
1. Call `verify_dossier_provenance(dossier_id)` on the read-only `quotetrace-auditor` MCP server.
2. Confirm `verified == true`, `local_manifest_consistent == true`, and `independent_anchor_verified == true`.
3. If `local_manifest_consistent == true` but `independent_anchor_verified == false`, treat the dossier as tampered with a recalculated manifest or unregistered and issue a blocking security rejection.


**LAB2 1.0.1:** agent MCP requests cannot supply an expected root; anchors are configured by the trusted operator outside the agent. Bundled demo MCP audits explicitly replay June 15, 2026 (synthetic historical evaluation); external dossier roots use the current UTC date. This does not establish authenticated supplier provenance. Crew runtime installation and agent policy enforcement remain unverified.
