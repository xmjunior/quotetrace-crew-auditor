# QuoteTrace Crew Auditor — Security Architecture & Threat Model

## 1. Independent Integrity Anchoring (Fail-Closed Provenance)
A local `manifest.json` inside an untrusted dossier directory is **never** trusted on its own. If an attacker alters `quote.json` or `contract.json` and recalculates every SHA-256 digest and `manifest_root_sha256` inside `manifest.json`, QuoteTrace still **blocks** the dossier (`BLOCKED_SECURITY`) unless the computed root digest matches at least one independent, out-of-band integrity reference:
- External trust anchor registry (`QUOTETRACE_TRUST_STORE`) stored outside the dossier directory.
- Caller-pinned `expected_root_sha256` supplied by an independent orchestrator.
- Detached HMAC-SHA256 (`detached_hmac_sha256`) verified against an out-of-band secret (`QUOTETRACE_HMAC_KEY_FILE` or `QUOTETRACE_HMAC_SECRET`).

Additional provenance protections:
- Rejects unlisted/smuggled files present in the dossier directory.
- Rejects symbolic links (files, directories, and `manifest.json`).
- Rejects duplicate JSON keys and non-standard numeric constants (`NaN`, `Infinity`).
- Rejects any trust store path located inside the untrusted dossier directory.

## 2. Strict Read-Only Least Privilege
- The MCP server (`quotetrace_auditor/mcp_server.py`) exposes **only** 5 read-only tools:
  1. `list_authorized_dossiers`
  2. `verify_dossier_provenance`
  3. `audit_dossier`
  4. `read_dossier_artifact`
  5. `get_audit_policy`
- `quotetrace_auditor/admin_seal.py` is strictly an offline administrative module and is **never** imported by `auditor.py` or `mcp_server.py`, nor listed in any Kiro agent definition (`agents/*.json`).
- Agent profiles use restricted MCP tools and explicit deny rules for write and shell. Real Crew host enforcement still needs testing.

## 3. Filesystem Path Confinement
Every dossier ID and relative artifact path is validated before I/O:
- Blocks `..` and `.` traversal segments.
- Blocks POSIX absolute paths (`/etc/passwd`), Windows drive prefixes (`C:\...`), and UNC paths (`\\host\share`).
- Blocks NUL bytes (`\x00`), Windows reserved device names (`CON`, `NUL`, `COM1`, `LPT1`, etc.), and symbolic links at any path component.
- Confirms `os.path.realpath(target)` remains strictly within `os.path.realpath(dossier_dir)`.

## 4. Prompt Injection Posture (No False Sense of Security)
Regex/pattern matching (`SECURITY_PROMPT_INJECTION_INDICATOR`) is **advisory telemetry only** and is explicitly **NOT absolute protection**. Adversarial text inside quotes or attachments can always be paraphrased, encoded, or translated to evade regexes.

Authoritative enforcement relies exclusively on structural controls outside the LLM:
1. Deterministic Python evaluation of financial (`Decimal`), quantity, currency, duplicity, and contractual rules.
2. Independent cryptographic trust-anchor verification.
3. Read-only MCP tool surface with no sealing, write, or shell capabilities.
4. OS-level path confinement preventing out-of-dossier reads.


**LAB2 1.0.1:** agent MCP requests cannot supply an expected root; anchors are configured by the trusted operator outside the agent. Bundled demo MCP audits explicitly replay June 15, 2026 (synthetic historical evaluation); external dossier roots use the current UTC date. This does not establish authenticated supplier provenance. Crew runtime installation and agent policy enforcement remain unverified.

## Reliability update — candidate 1.0.2 (local evidence)
A configured duplicate-history registry is now required to be readable and structurally valid. Missing, unreadable or corrupt history blocks a verdict; a valid empty registry is distinct. Exact matching of quote IDs is retained; an explicitly optional direct-library registry remains optional. The quote and contract JSON used in a decision are the same bounded byte snapshots hashed by the verifier (2 MiB maximum per JSON input); JSON null and other non-object roots are rejected. The audit describes those snapshots, not the future filesystem state. A correct hash does not establish supplier authenticity, human identity or historical completeness. The trusted operator must maintain an independently protected registry and anchors. There is no transactional reservation against concurrent duplicate submissions.

Local builder checks: 40/40 unit tests; 5/5 synthetic demos; replay of LAB1's 8 technical cases 8/8; 10/10 paired synthetic MCP subprocess cases, compared with 4/10 on 1.0.1 (six false PASS outcomes). These are local observations, not a claim of independent review of 1.0.2 or native Kiro Crew validation. The original Windows Crew report applies only to 1.0.1; current candidate still requires targeted native acceptance and an independent holdout before publication.
