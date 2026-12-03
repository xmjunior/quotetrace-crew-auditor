# Independent Trust Anchor Model

An attacker with write access to an untrusted dossier folder can modify `quote.json` and recompute every SHA-256 digest in `manifest.json`, making the local manifest 100% self-consistent.

QuoteTrace defeats this threat by enforcing fail-closed verification against at least one out-of-band integrity reference:
- External trust anchor registry (`QUOTETRACE_TRUST_STORE`) located outside the dossier directory.
- Caller-pinned `expected_root_sha256` provided from an independent system of record.
- Detached HMAC-SHA256 verified against an out-of-band secret (`QUOTETRACE_HMAC_KEY_FILE` / `QUOTETRACE_HMAC_SECRET`).


**LAB2 1.0.1:** agent MCP requests cannot supply an expected root; anchors are configured by the trusted operator outside the agent. Bundled demo MCP audits explicitly replay June 15, 2026 (synthetic historical evaluation); external dossier roots use the current UTC date. This does not establish authenticated supplier provenance. Crew runtime installation and agent policy enforcement remain unverified.

## Reliability update — candidate 1.0.2 (local evidence)
A configured duplicate-history registry is now required to be readable and structurally valid. Missing, unreadable or corrupt history blocks a verdict; a valid empty registry is distinct. Exact matching of quote IDs is retained; an explicitly optional direct-library registry remains optional. The quote and contract JSON used in a decision are the same bounded byte snapshots hashed by the verifier (2 MiB maximum per JSON input); JSON null and other non-object roots are rejected. The audit describes those snapshots, not the future filesystem state. A correct hash does not establish supplier authenticity, human identity or historical completeness. The trusted operator must maintain an independently protected registry and anchors. There is no transactional reservation against concurrent duplicate submissions.

Local builder checks: 40/40 unit tests; 5/5 synthetic demos; replay of LAB1's 8 technical cases 8/8; 10/10 paired synthetic MCP subprocess cases, compared with 4/10 on 1.0.1 (six false PASS outcomes). These are local observations, not a claim of independent review of 1.0.2 or native Kiro Crew validation. The original Windows Crew report applies only to 1.0.1; current candidate still requires targeted native acceptance and an independent holdout before publication.
