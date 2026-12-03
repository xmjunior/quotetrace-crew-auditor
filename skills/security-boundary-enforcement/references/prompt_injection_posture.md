# Prompt Injection Defense-in-Depth Posture

Regex-based detection of prompt injection phrases ("ignore previous instructions", etc.) can always be bypassed by novel phrasing, translation, or encoding. QuoteTrace therefore explicitly separates:
- **Telemetry Layer**: Advisory `SECURITY_PROMPT_INJECTION_INDICATOR` alerts for SOC/audit logging.
- **Enforcement Layer (Authoritative)**:
  1. Deterministic Python engine computes all financial, contractual, and provenance verdicts.
  2. Read-only MCP tool surface prevents any unauthorized state mutation or re-sealing.
  3. Kernel/path confinement prevents reading secrets outside the dossier directory.
  4. Independent trust anchors prevent forged manifests.
