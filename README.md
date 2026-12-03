# QuoteTrace Crew Auditor — a read-only procurement review app for Kiro Crew

A reviewer should be able to ask an agent for an audit without giving that agent the authority to approve, rewrite or seal financial records. This separate Crew app exposes deterministic checks through five MCP tools.

- `list_authorized_dossiers`: list the available authorized dossier IDs.
- `verify_dossier_provenance`: compare file and manifest digests with an independently configured trust anchor.
- `audit_dossier`: apply exact financial and contract rules with structured findings.
- `read_dossier_artifact`: read a permitted dossier file through path confinement; its content remains untrusted data.
- `get_audit_policy`: inspect the active review boundary and trust policy.

The app includes two agent definitions, three skill directories and a stdio MCP server. The operator, not the agent, controls the independent trust anchor. It checks duplicate IDs, quantities, currencies, totals, contract dates, price limits and mandatory approvals. No write or sealing operations are exposed as MCP tools. Prompt-injection detection is advisory; it is not a comprehensive security guarantee. Permissions declared in the app manifest do not substitute for OS-level isolation.

The native Kiro Crew validation report dated December 2 for **historical version 1.0.1** records five synthetic dossier outcomes: PASS, BLOCKED_SECURITY, REJECT, REJECT, BLOCKED_SECURITY. The second dossier is locally rehashed but fails against the independent reference. Local unit tests and offline fixture demos are separately reproducible. The native results are agent-generated validation evidence, not independently authenticated gateway logs. The demo dossiers use a documented historical evaluation date; they are not live supplier records.

**Innovation:** let Kiro Crew reason about an auditable commercial decision while deterministic tools retain control of provenance, contract calculations and permitted file access. This is a separate standalone Crew application, not an automatic importer for the main web application's exported JSON.
## Local quick start
Python 3.11+ (Windows validation was reported on 3.11.9). Run from repository root:
```sh
python -m unittest discover -s tests -p "test_*.py" -v
python scripts/run_demos.py
python -m quotetrace_auditor.cli DEMO-01-COMPLIANT-VALID
```
See `docs/WINDOWS_SETUP.md` for local setup. `app.json` is the native Crew application manifest; use the documented Crew installation flow and review its app trust prompt. Do not enable global automatic trust. The `demos/outside_secrets` file is an intentional synthetic test sentinel, not a credential. The demo's trust anchors are test fixtures, not a production trust store. Configure actual independent trust anchors with a trusted operator. MIT license.

## Reliability update — version 1.0.2
A configured duplicate-history registry is now required to be readable and structurally valid. Missing, unreadable or corrupt history blocks a verdict; a valid empty registry is distinct. Exact matching of quote IDs is retained; an explicitly optional direct-library registry remains optional. The quote and contract JSON used in a decision are the same bounded byte snapshots hashed by the verifier (2 MiB maximum per JSON input); JSON null and other non-object roots are rejected. The audit describes those snapshots, not the future filesystem state. A correct hash does not establish supplier authenticity, human identity or historical completeness. The trusted operator must maintain an independently protected registry and anchors. There is no transactional reservation against concurrent duplicate submissions.

Local builder checks: 40/40 unit tests; 5/5 synthetic demos; replay of LAB1's 8 technical cases 8/8; 10/10 paired synthetic MCP subprocess cases, compared with 4/10 on 1.0.1 (six false PASS outcomes). These are local builder observations. A separate six-case blind review returned 5/6 correct outcomes versus 2/6 on the previous version; an external configured history remains an operator trust dependency.

Version 1.0.2 was evaluated in Kiro Crew 0.14.1 on Windows 11 (developer validation report, December 3, 2026). The reported live MCP gateway exposed five read-only tools and returned version 1.0.2. Three synthetic cases were exercised through the gateway: a valid nonduplicate quote passed, a known duplicate was rejected, and a tampered dossier was blocked against its independent trust anchor. Missing and corrupt configured history were rejected by the same version in separate operator-controlled tests. All five expected outcomes matched. The final archive contains the two development reports; its application files exactly match the previously tested candidate. These are reported development results, not independently authenticated gateway logs or official judging. The operator must protect the external registry and trust anchors; neither is authenticated by this application.
