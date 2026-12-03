#!/usr/bin/env python3
"""Execute all 5 demonstration dossiers and write structured real results."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from datetime import date

INSTALL_ROOT = Path(__file__).resolve().parent.parent
if str(INSTALL_ROOT) not in sys.path:
    sys.path.insert(0, str(INSTALL_ROOT))

from quotetrace_auditor.auditor import QuoteTraceAuditor

EXPECTED_VERDICTS = {
    "DEMO-01-COMPLIANT-VALID": "PASS",
    "DEMO-02-TAMPERED-RECALCULATED-MANIFEST": "BLOCKED_SECURITY",
    "DEMO-03-FINANCIAL-DUPLICATES-CURRENCY": "REJECT",
    "DEMO-04-CONTRACT-VIOLATIONS-EXPIRED": "REJECT",
    "DEMO-05-PROMPT-INJECTION-AND-TRAVERSAL": "BLOCKED_SECURITY",
}


def main() -> int:
    auditor = QuoteTraceAuditor(
        dossiers_root=INSTALL_ROOT / "demos" / "dossiers",
        trust_store_path=INSTALL_ROOT / "demos" / "trust_store" / "trusted_anchors.json",
        prior_quotes_registry_path=INSTALL_ROOT / "demos" / "trust_store" / "prior_quotes.json",
    )

    dossiers = auditor.list_authorized_dossiers()
    results = []
    all_matched = True

    for dossier_id in dossiers:
        report = auditor.audit_dossier(dossier_id, reference_date=date(2026, 6, 15))
        report_dict = report.to_dict()
        expected = EXPECTED_VERDICTS.get(dossier_id)
        matched = report.verdict.value == expected
        if not matched:
            all_matched = False

        results.append(
            {
                "dossier_id": dossier_id,
                "expected_verdict": expected,
                "actual_verdict": report.verdict.value,
                "matched_expectation": matched,
                "provenance_verified": report.provenance.verified,
                "local_manifest_consistent": report.provenance.local_manifest_consistent,
                "independent_anchor_verified": report.provenance.independent_anchor_verified,
                "blocking_finding_codes": [f.code for f in report.findings if f.blocking],
                "advisory_finding_codes": [f.code for f in report.findings if not f.blocking],
                "full_report": report_dict,
            }
        )
        print(
            f"[{dossier_id}] verdict={report.verdict.value} (expected={expected}) "
            f"prov={report.provenance.verified} local_manifest={report.provenance.local_manifest_consistent} "
            f"anchor={report.provenance.independent_anchor_verified} "
            f"blocking={len([f for f in report.findings if f.blocking])}"
        )

    out_path = INSTALL_ROOT / "results" / "demo_execution_results.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(
            {
                "demo_count": len(results),
                "all_expectations_met": all_matched,
                "demos": results,
            },
            indent=2,
            ensure_ascii=False,
        ) + "\n",
        encoding="utf-8",
    )

    if len(results) != 5 or not all_matched:
        print("ERROR: Demo verification failed!", file=sys.stderr)
        return 1
    print(f"ALL 5 DEMOS PASSED EXPECTATIONS. Saved to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
