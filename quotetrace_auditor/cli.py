"""Command-line interface for read-only QuoteTrace auditing."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from datetime import date, datetime, timezone

from .auditor import QuoteTraceAuditor
from .mcp_server import INSTALL_ROOT


def main() -> int:
    parser = argparse.ArgumentParser(description="QuoteTrace Crew Auditor (Read-Only CLI)")
    parser.add_argument("dossier_id", nargs="?", help="Authorized dossier ID to audit")
    parser.add_argument(
        "--dossiers-root",
        type=Path,
        default=INSTALL_ROOT / "demos" / "dossiers",
        help="Authorized dossiers root directory",
    )
    parser.add_argument(
        "--trust-store",
        type=Path,
        default=INSTALL_ROOT / "demos" / "trust_store" / "trusted_anchors.json",
        help="Independent external trust anchor registry JSON",
    )
    parser.add_argument(
        "--prior-quotes",
        type=Path,
        default=INSTALL_ROOT / "demos" / "trust_store" / "prior_quotes.json",
        help="Prior processed quotes registry JSON",
    )
    parser.add_argument("--list", action="store_true", help="List authorized dossiers")
    parser.add_argument("--all", action="store_true", help="Audit all authorized dossiers")
    args = parser.parse_args()

    auditor = QuoteTraceAuditor(
        dossiers_root=args.dossiers_root,
        trust_store_path=args.trust_store,
        prior_quotes_registry_path=args.prior_quotes,
    )

    demo = args.dossiers_root.resolve() == (INSTALL_ROOT / "demos" / "dossiers").resolve()
    reference_date = date(2026, 6, 15) if demo else datetime.now(timezone.utc).date()

    if args.list:
        print(json.dumps({"dossiers": auditor.list_authorized_dossiers()}, indent=2))
        return 0

    if args.all:
        reports = [auditor.audit_dossier(did, reference_date=reference_date).to_dict() for did in auditor.list_authorized_dossiers()]
        print(json.dumps({"reports": reports}, indent=2))
        return 0

    if not args.dossier_id:
        parser.error("Specify a dossier_id, --list, or --all.")

    report = auditor.audit_dossier(args.dossier_id, reference_date=reference_date)
    print(json.dumps(report.to_dict(), indent=2))
    return 0 if report.verdict.value == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
