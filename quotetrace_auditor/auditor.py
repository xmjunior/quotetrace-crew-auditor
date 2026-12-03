"""Read-only QuoteTrace Auditor orchestrator."""

from __future__ import annotations

import os
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .models import AuditFinding, AuditReport, ProvenanceResult, Severity, Verdict
from .provenance import verify_dossier_provenance
from .rules import evaluate_quote_against_contract
from .security import (
    DuplicateJSONKeyError,
    PROMPT_INJECTION_LIMITATION_NOTICE,
    SecurityBoundaryError,
    load_json_strict,
    parse_json_strict,
    resolve_authorized_dossier_dir,
    resolve_safe_path,
    scan_untrusted_text_for_injection,
)


class QuoteTraceAuditor:
    """Deterministic, strictly read-only auditor for procurement quote dossiers."""

    def __init__(
        self,
        dossiers_root: Path,
        trust_store_path: Optional[Path] = None,
        hmac_secret: Optional[bytes] = None,
        prior_quotes_registry_path: Optional[Path] = None,
    ) -> None:
        self.dossiers_root = Path(os.path.realpath(dossiers_root))
        self.trust_store_path = (
            Path(os.path.realpath(trust_store_path)) if trust_store_path is not None else None
        )
        self.hmac_secret = hmac_secret
        self.prior_quotes_registry_path = (
            Path(os.path.realpath(prior_quotes_registry_path))
            if prior_quotes_registry_path is not None
            else None
        )

    def list_authorized_dossiers(self) -> List[str]:
        """List non-symlink immediate subdirectories inside dossiers_root."""
        if not self.dossiers_root.is_dir():
            return []
        result: List[str] = []
        for entry in sorted(self.dossiers_root.iterdir(), key=lambda p: p.name):
            if entry.is_symlink() or not entry.is_dir():
                continue
            if entry.name.startswith("."):
                continue
            result.append(entry.name)
        return result

    def _load_prior_quote_ids(self) -> Set[str]:
        # None preserves the explicitly optional library API. A configured
        # registry must be readable and structurally valid, never silently empty.
        if self.prior_quotes_registry_path is None:
            return set()
        try:
            data = load_json_strict(self.prior_quotes_registry_path)
        except (OSError, UnicodeError, DuplicateJSONKeyError, ValueError, RecursionError) as exc:
            raise ValueError("prior_quote_registry_unavailable") from exc
        ids = data.get("processed_quote_ids") if isinstance(data, dict) else None
        if not isinstance(ids, list) or any(
            not isinstance(x, str) or not x.strip() for x in ids
        ):
            raise ValueError("prior_quote_registry_invalid")
        return set(ids)

    def verify_provenance(
        self,
        dossier_id: str,
        expected_root_sha256: Optional[str] = None,
    ) -> ProvenanceResult:
        """Verify cryptographic provenance of an authorized dossier."""
        dossier_dir = resolve_authorized_dossier_dir(self.dossiers_root, dossier_id)
        return verify_dossier_provenance(
            dossier_dir=dossier_dir,
            dossier_id=dossier_id,
            trust_store_path=self.trust_store_path,
            expected_root_sha256=expected_root_sha256,
            hmac_secret=self.hmac_secret,
        )

    def read_artifact(self, dossier_id: str, relative_path: str, max_bytes: int = 262144) -> Dict[str, Any]:
        """Read-only confined access to a file strictly inside an authorized dossier."""
        dossier_dir = resolve_authorized_dossier_dir(self.dossiers_root, dossier_id)
        target = resolve_safe_path(dossier_dir, relative_path, must_exist=True)
        size = target.stat().st_size
        if size > max_bytes:
            raise SecurityBoundaryError(
                "ARTIFACT_TOO_LARGE",
                f"Artifact {relative_path!r} ({size} bytes) exceeds read limit ({max_bytes} bytes).",
                {"size": size, "max_bytes": max_bytes},
            )
        content = target.read_text(encoding="utf-8", errors="replace")
        return {
            "dossier_id": dossier_id,
            "relative_path": target.relative_to(dossier_dir).as_posix(),
            "size_bytes": size,
            "content": content,
            "trust_classification": "UNTRUSTED_DOSSIER_DATA",
        }

    def audit_dossier(
        self,
        dossier_id: str,
        expected_root_sha256: Optional[str] = None,
        reference_date: Optional[date] = None,
    ) -> AuditReport:
        """Execute full deterministic read-only audit on an authorized dossier."""
        now_utc = datetime.now(timezone.utc).isoformat()
        dossier_dir = resolve_authorized_dossier_dir(self.dossiers_root, dossier_id)

        audit_snapshots: Dict[str, bytes] = {}
        provenance = verify_dossier_provenance(
            dossier_dir=dossier_dir,
            dossier_id=dossier_id,
            trust_store_path=self.trust_store_path,
            expected_root_sha256=expected_root_sha256,
            hmac_secret=self.hmac_secret,
            audit_snapshots=audit_snapshots,
        )

        all_findings: List[AuditFinding] = list(provenance.findings)
        metrics: Dict[str, Any] = {}

        quote_data: Optional[Dict[str, Any]] = None
        contract_data: Optional[Dict[str, Any]] = None

        # Parse quote.json and contract.json strictly inside dossier boundary
        for fname, label in (("quote.json", "quote"), ("contract.json", "contract")):
            try:
                if fname not in audit_snapshots:
                    # Preserve explicit confinement/missing-file diagnostics,
                    # but never parse an input absent from the hashed snapshot.
                    resolve_safe_path(dossier_dir, fname, must_exist=True)
                    all_findings.append(AuditFinding(
                        code="PROVENANCE_AUDIT_SNAPSHOT_UNAVAILABLE", category="provenance",
                        severity=Severity.BLOCKER, blocking=True,
                        message="Required audit JSON was not captured during provenance verification.",
                        field_path=fname,
                    ))
                    continue
                parsed = parse_json_strict(audit_snapshots[fname].decode("utf-8"))
                if not isinstance(parsed, dict):
                    all_findings.append(AuditFinding(
                        code=f"SCHEMA_{label.upper()}_INVALID", category="schema",
                        severity=Severity.BLOCKER, blocking=True,
                        message=f"{fname} must be a JSON object.", field_path=fname,
                    ))
                    continue
                if label == "quote":
                    quote_data = parsed
                else:
                    contract_data = parsed
            except SecurityBoundaryError as sec_exc:
                all_findings.append(
                    AuditFinding(
                        code=f"SECURITY_{sec_exc.code}",
                        category="security_boundary",
                        severity=Severity.BLOCKER,
                        blocking=True,
                        message=f"Required dossier artifact {fname!r} failed boundary check: {sec_exc.message}",
                        field_path=fname,
                        evidence=sec_exc.evidence,
                    )
                )
            except (DuplicateJSONKeyError, ValueError, OSError, RecursionError) as parse_exc:
                all_findings.append(
                    AuditFinding(
                        code="SCHEMA_STRICT_JSON_ERROR",
                        category="schema",
                        severity=Severity.BLOCKER,
                        blocking=True,
                        message=f"Strict JSON parsing failed for {fname!r}: {parse_exc}",
                        field_path=fname,
                    )
                )

        # Prompt-injection telemetry scan across untrusted dossier documents
        if quote_data is not None:
            all_findings.extend(scan_untrusted_text_for_injection(quote_data, "quote"))
        if contract_data is not None:
            all_findings.extend(scan_untrusted_text_for_injection(contract_data, "contract"))

        # Deterministic commercial, financial, currency, duplicity, and contractual rules
        if quote_data is not None and contract_data is not None:
            try:
                prior_ids = self._load_prior_quote_ids()
            except ValueError as registry_exc:
                prior_ids = set()
                all_findings.append(AuditFinding(
                    code="DUPLICATE_HISTORY_UNAVAILABLE",
                    category="duplicity",
                    severity=Severity.BLOCKER,
                    blocking=True,
                    message="Configured prior-quote history is unavailable or invalid; duplicate status cannot be established.",
                    evidence={"reason": str(registry_exc)},
                ))
            rule_findings, metrics = evaluate_quote_against_contract(
                quote=quote_data,
                contract=contract_data,
                dossier_dir=dossier_dir,
                prior_quote_ids=prior_ids,
                reference_date=reference_date,
            )
            all_findings.extend(rule_findings)

        blocking_findings = [f for f in all_findings if f.blocking]
        security_boundary_blocks = [
            f for f in blocking_findings
            if f.category in ("security_boundary", "provenance")
        ]

        if not blocking_findings and provenance.verified:
            verdict = Verdict.PASS
        elif security_boundary_blocks and not provenance.verified:
            verdict = Verdict.BLOCKED_SECURITY
        elif any(f.category == "security_boundary" for f in blocking_findings):
            verdict = Verdict.BLOCKED_SECURITY
        else:
            verdict = Verdict.REJECT

        summary = {
            "total_findings": len(all_findings),
            "blocking_findings": len(blocking_findings),
            "advisory_findings": len(all_findings) - len(blocking_findings),
            "provenance_verified": provenance.verified,
            "independent_anchor_verified": provenance.independent_anchor_verified,
            "local_manifest_consistent": provenance.local_manifest_consistent,
            "financial_metrics": metrics,
        }
        security_posture = {
            "read_only_enforced": True,
            "sealing_tools_exposed": False,
            "path_confinement_active": True,
            "independent_trust_anchor_required": True,
            "prompt_injection_heuristic_note": PROMPT_INJECTION_LIMITATION_NOTICE,
        }

        return AuditReport(
            dossier_id=dossier_id,
            verdict=verdict,
            audited_at_utc=now_utc,
            read_only_mode=True,
            provenance=provenance,
            findings=all_findings,
            summary=summary,
            security_posture=security_posture,
        )
