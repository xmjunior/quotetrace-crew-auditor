"""Unit and adversarial tests for cryptographic provenance and independent trust anchors."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from quotetrace_auditor.admin_seal import seal_dossier
from quotetrace_auditor.auditor import QuoteTraceAuditor
from quotetrace_auditor.models import Verdict
from quotetrace_auditor.provenance import verify_dossier_provenance


def _sample_contract() -> dict:
    return {
        "contract_id": "MSA-T1",
        "vendor_id": "V-01",
        "status": "ACTIVE",
        "effective_from": "2026-01-01",
        "effective_to": "2026-12-31",
        "currency": "USD",
        "expected_tax_rate": "0.10",
        "budget_ceiling": "20000.00",
        "allowed_payment_terms": ["NET-30"],
        "allowed_incoterms": ["DDP"],
        "approved_catalog": {
            "SKU-A": {"max_unit_price": "100.00", "min_qty": 1, "max_qty": 100, "integer_only": True}
        },
    }


def _sample_quote() -> dict:
    return {
        "quote_id": "Q-TEST-1",
        "contract_id": "MSA-T1",
        "vendor_id": "V-01",
        "issue_date": "2026-05-01",
        "valid_until": "2026-06-01",
        "audit_reference_date": "2026-05-15",
        "currency": "USD",
        "payment_terms": "NET-30",
        "incoterms": "DDP",
        "line_items": [
            {
                "line_id": "L1",
                "sku": "SKU-A",
                "currency": "USD",
                "quantity": 10,
                "unit_price": "100.00",
                "discount": "0.00",
                "line_total": "1000.00",
            }
        ],
        "subtotal": "1000.00",
        "tax_rate": "0.10",
        "tax_amount": "100.00",
        "grand_total": "1100.00",
    }


class TestProvenanceSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.dossiers = self.root / "dossiers"
        self.dossiers.mkdir()
        self.trust_store = self.root / "trust" / "trusted_anchors.json"
        self.dossier_dir = self.dossiers / "DOS-001"
        self.dossier_dir.mkdir()
        (self.dossier_dir / "contract.json").write_text(json.dumps(_sample_contract(), indent=2), encoding="utf-8")
        (self.dossier_dir / "quote.json").write_text(json.dumps(_sample_quote(), indent=2), encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_valid_dossier_with_external_trust_anchor_passes(self) -> None:
        seal_dossier(self.dossier_dir, trust_store_path=self.trust_store)
        auditor = QuoteTraceAuditor(self.dossiers, trust_store_path=self.trust_store)
        report = auditor.audit_dossier("DOS-001")
        self.assertEqual(report.verdict, Verdict.PASS)
        self.assertTrue(report.provenance.verified)
        self.assertTrue(report.provenance.local_manifest_consistent)
        self.assertTrue(report.provenance.independent_anchor_verified)

    def test_tampered_dossier_with_attacker_recalculated_manifest_is_blocked(self) -> None:
        """CRITICAL: Even if attacker recalculates manifest.json locally, independent anchor detects tampering."""
        seal_dossier(self.dossier_dir, trust_store_path=self.trust_store)

        # Attacker modifies quote price and recalculates local manifest.json
        tampered = _sample_quote()
        tampered["line_items"][0]["unit_price"] = "99.00"
        tampered["line_items"][0]["line_total"] = "990.00"
        tampered["subtotal"] = "990.00"
        tampered["tax_amount"] = "99.00"
        tampered["grand_total"] = "1089.00"
        (self.dossier_dir / "quote.json").write_text(json.dumps(tampered, indent=2), encoding="utf-8")
        seal_dossier(self.dossier_dir, trust_store_path=None, sealed_by="attacker")

        auditor = QuoteTraceAuditor(self.dossiers, trust_store_path=self.trust_store)
        report = auditor.audit_dossier("DOS-001")
        self.assertEqual(report.verdict, Verdict.BLOCKED_SECURITY)
        self.assertTrue(report.provenance.local_manifest_consistent)
        self.assertFalse(report.provenance.independent_anchor_verified)
        self.assertFalse(report.provenance.verified)
        codes = {f.code for f in report.findings}
        self.assertIn("PROVENANCE_TRUST_ANCHOR_MISMATCH", codes)

    def test_self_consistent_manifest_without_any_independent_anchor_fails_closed(self) -> None:
        seal_dossier(self.dossier_dir, trust_store_path=None)
        auditor = QuoteTraceAuditor(self.dossiers, trust_store_path=None)
        report = auditor.audit_dossier("DOS-001")
        self.assertEqual(report.verdict, Verdict.BLOCKED_SECURITY)
        self.assertTrue(report.provenance.local_manifest_consistent)
        self.assertFalse(report.provenance.independent_anchor_verified)
        self.assertIn("PROVENANCE_MISSING_INDEPENDENT_TRUST_ANCHOR", {f.code for f in report.findings})

    def test_caller_pinned_root_and_hmac_verification(self) -> None:
        secret = b"out-of-band-hmac-secret-key-2026"
        manifest = seal_dossier(self.dossier_dir, trust_store_path=None, hmac_secret=secret)

        # Valid caller-pinned root
        res_pinned = verify_dossier_provenance(
            self.dossier_dir,
            "DOS-001",
            expected_root_sha256=manifest["manifest_root_sha256"],
        )
        self.assertTrue(res_pinned.verified)

        # Valid out-of-band HMAC without trust store
        res_hmac = verify_dossier_provenance(self.dossier_dir, "DOS-001", hmac_secret=secret)
        self.assertTrue(res_hmac.verified)
        self.assertTrue(res_hmac.hmac_verified)

        # Wrong HMAC secret fails
        res_bad_hmac = verify_dossier_provenance(self.dossier_dir, "DOS-001", hmac_secret=b"wrong-key")
        self.assertFalse(res_bad_hmac.verified)
        self.assertIn("PROVENANCE_HMAC_INVALID", {f.code for f in res_bad_hmac.findings})

    def test_trust_store_inside_untrusted_dossier_rejected(self) -> None:
        seal_dossier(self.dossier_dir, trust_store_path=self.trust_store)
        # Copy trust store inside dossier and pass that untrusted copy
        in_dossier_trust = self.dossier_dir / "fake_trust.json"
        in_dossier_trust.write_text(self.trust_store.read_text(encoding="utf-8"), encoding="utf-8")
        res = verify_dossier_provenance(self.dossier_dir, "DOS-001", trust_store_path=in_dossier_trust)
        self.assertFalse(res.verified)
        self.assertIn("PROVENANCE_TRUST_STORE_NOT_INDEPENDENT", {f.code for f in res.findings})

    def test_unlisted_smuggled_file_rejected(self) -> None:
        seal_dossier(self.dossier_dir, trust_store_path=self.trust_store)
        (self.dossier_dir / "smuggled.txt").write_text("hidden payload", encoding="utf-8")
        res = verify_dossier_provenance(self.dossier_dir, "DOS-001", trust_store_path=self.trust_store)
        self.assertFalse(res.verified)
        self.assertIn("PROVENANCE_UNLISTED_FILE", {f.code for f in res.findings})

    def test_symlink_inside_dossier_rejected(self) -> None:
        seal_dossier(self.dossier_dir, trust_store_path=self.trust_store)
        outside = self.root / "secret.txt"
        outside.write_text("SECRET", encoding="utf-8")
        link = self.dossier_dir / "escape_link.txt"
        try:
            os.symlink(outside, link)
        except OSError:
            self.skipTest("Symlinks require elevated privileges on this OS")
        res = verify_dossier_provenance(self.dossier_dir, "DOS-001", trust_store_path=self.trust_store)
        self.assertFalse(res.verified)
        self.assertIn("PROVENANCE_SYMLINK_FORBIDDEN", {f.code for f in res.findings})

    def test_duplicate_json_key_in_manifest_rejected(self) -> None:
        (self.dossier_dir / "manifest.json").write_text(
            '{"manifest_version":"1.0","manifest_version":"1.0","dossier_id":"DOS-001"}',
            encoding="utf-8",
        )
        res = verify_dossier_provenance(self.dossier_dir, "DOS-001", trust_store_path=self.trust_store)
        self.assertFalse(res.verified)
        self.assertIn("PROVENANCE_MANIFEST_INVALID", {f.code for f in res.findings})


if __name__ == "__main__":
    unittest.main()
