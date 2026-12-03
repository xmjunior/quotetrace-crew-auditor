"""Builder regression: mandatory history must not fail open. Not blind LAB1 review."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from datetime import date
from quotetrace_auditor.auditor import QuoteTraceAuditor

ROOT = Path(__file__).resolve().parent.parent
DOSSIER = 'DEMO-01-COMPLIANT-VALID'
QUOTE_ID = 'QT-2026-1001'
REFERENCE = date(2026, 6, 15)

class RequiredHistoryGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.history = Path(self.temp.name) / 'history.json'
    def audit(self, registry):
        return QuoteTraceAuditor(ROOT/'demos/dossiers',ROOT/'demos/trust_store/trusted_anchors.json',prior_quotes_registry_path=registry).audit_dossier(DOSSIER, reference_date=REFERENCE)
    def expect(self, value, verdict, code=None):
        if value is not None: self.history.write_bytes(value)
        report=self.audit(self.history)
        self.assertTrue(report.provenance.verified)
        self.assertEqual(report.verdict.value, verdict)
        if code: self.assertIn(code,[f.code for f in report.findings if f.blocking])
    def test_missing(self): self.expect(None,'REJECT','DUPLICATE_HISTORY_UNAVAILABLE')
    def test_corrupt(self): self.expect(b'{','REJECT','DUPLICATE_HISTORY_UNAVAILABLE')
    def test_invalid_utf8(self): self.expect(b'\xff','REJECT','DUPLICATE_HISTORY_UNAVAILABLE')
    def test_duplicate_json_key(self): self.expect(b'{"processed_quote_ids":["QT-2026-1001"],"processed_quote_ids":[]}','REJECT','DUPLICATE_HISTORY_UNAVAILABLE')
    def test_invalid_structures(self):
        for v in (b'null',b'[]',b'{}',b'{"processed_quote_ids":null}',b'{"processed_quote_ids":[123]}',b'{"processed_quote_ids":[" "]}',b'{"processed_quote_ids":[{}]}'):
            with self.subTest(v=v): self.expect(v,'REJECT','DUPLICATE_HISTORY_UNAVAILABLE')
    def test_valid_empty(self): self.expect(b'{"processed_quote_ids":[]}','PASS')
    def test_real_duplicate(self): self.expect(json.dumps({'processed_quote_ids':[QUOTE_ID]}).encode(),'REJECT','DUPLICATE_QUOTE_ID')
    def test_distinct_id(self): self.expect(b'{"processed_quote_ids":["QT-2026-10010","OTHER"]}','PASS')
    def test_directory(self):
        self.history.mkdir();self.expect(None,'REJECT','DUPLICATE_HISTORY_UNAVAILABLE')
    def test_permission_failure(self):
        self.history.write_text('{"processed_quote_ids":[]}', encoding='utf-8')
        from quotetrace_auditor import auditor as module
        real=module.load_json_strict
        def reader(p):
            if p == self.history: raise PermissionError('synthetic read denial')
            return real(p)
        with patch.object(module,'load_json_strict',side_effect=reader): self.expect(None,'REJECT','DUPLICATE_HISTORY_UNAVAILABLE')
    def test_explicit_library_optional(self): self.assertEqual(self.audit(None).verdict.value,'PASS')

if __name__ == '__main__': unittest.main()
