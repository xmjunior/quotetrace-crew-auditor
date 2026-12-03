"""Builder controls: anchored JSON must be the JSON that determines verdicts."""
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import json
import shutil
import unittest
from quotetrace_auditor import auditor as mod
from quotetrace_auditor import provenance as prov
from quotetrace_auditor.admin_seal import seal_dossier

ROOT=Path(__file__).resolve().parent.parent
NAME='DEMO-01-COMPLIANT-VALID'
class AuditSnapshotTests(unittest.TestCase):
    def setUp(self):
        temp=TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.root=Path(temp.name); self.dossiers=self.root/'dossiers'; self.dossier=self.dossiers/NAME
        shutil.copytree(ROOT/'demos/dossiers'/NAME,self.dossier)
        self.trust=self.root/'anchors.json'; self.history=self.root/'history.json'
        self.history.write_text('{"processed_quote_ids":[]}',encoding='utf-8')
        self.seal()
    def seal(self): seal_dossier(self.dossier,trust_store_path=self.trust,sealed_by='LAB2-synthetic-fixture')
    def audit(self):
        return mod.QuoteTraceAuditor(self.dossiers,self.trust,prior_quotes_registry_path=self.history).audit_dossier(NAME,reference_date=date(2026,6,15))
    def mutate(self, name, key, value):
        p=self.dossier/name; data=json.loads(p.read_text(encoding='utf-8')); data[key]=value; p.write_text(json.dumps(data),encoding='utf-8')
    def change_after_verification(self, name,key,value):
        real=mod.verify_dossier_provenance
        def verify_then_change(*args,**kwargs):
            result=real(*args,**kwargs)
            self.mutate(name,key,value)
            return result
        with patch.object(mod,'verify_dossier_provenance',side_effect=verify_then_change): return self.audit()
    def test_duplicate_cannot_be_erased_after_anchor_check(self):
        self.history.write_text('{"processed_quote_ids":["QT-2026-1001"]}',encoding='utf-8')
        self.assertEqual(self.audit().verdict.value,'REJECT')
        report=self.change_after_verification('quote.json','quote_id','QT-FRESH-UNVERIFIED')
        self.assertEqual(report.verdict.value,'REJECT')
        self.assertIn('DUPLICATE_QUOTE_ID',[f.code for f in report.findings if f.blocking])
    def test_budget_cannot_be_raised_after_anchor_check(self):
        self.mutate('contract.json','budget_ceiling','30995.99'); self.seal()
        self.assertEqual(self.audit().verdict.value,'REJECT')
        report=self.change_after_verification('contract.json','budget_ceiling','1000000.00')
        self.assertEqual(report.verdict.value,'REJECT')
        self.assertIn('CONTRACT_BUDGET_CEILING_EXCEEDED',[f.code for f in report.findings if f.blocking])
    def test_null_quote_is_not_valid_despite_anchor(self):
        (self.dossier/'quote.json').write_text('null',encoding='utf-8');self.seal()
        report=self.audit();self.assertTrue(report.provenance.verified)
        self.assertEqual(report.verdict.value,'REJECT')
        self.assertIn('SCHEMA_QUOTE_INVALID',[f.code for f in report.findings if f.blocking])
    def test_null_contract_is_not_valid_despite_anchor(self):
        (self.dossier/'contract.json').write_text('null',encoding='utf-8');self.seal()
        report=self.audit();self.assertTrue(report.provenance.verified)
        self.assertEqual(report.verdict.value,'REJECT')
        self.assertIn('SCHEMA_CONTRACT_INVALID',[f.code for f in report.findings if f.blocking])
    def test_valid_audit_does_not_reopen_semantic_files(self):
        real=mod.load_json_strict
        def deny(path):
            if path.name in ('quote.json','contract.json'):raise AssertionError('semantic reread')
            return real(path)
        with patch.object(mod,'load_json_strict',side_effect=deny):self.assertEqual(self.audit().verdict.value,'PASS')
    def test_snapshot_limit_fails_closed(self):
        with patch.object(prov,'MAX_AUDIT_JSON_BYTES',128,create=True):
            report=self.audit()
        self.assertEqual(report.verdict.value,'BLOCKED_SECURITY')
        self.assertIn('PROVENANCE_AUDIT_SNAPSHOT_TOO_LARGE',[f.code for f in report.findings if f.blocking])

if __name__=='__main__':unittest.main()
