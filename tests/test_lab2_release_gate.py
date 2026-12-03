import json, os, shutil, subprocess, sys, tempfile, unittest
from pathlib import Path
from quotetrace_auditor.mcp_server import QuoteTraceMCPServer
ROOT = Path(__file__).resolve().parent.parent
TAMPER = 'DEMO-02-TAMPERED-RECALCULATED-MANIFEST'
class TestLab2ReleaseGate(unittest.TestCase):
    def call(self, tool, args):
        return QuoteTraceMCPServer().handle_request({'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':tool,'arguments':args}})
    def test_caller_cannot_override_trust_anchor(self):
        digest=json.loads((ROOT/'demos/dossiers'/TAMPER/'manifest.json').read_text())['manifest_root_sha256']
        for tool in ('audit_dossier','verify_dossier_provenance'):
            r=self.call(tool,{'dossier_id':TAMPER,'expected_root_sha256':digest})
            self.assertTrue('error' in r or r['result']['isError'],tool)
        r=self.call('verify_dossier_provenance',{'dossier_id':TAMPER})
        self.assertFalse(r['result']['structuredContent']['independent_anchor_verified'])
    def test_manifest_at_official_root(self):
        app=json.loads((ROOT/'app.json').read_text())
        for k in ('name','displayName','version','description'):
            self.assertTrue(isinstance(app[k],str) and app[k])
        self.assertEqual(app['platform']['os'],['windows','linux','macos'])
        for p in app['agents']:
            a=json.loads((ROOT/p).read_text()); self.assertTrue(a['permissions']['rules'])
            self.assertNotIn('shell',a['tools']); self.assertNotIn('write',a['tools'])
    def test_installed_manifest_launcher_from_other_cwd(self):
        app=json.loads((ROOT/'app.json').read_text()); cfg=app['mcpServers']['quotetrace-auditor']
        with tempfile.TemporaryDirectory(prefix='crew lab ') as d:
            home=Path(d)/'test home'; install=home/'.kiro/crew/apps'/app['name']; install.parent.mkdir(parents=True)
            shutil.copytree(ROOT,install,ignore=shutil.ignore_patterns('__pycache__'))
            cwd=Path(d)/'other'; cwd.mkdir()
            env={k:v for k,v in os.environ.items() if not k.startswith('QUOTETRACE_')}
            env.update(cfg.get('env',{})); env['HOME']=str(home); env['USERPROFILE']=str(home)
            payload={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'audit_dossier','arguments':{'dossier_id':'DEMO-01-COMPLIANT-VALID'}}}
            p=subprocess.run([sys.executable,*cfg['args']],input=json.dumps(payload)+'\n',capture_output=True,text=True,cwd=cwd,env=env,timeout=10)
            self.assertEqual(p.returncode,0,p.stderr)
            self.assertEqual(json.loads(p.stdout)['result']['structuredContent']['verdict'],'PASS')
    def test_unrecognized_args_denied(self):
        r=self.call('audit_dossier',{'dossier_id':TAMPER,'unexpected':True})
        self.assertIn('error',r)
    def test_live_date_does_not_come_from_vendor(self):
        from quotetrace_auditor.auditor import QuoteTraceAuditor
        with tempfile.TemporaryDirectory() as d:
            target=Path(d)/'external_dossiers'; shutil.copytree(ROOT/'demos/dossiers',target)
            a=QuoteTraceAuditor(target, trust_store_path=ROOT/'demos/trust_store/trusted_anchors.json')
            server=QuoteTraceMCPServer(a)
            r=server.handle_request({'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'audit_dossier','arguments':{'dossier_id':'DEMO-01-COMPLIANT-VALID'}}})['result']['structuredContent']
            self.assertEqual(r['evaluation_mode'],'LIVE_UTC_DATE')
            from datetime import datetime, timezone
            self.assertEqual(r['audit_reference_date'],datetime.now(timezone.utc).date().isoformat())
            if r['audit_reference_date']>'2026-07-10':
                self.assertIn('CONTRACT_QUOTE_EXPIRED',[f['code'] for f in r['findings']])
