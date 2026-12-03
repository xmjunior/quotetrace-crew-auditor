"""Real stdio child process through the app manifest launcher, not native Kiro UI."""
import json, os, shutil, subprocess, sys, tempfile, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parent.parent
NAME='DEMO-01-COMPLIANT-VALID'; TAMPER='DEMO-02-TAMPERED-RECALCULATED-MANIFEST'

class HistoryGatewayTests(unittest.TestCase):
    def test_actual_manifest_launcher_with_history_states(self):
        app=json.loads((ROOT/'app.json').read_text()); cfg=app['mcpServers']['quotetrace-auditor']
        with tempfile.TemporaryDirectory(prefix='crew-history-gateway-') as tmp:
            top=Path(tmp); home=top/'home'; installed=home/'.kiro/crew/apps'/app['name'];installed.parent.mkdir(parents=True);shutil.copytree(ROOT,installed,ignore=shutil.ignore_patterns('__pycache__'))
            elsewhere=top/'unrelated'; elsewhere.mkdir(); history=top/'history.json'
            env={k:v for k,v in os.environ.items() if not k.startswith('QUOTETRACE_') and k!='PYTHONPATH'}
            env.update(cfg.get('env',{}));env.update(HOME=str(home),USERPROFILE=str(home),QUOTETRACE_PRIOR_QUOTES=str(history))
            def call(tool,args):
                request={'jsonrpc':'2.0','id':2,'method':'tools/call','params':{'name':tool,'arguments':args}}
                init={'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2024-11-05'}}
                p=subprocess.run([sys.executable,*cfg['args']],input=json.dumps(init)+'\n'+json.dumps(request)+'\n',capture_output=True,text=True,cwd=elsewhere,env=env,timeout=10)
                self.assertEqual(p.returncode,0,p.stderr);rows=[json.loads(x) for x in p.stdout.splitlines()];self.assertEqual(rows[0]['result']['serverInfo']['version'],'1.0.2');r=rows[1]['result'];self.assertFalse(r['isError']);return r['structuredContent']
            cases=[('missing',None,'REJECT','DUPLICATE_HISTORY_UNAVAILABLE'),('empty',b'{"processed_quote_ids":[]}','PASS',None),('duplicate',b'{"processed_quote_ids":["QT-2026-1001"]}','REJECT','DUPLICATE_QUOTE_ID'),('distinct',b'{"processed_quote_ids":["QT-2026-10010"]}','PASS',None),('malformed',b'{','REJECT','DUPLICATE_HISTORY_UNAVAILABLE'),('invalid_utf8',b'\xff','REJECT','DUPLICATE_HISTORY_UNAVAILABLE'),('invalid_schema',b'{"processed_quote_ids":[null]}','REJECT','DUPLICATE_HISTORY_UNAVAILABLE'),('contradictory_keys',b'{"processed_quote_ids":["QT-2026-1001"],"processed_quote_ids":[]}','REJECT','DUPLICATE_HISTORY_UNAVAILABLE')]
            for label,value,verdict,code in cases:
                with self.subTest(label=label):
                    if value is not None:history.write_bytes(value)
                    before=history.read_bytes() if history.exists() else None
                    r=call('audit_dossier',{'dossier_id':NAME});self.assertEqual(r['verdict'],verdict);self.assertTrue(r['provenance']['verified'])
                    if code:self.assertIn(code,[f['code'] for f in r['findings'] if f['blocking']])
                    self.assertEqual(history.read_bytes() if history.exists() else None,before)
            history.write_text('{"processed_quote_ids":[]}',encoding='utf-8');r=call('audit_dossier',{'dossier_id':TAMPER});self.assertEqual(r['verdict'],'BLOCKED_SECURITY');self.assertFalse(r['provenance']['independent_anchor_verified'])
            policy=call('get_audit_policy',{});self.assertEqual(len(policy['exposed_tools']),5);self.assertTrue(policy['read_only_mode']);self.assertFalse(policy['sealing_or_write_tools_exposed'])

if __name__=='__main__':unittest.main()
