"""Exercise durable model transport against the real Rust validator and snapshots."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / 'tools/restore-model-runner.py'
SPEC = importlib.util.spec_from_file_location('restore_runner', RUNNER)
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)
BINARY = ROOT / 'target/debug/astdiff'
FAKE = '''import json,sys,time
r=json.load(sys.stdin)
mode=sys.argv[1]
if mode=='corrupt':
 from pathlib import Path
 Path(sys.argv[2]).write_text('different input')
if mode=='timeout' and r['attempt']==1: time.sleep(10)
if mode=='transient' and r['attempt']==1:
 print(json.dumps({'request_id':r['request_id'],'error':{'retryable':True,'message':'temporarily unavailable'}}));sys.exit(0)
rows=[]
for p in r['packets']:
 for b in p['bindings']:
  sid=b['symbol_id']
  name='named'+sid
  if mode=='reserved' and r['attempt']==1 and not rows: name='arguments'
  rows.append(dict(symbol_id=sid,action='defer' if mode=='defer' else 'name',
    name=None if mode=='defer' else name,evidence=[sid+':declaration']))
if mode=='malformed' and r['attempt']==1: rows=[]
if mode=='keep_empty' and r['attempt']==1:
 for d in rows: d.update(action='keep',name=None)
print(json.dumps({'request_id':r['request_id'],'decisions':rows,
 'usage':{'input_tokens':100,'output_tokens':20,'cached_input_tokens':0}}))
'''


@unittest.skipUnless(BINARY.exists(), 'cargo build --bin astdiff first')
class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.snapshot = self.root / 'snapshot'
        self.work = self.root / 'run'
        self.source = self.root / 'input.js'
        self.source.write_text('const a=2;function f(b){let c=b+a;return c*2}'
                               'function g(d){return d+1}console.log(f(g(3)));')
        self.provider = self.root / 'provider.py'
        self.provider.write_text(FAKE)
        self.cli('init', self.source, '--out', self.snapshot)
        self.before = (self.snapshot / 'current.json').read_bytes()

    def cli(self, *args):
        return subprocess.run([str(BINARY), 'restore', *map(str, args)],
                              check=True, text=True, capture_output=True)

    def prepare(self, mode='normal', many=False):
        extra = []
        if many:
            _, packets = runner.PACK.compact(self.snapshot)
            extra = ['--batch-bytes', str(max(len(runner.encoded([p])) for p in packets))]
        result = subprocess.run([sys.executable, str(RUNNER), 'prepare', str(self.snapshot),
            '--out', str(self.work), '--astdiff', str(BINARY), '--model', 'test-only',
            '--provider-command', json.dumps([sys.executable, str(self.provider), mode, str(self.snapshot / 'input.js')]), *extra],
            capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def run_model(self, *args, code=0):
        result = subprocess.run([sys.executable, str(RUNNER), 'run', str(self.work), *args],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        return json.loads(result.stdout)

    def state(self):
        return runner.read(self.work / 'state.json')

    def unchanged(self):
        self.assertEqual((self.snapshot / 'current.json').read_bytes(), self.before)

    def test_budget_and_resume_reuse_completed_batches(self):
        self.prepare(many=True)
        first = self.run_model('--max-calls', '1', code=2)
        self.assertEqual(first['status'], 'budget_exhausted')
        self.assertEqual(first['completed_batches'], 1)
        self.unchanged()
        done = self.run_model()
        self.assertEqual(done['status'], 'complete')
        self.assertEqual(done['calls'], done['batches'])
        self.assertEqual(self.run_model()['calls'], done['calls'])

    def test_byte_budget_spends_nothing_and_preserves_revision(self):
        self.prepare()
        reply = self.run_model('--max-request-bytes', '1', code=2)
        self.assertEqual(reply['calls'], 0)
        self.unchanged()

    def test_validator_feedback_repairs_reserved_name_atomically(self):
        self.prepare('reserved')
        failed = self.run_model('--max-calls', '1', code=2)
        self.assertEqual(failed['status'], 'budget_exhausted')
        self.unchanged()
        done = self.run_model()
        self.assertEqual(done['calls'], 2)
        request = runner.read(self.work / 'batch-0000-attempt-2/request.json')
        self.assertIn('arguments', request['feedback'])
        self.assertTrue(request['previous_decisions'])
        self.assertEqual(self.state()['validation_rounds'], 1)

    def test_transient_and_schema_errors_have_bounded_retries(self):
        for mode in ('transient', 'malformed'):
            with self.subTest(mode=mode):
                self.work = self.root / mode
                self.prepare(mode)
                reply = self.run_model('--max-attempts', '1', code=2)
                self.assertEqual(reply['status'], 'exhausted')
                self.unchanged()
        self.assertEqual(self.run_model()['calls'], 2)

    def test_feedback_reports_all_unavailable_keeps_in_one_repair(self):
        self.prepare('keep_empty')
        done = self.run_model()
        self.assertEqual(done['calls'], 2)
        request = runner.read(self.work / 'batch-0000-attempt-2/request.json')
        count = sum(len(p['bindings']) for p in request['packets'])
        self.assertEqual(request['feedback'].count('no current/prior'), count)

    def test_stale_snapshot_blocks_before_provider(self):
        self.prepare()
        current = runner.read(self.snapshot / 'current.json')
        state = runner.read(self.snapshot / 'snapshots' / current['generation'] / 'input.js.map')['x_astdiff']
        self.cli('review', self.snapshot, '--binding', state['bindings'][0]['persistent_id'])
        changed = (self.snapshot / 'current.json').read_bytes()
        result = self.run_model(code=2)
        self.assertEqual(result['status'], 'stale')
        self.assertEqual(result['calls'], 0)
        self.assertEqual((self.snapshot / 'current.json').read_bytes(), changed)

    def test_timeout_requires_explicit_uncertain_retry(self):
        self.prepare('timeout')
        first = self.run_model('--timeout', '1', code=2)
        self.assertEqual(first['status'], 'uncertain')
        self.unchanged()
        self.assertEqual(self.run_model(code=2)['calls'], 1)
        done = self.run_model('--retry-uncertain')
        self.assertEqual(done['calls'], 2)
        self.assertEqual(done['attempts_without_usage'], 1)

    def test_saved_response_recovered_before_new_call(self):
        self.prepare(many=True)
        self.run_model('--max-calls', '1', code=2)
        state = self.state()
        state['jobs'][0]['reply'] = None
        state['jobs'][0]['attempts'][0].pop('consumed')
        runner.atomic(self.work / 'state.json', state)
        done = self.run_model()
        self.assertEqual(done['calls'], done['batches'])

    def test_defer_is_terminal_and_publication_recovery_is_idempotent(self):
        self.prepare('defer')
        result = self.run_model()
        self.assertEqual(result['status'], 'needs_review')
        state = self.state()
        state['status'] = 'publishing'  # Simulate crash after CAS before completion journal.
        runner.atomic(self.work / 'state.json', state)
        result = self.run_model()
        self.assertEqual(result['status'], 'needs_review')
        self.assertEqual(result['calls'], 1)

    def test_source_changed_during_inference_does_not_trigger_model_repair(self):
        self.prepare('corrupt')
        result = self.run_model(code=2)
        self.assertEqual(result['status'], 'invalid_snapshot')
        self.assertEqual(result['calls'], 1)
        self.unchanged()

    def test_completed_run_needs_no_provider_after_upgrade(self):
        self.prepare()
        first = self.run_model()
        self.provider.unlink()
        again = self.run_model()
        self.assertEqual(again['status'], 'complete')
        self.assertEqual(again['calls'], first['calls'])

    def test_changed_provider_rejected_before_launch(self):
        self.prepare()
        self.provider.write_text('raise SystemExit("different provider")')
        result = subprocess.run([sys.executable, str(RUNNER), 'run', str(self.work)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn('provider executable/script changed', result.stderr)
        self.unchanged()

    def test_changed_manifest_rejected(self):
        self.prepare()
        manifest = runner.read(self.work / 'manifest.json')
        manifest['model'] = 'some-other-model'
        runner.atomic(self.work / 'manifest.json', manifest)
        result = subprocess.run([sys.executable, str(RUNNER), 'run', str(self.work)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn('manifest changed', result.stderr)
        self.unchanged()


if __name__ == '__main__':
    unittest.main()
