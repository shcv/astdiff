#!/usr/bin/env python3
"""Optional Codex CLI transport for restore-model-runner.py; no API dependency.

Uses the existing Codex login, an empty working directory, read-only sandbox,
structured final output and JSON usage events. Model choice comes from request.
No source files or oracle paths are given to the model. Non-message tool events
are rejected. The runner owns wall-clock timeouts and process-group cleanup.
"""
import json
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

from restore_provider_schema import array_reply, keyed_schema


def main():
    request = json.load(sys.stdin)
    with tempfile.TemporaryDirectory(prefix='astdiff-model-') as temp:
        folder = Path(temp)
        schema = folder / 'schema.json'
        schema.write_text(json.dumps(keyed_schema(request)))
        output = folder / 'answer.json'
        argv = ['codex', 'exec', '--ignore-user-config', '--ephemeral', '--skip-git-repo-check',
                '--sandbox', 'read-only', '--json', '--color', 'never', '-C', str(folder),
                '--model', request['model'], '--output-schema', str(schema),
                '--output-last-message', str(output), '-c', 'approval_policy="never"',
                '-c', 'features.shell_tool=false', '-c', 'features.unified_exec=false',
                '-c', 'features.multi_agent=false', '-c', 'web_search="disabled"',
                '-c', 'model_reasoning_effort="low"', '-']
        prompt = request['instruction'] + '\nReturn decisions as an object keyed by the exact required binding IDs.\n' + json.dumps({k: request[k] for k in
                  ('packets', 'feedback', 'previous_decisions')}, separators=(',', ':'))
        result = subprocess.run(argv, input=prompt, capture_output=True, text=True)
        events, usage = [], {}
        for line in result.stdout.splitlines():
            try:
                events.append(json.loads(line))
            except ValueError:
                pass
        # Record diagnostics outside stdout, whose contract is one JSON object.
        print(result.stderr, file=sys.stderr)
        for event in events:
            if event.get('type') == 'turn.completed':
                usage = event.get('usage', {})
            item = event.get('item', {})
            if event.get('type') == 'item.completed' and item.get('type') not in ('agent_message', 'reasoning'):
                print(json.dumps({'request_id': request['request_id'], 'error': {
                    'retryable': False, 'message': 'tool use is not allowed in naming transport'}, 'usage': usage}))
                return
        if result.returncode or not output.exists():
            messages = [e for e in events if e.get('type') in ('error', 'turn.failed')]
            print(json.dumps({'request_id': request['request_id'], 'error': {
                'retryable': False, 'message': f'Codex failed ({result.returncode}): {messages}'}, 'usage': usage}))
            return
        reply = array_reply(json.loads(output.read_text()))
        reply.update(request_id=request['request_id'], usage=usage)
        reply['transport'] = {'format': 'astdiff.codex-keyed.v1',
            'schema_sha256': hashlib.sha256(schema.read_bytes()).hexdigest(),
            'schema_adapter_sha256': hashlib.sha256(Path(__file__).with_name('restore_provider_schema.py').read_bytes()).hexdigest()}
        print(json.dumps(reply))


if __name__ == '__main__':
    main()
