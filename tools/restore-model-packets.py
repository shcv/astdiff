#!/usr/bin/env python3
"""Compact restore tasks for provider-independent trials and expand answers.

This transport removes repeated instructions and replaces evidence IDs with
binding-local aliases. It never invents names, selects evidence, or applies code.
Use `astdiff restore apply` to validate and apply expanded decisions.
"""
import argparse
import json
from pathlib import Path


def read(path):
    return json.loads(Path(path).read_text())


def records(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]


def write(path, value):
    Path(path).write_text(json.dumps(value, indent=2) + '\n')


def compact(snapshot):
    pointer = read(snapshot / 'current.json')
    tasks_path = snapshot / 'snapshots' / pointer['generation'] / 'tasks.jsonl'
    tasks = records(tasks_path)
    packets = []
    manifest = {'snapshot': str(snapshot.resolve()), 'generation': pointer['generation'],
                'instruction': tasks[0]['instruction'] if tasks else '', 'bindings': {}}
    for row, task in enumerate(tasks):
        keys = {'owner': 'owner', 'known_names': 'known_names'}
        for binding in task['bindings']:
            symbol = binding['symbol_id']
            for key in binding['evidence_ids']:
                if key not in keys:
                    keys[key] = symbol + ':' + key.split(':', 1)[1]
            manifest['bindings'][symbol] = {
                'task_id': task['task_id'],
                'evidence': {keys[k]: k for k in binding['evidence_ids']}}
        packet = {'task': row, 'bindings': [
            {key: b[key] for key in ('symbol_id', 'generated_name', 'current_name', 'prior_name', 'reason')}
            for b in task['bindings']], 'evidence': {keys[k]: v for k, v in task['evidence'].items()}}
        packets.append(packet)
    return manifest, packets


def pack(args):
    manifest, packets = compact(args.snapshot)
    args.out.mkdir(parents=True, exist_ok=False)
    groups = [[] for _ in range(args.parts)]
    sizes = [0] * args.parts
    for packet in packets:
        part = min(range(args.parts), key=lambda i: sizes[i])
        groups[part].append(packet)
        sizes[part] += len(json.dumps(packet))
    for part, group in enumerate(groups, 1):
        (args.out / f'part{part}.jsonl').write_text(''.join(
            json.dumps(packet, separators=(',', ':')) + '\n' for packet in group))
    write(args.out / 'manifest.json', manifest)
    print(json.dumps({'tasks': len(packets), 'bindings': len(manifest['bindings']),
                      'parts': args.parts, 'packet_bytes': sum((args.out / f'part{i+1}.jsonl').stat().st_size for i in range(args.parts))}))


def expand(args):
    manifest = read(args.manifest)
    result, seen = [], set()
    for path in args.answers:
        for answer in records(path):
            symbol = answer['symbol_id']
            if symbol in seen:
                raise ValueError(f'duplicate answer {symbol}')
            seen.add(symbol)
            binding = manifest['bindings'][symbol]
            action = answer.get('action', 'name' if answer.get('name') else 'defer')
            evidence = [binding['evidence'][e] for e in answer['evidence']]
            result.append({'task_id': binding['task_id'], 'symbol_id': symbol,
                           'action': action, 'name': answer.get('name'), 'origin': 'ai_inferred',
                           'actor': args.actor, 'evidence': evidence})
    if not args.allow_partial and seen != set(manifest['bindings']):
        raise ValueError(f'missing answers: {sorted(set(manifest["bindings"]) - seen)}')
    args.out.write_text(''.join(json.dumps(r, separators=(',', ':')) + '\n' for r in result))
    print(json.dumps({'decisions': len(result), 'named': sum(r['action'] == 'name' for r in result),
                      'keep': sum(r['action'] == 'keep' for r in result),
                      'deferred': sum(r['action'] == 'defer' for r in result)}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    p = commands.add_parser('pack')
    p.add_argument('snapshot', type=Path)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--parts', type=int, choices=range(1, 17), default=1)
    p.set_defaults(run=pack)
    p = commands.add_parser('expand')
    p.add_argument('manifest', type=Path)
    p.add_argument('answers', type=Path, nargs='+')
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--actor', required=True)
    p.add_argument('--allow-partial', action='store_true')
    p.set_defaults(run=expand)
    args = parser.parse_args()
    args.run(args)


if __name__ == '__main__':
    main()
