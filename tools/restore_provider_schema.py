"""Exact binding coverage for providers supporting strict JSON-schema objects."""
import copy


def keyed_schema(request):
    decision = copy.deepcopy(request['schema']['properties']['decisions']['items'])
    del decision['properties']['symbol_id']
    decision['required'].remove('symbol_id')
    fresh = copy.deepcopy(decision)
    fresh['properties']['action']['enum'] = ['name', 'defer']
    ids = [b['symbol_id'] for p in request['packets'] for b in p['bindings']]
    bindings = {b['symbol_id']: b for p in request['packets'] for b in p['bindings']}
    if len(ids) != len(set(ids)):
        raise ValueError('request contains duplicate binding IDs')
    return {'type': 'object', 'additionalProperties': False,
            '$defs': {'decision': decision, 'fresh': fresh},
            'properties': {'decisions': {'type': 'object', 'additionalProperties': False,
                'properties': {sid: {'$ref': '#/$defs/' + (
                    'decision' if bindings[sid].get('current_name') or bindings[sid].get('prior_name') else 'fresh')}
                    for sid in ids}, 'required': ids}},
            'required': ['decisions']}


def array_reply(reply):
    """Normalize typed object keys to the provider-independent transport rows."""
    decisions = reply['decisions']
    if not isinstance(decisions, dict):
        raise ValueError('expected decisions keyed by binding ID')
    return {'decisions': [dict(value, symbol_id=sid) for sid, value in decisions.items()]}
