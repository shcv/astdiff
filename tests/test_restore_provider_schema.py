import importlib.util
from pathlib import Path
import sys
import unittest

TOOLS = Path(__file__).resolve().parents[1] / 'tools'
sys.path.insert(0, str(TOOLS))
from restore_provider_schema import array_reply, keyed_schema
SPEC = importlib.util.spec_from_file_location('runner_schema_test', TOOLS / 'restore-model-runner.py')
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


class SchemaTests(unittest.TestCase):
    def test_exact_ids_required_no_aliases_or_omissions(self):
        request = dict(schema=runner.REPLY_SCHEMA, packets=[{'bindings': [
            {'symbol_id':'B847'}, {'symbol_id':'B1027'}]}])
        full_schema = keyed_schema(request)
        schema = full_schema['properties']['decisions']
        self.assertEqual(schema['required'], ['B847','B1027'])
        self.assertEqual(set(schema['properties']), {'B847','B1027'})
        self.assertFalse(schema['additionalProperties'])
        self.assertNotIn('symbol_id',full_schema['$defs']['decision']['properties'])
        self.assertEqual(full_schema['$defs']['fresh']['properties']['action']['enum'], ['name','defer'])
        self.assertEqual(schema['properties']['B847']['$ref'], '#/$defs/fresh')
        self.assertIn('symbol_id',runner.DECISION_SCHEMA['properties'])
        answer = array_reply({'decisions': {'B847': {'action':'defer','name':None,'evidence':[]},
                                           'B1027': {'action':'name','name':'items','evidence':['B1027:declaration']}}})
        self.assertEqual([d['symbol_id'] for d in answer['decisions']],['B847','B1027'])

    def test_duplicate_ids_in_request_rejected(self):
        request = dict(schema=runner.REPLY_SCHEMA, packets=[{'bindings': [
            {'symbol_id':'B847'}, {'symbol_id':'B847'}]}])
        with self.assertRaisesRegex(ValueError,'duplicate'):
            keyed_schema(request)


if __name__ == '__main__':
    unittest.main()
