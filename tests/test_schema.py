"""Validate the published audit schema; no network access is needed."""
import copy
import json
import os
from pathlib import Path
import subprocess
import unittest

try:
    from jsonschema import Draft202012Validator, Draft7Validator
except ImportError:
    Draft202012Validator = Draft7Validator = None

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(Draft202012Validator, 'optional jsonschema package is unavailable')
class ReportSchemaTests(unittest.TestCase):
    def setUp(self):
        schema = json.loads((ROOT / 'docs/report.schema.json').read_text())
        Draft202012Validator.check_schema(schema)
        self.validator = Draft202012Validator(schema)
        self.report = {
            'schema_version': 2, 'tool_version': '0.2.0', 'project_name': None,
            'daemon_id': None, 'complete': True, 'actual_mounts_requested': False,
            'services': [{'service': 'db', 'image': 'fixture:1', 'image_volumes': ['/data'],
                          'configured_mounts': [{'type': 'volume', 'source': 'db',
                                                 'target': '/data', 'read_only': False,
                                                 'volume': {'subpath': 'data'}}],
                          'containers': [], 'volumes_from': ['source:ro']}],
            'findings': [{'code': 'VH001', 'level': 'warning', 'service': 'db',
                          'target': '/data', 'message': 'Synthetic warning.'}],
        }

    def test_current_nullable_metadata_optional_container_and_file_declarations(self):
        self.validator.validate(self.report)
        self.report['tool_version'] = None
        self.report['findings'][0]['container'] = None
        self.validator.validate(self.report)
        mount = self.report['services'][0]['configured_mounts'][0]
        mount.update(type='bind', source='/host/secret', read_only=True,
                     declaration={'kind': 'secret', 'source': 'password'})
        mount.pop('volume')
        self.validator.validate(self.report)
        self.report['baseline_summary'] = {'existing_warnings': 1, 'new_warnings': 0, 'stale_warnings': 0}
        self.validator.validate(self.report)

    def test_old_output_aliases_and_wrong_field_types_are_not_current_schema(self):
        mutations = [
            lambda r: r.update(schema_version=1),
            lambda r: r.update(schema_version=True),
            lambda r: r['findings'][0].update(code='CSA001'),
            lambda r: r['findings'][0].update(level='info'),
            lambda r: r['findings'][0].update(container=7),
            lambda r: r['services'][0]['configured_mounts'][0].update(declaration='secret'),
            lambda r: r['services'][0]['configured_mounts'][0].update(declaration={'kind': 'secret'}),
            lambda r: r['services'][0]['configured_mounts'][0].update(read_only=0),
            lambda r: r['services'][0]['configured_mounts'][0].update(declaration={'kind': 'secret', 'source': 'password'}),
            lambda r: r['services'][0].update(volumes_from='source:ro'),
        ]
        for mutate in mutations:
            invalid = copy.deepcopy(self.report)
            mutate(invalid)
            self.assertFalse(self.validator.is_valid(invalid), invalid)

    def test_incomplete_unknown_evidence_and_observed_types(self):
        self.report.update(complete=False, actual_mounts_requested=True)
        self.report['findings'][0].update(code='VH006', level='unknown', container='/db-1')
        self.report['services'][0]['containers'] = [{
            'id': 'container-1', 'name': '/db-1', 'image': 'sha256:fixture',
            'mounts': [{'type': 'volume', 'source': 'fixture_db', 'target': '/data',
                        'classification': 'volume_origin_unknown', 'read_only': False,
                        'subpath': ''}],
        }]
        self.validator.validate(self.report)
        self.report['complete'] = True
        self.assertFalse(self.validator.is_valid(self.report))
        self.report['complete'] = False
        mount = self.report['services'][0]['containers'][0]['mounts'][0]
        mount['kind'] = mount.pop('type')
        self.assertFalse(self.validator.is_valid(self.report))

    @unittest.skipUnless(os.environ.get('VOLHINT_BINARY'), 'set VOLHINT_BINARY to validate actual CLI output')
    def test_actual_cli_output_matches_published_schema_and_optional_sarif_standard(self):
        command = [os.environ['VOLHINT_BINARY'], '--compose', str(ROOT / 'tests/fixtures/shadowed-compose.json'),
                   '--images', str(ROOT / 'tests/fixtures/images.json'),
                   '--containers', str(ROOT / 'tests/fixtures/shadowed-containers.json')]
        output = subprocess.run(command + ['--json'], check=False, capture_output=True, timeout=30)
        self.assertEqual(output.returncode, 1, output.stderr)
        self.validator.validate(json.loads(output.stdout))
        if os.environ.get('SARIF_SCHEMA_PATH'):
            schema = json.loads(Path(os.environ['SARIF_SCHEMA_PATH']).read_text())
            Draft7Validator.check_schema(schema)
            output = subprocess.run(command + ['--sarif'], check=False, capture_output=True, timeout=30)
            self.assertEqual(output.returncode, 1, output.stderr)
            Draft7Validator(schema).validate(json.loads(output.stdout))
