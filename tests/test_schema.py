"""Validate the published audit schema; no network access is needed."""
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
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
            'schema_version': 5, 'tool_version': '0.2.0', 'project_name': None,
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

    def test_review_markers_are_optional_and_only_apply_to_warnings(self):
        for status in ['reviewed', 'new']:
            self.report['findings'][0]['baseline_status'] = status
            self.validator.validate(self.report)
        for status in [None, True, 1, 'ignored']:
            self.report['findings'][0]['baseline_status'] = status
            self.assertFalse(self.validator.is_valid(self.report))
        self.report['findings'][0].update(code='VH006', level='unknown', baseline_status='reviewed')
        self.assertFalse(self.validator.is_valid(self.report))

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

    def test_copied_file_metadata_has_no_payload_fields(self):
        self.report['services'][0]['copied_files'] = [{
            'declaration': {'kind': 'config', 'source': 'entry'}, 'target': '/entry'}]
        self.validator.validate(self.report)
        for key in ['content', 'environment', 'hash']:
            invalid = copy.deepcopy(self.report)
            invalid['services'][0]['copied_files'][0][key] = 'PRIVATE_VALUE'
            self.assertFalse(self.validator.is_valid(invalid))

    def actual_cli_reports(self, output_format):
        with tempfile.TemporaryDirectory(prefix='volhint-schema-') as directory:
            directory = Path(directory)
            compose = json.loads((ROOT / 'tests/fixtures/shadowed-compose.json').read_text())
            compose['services']['unknown'] = {'image': 'missing:1'}
            unknown = directory / 'unknown.json'
            unknown.write_text(json.dumps(compose))
            inherited = directory / 'inherited.json'
            inherited.write_text(json.dumps({
                'name': 'fixture', 'services': {
                    'source': {'image': 'audit-fixture:1', 'volumes': [{
                        'type': 'volume', 'source': 'data', 'target': '/data/db',
                        'volume': {'subpath': 'tree/child'},
                    }]},
                    'app': {'image': 'audit-fixture:1', 'volumes_from': ['source:ro']},
                }, 'volumes': {'data': {'name': 'fixture_data'}},
            }))
            containers = directory / 'inherited-containers.json'
            containers.write_text(json.dumps([{
                'Id': name + '-id', 'Name': '/fixture-' + name + '-1', 'Image': 'sha256:fixture',
                'Config': {'Labels': {'com.docker.compose.project': 'fixture',
                                      'com.docker.compose.service': name},
                           'Volumes': {'/data/db': {}}},
                'HostConfig': {'Mounts': [{
                    'Type': 'volume', 'Source': 'fixture_data', 'Target': '/data/db',
                    'ReadOnly': False, 'VolumeOptions': {'Subpath': 'tree/child'},
                }]} if name == 'source' else {'VolumesFrom': ['source-id:ro']},
                'Mounts': [{'Type': 'volume', 'Name': 'fixture_data',
                            'Destination': '/data/db', 'RW': name == 'source'}],
            } for name in ['source', 'app']]))
            for label, compose, observed, expected in [
                ('warning', ROOT / 'tests/fixtures/shadowed-compose.json',
                 ROOT / 'tests/fixtures/shadowed-containers.json', 1),
                ('unknown', unknown, ROOT / 'tests/fixtures/shadowed-containers.json', 2),
                ('inherited', inherited, containers, 0),
            ]:
                command = [os.environ['VOLHINT_BINARY'], '--compose', str(compose),
                           '--images', str(ROOT / 'tests/fixtures/images.json'),
                           '--containers', str(observed), output_format]
                output = subprocess.run(command, check=False, capture_output=True, timeout=30)
                self.assertEqual(output.returncode, expected, (label, output.stderr))
                yield label, json.loads(output.stdout)

    @unittest.skipUnless(os.environ.get('VOLHINT_BINARY'), 'set VOLHINT_BINARY to validate actual CLI output')
    def test_actual_declared_file_keys_keep_incomplete_reports_schema_valid(self):
        with tempfile.TemporaryDirectory(prefix='declaration-schema-') as temporary:
            directory = Path(temporary)
            images = directory / 'images.json'
            images.write_text(json.dumps([{'Id': 'sha256:fixture', 'RepoTags': ['fixture:1'],
                                          'Os': 'linux', 'Config': {}}]))
            compose = directory / 'compose.json'
            for kind, declaration in [('secrets', 'secret'), ('configs', 'config')]:
                for source, valid in [('entry.name-1', True), ('bad/name', False), ('', False),
                                      ('déclaration', False), ('PRIVATE_SOURCE/name', False)]:
                    with self.subTest(kind=kind, source=source):
                        compose.write_text(json.dumps({'name': 'fixture', 'services': {'app': {
                            'image': 'fixture:1', kind: [{'source': source, 'target': '/entry'}],
                            'environment': {'PRIVATE_ENV': 'PRIVATE_VALUE'}}},
                            kind: {source: {'file': '/host/entry'}}}))
                        output = subprocess.run([os.environ['VOLHINT_BINARY'], '--compose', str(compose),
                                                 '--images', str(images), '--json'],
                                                check=False, capture_output=True, timeout=30)
                        self.assertEqual(output.returncode, 0 if valid else 2, output.stderr)
                        self.assertEqual(output.stderr, b'')
                        report = json.loads(output.stdout)
                        self.validator.validate(report)
                        self.assertIs(report['complete'], valid)
                        expected = {'type': 'bind', 'source': '/host/entry', 'target': '/entry', 'read_only': True}
                        if valid:
                            expected['declaration'] = {'kind': declaration, 'source': source}
                            self.assertEqual(report['findings'], [])
                        else:
                            self.assertEqual([(f['code'], f['level']) for f in report['findings']], [('VH007', 'unknown')])
                        self.assertEqual(report['services'][0]['configured_mounts'], [expected])
                        self.assertNotIn(b'PRIVATE_', output.stdout + output.stderr)

    @unittest.skipUnless(os.environ.get('VOLHINT_BINARY'), 'set VOLHINT_BINARY to validate actual CLI output')
    def test_actual_json_output_matches_published_schema(self):
        for label, report in self.actual_cli_reports('--json'):
            with self.subTest(case=label):
                self.validator.validate(report)
                if label == 'inherited':
                    app = next(service for service in report['services'] if service['service'] == 'app')
                    self.assertEqual(app['volumes_from'], ['source:ro'])
                    self.assertEqual(app['configured_mounts'][0]['volume']['subpath'], 'tree/child')
                    self.assertEqual(app['containers'][0]['mounts'][0]['subpath'], 'tree/child')
                elif label == 'unknown':
                    self.assertFalse(report['complete'])
                    self.assertTrue(any(finding['level'] == 'unknown' for finding in report['findings']))

    @unittest.skipUnless(os.environ.get('VOLHINT_BINARY') and os.environ.get('SARIF_SCHEMA_PATH'),
                         'set VOLHINT_BINARY and SARIF_SCHEMA_PATH to validate actual SARIF output')
    def test_actual_sarif_output_matches_official_standard(self):
        schema = json.loads(Path(os.environ['SARIF_SCHEMA_PATH']).read_text())
        Draft7Validator.check_schema(schema)
        validator = Draft7Validator(schema)
        for label, report in self.actual_cli_reports('--sarif'):
            with self.subTest(case=label):
                validator.validate(report)


@unittest.skipUnless(Draft202012Validator, 'optional jsonschema package is unavailable')
class OtherOutputSchemaTests(unittest.TestCase):
    def setUp(self):
        self.validators = {}
        for name in ['report', 'diff', 'baseline', 'orphans']:
            schema = json.loads((ROOT / f'docs/{name}.schema.json').read_text())
            Draft202012Validator.check_schema(schema)
            self.assertEqual(schema['$id'],
                             f'https://raw.githubusercontent.com/theinfosecguy/volhint/main/docs/{name}.schema.json')
            self.validators[name] = Draft202012Validator(schema)
        self.baseline = {
            'schema_version': 3, 'actual_mounts_requested': True,
            'project_name': 'fixture', 'daemon_id': 'fixture-daemon',
            'services': [{'service': 'db', 'context': {
                'image': 'fixture:1', 'image_id': 'sha256:fixture', 'image_volumes': ['/data'],
                'volumes_from': ['source:ro'], 'configured_mounts': [{
                    'kind': 'volume', 'source': 'data', 'resolved_source': 'fixture_data',
                    'target': '/data', 'read_only': False, 'subpath': 'tree',
                }], 'observed_containers': [{'image': 'sha256:fixture', 'mounts': [{
                    'kind': 'volume', 'source': 'anonymous', 'target': '/data',
                    'read_only': False, 'classification': 'anonymous_volume', 'subpath': 'tree',
                }]}]}, 'warnings': [{'code': 'VH005', 'target': '/data', 'count': 1}]}],
        }
        self.orphans = {'schema_version': 1, 'complete': False, 'project_name': 'fixture',
                        'daemon_id': 'fixture-daemon', 'candidate_count': 2,
                        'orphans': ['anonymous'], 'uncertainties': ['One volume could not be assessed.']}

    def test_comparison_schema_covers_each_evidence_shape(self):
        values = {
            'copied_file': {'kind': 'config', 'source': 'entry'},
            'project': 'fixture', 'image_volume': '/data', 'container_image': 'sha256:fixture',
            'service': {'image': 'fixture:1', 'image_id': 'sha256:fixture', 'volumes_from': []},
            'configured_mount': {'type': 'bind', 'source': '/host', 'resolved_source': None,
                                 'read_only': None, 'declaration': {'kind': 'secret', 'source': 'entry'}},
            'observed_mount': {'type': 'volume', 'source': 'anonymous',
                               'classification': 'anonymous_volume', 'read_only': False, 'subpath': 'tree'},
        }
        report = {'schema_version': 1, 'complete': True, 'changes': [], 'uncertainties': []}
        for area, value in values.items():
            for kind, before, after in [('added', None, value), ('removed', value, None),
                                         ('changed', value, value)]:
                change = {'kind': kind, 'area': area, 'service': 'db', 'container': None,
                          'target': None, 'before': before, 'after': after}
                report['changes'] = [change]
                self.validators['diff'].validate(report)
        for mutate in [lambda r: r.update(schema_version=True),
                       lambda r: r['changes'][0].update(kind='other'),
                       lambda r: r['changes'][0].update(area='other'),
                       lambda r: r['changes'][0].update(before=None),
                       lambda r: r['changes'][0]['after'].update(read_only=0)]:
            invalid = copy.deepcopy(report)
            mutate(invalid)
            self.assertFalse(self.validators['diff'].is_valid(invalid))

    def test_baseline_schema_preserves_distinct_context_and_mount_fields(self):
        self.validators['baseline'].validate(self.baseline)
        for mutate in [lambda r: r.update(schema_version=1),
                       lambda r: r['services'][0]['warnings'][0].update(code='CSA005'),
                       lambda r: r['services'][0]['warnings'][0].update(count=0),
                       lambda r: r['services'][0]['context'].update(image_id=None),
                       lambda r: r['services'][0]['context']['configured_mounts'][0].update(type='volume'),
                       lambda r: r['services'][0]['context']['configured_mounts'][0].update(read_only=0)]:
            invalid = copy.deepcopy(self.baseline)
            mutate(invalid)
            self.assertFalse(self.validators['baseline'].is_valid(invalid))

    def test_copied_file_metadata_has_no_payload_fields(self):
        entry = {'declaration': {'kind': 'config', 'source': 'entry'}, 'target': '/entry'}
        self.baseline['services'][0]['context']['copied_files'] = [entry]
        self.validators['baseline'].validate(self.baseline)
        for key in ['content', 'environment', 'hash']:
            invalid = copy.deepcopy(self.baseline)
            invalid['services'][0]['context']['copied_files'][0][key] = 'PRIVATE_VALUE'
            self.assertFalse(self.validators['baseline'].is_valid(invalid))

    def test_orphan_schema_accepts_partial_evidence_and_rejects_wrong_types(self):
        self.validators['orphans'].validate(self.orphans)
        for mutate in [lambda r: r.update(candidate_count=-1),
                       lambda r: r.update(candidate_count=True),
                       lambda r: r.update(complete='false'),
                       lambda r: r.update(orphans=['anonymous', 'anonymous']),
                       lambda r: r.update(uncertainties=[1])]:
            invalid = copy.deepcopy(self.orphans)
            mutate(invalid)
            self.assertFalse(self.validators['orphans'].is_valid(invalid))

    @unittest.skipUnless(os.environ.get('VOLHINT_BINARY'), 'set VOLHINT_BINARY to validate actual CLI output')
    def test_actual_copied_file_audit_baseline_and_changes_match_schemas(self):
        with tempfile.TemporaryDirectory(prefix='copied-schema-') as temporary:
            directory = Path(temporary)
            compose = json.loads((ROOT / 'tests/fixtures/shadowed-compose.json').read_text())
            compose['services']['db']['configs'] = ['settings']
            compose['services']['db']['secrets'] = ['token']
            compose['configs'] = {'settings': {'content': 'PRIVATE_CONTENT'}}
            compose['secrets'] = {'token': {'environment': 'PRIVATE_ENVIRONMENT'}}
            source = directory / 'compose.json'
            source.write_text(json.dumps(compose))
            output = subprocess.run([os.environ['VOLHINT_BINARY'], '--compose', str(source), '--images',
                                     str(ROOT / 'tests/fixtures/images.json'), '--containers',
                                     str(ROOT / 'tests/fixtures/shadowed-containers.json'), '--json'],
                                    capture_output=True, timeout=30)
            self.assertEqual(output.returncode, 1, output.stderr)
            self.assertNotIn(b'PRIVATE_', output.stdout + output.stderr)
            before = json.loads(output.stdout)
            self.validators['report'].validate(before)
            self.assertEqual(len(before['services'][0]['copied_files']), 2)
            before_path, after_path = directory / 'before.json', directory / 'after.json'
            before_path.write_text(json.dumps(before))
            output = subprocess.run([os.environ['VOLHINT_BINARY'], 'baseline', str(before_path)],
                                    capture_output=True, timeout=30)
            self.assertEqual(output.returncode, 0, output.stderr)
            baseline = json.loads(output.stdout)
            self.validators['baseline'].validate(baseline)
            self.assertEqual(baseline['services'][0]['context']['copied_files'],
                             before['services'][0]['copied_files'])
            baseline_path = directory / 'reviewed.json'
            baseline_path.write_text(json.dumps(baseline))
            output = subprocess.run([os.environ['VOLHINT_BINARY'], '--compose', str(source), '--images',
                                     str(ROOT / 'tests/fixtures/images.json'), '--containers',
                                     str(ROOT / 'tests/fixtures/shadowed-containers.json'),
                                     '--baseline', str(baseline_path), '--json'], capture_output=True, timeout=30)
            self.assertEqual(output.returncode, 0, output.stderr)
            reviewed = json.loads(output.stdout)
            self.validators['report'].validate(reviewed)
            self.assertTrue(all(finding.get('baseline_status') == 'reviewed'
                                for finding in reviewed['findings'] if finding['level'] == 'warning'))
            after = copy.deepcopy(before)
            after['services'][0]['copied_files'][0]['declaration']['source'] = 'renamed'
            after_path.write_text(json.dumps(after))
            for output_format in ['--json', '--sarif']:
                output = subprocess.run([os.environ['VOLHINT_BINARY'], 'diff', str(before_path),
                                         str(after_path), output_format], capture_output=True, timeout=30)
                self.assertEqual(output.returncode, 1, output.stderr)
                result = json.loads(output.stdout)
                if output_format == '--json':
                    self.validators['diff'].validate(result)
                    self.assertEqual([change['area'] for change in result['changes']], ['copied_file'])
                elif os.environ.get('SARIF_SCHEMA_PATH'):
                    Draft7Validator(json.loads(Path(os.environ['SARIF_SCHEMA_PATH']).read_text())).validate(result)

    @unittest.skipUnless(os.environ.get('VOLHINT_BINARY'), 'set VOLHINT_BINARY to validate actual CLI output')
    def test_actual_diff_and_baseline_output_matches_schemas_and_sarif(self):
        with tempfile.TemporaryDirectory(prefix='output-schema-') as temporary:
            directory = Path(temporary)
            output = subprocess.run([os.environ['VOLHINT_BINARY'], '--compose',
                                     str(ROOT / 'tests/fixtures/shadowed-compose.json'), '--images',
                                     str(ROOT / 'tests/fixtures/images.json'), '--containers',
                                     str(ROOT / 'tests/fixtures/shadowed-containers.json'), '--json'],
                                    capture_output=True, timeout=30)
            self.assertEqual(output.returncode, 1, output.stderr)
            before = json.loads(output.stdout)
            before_path, after_path = directory / 'before.json', directory / 'after.json'
            before_path.write_text(json.dumps(before))
            after = copy.deepcopy(before)
            after['services'][0]['configured_mounts'][0]['source'] = '/host/changed'
            after_path.write_text(json.dumps(after))
            cases = [('baseline', [str(before_path)], 0),
                     ('diff', [str(before_path), str(after_path), '--json'], 1)]
            for name, arguments, expected in cases:
                output = subprocess.run([os.environ['VOLHINT_BINARY'], name, *arguments],
                                        capture_output=True, timeout=30)
                self.assertEqual(output.returncode, expected, output.stderr)
                self.validators[name].validate(json.loads(output.stdout))
            if os.environ.get('SARIF_SCHEMA_PATH'):
                validator = Draft7Validator(json.loads(Path(os.environ['SARIF_SCHEMA_PATH']).read_text()))
                output = subprocess.run([os.environ['VOLHINT_BINARY'], 'diff', str(before_path),
                                         str(after_path), '--sarif'], capture_output=True, timeout=30)
                self.assertEqual(output.returncode, 1, output.stderr)
                validator.validate(json.loads(output.stdout))
                output = subprocess.run([os.environ['VOLHINT_BINARY'], 'diff', str(before_path),
                                         str(before_path), '--sarif'], capture_output=True, timeout=30)
                self.assertEqual(output.returncode, 0, output.stderr)
                identical = json.loads(output.stdout)
                validator.validate(identical)
                self.assertEqual(len(identical['runs'][0]['artifacts']), 1)
            if os.name == 'posix':
                docker = directory / 'docker-fixture'
                docker.write_text(f'#!{sys.executable}\n' + """import json, sys
args = sys.argv[1:]
if args == ['info', '--format', '{{.ID}}']:
    print('fixture-daemon')
elif args[:3] == ['volume', 'inspect', '--']:
    print(json.dumps([{'Name': args[3]}]))
elif args[:3] == ['ps', '--all', '--quiet']:
    print('')
else:
    sys.exit(99)
""")
                docker.chmod(0o700)
                before['daemon_id'] = 'fixture-daemon'
                before_path.write_text(json.dumps(before))
                for output_format in ['--json', '--sarif']:
                    output = subprocess.run([os.environ['VOLHINT_BINARY'], 'orphans', str(before_path),
                                             '--docker', str(docker), output_format],
                                            capture_output=True, timeout=30)
                    self.assertEqual(output.returncode, 1, output.stderr)
                    if output_format == '--json':
                        self.validators['orphans'].validate(json.loads(output.stdout))
                    elif os.environ.get('SARIF_SCHEMA_PATH'):
                        validator.validate(json.loads(output.stdout))


if __name__ == '__main__':
    unittest.main()
