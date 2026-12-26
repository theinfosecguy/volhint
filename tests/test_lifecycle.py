"""Daemon-free regressions for the manual lifecycle test runner."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'test_live.py'
spec = importlib.util.spec_from_file_location('lifecycle_runner', SCRIPT)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


def workflow_report():
    services, findings = [], []
    for name, code in [('anonymous', 'VH003'), ('shadow', 'VH002')]:
        mount = {'type': 'volume', 'source': f'{name}-volume', 'target': '/data/db',
                 'classification': 'anonymous_volume', 'read_only': False}
        services.append({'service': name, 'image': 'fixture:1', 'image_id': 'sha256:fixture',
                         'image_volumes': ['/data/db'],
                         'configured_mounts': [{'type': 'volume', 'target': '/data/db', 'read_only': False}],
                         'containers': [{'id': f'old-{name}', 'name': f'/fixture-{name}-1',
                                         'image': 'sha256:fixture', 'mounts': [mount]}]})
        findings.append({'service': name, 'code': code, 'level': 'warning',
                         'target': '/data/db', 'message': 'Fixture warning'})
    return {'schema_version': 5, 'tool_version': '0.2.0', 'project_name': 'fixture',
            'daemon_id': 'fixture-daemon', 'complete': True, 'actual_mounts_requested': True,
            'services': services, 'findings': findings}


class WorkflowOracleUnitTests(unittest.TestCase):
    def test_unit_copied_file_intent_only_reopens_related_warning(self):
        for target, new in [('/entry', 0), ('/data/db', 1)]:
            before = workflow_report()
            before['services'][0]['copied_files'] = [{
                'declaration': {'kind': 'config', 'source': 'entry'}, 'target': target}]
            after = json.loads(json.dumps(before))
            after['services'][0]['copied_files'][0]['declaration']['source'] = 'renamed'
            self.assertEqual(runner.expected_baseline_summary(before, after)['new_warnings'], new)
            with self.assertRaises(AssertionError):
                runner.expected_comparison(before, after)

    def test_unit_container_identity_changes_do_not_change_storage(self):
        before = workflow_report()
        after = json.loads(json.dumps(before))
        for service in after['services']:
            service['containers'][0].update(id='new-id', name='/renamed-container')
        self.assertEqual(runner.expected_baseline_summary(before, after), {
            'existing_warnings': 2, 'new_warnings': 0, 'stale_warnings': 0})
        self.assertEqual(runner.expected_comparison(before, after), {
            'schema_version': 1, 'complete': True, 'changes': [], 'uncertainties': []})

    def test_unit_legacy_kind_matches_canonical_type_and_alias_ambiguity_fails(self):
        before = workflow_report()
        legacy = json.loads(json.dumps(before))
        legacy['schema_version'] = 1
        for service in legacy['services']:
            mount = service['containers'][0]['mounts'][0]
            mount['kind'] = mount.pop('type')
        self.assertEqual(runner.expected_comparison(legacy, before)['changes'], [])
        self.assertEqual(runner.expected_baseline_summary(legacy, before)['existing_warnings'], 2)
        mount['type'] = mount['kind']
        with self.assertRaises(AssertionError):
            runner.service_storage(legacy['services'][-1])

    def test_unit_reused_volume_classification_preserves_logical_review(self):
        before = workflow_report()
        after = json.loads(json.dumps(before))
        for service in after['services']:
            service['containers'][0]['id'] = f"new-{service['service']}"
            service['containers'][0]['mounts'][0]['classification'] = 'explicit_or_reused_volume'
        self.assertEqual(runner.expected_baseline_summary(before, after), {
            'existing_warnings': 2, 'new_warnings': 0, 'stale_warnings': 0})
        expected = []
        for name in ['anonymous', 'shadow']:
            old = {'type': 'volume', 'source': f'{name}-volume',
                   'classification': 'anonymous_volume', 'read_only': False}
            expected.append({'kind': 'changed', 'area': 'observed_mount', 'service': name,
                             'container': f'/fixture-{name}-1', 'target': '/data/db',
                             'before': old, 'after': dict(old, classification='explicit_or_reused_volume')})
        self.assertEqual(runner.expected_comparison(before, after), {
            'schema_version': 1, 'complete': True, 'changes': expected, 'uncertainties': []})

    def test_unit_declared_file_identity_only_reopens_related_warning(self):
        for target, new in [('/run/secrets/token', 0), ('/data', 1)]:
            before = workflow_report()
            service = before['services'][0]
            if target == '/data':
                service['configured_mounts'] = []
                before['findings'][0]['code'] = 'VH002'
            service['configured_mounts'].append({
                'type': 'bind', 'source': '/host/token', 'target': target,
                'read_only': True, 'declaration': {'kind': 'secret', 'source': 'token'}})
            after = json.loads(json.dumps(before))
            after['services'][0]['configured_mounts'][-1]['declaration']['source'] = 'renamed'
            self.assertEqual(runner.expected_baseline_summary(before, after), {
                'existing_warnings': 2 - new, 'new_warnings': new, 'stale_warnings': new})
            with self.assertRaises(AssertionError):
                runner.expected_comparison(before, after)

    def test_unit_configured_subpath_and_inheritance_changes_require_review(self):
        before = workflow_report()
        before['services'][0]['configured_mounts'][0].update(
            source='data', resolved_source='fixture_data', volume={'subpath': 'one'})
        before['services'][0]['containers'][0]['mounts'][0]['subpath'] = 'one'
        before['services'][0]['volumes_from'] = ['source:ro', 'other:rw']
        for field in ['configured_subpath', 'volumes_from', 'inheritance_order']:
            with self.subTest(field=field):
                after = json.loads(json.dumps(before))
                service = after['services'][0]
                if field == 'configured_subpath':
                    service['configured_mounts'][0]['volume']['subpath'] = 'two'
                elif field == 'volumes_from':
                    service['volumes_from'] = ['source:rw', 'other:rw']
                else:
                    service['volumes_from'].reverse()
                self.assertEqual(runner.expected_baseline_summary(before, after), {
                    'existing_warnings': 1, 'new_warnings': 1, 'stale_warnings': 1})
                with self.assertRaises(AssertionError):
                    runner.expected_comparison(before, after)

    def test_unit_known_observed_subpath_changes_create_diff_and_new_warning(self):
        for previous in ['', 'one']:
            with self.subTest(previous=previous):
                before = workflow_report()
                before['services'][0]['containers'][0]['mounts'][0]['subpath'] = previous
                after = json.loads(json.dumps(before))
                after['services'][0]['containers'][0]['mounts'][0]['subpath'] = 'two'
                self.assertEqual(runner.expected_baseline_summary(before, after), {
                    'existing_warnings': 1, 'new_warnings': 1, 'stale_warnings': 1})
                old = {'type': 'volume', 'source': 'anonymous-volume',
                       'classification': 'anonymous_volume', 'read_only': False}
                if previous:
                    old['subpath'] = previous
                self.assertEqual(runner.expected_comparison(before, after), {
                    'schema_version': 1, 'complete': True, 'uncertainties': [], 'changes': [{
                        'kind': 'changed', 'area': 'observed_mount', 'service': 'anonymous',
                        'container': '/fixture-anonymous-1', 'target': '/data/db',
                        'before': old, 'after': dict(old, subpath='two'),
                    }]})

    def test_unit_missing_and_empty_subpaths_preserve_root_context(self):
        before = workflow_report()
        after = json.loads(json.dumps(before))
        after['services'][0]['containers'][0]['mounts'][0]['subpath'] = ''
        self.assertEqual(runner.expected_baseline_summary(before, after)['existing_warnings'], 2)
        self.assertEqual(runner.expected_comparison(before, after)['changes'], [])
        after['services'][0]['containers'][0]['mounts'][0]['subpath'] = 'one'
        with self.assertRaisesRegex(AssertionError, 'subpath evidence is missing'):
            runner.expected_comparison(before, after)

    def test_unit_changed_source_or_expected_metadata_requires_review(self):
        before = workflow_report()
        for field, value in [('read_only', True),
                             ('type', 'bind'), ('target', '/new')]:
            with self.subTest(field=field):
                after = json.loads(json.dumps(before))
                after['services'][0]['containers'][0]['mounts'][0][field] = value
                if field == 'target':
                    after['complete'] = False
                    after['findings'].append({'service': 'anonymous', 'code': 'VH006',
                        'level': 'unknown', 'target': '/data/db', 'message': 'Expected mount absent'})
                self.assertEqual(runner.expected_baseline_summary(before, after), {
                    'existing_warnings': 1, 'new_warnings': 1, 'stale_warnings': 1})
                self.assertTrue(runner.expected_comparison(before, after)['changes'])
        for field, value in [('image', 'fixture:2')]:
            with self.subTest(field=field):
                after = json.loads(json.dumps(before))
                after['services'][0][field] = value
                self.assertEqual(runner.expected_baseline_summary(before, after)['new_warnings'], 1)
                with self.assertRaises(AssertionError):
                    runner.expected_comparison(before, after)

    def test_unit_subpaths_and_inheritance_remain_in_review_context(self):
        before = workflow_report()
        service = before['services'][0]
        service['configured_mounts'][0].update(
            source='data', resolved_source='engine-data', volume={'subpath': 'one'})
        service['containers'][0]['mounts'][0].update(
            source='engine-data', classification='named_volume', subpath='one')
        after = json.loads(json.dumps(before))
        after['services'][0]['containers'][0]['mounts'][0]['subpath'] = 'two'
        self.assertEqual(runner.expected_baseline_summary(before, after)['new_warnings'], 1)
        self.assertEqual(runner.expected_comparison(before, after)['changes'][0]['after']['subpath'], 'two')
        after = json.loads(json.dumps(before))
        after['services'][0]['volumes_from'] = ['source:ro']
        self.assertEqual(runner.expected_baseline_summary(before, after)['new_warnings'], 1)
        with self.assertRaises(AssertionError):
            runner.expected_comparison(before, after)


    def test_unit_renewal_rebuild_and_preflight_preserve_logical_warnings(self):
        before = workflow_report()
        after = json.loads(json.dumps(before))
        for service in after['services']:
            service['image_id'] = 'sha256:rebuilt'
            service['containers'][0]['image'] = 'sha256:rebuilt'
            service['containers'][0]['mounts'][0]['source'] = 'renewed-cache'
        self.assertEqual(runner.expected_baseline_summary(before, after), {
            'existing_warnings': 2, 'new_warnings': 0, 'stale_warnings': 0})
        before['actual_mounts_requested'] = False
        for service in before['services']:
            service['containers'] = []
        self.assertEqual(runner.expected_baseline_summary(before, after)['existing_warnings'], 2)
        after['complete'] = False
        self.assertEqual(runner.expected_baseline_summary(before, after)['existing_warnings'], 2)

    def test_unit_unrelated_mount_and_unknown_service_preserve_reviews(self):
        before = workflow_report()
        after = json.loads(json.dumps(before))
        after['services'][0]['configured_mounts'].append({
            'type': 'bind', 'source': '/host/logs', 'target': '/logs', 'read_only': False})
        after['complete'] = False
        after['findings'].append({'service': 'aux', 'code': 'VH004', 'level': 'unknown',
                                  'target': None, 'message': 'Missing auxiliary image'})
        self.assertEqual(runner.expected_baseline_summary(before, after), {
            'existing_warnings': 2, 'new_warnings': 0, 'stale_warnings': 0})
        after['findings'][-1]['service'] = 'anonymous'
        self.assertEqual(runner.expected_baseline_summary(before, after), {
            'existing_warnings': 1, 'new_warnings': 1, 'stale_warnings': 1})

    def test_unit_named_bind_and_image_mismatch_drift_requires_review(self):
        before = workflow_report()
        for kind, source, classification in [('bind', '/host/data', 'bind'),
                                               ('volume', 'named_data', 'named_volume')]:
            with self.subTest(kind=kind):
                left = json.loads(json.dumps(before))
                service = left['services'][0]
                service['configured_mounts'][0].update(type=kind, source=source)
                if kind == 'volume':
                    service['configured_mounts'][0]['resolved_source'] = source
                service['containers'][0]['mounts'][0].update(type=kind, source=source, classification=classification)
                after = json.loads(json.dumps(left))
                after['services'][0]['containers'][0]['mounts'][0]['source'] = source + '-changed'
                self.assertEqual(runner.expected_baseline_summary(left, after)['new_warnings'], 1)
        before['findings'][0].update(code='VH005', target=None)
        after = json.loads(json.dumps(before))
        after['services'][0]['containers'][0]['image'] = 'sha256:new-drift'
        self.assertEqual(runner.expected_baseline_summary(before, after)['new_warnings'], 1)

    def test_unit_resolved_drift_keeps_other_reviews_but_not_the_drift_warning(self):
        clean = workflow_report()
        drifted = json.loads(json.dumps(clean))
        drifted['services'][0]['containers'][0]['mounts'][0]['read_only'] = True
        reviewed = {'existing_warnings': 2, 'new_warnings': 0, 'stale_warnings': 0}
        reopened = {'existing_warnings': 1, 'new_warnings': 1, 'stale_warnings': 1}
        self.assertEqual(runner.expected_baseline_summary(drifted, clean), reviewed)
        self.assertEqual(runner.expected_baseline_summary(clean, drifted), reopened)
        for report in (clean, drifted):
            report['findings'][0]['code'] = 'VH005'
        self.assertEqual(runner.expected_baseline_summary(drifted, clean), reopened)

    def test_unit_targetless_warnings_reopen_when_inheritance_changes(self):
        before = workflow_report()
        before['findings'][0].update(code='VH005', target=None)
        before['services'][0]['volumes_from'] = ['source:rw']
        for references, new in [(['source:rw'], 0), (['other:rw'], 1), (['source:ro'], 1)]:
            with self.subTest(references=references):
                after = json.loads(json.dumps(before))
                after['services'][0]['volumes_from'] = references
                self.assertEqual(runner.expected_baseline_summary(before, after), {
                    'existing_warnings': 2 - new, 'new_warnings': new, 'stale_warnings': new})
        after = json.loads(json.dumps(before))
        after['services'][0]['configured_mounts'].append({
            'type': 'bind', 'source': '/host/logs', 'target': '/logs', 'read_only': False})
        self.assertEqual(runner.expected_baseline_summary(before, after), {
            'existing_warnings': 2, 'new_warnings': 0, 'stale_warnings': 0})

    def test_unit_comparison_rejects_inheritance_changes_without_image_ids(self):
        before = workflow_report()
        before['services'][0]['image_id'] = None
        before['services'][0]['volumes_from'] = ['source:rw']
        after = json.loads(json.dumps(before))
        self.assertEqual(runner.expected_comparison(before, after)['changes'], [])
        after['services'][0]['volumes_from'] = ['other:rw']
        with self.assertRaises(AssertionError):
            runner.expected_comparison(before, after)


def fake_docker(mode, args):
    if args[:2] == ['volume', 'rm']:
        return 1
    if args[:2] in (['volume', 'inspect'], ['image', 'inspect']):
        if args[2] == 'missing-base':
            print('Error response from daemon: No such image: missing-base', file=sys.stderr)
            return 1
        if args[2] == 'fixture-base':
            print(json.dumps([{'Id': 'sha256:base'}]))
            return 0
        print('authorization denied', file=sys.stderr)
        return 1
    if args[:2] == ['volume', 'ls']:
        if mode == 'volume-list-error':
            return 1
        if mode == 'volume-present':
            print('fixture-volume')
        return 0
    if args[:2] == ['image', 'ls']:
        if mode == 'image-list-error':
            return 1
        if mode == 'image-inspect-error':
            print('sha256:fixture')
        return 0
    if args[0] == 'ps':
        return 0
    raise RuntimeError(f'Unexpected fake Docker command: {args}')


def cleanup_worker(directory):
    experiment = runner.Experiment(Path(sys.executable), directory, 'fixture-base')
    experiment.setup = lambda: None
    experiment.compose = lambda *args, **kwargs: None
    experiment.snapshot = lambda stage: None
    experiment.transition = lambda *args: None

    def cleanup():
        (directory / 'cleanup-ready').write_text('ready')
        deadline = time.monotonic() + 2
        while not (directory / 'finish-cleanup').exists():
            if time.monotonic() >= deadline:
                raise RuntimeError('Cleanup test handshake timed out')
            time.sleep(.01)
        experiment.result['cleanup'] = {'complete': True}

    def interrupt(_signal, _frame):
        raise KeyboardInterrupt

    experiment.cleanup = cleanup
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, interrupt)
    status = experiment.run()
    restored = all(signal.getsignal(sig) is interrupt
                   for sig in (signal.SIGINT, signal.SIGTERM))
    (directory / 'handlers-restored').write_text(str(restored))
    return status


@unittest.skipUnless(os.name == 'posix', 'The lifecycle runner requires a Unix host')
class LifecycleTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='lifecycle-unit-')
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.experiment = runner.Experiment(Path(sys.executable), self.directory, 'fixture-base')

    def test_success_and_failed_command_status(self):
        result = self.experiment.call([sys.executable, '-c', 'print("ok")'])
        self.assertEqual((result.returncode, result.stdout), (0, 'ok\n'))
        command = [sys.executable, '-c', 'raise SystemExit(7)']
        with self.assertRaisesRegex(RuntimeError, 'Command failed with 7'):
            self.experiment.call(command)
        self.assertEqual(self.experiment.call(command, check=False).returncode, 7)

    def test_unit_workflows_use_saved_previous_report_and_live_baseline(self):
        previous, current = workflow_report(), workflow_report()
        for service in current['services']:
            service['containers'][0]['mounts'][0]['classification'] = 'explicit_or_reused_volume'
        previous_directory = self.experiment.art / 'previous'
        previous_directory.mkdir()
        runner.write_json(previous_directory / 'audit-live.json', previous)
        self.experiment.result['stages'].append({'stage': 'previous'})
        directory = self.experiment.art / 'current'
        directory.mkdir()
        runner.write_json(directory / 'audit-live.json', current)
        self.experiment.audit_env = {'UNIT': 'fixture'}
        summary = {'existing_warnings': 2, 'new_warnings': 0, 'stale_warnings': 0}
        reviewed = json.loads(json.dumps(current))
        for finding in reviewed['findings']:
            finding['baseline_status'] = 'reviewed'
        outputs = [({}, 0), (dict(reviewed, baseline_summary=summary), 0),
                   (runner.expected_comparison(previous, current), 1)]

        def command_result(command, **kwargs):
            self.assertEqual(kwargs, {'check': False, 'timeout': 20, 'env': {'UNIT': 'fixture'}})
            output, status = outputs.pop(0)
            return subprocess.CompletedProcess(command, status, json.dumps(output), '')

        with patch.object(self.experiment, 'call', side_effect=command_result) as call:
            result = self.experiment.workflows(directory, current)
        self.assertEqual([item.args[0][1:] for item in call.call_args_list], [
            ['baseline', str(previous_directory / 'audit-live.json')],
            ['--live', '-f', str(self.experiment.work / 'compose.json'), '--baseline',
             str(directory / 'reviewed.json'), '--json'],
            ['diff', str(previous_directory / 'audit-live.json'),
             str(directory / 'audit-live.json'), '--json']])
        self.assertEqual(result['baseline_summary'], summary)
        self.assertTrue(result['baseline_findings_retained'])
        self.assertEqual(json.loads((directory / 'workflows.json').read_text()), result)
        self.assertTrue((directory / 'reviewed.json').is_file())

    def test_snapshot_offline_audit_captures_minimal_daemon_context(self):
        (self.experiment.work / 'exact').mkdir()
        (self.experiment.work / 'exact/token').write_text('token')
        for index, operating_system in enumerate(['Docker Desktop', 'Ubuntu 24.04']):
            with self.subTest(operating_system=operating_system):
                metadata = {'OperatingSystem': operating_system}
                with patch.object(self.experiment, 'own_containers', return_value=[{}] * 5), \
                     patch.object(self.experiment, 'compose', return_value=subprocess.CompletedProcess([], 0, '{}', '')), \
                     patch.object(self.experiment, 'tokens', return_value={'bind': 'token'}), \
                     patch.object(self.experiment, 'docker', side_effect=[
                         subprocess.CompletedProcess([], 0, '[]', ''),
                         subprocess.CompletedProcess([], 0, json.dumps(metadata), '')]) as docker, \
                     patch.object(self.experiment, 'call', side_effect=RuntimeError('offline audit captured')) as call:
                    stage = f'daemon-context-{index}'
                    with self.assertRaisesRegex(RuntimeError, 'offline audit captured'):
                        self.experiment.snapshot(stage)
                self.assertEqual([item.args for item in docker.call_args_list], [
                    ('image', 'inspect', self.experiment.image),
                    ('info', '--format', '{"OperatingSystem":{{json .OperatingSystem}}}')])
                directory = self.experiment.art / stage
                self.assertEqual(json.loads((directory / 'daemon-info.json').read_text()), metadata)
                self.assertEqual(call.call_args.args[0], [str(self.experiment.audit),
                    '--compose', str(directory / 'compose.json'), '--images', str(directory / 'images.json'),
                    '--containers', str(directory / 'containers.json'),
                    '--daemon-info', str(directory / 'daemon-info.json'), '--json'])

    def test_snapshot_rejects_invalid_or_oversized_daemon_context(self):
        for index, output in enumerate(['{}', '{"OperatingSystem":42}',
                                        json.dumps({'OperatingSystem': 'x' * 65536})]):
            with self.subTest(index=index), \
                 patch.object(self.experiment, 'own_containers', return_value=[{}] * 5), \
                 patch.object(self.experiment, 'compose', return_value=subprocess.CompletedProcess([], 0, '{}', '')), \
                 patch.object(self.experiment, 'docker', side_effect=[
                     subprocess.CompletedProcess([], 0, '[]', ''),
                     subprocess.CompletedProcess([], 0, output, '')]), \
                 patch.object(self.experiment, 'call') as call:
                with self.assertRaises(AssertionError):
                    self.experiment.snapshot(f'invalid-daemon-context-{index}')
                call.assert_not_called()

    def test_timeout_stops_descendants(self):
        ready = self.directory / 'child-ready'
        marker = self.directory / 'orphan-marker'
        child = (f'import pathlib,time; pathlib.Path({str(ready)!r}).write_text("ready"); '
                 f'time.sleep(1); pathlib.Path({str(marker)!r}).write_text("survived")')
        parent = (f'import subprocess,sys,time; '
                  f'subprocess.Popen([sys.executable,"-c",{child!r}]); time.sleep(5)')
        with self.assertRaisesRegex(RuntimeError, 'timed out'):
            self.experiment.call([sys.executable, '-c', parent], timeout=.5)
        self.assertTrue(ready.exists(), 'The reproduction descendant must have started')
        time.sleep(.7)
        self.assertFalse(marker.exists(), 'A descendant survived the parent timeout')

    def test_cleanup_requires_confirmed_absence(self):
        for mode in ['volume-list-error', 'volume-present', 'image-list-error',
                     'image-inspect-error', 'confirmed-absent']:
            with self.subTest(mode=mode):
                experiment = runner.Experiment(Path(sys.executable), self.directory, 'fixture-base')
                experiment.volumes = {'fixture-volume'}
                experiment.image_allowed = True
                experiment.result['base_image_id'] = 'sha256:base'
                fake = [sys.executable, str(Path(__file__).resolve()), '--fake-docker', mode]
                with patch.object(runner, 'DOCKER', fake):
                    experiment.cleanup()
                cleanup = experiment.result['cleanup']
                self.assertEqual(cleanup['complete'], mode == 'confirmed-absent')
                if mode.endswith('error'):
                    self.assertTrue(cleanup['errors'])
                if mode == 'volume-present':
                    self.assertFalse(cleanup['captured_volumes_removed']['fixture-volume'])

    def test_unavailable_base_image_fails_clearly_without_cleanup_debt(self):
        fake = [sys.executable, str(Path(__file__).resolve()), '--fake-docker', 'confirmed-absent']
        for image, reason in [('missing-base', 'not available locally'),
                              ('denied-base', 'check Docker daemon access')]:
            with self.subTest(image=image):
                experiment = runner.Experiment(Path(sys.executable), self.directory, image)
                output = io.StringIO()
                with patch.object(runner, 'DOCKER', fake), contextlib.redirect_stdout(output):
                    status = experiment.run()
                summary = json.loads(output.getvalue())
                self.assertEqual((status, summary['status'], summary['stages_completed']),
                                 (1, 'failed', 0))
                self.assertIn(image, summary['error'])
                self.assertIn(reason, summary['error'])
                self.assertTrue(summary['cleanup_complete'])
                cleanup = json.loads((experiment.art / 'cleanup.json').read_text())
                self.assertEqual((cleanup['errors'], cleanup['base_image_retained']), ([], None))

    def test_interrupt_during_cleanup_writes_failed_result(self):
        process = subprocess.Popen(
            [sys.executable, str(Path(__file__).resolve()), '--cleanup-worker', str(self.directory)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
        try:
            deadline = time.monotonic() + 5
            while not (self.directory / 'cleanup-ready').exists() and time.monotonic() < deadline:
                time.sleep(.01)
            self.assertTrue((self.directory / 'cleanup-ready').exists(), 'Cleanup did not start')
            os.kill(process.pid, signal.SIGTERM)
            (self.directory / 'finish-cleanup').write_text('finish')
            stdout, stderr = process.communicate(timeout=5)
            self.assertEqual(process.returncode, 1, stdout + stderr)
            results = list(self.directory.glob('docker-live-*/result.json'))
            self.assertEqual(len(results), 1)
            result = json.loads(results[0].read_text())
            self.assertEqual(result['status'], 'failed')
            self.assertIn('Interrupted', result['error'])
            self.assertTrue(result['cleanup']['complete'])
            self.assertEqual((self.directory / 'handlers-restored').read_text(), 'True')
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.communicate(timeout=5)


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--fake-docker':
        raise SystemExit(fake_docker(sys.argv[2], sys.argv[3:]))
    if len(sys.argv) > 1 and sys.argv[1] == '--cleanup-worker':
        raise SystemExit(cleanup_worker(Path(sys.argv[2])))
    unittest.main()
