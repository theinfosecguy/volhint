"""Daemon-free regressions for the offline stress runner."""
import copy
import importlib.util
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

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'stress_offline.py'
spec = importlib.util.spec_from_file_location('offline_stress', SCRIPT)
stress = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stress)


class StressTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='stress-unit-')
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.inputs = stress.inputs(1, 1)
        self.report = {
            'schema_version': 2, 'tool_version': '0.1.0', 'project_name': self.inputs['compose']['name'], 'daemon_id': None, 'complete': True, 'actual_mounts_requested': True, 'findings': [],
            'services': [{'service': 'service-0', 'image': 'offline-stress:image-0',
                          'image_id': self.inputs['containers'][0]['Image'],
                          'image_volumes': ['/data/p0'],
                          'configured_mounts': copy.deepcopy(self.inputs['compose']['services']['service-0']['volumes']),
                          'containers': [{'id': self.inputs['containers'][0]['Id'],
                                          'name': '/offline-stress-service-0-1',
                                          'image': self.inputs['containers'][0]['Image'],
                                          'mounts': [{'type': 'bind', 'source': '/host/service-0/p0',
                                                      'target': '/data/p0', 'classification': 'bind',
                                                      'read_only': False}]}]}],
        }

    def test_inventory_requires_all_supplied_evidence(self):
        self.assertEqual(stress.validate_report(self.report, self.inputs)['observed_mounts_verified'], 1)
        for mutate in [lambda r: r.update(schema_version=True), lambda r: r.update(complete=False),
                       lambda r: r.update(tool_version=None),
                       lambda r: r.update(project_name='other'),
                       lambda r: r.update(daemon_id='unexpected'),
                       lambda r: r['services'][0]['containers'][0]['mounts'][0].update(kind='bind'),
                       lambda r: r['services'].clear(),
                       lambda r: r['services'][0].update(image_id='wrong'),
                       lambda r: r['services'][0]['image_volumes'].clear(),
                       lambda r: r['services'][0]['configured_mounts'][0].update(source='/wrong'),
                       lambda r: r['services'][0]['configured_mounts'][0].update(read_only=0),
                       lambda r: r['services'][0]['containers'][0].update(id='wrong'),
                       lambda r: r['services'][0]['containers'][0].update(image='wrong'),
                       lambda r: r['services'][0]['containers'][0]['mounts'][0].update(read_only=0),
                       lambda r: r['services'][0]['containers'][0]['mounts'][0].pop('read_only'),
                       lambda r: r['services'][0]['containers'][0]['mounts'].append(
                           r['services'][0]['containers'][0]['mounts'][0])]:
            invalid = copy.deepcopy(self.report)
            mutate(invalid)
            with self.assertRaises(ValueError):
                stress.validate_report(invalid, self.inputs)

    def test_unicode_escaped_secret_cannot_pass(self):
        self.report['unexpected'] = stress.SECRET
        escaped = ''.join(f'\\u{ord(character):04x}' for character in stress.SECRET)
        encoded = json.dumps(self.report).replace(stress.SECRET, escaped).encode()
        self.assertNotIn(stress.SECRET.encode(), encoded)

        def fake_auditor(_command, stdout, _stderr):
            stdout.write(encoded)
            return 0

        with patch.object(stress, 'run_auditor', fake_auditor):
            result = stress.run_case(Path('unused'), 'escaped-secret', 1, 1)
        self.assertEqual(result['status'], 'failed')
        self.assertIn('decoded report', result['error'])

    def child_program(self, leader_sleep):
        ready, marker = self.directory / 'ready', self.directory / 'marker'
        child = (f'from pathlib import Path; import time; Path({str(ready)!r}).write_text("ready"); '
                 f'time.sleep(.8); Path({str(marker)!r}).write_text("survived")')
        return (f'import os,subprocess,sys,time; from pathlib import Path; '
                f'Path({str(self.directory / "auditor-pid")!r}).write_text(str(os.getpid())); '
                f'subprocess.Popen([sys.executable,"-c",{child!r}]); deadline=time.monotonic()+3\n'
                f'while not Path({str(ready)!r}).exists() and time.monotonic()<deadline: time.sleep(.01)\n'
                f'time.sleep({leader_sleep})\n')

    @unittest.skipUnless(os.name == 'posix', 'Unix process-group cleanup')
    def test_exited_leader_does_not_leave_its_descendant(self):
        with tempfile.TemporaryFile() as output:
            code = stress.run_auditor([sys.executable, '-c', self.child_program(0)], output, output, deadline=4)
        self.assertEqual(code, 0)
        self.assertTrue((self.directory / 'ready').exists())
        time.sleep(1)
        self.assertFalse((self.directory / 'marker').exists())

    @unittest.skipUnless(sys.platform == 'linux' and hasattr(os, 'pidfd_open'), 'Linux pidfd cleanup')
    def test_sigterm_cleans_up_the_auditor_and_descendant(self):
        fake = self.directory / 'auditor'
        fake.write_text(f'#!{sys.executable}\n' + self.child_program(60))
        fake.chmod(0o700)
        process = subprocess.Popen(
            [sys.executable, '-O', str(SCRIPT), '--audit', str(fake), '--services', '1', '--mounts', '1'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
            env=dict(os.environ, STRESS_TEST_DIRECTORY=str(self.directory)))
        auditor_fd = None
        owned = False
        try:
            deadline = time.monotonic() + 4
            while not (self.directory / 'ready').exists() and time.monotonic() < deadline:
                time.sleep(.01)
            self.assertTrue((self.directory / 'ready').exists())
            pid = int((self.directory / 'auditor-pid').read_text())
            auditor_fd = os.pidfd_open(pid)
            marker = b'STRESS_TEST_DIRECTORY=' + os.fsencode(self.directory)
            owned = marker in Path(f'/proc/{pid}/environ').read_bytes().split(b'\0')
            self.assertTrue(owned, 'The auditor cleanup handle must belong to this test')
            process.send_signal(signal.SIGTERM)
            _, stderr = process.communicate(timeout=4)
            self.assertEqual(process.returncode, 130)
            self.assertEqual(stderr, b'')
            time.sleep(1)
            self.assertFalse((self.directory / 'marker').exists())
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.communicate(timeout=4)
            if auditor_fd is not None:
                try:
                    if owned:
                        signal.pidfd_send_signal(auditor_fd, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                finally:
                    os.close(auditor_fd)


if __name__ == '__main__':
    unittest.main()
