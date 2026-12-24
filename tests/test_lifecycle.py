"""Daemon-free regressions for the manual lifecycle test runner."""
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


SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'test_live.py'
spec = importlib.util.spec_from_file_location('lifecycle_runner', SCRIPT)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


def fake_docker(mode, args):
    if args[:2] == ['volume', 'rm']:
        return 1
    if args[:2] in (['volume', 'inspect'], ['image', 'inspect']):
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
