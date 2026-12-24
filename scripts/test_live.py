#!/usr/bin/env python3
"""Real, bounded Docker lifecycle checks using only this run's labeled resources."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import uuid


ROOT = Path(__file__).resolve().parents[1]
DOCKER = ['docker']
SERVICES = ['shadow', 'named', 'bind', 'anonymous', 'tmpfs']
LABEL = 'utility-stress-run'


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def canonical_report(report):
    value = json.loads(json.dumps(report))
    for service in value['services']:
        service['containers'].sort(key=lambda c: c['id'])
        for container in service['containers']:
            container['mounts'].sort(key=lambda m: (m['target'], m['kind'], m.get('source') or ''))
    return value


class Experiment:
    def __init__(self, audit, artifacts, base_image):
        self.run_id = uuid.uuid4().hex[:12]
        self.project = f'utility-stress-{self.run_id}'
        self.image = f'utility-stress-volume:{self.run_id}'
        self.art = artifacts / f'docker-live-{self.run_id}'
        self.base_image = base_image
        self.art.mkdir(parents=True, mode=0o700)
        self.work = self.art / 'work'
        self.work.mkdir(mode=0o700)
        self.audit = audit.resolve(strict=True)
        self.volumes = set()
        self.image_id = None
        self.image_allowed = False
        self.started = False
        self.deadline = time.monotonic() + 300
        self.cleanup_deadline = self.deadline + 60
        self.result = {
            'run_id': self.run_id, 'project': self.project, 'fixture_image': self.image,
            'auditor': str(self.audit),
            'auditor_sha256': hashlib.sha256(self.audit.read_bytes()).hexdigest(),
            'stages': [], 'status': 'running',
        }

    def call(self, command, *, check=True, timeout=30, cleanup=False, env=None):
        deadline = self.cleanup_deadline if cleanup else self.deadline
        timeout = min(timeout, max(0.1, deadline - time.monotonic()))
        started = time.monotonic()
        process = subprocess.Popen(command, text=True, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, env=env, start_new_session=True)
        try:
            stdout, stderr = process.communicate(timeout=timeout)
            result = subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
            record = {'command': command, 'exit_code': result.returncode,
                      'elapsed_seconds': time.monotonic() - started,
                      'stdout': result.stdout, 'stderr': result.stderr}
        except subprocess.TimeoutExpired as error:
            record = {'command': command, 'timeout_seconds': timeout,
                      'elapsed_seconds': time.monotonic() - started}
            with (self.art / 'commands.jsonl').open('a') as log:
                log.write(json.dumps(record) + '\n')
            raise RuntimeError(f'Bounded command timed out: {command[:3]}') from error
        finally:
            # Compose plugins can outlive the CLI process; stop its whole test-owned group.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.communicate(timeout=5)
        with (self.art / 'commands.jsonl').open('a') as log:
            log.write(json.dumps(record) + '\n')
        if check and result.returncode:
            raise RuntimeError(f'Command failed with {result.returncode}: {command[:3]}')
        return result

    def docker(self, *args, **kwargs):
        return self.call(DOCKER + list(args), **kwargs)

    def compose(self, *args, **kwargs):
        return self.docker('compose', '-p', self.project, '-f', str(self.work / 'compose.json'),
                           *args, **kwargs)

    def own_containers(self, *, cleanup=False):
        ids = self.docker('ps', '--all', '--quiet', '--filter',
                          f'label=com.docker.compose.project={self.project}',
                          cleanup=cleanup).stdout.split()
        if not ids:
            return []
        containers = json.loads(self.docker('container', 'inspect', *ids,
                                            cleanup=cleanup).stdout)
        for container in containers:
            labels = container['Config']['Labels']
            if (labels.get(LABEL) != self.run_id
                    or labels.get('com.docker.compose.project') != self.project
                    or container['Image'] != self.image_id):
                raise RuntimeError('Refusing resources without matching run ownership and image')
            self.volumes.update(m['Name'] for m in container['Mounts'] if m['Type'] == 'volume')
        return containers

    def setup(self):
        base = json.loads(self.docker('image', 'inspect', self.base_image).stdout)[0]
        self.result['base_image_id'] = base['Id']
        if (self.docker('image', 'ls', '--quiet', self.image).stdout.strip()
                or self.docker('ps', '--all', '--quiet', '--filter',
                               f'label=com.docker.compose.project={self.project}').stdout.strip()
                or f'{self.project}_stable' in self.docker('volume', 'ls', '--quiet', '--filter',
                                                         f'name={self.project}_stable').stdout.split()):
            raise RuntimeError('Refusing to reuse existing fixture resources')
        (self.work / 'parent').mkdir()
        (self.work / 'exact').mkdir()
        (self.work / 'Dockerfile').write_text(
            f'FROM {self.base_image}\nLABEL {LABEL}="{self.run_id}"\nVOLUME ["/data/db"]\n')
        self.image_allowed = True
        build = self.docker('build', '--pull=false', '--network=none', '-t', self.image,
                            str(self.work), timeout=90)
        (self.art / 'build.log').write_text(build.stdout + build.stderr)
        image = json.loads(self.docker('image', 'inspect', self.image).stdout)[0]
        assert image['Config']['Labels'].get(LABEL) == self.run_id
        self.image_id = image['Id']
        self.result['image_id'] = self.image_id
        self.result['docker_version'] = json.loads(self.docker('version', '--format', '{{json .}}').stdout)
        self.result['compose_version'] = self.docker('compose', 'version', '--short').stdout.strip()
        code = ("from pathlib import Path; import time,uuid; p=Path('/data/db/token'); "
                "p.write_text(p.read_text() if p.exists() else str(uuid.uuid4())); time.sleep(600)")
        mounts = {
            'shadow': [{'type': 'bind', 'source': str(self.work / 'parent'), 'target': '/data'}],
            'named': [{'type': 'volume', 'source': 'stable', 'target': '/data/db'}],
            'bind': [{'type': 'bind', 'source': str(self.work / 'exact'), 'target': '/data/db'}],
            'anonymous': [{'type': 'volume', 'target': '/data/db'}],
            'tmpfs': [{'type': 'tmpfs', 'target': '/data/db'}],
        }
        services = {name: {
            'image': self.image, 'command': ['python3', '-c', code],
            'network_mode': 'none', 'mem_limit': '64m', 'pids_limit': 16,
            'volumes': mounts[name], 'labels': {LABEL: self.run_id},
            'environment': {'FAKE_TEST_SECRET': f'stress-sentinel-{self.run_id}'},
        } for name in SERVICES}
        write_json(self.work / 'compose.json', {
            'name': self.project, 'services': services,
            'volumes': {'stable': {'labels': {LABEL: self.run_id}}},
        })
        self.audit_env = dict(os.environ)

    def tokens(self):
        tokens = {}
        deadline = min(self.deadline, time.monotonic() + 25)
        while len(tokens) < len(SERVICES) and time.monotonic() < deadline:
            for service in SERVICES:
                if service in tokens:
                    continue
                result = self.compose('exec', '-T', service, 'cat', '/data/db/token',
                                      check=False, timeout=4)
                if result.returncode == 0:
                    token = result.stdout.strip()
                    uuid.UUID(token)
                    tokens[service] = token
            if len(tokens) < len(SERVICES):
                time.sleep(0.1)
        assert len(tokens) == len(SERVICES), f'Tokens unavailable for {set(SERVICES) - tokens.keys()}'
        return tokens

    def snapshot(self, stage):
        directory = self.art / stage
        directory.mkdir()
        containers = self.own_containers()
        assert len(containers) == 5
        config = json.loads(self.compose('config', '--format', 'json').stdout)
        images = json.loads(self.docker('image', 'inspect', self.image).stdout)
        for name, data in [('compose', config), ('containers', containers), ('images', images)]:
            write_json(directory / f'{name}.json', data)
        tokens = self.tokens()
        assert not (self.work / 'parent/db/token').exists(), 'Parent bind unexpectedly received child token'
        assert (self.work / 'exact/token').read_text() == tokens['bind']
        audits = {}
        for mode, arguments in {
            'offline': ['--compose', str(directory / 'compose.json'), '--images',
                        str(directory / 'images.json'), '--containers', str(directory / 'containers.json')],
            'live': ['--live', '-f', str(self.work / 'compose.json')],
        }.items():
            result = self.call([str(self.audit), *arguments, '--json'], check=False,
                               timeout=20, env=self.audit_env)
            (directory / f'audit-{mode}.json').write_text(result.stdout)
            (directory / f'audit-{mode}.stderr').write_text(result.stderr)
            assert f'stress-sentinel-{self.run_id}' not in result.stdout + result.stderr
            assert result.returncode == 1, f'{stage} {mode}: expected warning status, got {result.returncode}'
            report = json.loads(result.stdout)
            assert report['complete'] is True
            assert {(f['service'], f['code'], f['level']) for f in report['findings']} == {
                ('shadow', 'CSA002', 'warning'), ('anonymous', 'CSA003', 'warning'),
                ('tmpfs', 'CSA100', 'info'),
            }, f'{stage} {mode}: unexpected/missing finding'
            audits[mode] = report
        assert canonical_report(audits['offline']) == canonical_report(audits['live']), f'{stage}: live/offline disagreement beyond mount order'
        mounts = {}
        for container in containers:
            service = container['Config']['Labels']['com.docker.compose.service']
            mount = next(m for m in container['Mounts'] if m['Destination'] == '/data/db')
            mounts[service] = {'container_id': container['Id'], 'type': mount['Type'],
                               'name': mount.get('Name'), 'source': mount.get('Source')}
        origins = {}
        for service in audits['live']['services']:
            origins[service['service']] = next(
                m['classification'] for m in service['containers'][0]['mounts'] if m['target'] == '/data/db')
        result = {'stage': stage, 'tokens': tokens, 'mounts': mounts,
                  'auditor_origins': origins, 'parent_host_directory_bypassed': True,
                  'audit_live_offline_semantically_equal': True, 'audit_complete': True}
        self.result['stages'].append(result)
        write_json(directory / 'summary.json', result)
        return result

    def transition(self, name, action, expected_anonymous_survival, expected_same_container):
        self.own_containers()
        previous = self.result['stages'][-1]
        action()
        current = self.snapshot(name)
        survived = {s: current['tokens'][s] == previous['tokens'][s] for s in SERVICES}
        expected = {'named': True, 'bind': True, 'tmpfs': False,
                    'shadow': expected_anonymous_survival, 'anonymous': expected_anonymous_survival}
        assert survived == expected, f'{name}: observed {survived}, expected {expected}'
        same_containers = {s: current['mounts'][s]['container_id'] == previous['mounts'][s]['container_id']
                           for s in SERVICES}
        assert all(v == expected_same_container for v in same_containers.values()), same_containers
        for service in ['shadow', 'anonymous']:
            same_volume = current['mounts'][service]['name'] == previous['mounts'][service]['name']
            assert same_volume == expected_anonymous_survival
            if name == 'force-recreate':
                assert current['auditor_origins'][service] == 'explicit_or_reused_volume', current
        current['survived_from_previous'] = survived
        current['same_container_from_previous'] = same_containers
        write_json(self.art / name / 'summary.json', current)

    def cleanup(self):
        self.cleanup_deadline = time.monotonic() + 60
        cleanup = {'project': self.project, 'errors': []}
        try:
            if self.started:
                self.own_containers(cleanup=True)
                result = self.compose('down', '--volumes', '--remove-orphans', '--timeout', '5',
                                      check=False, timeout=30, cleanup=True)
                if result.returncode:
                    cleanup['errors'].append('compose down failed')
            removed = {}
            for name in sorted(self.volumes):
                self.docker('volume', 'rm', name, check=False, cleanup=True)
                remaining_names = self.docker('volume', 'ls', '--quiet', '--filter',
                                              f'name={name}', cleanup=True).stdout.split()
                removed[name] = name not in remaining_names
            cleanup['captured_volumes_removed'] = removed
            remaining = self.docker('ps', '--all', '--quiet', '--filter',
                                    f'label=com.docker.compose.project={self.project}', cleanup=True).stdout.split()
            cleanup['fixture_containers_remaining'] = remaining
            image_exists = self.docker('image', 'ls', '--quiet', self.image, cleanup=True).stdout.strip()
            if image_exists and self.image_allowed:
                inspected = json.loads(self.docker('image', 'inspect', self.image, cleanup=True).stdout)[0]
                if inspected['Config']['Labels'].get(LABEL) != self.run_id:
                    raise RuntimeError('Refusing unowned image removal')
                self.docker('image', 'rm', self.image, check=False, cleanup=True)
            cleanup['fixture_image_removed'] = not self.docker('image', 'ls', '--quiet', self.image,
                                                               cleanup=True).stdout.strip()
            base = self.docker('image', 'inspect', self.base_image, cleanup=True)
            cleanup['base_image_retained'] = json.loads(base.stdout)[0]['Id'] == self.result['base_image_id']
            cleanup['complete'] = (not remaining and all(removed.values()) and
                                   cleanup['fixture_image_removed'] and cleanup['base_image_retained'] and
                                   not cleanup['errors'])
        except Exception as error:
            cleanup['errors'].append(str(error))
            cleanup['complete'] = False
        write_json(self.art / 'cleanup.json', cleanup)
        self.result['cleanup'] = cleanup

    def run(self):
        try:
            self.setup()
            self.started = True
            self.compose('up', '-d', '--no-build', '--pull', 'never', timeout=45)
            self.snapshot('initial')
            self.transition('restart', lambda: self.compose('restart', '--timeout', '5'), True, True)
            self.transition('force-recreate', lambda: self.compose('up', '-d', '--no-build', '--pull', 'never',
                                                                  '--force-recreate'), True, False)
            self.transition('renew-anon-volumes', lambda: self.compose('up', '-d', '--no-build', '--pull', 'never',
                                                                      '--force-recreate', '--renew-anon-volumes'), False, False)
            self.compose('down', '--timeout', '5')
            self.transition('down-up', lambda: self.compose('up', '-d', '--no-build', '--pull', 'never'), False, False)
            self.result['status'] = 'passed'
        except (Exception, KeyboardInterrupt) as error:
            self.result['status'] = 'failed'
            self.result['error'] = str(error) or 'Interrupted'
        finally:
            def defer_interrupt(_signal, _frame):
                self.result['status'] = 'failed'
                self.result['error'] = 'Interrupted; finishing bounded fixture cleanup'
            previous = {sig: signal.signal(sig, defer_interrupt)
                        for sig in (signal.SIGINT, signal.SIGTERM)}
            try:
                self.cleanup()
                if not self.result['cleanup']['complete']:
                    self.result['status'] = 'failed'
                write_json(self.art / 'result.json', self.result)
            finally:
                for sig, handler in previous.items():
                    signal.signal(sig, handler)
        print(json.dumps({'status': self.result['status'], 'artifacts': str(self.art),
                          'stages_completed': len(self.result['stages']),
                          'error': self.result.get('error'), 'cleanup_complete': self.result['cleanup']['complete']}, indent=2))
        return 0 if self.result['status'] == 'passed' else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--audit', type=Path,
                        default=ROOT / 'target/release/compose-storage-audit')
    parser.add_argument('--artifacts', type=Path, default=ROOT / 'artifacts/integration')
    parser.add_argument('--base-image', default='python:3.12-slim',
                        help='Already-local Python image; the test never pulls it.')
    args = parser.parse_args()
    if os.name != 'posix':
        parser.error('This lifecycle test requires a Unix host.')
    if sys.flags.optimize:
        parser.error('Run without -O so the lifecycle assertions are enabled.')
    def interrupt(_signal, _frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupt)
    args.artifacts.mkdir(parents=True, exist_ok=True)
    return Experiment(args.audit, args.artifacts, args.base_image).run()


if __name__ == '__main__':
    raise SystemExit(main())
