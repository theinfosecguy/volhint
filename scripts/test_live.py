#!/usr/bin/env python3
"""Real, bounded Docker lifecycle checks using only this run's labeled resources."""
import argparse
from collections import Counter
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
LABEL = 'volhint-live-run'


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def observed_type(mount):
    assert ('type' in mount) != ('kind' in mount), 'Ambiguous or missing observed mount type'
    return mount.get('type', mount.get('kind'))


def canonical_report(report):
    value = json.loads(json.dumps(report))
    for finding in value['findings']:
        finding.pop('baseline_status', None)
    for service in value['services']:
        service['containers'].sort(key=lambda c: c['id'])
        for container in service['containers']:
            container['mounts'].sort(key=lambda m: (m['target'], observed_type(m), m.get('source') or ''))
    return value


def service_storage(service):
    configured = tuple(sorted(
        (m['target'], m['type'], m.get('source') or None, m.get('resolved_source'), m['read_only'],
         tuple(sorted(m.get('declaration', {}).items())), (m.get('volume') or {}).get('subpath') or '')
        for m in service['configured_mounts']))
    observed = tuple(sorted({
        (c['image'], tuple(sorted(
            (m['target'], observed_type(m), m.get('source') or None, m['classification'], m['read_only'],
             m.get('subpath') or '')
            for m in c['mounts']))) for c in service['containers']}))
    return (service['image'], service['image_id'], tuple(sorted(service['image_volumes'])),
            configured, tuple(service.get('volumes_from', [])), observed)


def review_context(service, code, target):
    covers = lambda path: target == path or target.startswith(path.rstrip('/') + '/')
    configured = {m['target']: m for m in service['configured_mounts']}
    parent = max((path for path in configured if covers(path)), key=len, default=None)
    relevant = {target, parent} if code in ('VH001', 'VH002') else {target}
    drift = set()
    for container in service['containers']:
        for mount in container['mounts']:
            if mount['target'] not in relevant:
                continue
            desired = configured.get(mount['target'])
            anonymous = observed_type(mount) == 'volume' and mount['classification'] in (
                'anonymous_volume', 'explicit_or_reused_volume')
            if desired:
                same = desired['type'] == observed_type(mount) and desired['read_only'] == mount['read_only']
                same &= (desired.get('volume') or {}).get('subpath') == (mount.get('subpath') or None)
                if observed_type(mount) == 'bind':
                    same &= desired.get('source') == mount.get('source')
                elif observed_type(mount) == 'volume' and desired.get('source'):
                    same &= desired.get('resolved_source') == mount.get('source') and mount['classification'] == 'named_volume'
                elif observed_type(mount) == 'volume':
                    same &= anonymous
            else:
                same = (anonymous and mount['target'] in service['image_volumes']
                        and not mount['read_only'] and not mount.get('subpath'))
            if not same:
                source = None if observed_type(mount) == 'volume' and mount['classification'] == 'anonymous_volume' else mount.get('source') or None
                drift.add((mount['target'], observed_type(mount), source, mount['classification'], mount['read_only'], mount.get('subpath') or None))
    copied = max(((entry['target'], entry['declaration']['kind'], entry['declaration']['source'])
                  for entry in service.get('copied_files', []) if covers(entry['target'])),
                 key=lambda entry: len(entry[0]), default=None)
    return (service['image'], target in service['image_volumes'],
            tuple(m for m in service_storage(service)[3] if m[0] == parent), tuple(sorted(drift)), tuple(service.get('volumes_from', [])), copied)


def review_matches(before, after, code):
    drift = 3
    if before[:drift] + before[drift + 1:] != after[:drift] + after[drift + 1:]:
        return False
    # Resolved drift keeps the other reviews there; the drift warning itself stays exact.
    return before[drift] == after[drift] or code != 'VH005' and set(after[drift]) <= set(before[drift])


def expected_baseline_summary(before, after):
    left = {s['service']: s for s in before['services']}
    right = {s['service']: s for s in after['services']}
    warnings = lambda report: Counter((f['service'], f['code'], f['target'])
                                      for f in report['findings'] if f['level'] == 'warning')
    previous, present = warnings(before), warnings(after)
    existing = 0
    if before['complete']:
        for key, count in present.items():
            name, code, target = key
            if (name not in left or name not in right
                    or before.get('project_name') is not None and before['project_name'] != after.get('project_name')
                    or before['actual_mounts_requested'] and after['actual_mounts_requested']
                    and all(any(s['containers'] for s in report['services']) for report in (before, after))
                    and before.get('daemon_id') is not None and before['daemon_id'] != after.get('daemon_id')):
                continue
            uncertain = [f for f in after['findings'] if f['level'] == 'unknown'
                         and f.get('service') in (None, name)]
            if any(f.get('target') is None or target is not None
                   and (target == f['target'] or target.startswith(f['target'].rstrip('/') + '/'))
                   for f in uncertain):
                continue
            if target is None:
                identities = lambda s: (s['image'], s['image_id'], frozenset(c['image'] for c in s['containers']),
                                        tuple(s.get('volumes_from', [])))
                if identities(left[name]) != identities(right[name]):
                    continue
            elif not review_matches(review_context(left[name], code, target),
                                    review_context(right[name], code, target), code):
                continue
            existing += min(count, previous[key])
    return {'existing_warnings': existing, 'new_warnings': sum(present.values()) - existing,
            'stale_warnings': sum(previous.values()) - existing}


def expected_comparison(before, after):
    left = {s['service']: s for s in before['services']}
    right = {s['service']: s for s in after['services']}
    assert left.keys() == right.keys(), 'Lifecycle service inventory changed'
    changes = []
    for name in sorted(left):
        previous, current = left[name], right[name]
        assert service_storage(previous)[:4] == service_storage(current)[:4], name
        assert previous.get('volumes_from', []) == current.get('volumes_from', []), name
        assert previous.get('copied_files', []) == current.get('copied_files', []), name
        assert len(previous['containers']) == len(current['containers']) == 1, name
        old, new = previous['containers'][0], current['containers'][0]
        assert old['image'] == new['image'], name
        mounts = lambda container: {m['target']: {
            'type': observed_type(m), 'source': m.get('source') or None,
            'classification': m['classification'], 'read_only': m['read_only'],
            **({'subpath': m['subpath']} if m.get('subpath') else {})}
            for m in container['mounts']}
        old_mounts, new_mounts = mounts(old), mounts(new)
        old_subpaths = {m['target']: m.get('subpath') for m in old['mounts']}
        new_subpaths = {m['target']: m.get('subpath') for m in new['mounts']}
        for target in old_mounts.keys() & new_mounts.keys():
            if old_mounts[target]['type'] == new_mounts[target]['type'] == 'volume':
                assert not ((old_subpaths[target] is None or new_subpaths[target] is None)
                            and (old_subpaths[target] or new_subpaths[target])), 'Observed subpath evidence is missing'
        for target in sorted(old_mounts.keys() | new_mounts.keys()):
            old_mount, new_mount = old_mounts.get(target), new_mounts.get(target)
            if old_mount != new_mount:
                changes.append({'kind': 'added' if old_mount is None else 'removed' if new_mount is None else 'changed',
                                'area': 'observed_mount', 'service': name, 'container': new['name'],
                                'target': target, 'before': old_mount, 'after': new_mount})
    return {'schema_version': 1, 'complete': True, 'changes': changes, 'uncertainties': []}


class Experiment:
    def __init__(self, audit, artifacts, base_image):
        self.run_id = uuid.uuid4().hex[:12]
        self.project = f'volhint-live-{self.run_id}'
        self.image = f'volhint-live-volume:{self.run_id}'
        self.art = artifacts / f'docker-live-{self.run_id}'
        self.base_image = base_image
        self.art.mkdir(parents=True, mode=0o700)
        self.work = self.art / 'work'
        self.work.mkdir(mode=0o700)
        self.audit = audit.resolve(strict=True)
        self.audit_env = dict(os.environ)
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
        kwargs.setdefault('env', self.audit_env)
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
        base = self.docker('image', 'inspect', self.base_image, check=False)
        if base.returncode:
            if 'no such image' in base.stderr.lower():
                raise RuntimeError(f'Base image {self.base_image} is not available locally; '
                                   'pull it or pass --base-image (this test never pulls)')
            raise RuntimeError(f'Could not inspect base image {self.base_image}; '
                               'check Docker daemon access')
        self.result['base_image_id'] = json.loads(base.stdout)[0]['Id']
        if (self.docker('image', 'ls', '--quiet', self.image).stdout.strip()
                or self.docker('ps', '--all', '--quiet', '--filter',
                               f'label=com.docker.compose.project={self.project}').stdout.strip()
                or f'{self.project}_stable' in self.docker('volume', 'ls', '--quiet', '--filter',
                                                         f'name={self.project}_stable').stdout.split()):
            raise RuntimeError('Refusing to reuse existing fixture resources')
        (self.work / 'parent').mkdir()
        (self.work / 'exact').mkdir()
        for filename in ['secret.txt', 'settings.txt']:
            (self.work / filename).write_text(f'file-sentinel-{self.run_id}')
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
        self.result['daemon_id'] = self.docker('info', '--format', '{{.ID}}').stdout.strip()
        assert self.result['daemon_id'] and not any(c.isspace() for c in self.result['daemon_id'])
        self.result['tool_version'] = self.call([str(self.audit), '--version']).stdout.strip().split()[-1]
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
        services['named']['secrets'] = ['token', {'source': 'token', 'target': '/custom/token'}]
        services['named']['configs'] = ['settings', {'source': 'settings', 'target': '/custom/settings'}]
        services['named']['secrets'].append({'source': 'env_token', 'target': '/custom/env-token'})
        services['named']['configs'].append({'source': 'inline_settings', 'target': '/custom/inline-settings'})
        copy_environment = 'VOLHINT_LIVE_COPY_' + self.run_id.upper()
        self.audit_env[copy_environment] = f'stress-sentinel-{self.run_id}'
        write_json(self.work / 'compose.json', {
            'name': self.project, 'services': services,
            'secrets': {'token': {'file': './secret.txt'}, 'env_token': {'environment': copy_environment}},
            'configs': {'settings': {'file': './settings.txt'},
                        'inline_settings': {'content': f'file-sentinel-{self.run_id}'}},
            'volumes': {'stable': {'labels': {LABEL: self.run_id}}},
        })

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

    def workflows(self, directory, report):
        previous_stage = self.result['stages'][-1]['stage'] if self.result['stages'] else directory.name
        previous_path = self.art / previous_stage / 'audit-live.json'
        previous = json.loads(previous_path.read_text())
        reviewed_path = directory / 'reviewed.json'
        commands = {
            'baseline': ['baseline', str(previous_path)],
            'audit-baseline': ['--live', '-f', str(self.work / 'compose.json'),
                               '--baseline', str(reviewed_path), '--json'],
            'diff': ['diff', str(previous_path), str(directory / 'audit-live.json'), '--json'],
        }
        summary = expected_baseline_summary(previous, report)
        comparison = expected_comparison(previous, report)
        expected_statuses = {'baseline': 0, 'audit-baseline': int(summary['new_warnings'] != 0),
                             'diff': int(bool(comparison['changes']))}
        statuses = {}
        for mode, arguments in commands.items():
            result = self.call([str(self.audit), *arguments], check=False,
                               timeout=20, env=self.audit_env)
            output = reviewed_path if mode == 'baseline' else directory / f'{mode}.json'
            output.write_text(result.stdout)
            (directory / f'{mode}.stderr').write_text(result.stderr)
            assert f'stress-sentinel-{self.run_id}' not in result.stdout + result.stderr
            assert f'file-sentinel-{self.run_id}' not in result.stdout + result.stderr
            assert result.returncode == expected_statuses[mode], f'{directory.name} {mode}: {result.returncode}'
            value = json.loads(result.stdout)
            if mode == 'audit-baseline':
                assert value.pop('baseline_summary') == summary, f'{directory.name}: baseline summary'
                markers = Counter(f['baseline_status'] for f in value['findings'] if f['level'] == 'warning')
                assert markers['reviewed'] == summary['existing_warnings'] and markers['new'] == summary['new_warnings']
                assert canonical_report(value) == canonical_report(report), f'{directory.name}: baseline changed findings or evidence'
            elif mode == 'diff':
                assert value == comparison, f'{directory.name}: incorrect diff evidence: {value}'
            statuses[mode] = result.returncode
        result = {'baseline_report_stage': previous_stage, 'baseline_summary': summary,
                  'comparison': comparison, 'exit_codes': statuses,
                  'baseline_findings_retained': True, 'environment_canary_absent': True}
        write_json(directory / 'workflows.json', result)
        return result

    def snapshot(self, stage):
        directory = self.art / stage
        directory.mkdir()
        containers = self.own_containers()
        assert len(containers) == 5
        config = json.loads(self.compose('config', '--format', 'json').stdout)
        images = json.loads(self.docker('image', 'inspect', self.image).stdout)
        daemon_output = self.docker('info', '--format',
                                    '{"OperatingSystem":{{json .OperatingSystem}}}').stdout
        assert len(daemon_output.encode()) <= 65536, 'Daemon operating-system output exceeds 64 KiB'
        daemon_info = json.loads(daemon_output)
        assert (isinstance(daemon_info, dict) and set(daemon_info) == {'OperatingSystem'}
                and isinstance(daemon_info['OperatingSystem'], str)), 'Invalid daemon operating-system output'
        for name, data in [('compose', config), ('containers', containers), ('images', images),
                           ('daemon-info', daemon_info)]:
            write_json(directory / f'{name}.json', data)
        tokens = self.tokens()
        assert not (self.work / 'parent/db/token').exists(), 'Parent bind unexpectedly received child token'
        assert (self.work / 'exact/token').read_text() == tokens['bind']
        audits = {}
        for mode, arguments in {
            'offline': ['--compose', str(directory / 'compose.json'), '--images',
                        str(directory / 'images.json'), '--containers', str(directory / 'containers.json'),
                        '--daemon-info', str(directory / 'daemon-info.json')],
            'live': ['--live', '-f', str(self.work / 'compose.json')],
        }.items():
            result = self.call([str(self.audit), *arguments, '--json'], check=False,
                               timeout=20, env=self.audit_env)
            (directory / f'audit-{mode}.json').write_text(result.stdout)
            (directory / f'audit-{mode}.stderr').write_text(result.stderr)
            assert f'stress-sentinel-{self.run_id}' not in result.stdout + result.stderr
            assert f'file-sentinel-{self.run_id}' not in result.stdout + result.stderr
            assert result.returncode == 1, f'{stage} {mode}: expected warning status, got {result.returncode}'
            report = json.loads(result.stdout)
            assert report['schema_version'] == 5 and type(report['schema_version']) is int
            assert report['tool_version'] == self.result['tool_version']
            assert report['project_name'] == self.project
            assert report['daemon_id'] == (self.result['daemon_id'] if mode == 'live' else None)
            assert all('type' in mount and 'kind' not in mount
                       for service in report['services'] for container in service['containers']
                       for mount in container['mounts']), 'Noncanonical observed mount type'
            assert report['complete'] is True
            assert {(f['service'], f['code'], f['level']) for f in report['findings']} == {
                ('shadow', 'VH002', 'warning'), ('anonymous', 'VH003', 'warning'),
                ('tmpfs', 'VH100', 'info'),
            }, f'{stage} {mode}: unexpected/missing finding'
            named = next(service for service in report['services'] if service['service'] == 'named')
            copies = {entry['target']: entry['declaration'] for entry in named['copied_files']}
            assert copies == {
                '/custom/env-token': {'kind': 'secret', 'source': 'env_token'},
                '/custom/inline-settings': {'kind': 'config', 'source': 'inline_settings'},
            }
            declarations = {mount['target']: mount for mount in named['configured_mounts']
                            if mount.get('declaration')}
            assert set(declarations) == {'/run/secrets/token', '/custom/token',
                                         '/settings', '/custom/settings'}
            observed = {mount['target']: mount for mount in named['containers'][0]['mounts']}
            assert all(mount['type'] == 'bind' and mount['read_only'] is True
                       and observed[target]['source'] == mount['source']
                       and observed[target]['read_only'] is True
                       for target, mount in declarations.items())
            audits[mode] = report
        for target, canary in [('/custom/env-token', 'stress'), ('/custom/inline-settings', 'file')]:
            assert self.compose('exec', '-T', 'named', 'cat', target).stdout == f'{canary}-sentinel-{self.run_id}'
        offline_evidence = dict(audits['offline'], daemon_id=audits['live']['daemon_id'])
        assert canonical_report(offline_evidence) == canonical_report(audits['live']), f'{stage}: live/offline disagreement beyond mount order'
        workflows = self.workflows(directory, audits['live'])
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
                  'audit_live_offline_semantically_equal': True, 'audit_complete': True,
                  'workflows': workflows}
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
            # A run that never found its base image created nothing that depends on it.
            cleanup['base_image_retained'] = None
            if 'base_image_id' in self.result:
                base = self.docker('image', 'inspect', self.base_image, cleanup=True)
                cleanup['base_image_retained'] = json.loads(base.stdout)[0]['Id'] == self.result['base_image_id']
            cleanup['complete'] = (not remaining and all(removed.values()) and
                                   cleanup['fixture_image_removed'] and
                                   cleanup['base_image_retained'] is not False and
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
                        default=ROOT / 'target/release/volhint')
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
