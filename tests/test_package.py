import hashlib
import importlib.util
from pathlib import Path
import struct
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

SPEC = importlib.util.spec_from_file_location('package_release', Path(__file__).resolve().parents[1] / 'scripts/package.py')
PACKAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PACKAGE)


def executable_header(target):
    if 'linux' in target:
        static = target.endswith('musl')
        machine = 183 if target.startswith('aarch64') else 62
        interpreter = b'/lib/ld-linux-aarch64.so.1\0' if machine == 183 else b'/lib64/ld-linux-x86-64.so.2\0'
        count = 1 if static else 2
        data = bytearray(64 + 56 * count)
        data[:7] = b'\x7fELF\x02\x01\x01'
        struct.pack_into('<HHI', data, 16, 3, machine, 1)
        struct.pack_into('<Q', data, 32, 64)
        struct.pack_into('<HHH', data, 52, 64, 56, count)
        struct.pack_into('<I', data, 64, 1)
        if not static:
            struct.pack_into('<I', data, 120, 3)
            struct.pack_into('<Q', data, 128, len(data))
            struct.pack_into('<Q', data, 152, len(interpreter))
            data.extend(interpreter)
    elif target.endswith('windows-msvc'):
        data = bytearray(64 + 24 + 112 + 40)
        data[:2] = b'MZ'
        struct.pack_into('<I', data, 60, 64)
        data[64:68] = b'PE\0\0'
        struct.pack_into('<HH', data, 68, 0x8664, 1)
        struct.pack_into('<HHH', data, 84, 112, 2, 0x20b)
        struct.pack_into('<H', data, 156, 3)
    else:
        data = bytearray(64)
        data[:4] = b'\xcf\xfa\xed\xfe'
        struct.pack_into('<I', data, 4, 0x100000c if target.startswith('aarch64') else 0x1000007)
        struct.pack_into('<III', data, 12, 2, 1, 24)
        struct.pack_into('<III', data, 32, 0x32, 24, 1)
    return bytes(data)


class PackagingTests(unittest.TestCase):
    def test_archives_preserve_bytes_permissions_documents_fixtures_and_checksums(self):
        fixtures = {
            f'tests/fixtures/{name}': (PACKAGE.ROOT / 'tests/fixtures' / name).read_bytes()
            for name in ('shadowed-compose.json', 'images.json', 'shadowed-containers.json')
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'executable'
            for target in PACKAGE.TARGETS:
                binary.write_bytes(executable_header(target))
                archive, checksum = PACKAGE.package(binary, target, root / target)
                self.assertEqual(checksum.read_bytes(), f'{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n'.encode())
                prefix = archive.name.removesuffix('.tar.gz').removesuffix('.zip')
                if archive.suffix == '.zip':
                    with zipfile.ZipFile(archive) as bundle:
                        items = bundle.namelist()
                        executable = next(p for p in items if p.endswith('/volhint.exe'))
                        self.assertEqual(bundle.read(executable), binary.read_bytes())
                        self.assertTrue((bundle.getinfo(executable).external_attr >> 16) & 0o111)
                        for path, expected in fixtures.items():
                            self.assertEqual(bundle.read(f'{prefix}/{path}'), expected)
                else:
                    with tarfile.open(archive) as bundle:
                        items = bundle.getnames()
                        executable = next(p for p in items if p.endswith('/volhint'))
                        self.assertEqual(bundle.extractfile(executable).read(), binary.read_bytes())
                        self.assertEqual(bundle.getmember(executable).mode, 0o755)
                        for path, expected in fixtures.items():
                            self.assertEqual(bundle.extractfile(f'{prefix}/{path}').read(), expected)
                self.assertEqual(len(items), 16)
                self.assertTrue(any(p.endswith('/LICENSE') for p in items))
                self.assertTrue(any(p.endswith('/CHANGELOG.md') for p in items))
                self.assertTrue(any(p.endswith('/SECURITY.md') for p in items))
                self.assertTrue(any(p.endswith('/docs/reference.md') for p in items))
                self.assertTrue(any(p.endswith('/docs/report.schema.json') for p in items))
                for schema in ['diff', 'baseline', 'orphans']:
                    self.assertTrue(any(p.endswith(f'/docs/{schema}.schema.json') for p in items))
                self.assertTrue(any(p.endswith('/docs/workflows.md') for p in items))
                self.assertTrue(any(p.endswith('/docs/postgresql.md') for p in items))
                self.assertFalse(any('..' in Path(p).parts or p.startswith('/') for p in items))
                with self.assertRaises(FileExistsError):
                    PACKAGE.package(binary, target, root / target)

    def test_tag_mismatch_and_missing_binary_do_not_create_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'binary'
            binary.write_bytes(executable_header(PACKAGE.TARGETS[0]))
            for executable, tag in [(binary, 'v999.0.0'), (root / 'absent', None)]:
                with self.assertRaises(ValueError):
                    PACKAGE.package(executable, PACKAGE.TARGETS[0], root / 'output', tag)
            self.assertFalse((root / 'output').exists())

    def test_identical_inputs_produce_identical_archives(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'binary'
            for target in (PACKAGE.TARGETS[0], PACKAGE.TARGETS[-1]):
                binary.write_bytes(executable_header(target))
                left, _ = PACKAGE.package(binary, target, root / f'{target}-a')
                right, _ = PACKAGE.package(binary, target, root / f'{target}-b')
                self.assertEqual(left.read_bytes(), right.read_bytes())

    def test_wrong_platform_cpu_and_linkage_are_rejected_before_output_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'binary'
            for actual in PACKAGE.TARGETS:
                binary.write_bytes(executable_header(actual))
                for requested in PACKAGE.TARGETS:
                    if actual == requested:
                        continue
                    with self.subTest(actual=actual, requested=requested), self.assertRaises(ValueError):
                        PACKAGE.package(binary, requested, root / 'output')
                    self.assertFalse((root / 'output').exists())

    def test_truncated_unknown_and_non_executable_headers_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'binary'
            for target in PACKAGE.TARGETS:
                data = executable_header(target)
                for length in (0, 1, 32, 63, len(data) - (9 if 'apple' in target else 1)):
                    binary.write_bytes(data[:length])
                    with self.subTest(target=target, length=length), self.assertRaises(ValueError):
                        PACKAGE.package(binary, target, root / 'output')
                broken = bytearray(data)
                if 'linux' in target:
                    struct.pack_into('<H', broken, 16, 1)
                elif 'windows' in target:
                    struct.pack_into('<H', broken, 86, 0x2002)
                else:
                    struct.pack_into('<I', broken, 12, 6)
                binary.write_bytes(broken)
                with self.assertRaises(ValueError):
                    PACKAGE.package(binary, target, root / 'output')
            binary.write_bytes(b'not an executable' * 8)
            for target in PACKAGE.TARGETS:
                with self.assertRaises(ValueError):
                    PACKAGE.package(binary, target, root / 'output')
            self.assertFalse((root / 'output').exists())

    def test_excessive_offsets_commands_and_foreign_apple_platform_are_rejected(self):
        cases = []
        for target in PACKAGE.TARGETS:
            data = bytearray(executable_header(target))
            if 'linux' in target:
                struct.pack_into('<Q', data, 32, 2**64 - 1)
            elif 'windows' in target:
                struct.pack_into('<I', data, 60, 2**32 - 1)
            else:
                struct.pack_into('<I', data, 16, 2**32 - 1)
            cases.append((target, data))
        apple = bytearray(executable_header('aarch64-apple-darwin'))
        struct.pack_into('<I', apple, 40, 2)
        cases.append(('aarch64-apple-darwin', apple))
        musl = bytearray(executable_header('x86_64-unknown-linux-musl'))
        struct.pack_into('<I', musl, 64, 2)
        struct.pack_into('<Q', musl, 72, len(musl))
        struct.pack_into('<Q', musl, 96, 16)
        musl.extend(struct.pack('<qQ', 1, 0))
        cases.append(('x86_64-unknown-linux-musl', musl))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'binary'
            for target, data in cases:
                binary.write_bytes(data)
                with self.subTest(target=target), self.assertRaises(ValueError):
                    PACKAGE.package(binary, target, root / 'output')
            self.assertFalse((root / 'output').exists())

    def test_non_windows_application_subsystems_are_rejected(self):
        target = 'x86_64-pc-windows-msvc'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'binary'
            for subsystem in (0, 1, 7, 9, 10, 11, 12, 14, 16):
                data = bytearray(executable_header(target))
                struct.pack_into('<H', data, 156, subsystem)
                binary.write_bytes(data)
                with self.subTest(subsystem=subsystem), self.assertRaises(ValueError):
                    PACKAGE.package(binary, target, root / 'output')
            self.assertFalse((root / 'output').exists())

    def test_failed_checksum_write_or_close_removes_only_owned_outputs(self):
        original_open = Path.open

        class BrokenChecksum:
            def __init__(self, stream, close_failure):
                self.stream, self.close_failure = stream, close_failure

            def __enter__(self):
                return self

            def write(self, text):
                if not self.close_failure:
                    raise OSError('checksum write failed')
                return self.stream.write(text)

            def __exit__(self, *error):
                self.stream.close()
                if self.close_failure:
                    raise OSError('checksum close failed')

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'binary'
            target = PACKAGE.TARGETS[0]
            binary.write_bytes(executable_header(target))
            for close_failure in (False, True):
                def broken_open(path, mode='r', *args, **kwargs):
                    stream = original_open(path, mode, *args, **kwargs)
                    return BrokenChecksum(stream, close_failure) if path.suffix == '.sha256' and mode == 'x' else stream

                with self.subTest(close_failure=close_failure), patch.object(Path, 'open', broken_open):
                    with self.assertRaises(OSError):
                        PACKAGE.package(binary, target, root / 'output')
                self.assertEqual(list((root / 'output').iterdir()), [])
            archive, checksum = PACKAGE.package(binary, target, root / 'output')
            expected = archive.read_bytes(), checksum.read_bytes()
            with self.assertRaises(FileExistsError):
                PACKAGE.package(binary, target, root / 'output')
            self.assertEqual((archive.read_bytes(), checksum.read_bytes()), expected)
