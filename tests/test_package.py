import hashlib
import importlib.util
from pathlib import Path
import tarfile
import tempfile
import unittest
import zipfile

SPEC = importlib.util.spec_from_file_location('package_release', Path(__file__).resolve().parents[1] / 'scripts/package.py')
PACKAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PACKAGE)


class PackagingTests(unittest.TestCase):
    def test_archives_preserve_bytes_permissions_documents_fixtures_and_checksums(self):
        fixtures = {
            f'tests/fixtures/{name}': (PACKAGE.ROOT / 'tests/fixtures' / name).read_bytes()
            for name in ('shadowed-compose.json', 'images.json', 'shadowed-containers.json')
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'executable'
            binary.write_bytes(b'release-executable\x00\x01')
            for target in PACKAGE.TARGETS:
                archive, checksum = PACKAGE.package(binary, target, root / target)
                self.assertEqual(checksum.read_text(), f'{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n')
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
                self.assertEqual(len(items), 13)
                self.assertTrue(any(p.endswith('/LICENSE') for p in items))
                self.assertTrue(any(p.endswith('/CHANGELOG.md') for p in items))
                self.assertTrue(any(p.endswith('/SECURITY.md') for p in items))
                self.assertTrue(any(p.endswith('/docs/reference.md') for p in items))
                self.assertTrue(any(p.endswith('/docs/report.schema.json') for p in items))
                self.assertTrue(any(p.endswith('/docs/workflows.md') for p in items))
                self.assertTrue(any(p.endswith('/docs/postgresql.md') for p in items))
                self.assertFalse(any('..' in Path(p).parts or p.startswith('/') for p in items))
                with self.assertRaises(FileExistsError):
                    PACKAGE.package(binary, target, root / target)

    def test_tag_mismatch_and_missing_binary_do_not_create_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'binary'
            binary.write_bytes(b'fixture')
            for executable, tag in [(binary, 'v999.0.0'), (root / 'absent', None)]:
                with self.assertRaises(ValueError):
                    PACKAGE.package(executable, PACKAGE.TARGETS[0], root / 'output', tag)
            self.assertFalse((root / 'output').exists())

    def test_identical_inputs_produce_identical_archives(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'binary'
            binary.write_bytes(b'fixture')
            for target in (PACKAGE.TARGETS[0], PACKAGE.TARGETS[-1]):
                left, _ = PACKAGE.package(binary, target, root / f'{target}-a')
                right, _ = PACKAGE.package(binary, target, root / f'{target}-b')
                self.assertEqual(left.read_bytes(), right.read_bytes())
