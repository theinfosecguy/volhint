#!/usr/bin/env python3
"""Build a release archive and checksum from an already-built executable."""
import argparse
import gzip
import hashlib
from pathlib import Path
import re
import tarfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TARGETS = (
    'x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu',
    'aarch64-apple-darwin', 'x86_64-pc-windows-msvc',
)


def package(binary, target, output, tag=None):
    version = tomllib.loads((ROOT / 'Cargo.toml').read_text())['package']['version']
    if not re.fullmatch(r'\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?', version):
        raise ValueError('Unsupported package version')
    if target not in TARGETS or (tag and tag != f'v{version}'):
        raise ValueError('Target or release tag does not match this package')
    if binary.is_symlink() or not binary.is_file():
        raise ValueError('The executable must be an existing regular file')
    name = f'volhint-{version}-{target}'
    windows = target.endswith('windows-msvc')
    archive = output / (name + ('.zip' if windows else '.tar.gz'))
    checksum = archive.with_name(archive.name + '.sha256')
    output.mkdir(parents=True, exist_ok=True)
    if archive.exists() or checksum.exists():
        raise FileExistsError('Refusing to overwrite an existing release artifact')
    entries = [(binary, 'volhint.exe' if windows else 'volhint', 0o755)] + [
        (ROOT / path, path, 0o644) for path in (
            'README.md', 'LICENSE', 'CONTRIBUTING.md', 'CHANGELOG.md', 'SECURITY.md',
            'docs/reference.md', 'docs/workflows.md', 'docs/postgresql.md', 'docs/report.schema.json',
            'tests/fixtures/shadowed-compose.json', 'tests/fixtures/images.json',
            'tests/fixtures/shadowed-containers.json',
        )
    ]
    created = False
    try:
        with archive.open('xb') as stream:
            created = True
            if windows:
                with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_DEFLATED) as bundle:
                    for source, relative, mode in entries:
                        info = zipfile.ZipInfo(f'{name}/{relative}')
                        info.create_system = 3
                        info.external_attr = (0o100000 | mode) << 16
                        info.compress_type = zipfile.ZIP_DEFLATED
                        bundle.writestr(info, source.read_bytes())
            else:
                with gzip.GzipFile(filename='', fileobj=stream, mode='wb', mtime=0) as compressed:
                    with tarfile.open(fileobj=compressed, mode='w') as bundle:
                        for source, relative, mode in entries:
                            info = tarfile.TarInfo(f'{name}/{relative}')
                            info.size, info.mode = source.stat().st_size, mode
                            with source.open('rb') as content:
                                bundle.addfile(info, content)
        with archive.open('rb') as content:
            digest = hashlib.file_digest(content, 'sha256').hexdigest()
        with checksum.open('x') as content:
            content.write(f'{digest}  {archive.name}\n')
    except Exception:
        if created:
            archive.unlink(missing_ok=True)
        raise
    return archive, checksum


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--target', choices=TARGETS, required=True)
    parser.add_argument('--output', type=Path, default=ROOT / 'artifacts/release')
    parser.add_argument('--tag')
    args = parser.parse_args()
    try:
        paths = package(args.binary, args.target, args.output, args.tag)
    except (OSError, ValueError) as error:
        parser.exit(1, f'Packaging failed: {error}\n')
    for path in paths:
        print(path)


if __name__ == '__main__':
    main()
