#!/usr/bin/env python3
"""Build a release archive and checksum from an already-built executable."""
import argparse
import gzip
import hashlib
from pathlib import Path
import re
import struct
import tarfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TARGETS = (
    'x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu',
    'x86_64-unknown-linux-musl', 'aarch64-apple-darwin',
    'x86_64-apple-darwin', 'x86_64-pc-windows-msvc',
)


def validate_executable(binary, target):
    """Check format and CPU before assigning a platform name to an archive."""
    with binary.open('rb') as stream:
        size = binary.stat().st_size

        def read(offset, count):
            if offset < 0 or count < 0 or offset + count > size:
                raise ValueError('Truncated executable header')
            stream.seek(offset)
            data = stream.read(count)
            if len(data) != count:
                raise ValueError('Truncated executable header')
            return data

        header = read(0, 64)
        if 'linux' in target:
            machine = 183 if target.startswith('aarch64') else 62
            if (header[:7] != b'\x7fELF\x02\x01\x01' or header[7] not in (0, 3)
                    or struct.unpack_from('<HHI', header, 16) not in ((2, machine, 1), (3, machine, 1))
                    or struct.unpack_from('<H', header, 52)[0] != 64):
                raise ValueError('Executable format or CPU does not match the Linux target')
            offset = struct.unpack_from('<Q', header, 32)[0]
            width, count = struct.unpack_from('<HH', header, 54)
            if width != 56 or not 1 <= count <= 4096:
                raise ValueError('Invalid ELF program headers')
            read(offset, width * count)
            interpreter = None
            needed = False
            for index in range(count):
                item = read(offset + index * width, width)
                kind = struct.unpack_from('<I', item)[0]
                start, length = struct.unpack_from('<Q', item, 8)[0], struct.unpack_from('<Q', item, 32)[0]
                if kind == 3:
                    if interpreter is not None or not 1 <= length <= 4096:
                        raise ValueError('Invalid ELF interpreter')
                    interpreter = read(start, length)
                if kind == 2 and target.endswith('musl'):
                    if length % 16 or length > 65536:
                        raise ValueError('Invalid ELF dynamic table')
                    table = read(start, length)
                    needed |= any(struct.unpack_from('<q', table, pos)[0] == 1 for pos in range(0, length, 16))
            if target.endswith('musl'):
                if interpreter is not None or needed:
                    raise ValueError('The musl archive requires a statically linked executable')
            else:
                expected = b'/lib/ld-linux-aarch64.so.1\0' if machine == 183 else b'/lib64/ld-linux-x86-64.so.2\0'
                if interpreter != expected:
                    raise ValueError('ELF interpreter does not match the GNU target')
        elif target.endswith('windows-msvc'):
            offset = struct.unpack_from('<I', header, 60)[0]
            pe = read(offset, 26)
            machine, sections = struct.unpack_from('<HH', pe, 4)
            optional, flags, magic = struct.unpack_from('<HHH', pe, 20)
            if (header[:2] != b'MZ' or pe[:4] != b'PE\0\0' or machine != 0x8664
                    or not sections or optional < 112 or flags & 0x2000 or not flags & 2 or magic != 0x20b):
                raise ValueError('Executable format or CPU does not match the Windows target')
            optional_header = read(offset + 24, optional + sections * 40)
            if struct.unpack_from('<H', optional_header, 68)[0] not in (2, 3):
                raise ValueError('The Windows target requires a Windows application subsystem')
        else:
            cpu = 0x100000c if target.startswith('aarch64') else 0x1000007
            if (header[:4] != b'\xcf\xfa\xed\xfe' or struct.unpack_from('<I', header, 4)[0] != cpu
                    or struct.unpack_from('<I', header, 12)[0] != 2):
                raise ValueError('Executable format or CPU does not match the macOS target')
            count, length = struct.unpack_from('<II', header, 16)
            if not 1 <= count <= 4096 or length > 1024 * 1024:
                raise ValueError('Invalid Mach-O load commands')
            commands = read(32, length)
            position, macos = 0, False
            for _ in range(count):
                if position + 8 > length:
                    raise ValueError('Truncated Mach-O load command')
                kind, width = struct.unpack_from('<II', commands, position)
                if width < 8 or width % 8 or position + width > length:
                    raise ValueError('Invalid Mach-O load command')
                if kind == 0x32 and width >= 24:
                    macos |= struct.unpack_from('<I', commands, position + 8)[0] == 1
                elif kind == 0x24 and width >= 16:
                    macos = True
                position += width
            if position != length or not macos:
                raise ValueError('Executable does not declare a macOS deployment target')


def package(binary, target, output, tag=None):
    version = tomllib.loads((ROOT / 'Cargo.toml').read_text())['package']['version']
    if not re.fullmatch(r'\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?', version):
        raise ValueError('Unsupported package version')
    if target not in TARGETS or (tag and tag != f'v{version}'):
        raise ValueError('Target or release tag does not match this package')
    if binary.is_symlink() or not binary.is_file():
        raise ValueError('The executable must be an existing regular file')
    validate_executable(binary, target)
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
            'docs/diff.schema.json', 'docs/baseline.schema.json', 'docs/orphans.schema.json',
            'tests/fixtures/shadowed-compose.json', 'tests/fixtures/images.json',
            'tests/fixtures/shadowed-containers.json',
        )
    ]
    created = False
    checksum_created = False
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
        # Windows text mode would write CRLF, which some checksum tools read into the file name.
        with checksum.open('x', newline='\n') as content:
            checksum_created = True
            content.write(f'{digest}  {archive.name}\n')
    except Exception:
        if created:
            archive.unlink(missing_ok=True)
        if checksum_created:
            checksum.unlink(missing_ok=True)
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
