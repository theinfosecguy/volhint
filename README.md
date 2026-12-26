# Volhint

Find hidden Docker Compose volumes.

Volhint compares Compose mounts with image `VOLUME` declarations and deployed
mounts. It flags anonymous storage, child volumes hiding part of a parent bind,
and configuration drift. Compare saved reports across deployments and review
existing warnings for CI. The CLI only reads Docker state.

## The mistake it catches

Suppose an image declares `VOLUME /data/db`. This parent bind does not cover it:

```yaml
services:
  db:
    image: your-db-image:tag
    volumes:
      - ./data:/data
```

Volhint reports `VH002` at `/data/db`: Docker mounts a separate anonymous volume
there, so database writes do not reach `./data/db` on the host.

Mount that exact path explicitly, for example with a named volume:

```yaml
services:
  db:
    image: your-db-image:tag
    volumes:
      - ./data:/data
      - db-data:/data/db
volumes:
  db-data:
```

Changing mounts does not migrate existing data. Back up and migrate an existing
service's data before recreating its containers.
See the [PostgreSQL 18 example](docs/postgresql.md) for a version-specific case.

## Quick start

Download the archive for your platform from the
[latest release](https://github.com/theinfosecguy/volhint/releases/latest), check
it against its `.sha256` file and put `volhint` on `PATH`. On x86_64 Linux:

```sh
version=0.2.0
target=x86_64-unknown-linux-musl
base=https://github.com/theinfosecguy/volhint/releases/download/v$version
curl -fsSLO "$base/volhint-$version-$target.tar.gz"
curl -fsSLO "$base/volhint-$version-$target.tar.gz.sha256"
sha256sum -c "volhint-$version-$target.tar.gz.sha256"
tar -xzf "volhint-$version-$target.tar.gz"
sudo install "volhint-$version-$target/volhint" /usr/local/bin/
volhint --live -f compose.yaml
```

| Platform | `target` |
| --- | --- |
| Linux x86_64, static | `x86_64-unknown-linux-musl` |
| Linux x86_64, glibc | `x86_64-unknown-linux-gnu` |
| Linux ARM64, glibc | `aarch64-unknown-linux-gnu` |
| macOS Apple silicon | `aarch64-apple-darwin` |
| macOS Intel | `x86_64-apple-darwin` |
| Windows x86_64 | `x86_64-pc-windows-msvc` |

On macOS use `shasum -a 256 -c` for the check. The Windows archive is a `.zip`
holding `volhint.exe`; compare `Get-FileHash -Algorithm SHA256` with its `.sha256`
file. The executables are not notarized or Authenticode-signed.

With Rust 1.88 or newer and Cargo's bin directory on `PATH`, install from
crates.io instead, or from a checkout with `--path .` in place of the name:

```sh
cargo install volhint --locked
```

Live inspection needs Docker with
the Compose plugin and images already present locally. Add `--json` for machine
output ([schema](docs/report.schema.json)), or `--sarif` for SARIF 2.1.0. Use
`--explain VH002` to explain a finding without Docker. Repeat `-f` to include overrides. Omit `-f` to use Compose discovery
and `COMPOSE_FILE`; pass the same project/profile options used for deployment. Volhint never pulls images or starts
containers.

## Review storage changes

```sh
volhint diff before.json after.json
volhint baseline report.json > reviewed.json
volhint --live -f compose.yaml --baseline reviewed.json
```

`diff` highlights changed storage paths, sources and image identities. A reviewed
baseline keeps existing warnings visible while failing CI on new warnings.
See [capture, comparison and CI recipes](docs/workflows.md).

## Try it without Docker

With `volhint` on `PATH`, run this included fixture from the checkout or extracted
archive root to reproduce the anonymous child volume:

```sh
volhint \
  --compose tests/fixtures/shadowed-compose.json \
  --images tests/fixtures/images.json \
  --containers tests/fixtures/shadowed-containers.json
```

Output excerpt, with synthetic fixture names and no environment values:

```text
[warning VH002] db /data/db: The image declares a volume here, inside the bind mount at /data. Docker creates a separate anonymous child volume, hiding this part of the parent mount; writes here do not reach the parent source.
```

Expect exit **1**. An exact named volume or bind at `/data/db` is
the clean control; explicit tmpfs is reported as intentionally transient.

## Results and scope

| Exit | Meaning |
| --- | --- |
| `0` | No warning found within the supported checks. |
| `1` | At least one warning. |
| `2` | Invalid input, command failure, or incomplete evidence. |
| `130` | Live inspection interrupted. |

Use `--distinct-exit-codes` with audit or `diff` to give emitted incomplete reports
exit **3**, keeping errors at **2**. Findings remain visible.

Use `volhint orphans before.json` after replacement to check proven anonymous
volume names captured in an earlier live report. It checks all current container
attachments and never deletes volumes; see the [workflow](docs/workflows.md#check-captured-anonymous-volumes-after-replacement).

Checks cover bind, volume, and tmpfs mounts in Linux containers. They cannot prove where an
application writes or validate backups. Raw captured Docker JSON can contain
secrets; reports omit environment values but include local names and paths.

The supported interfaces are the command line, its exit codes, and the JSON and
SARIF outputs with their schemas. The crate's Rust library is internal to the CLI
and may change in any release.

[Reference: offline inputs, findings, limits](docs/reference.md) ·
[Contributing and testing](CONTRIBUTING.md) · [MIT license](LICENSE)
