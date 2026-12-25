# Contributing

Small, reproducible fixes are welcome. Start with a failing case, keep the change
focused, and add a regression test alongside the affected behavior.

## Setup

Work from the project root. Use stable Rust with rustfmt and Clippy, and Python 3
for the test runners (tested with Python 3.12; the default suite needs no Python packages).
The minimum supported Rust version is 1.88.

On Unix, Rust tests with Python fixtures require `/usr/bin/python3`, and the
process-substitution test requires `bash` on `PATH`. Only the affected tests skip
when those optional tools are absent; install both to run the full Rust suite.

```sh
rustup toolchain install stable --profile minimal --component rustfmt --component clippy
rustup toolchain install 1.88.0 --profile minimal
```

The full process-cleanup regressions need Linux 5.3 or newer with working pidfds,
including Python's `os.pidfd_open` and `signal.pidfd_send_signal`. Other platforms
skip some platform-specific tests; a passing run there is not equivalent to the
Linux suite.

## Checks

These checks do not contact Docker. Run them before submitting a change:

```sh
cargo +stable fmt --check
cargo +stable test --locked
cargo +stable clippy --locked --all-targets -- -D warnings
python3 -B -m unittest discover -s tests -p 'test_*.py'
cargo +1.88.0 test --locked
```

CI runs native Rust tests and daemon-free Python checks on Linux, macOS, and
Windows. Linux also checks formatting, Clippy, and the minimum Rust version.
The live Docker lifecycle job runs only on Linux.

Linux CI also validates actual JSON and SARIF output against their formal schemas.
To run the same optional check locally, use Python 3.10 or newer and an already-built
`target/debug/volhint` (from `cargo +stable test --locked` above). On Linux:

```sh
python3 -m venv artifacts/schema-venv
artifacts/schema-venv/bin/python -m pip install 'jsonschema==4.26.0'
export VOLHINT_BINARY="$PWD/target/debug/volhint"
export SARIF_SCHEMA_PATH="$PWD/artifacts/sarif-schema-2.1.0.json"
curl --fail --silent --show-error --location --max-time 30 \
  'https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json' \
  --output "$SARIF_SCHEMA_PATH"
printf '%s  %s\n' 'ad6db49878699b091f3eeb765b6e29e92a34bad4da88664d000c923b549c3a25' "$SARIF_SCHEMA_PATH" | sha256sum --check
artifacts/schema-venv/bin/python -B -m unittest discover -s tests -p 'test_schema.py'
```

Only package installation and the schema download need network access; validation
uses local files and offline input fixtures. `jsonschema` is a development check,
not a runtime dependency. The default suite explicitly skips formal schema tests
when that optional package is absent, and skips actual-output tests unless
`VOLHINT_BINARY` is set; SARIF validation also requires `SARIF_SCHEMA_PATH`.

For changes to indexing, input handling, or report generation, also run the
offline stress check. It generates inputs and verifies the full reported
inventory without a Docker daemon:

```sh
cargo +stable build --release --locked
python3 scripts/stress_offline.py
```

Use `--services` and `--mounts` to adjust the generated scale, or `--report PATH`
to retain a JSON result. Each case has a 30-second deadline; report the machine
and input scale with any performance claim.

## Real Docker check

Run this for changes to Docker collection or deployed-mount interpretation. It
requires a Unix host, Docker daemon access, the Compose plugin, and an
already-local `python:3.12-slim` image. Build the release binary first.

```sh
cargo +stable build --release --locked
python3 scripts/test_live.py
```

Unlike the inspector, this test **changes Docker state**: it builds a fixture
image, starts five isolated services, writes test data, and exercises restart,
recreation, anonymous-volume renewal, and down/up. It never pulls an image or
accepts an existing Compose project. Fixture containers have networking disabled
and memory/process limits.

The runner uses a unique project and ownership labels. It removes its own
containers, volumes, and fixture image, retains the base image, and verifies
cleanup. Results stay in ignored `artifacts/integration/`. Check `result.json`
and `cleanup.json`; failed cleanup fails the test. If interrupted, let its
bounded cleanup finish. Inspect those records before removing any leftover
fixture resources, and never use a broad prune command as test cleanup.

The lifecycle runner also compares actual reports and applies reviewed baselines
through the real CLI. It checks that changes require review and that accepted
warnings remain visible. Offline stress uses generated JSON; it does not measure
the Docker daemon's capacity.

## Release archives

Build a native executable and package it with documentation and a SHA-256 file:

```sh
cargo +stable build --release --locked
python3 scripts/package.py --binary target/release/volhint \
  --target x86_64-unknown-linux-gnu
```

Use the target matching the actual build; the packager does not cross-compile.
It checks the executable format, CPU and platform headers before creating output,
and refuses existing output files and mismatched version tags. GNU Linux builds
must use the target's GNU loader; the musl build must be statically linked.
The release workflow builds and tests GNU Linux x86_64/ARM64, static Linux x86_64,
macOS x86_64/ARM64 and Windows x86_64 on native runners. Manual runs upload
archives as workflow artifacts. A matching
version tag additionally prepares a **draft** GitHub release for review; publish
it after verifying the checks and archives. A successful local package test does
not establish that the hosted release matrix passed.

For a published Linux archive, verify its `.sha256` file with `sha256sum -c`,
extract it with `tar -xzf`, and install `volhint` into a directory on `PATH`.
For macOS use `shasum -a 256` to compare the published hash; for Windows use
PowerShell `Get-FileHash -Algorithm SHA256` and extract the ZIP. The archives
include the license and usage documentation. Linux GNU builds depend on the
runner's libc; test on the oldest environment you intend to support. The static
musl archive avoids that GNU libc requirement. No crates.io publication is
performed by this workflow; install from the checkout until a release is published.

## Where changes belong

- `src/lib.rs`: input/report types and the analysis, without Docker access.
- `src/main.rs`: arguments, JSON loading, orchestration, and text/JSON output.
- `src/docker.rs`: bounded Docker commands, deadlines, and cancellation.
- `src/input.rs`: shared bounded input capture.
- `tests/audit.rs` and `tests/fixtures/`: analysis regressions and controls.
- `tests/cli.rs`: CLI behavior, process handling, and privacy checks.
- `scripts/` and `tests/test_*.py`: stress/lifecycle runners and their own tests.
- `src/compare.rs`, `src/snapshot.rs`, `src/baseline.rs`: saved report validation,
  comparisons and reviewed warnings; retain conservative missing-evidence behavior.

Keep the read-only command boundary, bounded inputs, redacted errors, exit
statuses, and conservative treatment of missing evidence intact. Test the
original failure and a nearby case that should keep working. Update affected
usage/reference documentation when behavior changes; avoid unrelated refactors
and dependencies. Keep temporary logs and captured input out of the patch.

## Reporting a bug

Include the command, exit status, expected and observed behavior, operating
system, Rust version, and Docker/Compose versions when relevant. Say whether the
case used real Docker or offline fixtures, and list checks actually run.

Do not share raw `docker inspect` or `docker compose config` output: it can
contain credentials and environment values. Reduce the case to synthetic JSON
fixtures, starting from `tests/fixtures/` where useful, while preserving the
fields that trigger the failure. Reports also expose service/image names,
paths, and volume names; replace sensitive values before sharing them.
