# Contributing

Small, reproducible fixes are welcome. Start with a failing case, keep the change
focused, and add a regression test alongside the affected behavior.

## Setup

Work from the project root. Use stable Rust with rustfmt and Clippy, and Python 3
for the test runners (tested with Python 3.12; no Python packages are needed).
The minimum supported Rust version is 1.88.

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
