# compose-storage-audit

A read-only Rust utility for a specific Docker mistake: an image's
`VOLUME` declaration creates storage that the Compose file did not explicitly
name, including a child volume that hides part of a parent bind mount.

It compares resolved Compose mounts with image declarations and, optionally,
actual deployed mounts. It does **not** determine where an application writes,
prove that data survives every operation, check backups, or validate upgrades.

## Install

Requires Rust 1.88 or newer. From the project directory:

```sh
cargo install --path . --locked
compose-storage-audit --help
```

Cargo installs the binary in its configured bin directory, usually
`~/.cargo/bin`; ensure that directory is on your `PATH`. Live inspection also
requires Docker with the Compose plugin.

## Run

```sh
cargo build --release --locked
./target/release/compose-storage-audit --live -f compose.yaml --json
```

Live mode accepts repeated `-f` files and respects Docker's normal connection
environment. It invokes only these read operations:

```text
docker compose -f FILE [...] config --format json
docker image inspect -- IMAGE [...]
docker compose -f FILE [...] ps --all --quiet
docker container inspect -- ID [...]
```

Images must already be present locally. The auditor never pulls images, builds,
creates, starts, stops, removes, or modifies a container or volume. Compose
normalization can read environment variables and files referenced by the Compose
configuration, just as a direct `docker compose config` invocation does.

For reproducible offline checks, supply standard JSON output rather than YAML:

```sh
docker compose -f compose.yaml config --format json > resolved.json
docker image inspect my-image:tag > images.json
docker container inspect my-container > containers.json

./target/release/compose-storage-audit \
  --compose resolved.json --images images.json --containers containers.json --json
```

Captured Docker JSON can contain credentials and environment values; keep those
input files private. Reports omit environment values, but still contain local
service names, image references, paths, and volume names.

`--containers` is optional. Image and container inspections are JSON arrays;
the Compose input must use resolved long mount syntax. Container association
requires the Compose `name` and matching `com.docker.compose.service` and
`com.docker.compose.project` labels. Without a project name, supplied containers
remain unassociated and the report is incomplete. Image references match inspect IDs, tags,
or repository digests, including common Docker Hub spelling differences.
SHA-256 IDs also accept bare full hashes and lowercase hexadecimal abbreviations
of at least four characters, matching modern Docker/containerd. Shorter legacy
store abbreviations are unsupported. Tags take precedence over abbreviated IDs;
prefixes shared by distinct IDs in the supplied inspections remain incomplete.

Omit `--json` for a readable mount inventory and findings. To try the regression
fixture without a daemon:

```sh
cargo run --locked -- \
  --compose tests/fixtures/shadowed-compose.json \
  --images tests/fixtures/images.json \
  --containers tests/fixtures/shadowed-containers.json
```

That fixture exits 1 and reports `CSA002`: the explicit `/data` bind does not
cover the image's separate anonymous `/data/db` volume. An exact bind or named
volume at `/data/db` is the control case. An exact tmpfs mount is reported as
intentionally transient rather than as an unsafe persistence mistake.

## Findings and exit status

| Code | Meaning |
| --- | --- |
| `CSA001` | Image-declared volume has no exact explicit mount. |
| `CSA002` | Image-declared child volume hides part of a parent mount. |
| `CSA003` | Compose explicitly requests an anonymous volume. |
| `CSA004` | Required image metadata is unavailable. |
| `CSA005` | Observed mount or image differs from the supplied desired configuration. |
| `CSA006` | Evidence is missing, unassociated, or insufficient to assess a mount. |
| `CSA007` | Unsupported or ambiguous configuration. |
| `CSA100` | Explicit tmpfs is intentionally transient. |

Exit **0** means no warning was observed in the supported checks. Exit **1**
means at least one warning. Exit **2** means invalid input, a command/I/O error,
or incomplete evidence; incomplete evidence takes precedence over warnings.
Operational errors go to stderr; a report is emitted only after inputs have
been collected successfully.

The JSON schema has `schema_version: 1`, `complete`,
`actual_mounts_requested`, `services`, and `findings`. `complete` describes this
check's evidence, not overall persistence safety. No deployed containers is a
valid preflight state, and appears as an empty `containers` list. Without
`--containers`, only the image/configuration comparison runs.

## Deliberate limits

- Linux container paths only. Path comparison uses components (`/data` is not
  `/database`); repeated separators and trailing slashes are normalized. `.` and
  `..` components are reported as unknown rather than guessed across symlinks.
- Only bind, volume, and tmpfs mounts are assessed. Volume subpaths, `volumes_from`, missing
  image configurations, and build-only services without a referenced local
  image produce incomplete reports.
- Missing `RW` evidence makes the report incomplete rather than assuming that
  access modes match. For tmpfs, mode evidence can also come from Docker's
  `HostConfig.Tmpfs` options or long mount `ReadOnly` field; conflicting evidence
  is reported as unknown.
- Duplicate observed mount targets, including equivalent normalized paths, make
  the report incomplete because the supplied evidence is ambiguous.
- Additional observed mounts outside Compose `volumes` and image declarations
  are reported as unassessed. Compose configs/secrets can legitimately generate
  these mounts; this prototype does not interpret them.
- A volume's name shape never determines its origin. Actual `HostConfig` and
  `Config.Volumes` evidence distinguish anonymous storage from an explicit or
  reused volume. Compose may explicitly reattach a previously anonymous volume;
  that is labeled `explicit_or_reused_volume`, not asserted to have a known
  original provenance. Missing origin evidence makes the report incomplete.
- Bind sources are compared as paths, without resolving host symlinks or remote
  daemon mappings. A path difference needs manual verification.
- Live collection has a 30-second total deadline across Docker commands. Use
  `--timeout SECONDS` (1 through 3600) for slower connections. Timeout exits 2;
  interruption (Ctrl-C, or SIGTERM/SIGHUP on Unix) exits 130. The inspector kills
  its Docker process group on Unix or job on Windows when abandoning a command.
  Cleanup cannot cover a process deliberately escaping that group, or SIGKILL
  sent to the inspector itself.
- Each offline JSON input and each Docker command's stdout is limited to 64 MiB.
  Offline inputs must be regular files. Docker receives closed stdin, and its
  stderr is discarded without buffering. These bounds do not limit the Docker
  daemon's own resource consumption.
- The report does not serialize environment variables or their values. Raw
  Docker stderr is omitted because interpolation errors may include expanded
  values. Reports still expose service names, image names, paths, and volume
  names; treat them as local configuration information.

## Verification

```sh
cargo fmt --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
python3 -B -m unittest discover -s tests -p 'test_*.py'
```

Tests cover the anonymous child case and exact named/bind/tmpfs controls,
component boundaries, malformed inputs, missing evidence, actual mount drift,
external and hex-looking named volumes, secret-value omission, and the live
wrapper's read-only command sequence. The mocked wrapper test is not a real
Docker end-to-end test.

Linux process-cleanup regressions use pidfds (Linux 5.3 or newer) so their cleanup
cannot signal an unrelated process after a PID is reused.

The offline stress check generates independent image inventories and large mount
lists, then checks every reported service and mount:

```sh
cargo build --release --locked
python3 scripts/stress_offline.py
```

The real Docker lifecycle test requires a Unix host, daemon access, and an
already-local `python:3.12-slim` image. It creates five isolated fixture services
with bind, named, anonymous, shadowed, and tmpfs storage. It checks actual written
data across restart, recreation, anonymous-volume renewal, and down/up, and
compares live and offline reports at each stage:

```sh
python3 scripts/test_live.py
```

The test uses a unique project and ownership labels, removes its own containers,
volumes, and fixture image, and verifies their absence with successful Docker
queries. It never pulls an image or operates on a supplied Compose project.
Evidence and cleanup results stay in the ignored `artifacts/integration/`
directory. A failed cleanup makes the test fail; check its `cleanup.json` before
removing any leftover fixture resources manually.
