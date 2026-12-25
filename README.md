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

Volhint reports `CSA002` at `/data/db`: Docker mounts a separate anonymous volume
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

## Quick start

From a checkout, with Rust 1.88 or newer:

```sh
cargo install --path . --locked
volhint --live -f compose.yaml
```

Ensure Cargo's bin directory is on `PATH`. Live inspection needs Docker with
the Compose plugin and images already present locally. Add `--json` for machine
output, or repeat `-f` to include overrides. Omit `-f` to use Compose discovery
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

This included fixture reproduces the anonymous child volume:

```sh
cargo run --locked -- \
  --compose tests/fixtures/shadowed-compose.json \
  --images tests/fixtures/images.json \
  --containers tests/fixtures/shadowed-containers.json
```

Expect `CSA002` and exit **1**. An exact named volume or bind at `/data/db` is
the clean control; explicit tmpfs is reported as intentionally transient.

## Results and scope

| Exit | Meaning |
| --- | --- |
| `0` | No warning found within the supported checks. |
| `1` | At least one warning. |
| `2` | Invalid input, command failure, or incomplete evidence. |

Use `--distinct-exit-codes` with audit or `diff` to give emitted incomplete reports
exit **3**, keeping errors at **2**. Findings remain visible.
| `130` | Live inspection interrupted. |

Use `volhint orphans before.json` after replacement to check proven anonymous
volume names captured in an earlier live report. It checks all current container
attachments and never deletes volumes; see the [workflow](docs/workflows.md#check-captured-anonymous-volumes-after-replacement).

Checks cover bind, volume, and tmpfs mounts in Linux containers. They cannot prove where an
application writes or validate backups. Raw captured Docker JSON can contain
secrets; reports omit environment values but include local names and paths.

[Reference: offline inputs, findings, limits](docs/reference.md) ·
[Contributing and testing](CONTRIBUTING.md) · [MIT license](LICENSE)
