# Reference

[Back to the quick start](../README.md)

## Live inspection

```sh
volhint --live --json
volhint --live --docker "/opt/docker tools/docker" --json
volhint --live -f compose.yaml --json
volhint --live -f compose.yaml -f override.yaml --timeout 60 --json
volhint --live -p production --profile database --env-file .env.prod --project-directory ./app -f compose.yaml
```

Without `-f`, Compose performs its normal default-file discovery and applies
`COMPOSE_FILE`. Explicit files retain Compose's own precedence rules; Volhint does
not search for or reinterpret project files. Compose resolves all paths with the
inherited working directory and `PWD`, including parent-relative paths under a
symlinked directory. If configuration fails, Volhint names the explicit `-f`
arguments safely and suggests checking paths, syntax and project options; it
does not inspect the files itself or print Compose stderr.

`-f` paths are passed unchanged to `docker compose` and can be repeated in the
same order. `-p`/`--project-name`, `--profile`, `--env-file`, and
`--project-directory` are also passed unchanged to every Compose command,
including build-only image resolution. Repeat `--profile` and `--env-file` in
Compose order; project name and directory accept one value each. All commands
inherit the same working directory and `PWD`. These options require `--live`.
Choose `--json` for audit JSON or `--sarif` for SARIF 2.1.0; the two flags are
mutually exclusive. Omit both for a readable inventory that names the resolved
Compose project. If no deployed container matches a service, check the selected
project, profiles and Docker context. `--help` or `-h` prints usage
and the installed version. `--version` prints only the installed version.
Invoking `volhint` without arguments prints usage and exits 0. Long options that
accept values also accept `--option=value`, including paths with spaces and `=`.
An empty value is rejected. `-f` and `-p` use separate values; use `./--json` for a
separate filename that is also an option name, or `--compose=--json` for an
explicit long-option value.
Live inspection requires local images, Docker daemon access, and the Compose
plugin. `--docker PATH` selects one executable for every Docker command; it also
accepts `--docker=PATH`. The value is passed directly to the process API, so spaces
remain part of the path and shell expressions or extra arguments are never
interpreted. The default executable is `docker` on `PATH`. The override requires
`--live` and does not establish Podman, nerdctl, or other engine compatibility;
those engines' Compose and inspect behavior have not been verified.
Volhint uses Docker's normal connection environment and invokes only
these read operations:

```text
docker compose [COMPOSE OPTIONS] config --format json
docker context inspect --format '{{.Name}}' -- CONTEXT
docker info --format '{{.ID}}'
docker info --format '{"OperatingSystem":{{json .OperatingSystem}}}'
docker compose [COMPOSE OPTIONS] config --images -- SERVICE
docker image inspect -- IMAGE
docker compose [COMPOSE OPTIONS] ps --all --quiet
docker container inspect -- ID [...]
```

Host operating-system metadata is queried only when inspected bind sources use
`/host_mnt`, before the final daemon identity check. Only that formatted field is
collected; full `docker info` output is never retained.

Context metadata is checked only if Compose configuration fails with a nonempty
`DOCKER_CONTEXT`. An invalid selected context receives context guidance before
Compose file advice. This check does not establish daemon reachability.

It never pulls, builds, creates, starts, stops, removes, or modifies containers
or volumes. Compose normalization can read environment variables and files
referenced by the configuration, just as `docker compose config` does.
For build-only services, Compose resolves the image reference through
`config --images -- SERVICE`, including project-name and compatibility settings.
Only that already-local image is inspected; Volhint never builds or pulls it.
The resulting report records the resolved reference and inspected image ID.
This does not establish that the local image matches the current build context.

Each distinct local image is inspected separately. Unavailable image metadata
produces a service-level `VH004` naming the image; other services are still
audited, and the report exits 2. Failed inspection output is discarded and daemon
identity is checked again and must match. Collection ends with another matching
identity check, so switching Docker daemons discards the collected evidence. Malformed output, collection failures, and timeouts
abort collection. Image-reference and inspection outputs share a 64 MiB total budget, and all
commands share the live deadline.

## Offline inspection

Capture standard Docker JSON; Compose YAML is not accepted directly in offline
mode. Keep the captures private because they can contain credentials.

```sh
docker compose -f compose.yaml config --format json > resolved.json
docker image inspect my-image:tag > images.json
docker container inspect my-container > containers.json

volhint --compose resolved.json --images images.json \
  --containers containers.json --json
```

For a Docker Desktop capture whose bind sources are rewritten in both
`HostConfig` and `Mounts`, capture minimal metadata from the same daemon and pass
it with `--daemon-info daemon.json`:

```sh
docker info --format '{"OperatingSystem":{{json .OperatingSystem}}}' > daemon.json
volhint --compose resolved.json --images images.json \
  --containers containers.json --daemon-info daemon.json --json
```

The metadata input is optional, uses the same bounded JSON reader, and is not
included in the report. Only the exact `Docker Desktop` operating-system value
establishes the additional rewrite proof. Unrelated Linux paths remain distinct.

`--containers` is optional. Image and container inspections are JSON arrays;
the Compose input must use resolved long mount syntax. Container association
requires the Compose `name` and matching `com.docker.compose.service` and
`com.docker.compose.project` labels. Without a project name, supplied containers
remain unassociated and the report is incomplete. Association findings name each
unmatched container and ID, escaping control characters and limiting each
identity to its first 256 characters. Image references match inspect IDs, tags,
or repository digests, including common Docker Hub spelling differences.
SHA-256 IDs also accept bare full hashes and lowercase hexadecimal abbreviations
of at least four characters, matching modern Docker/containerd. Shorter legacy
store abbreviations are unsupported. Tags take precedence over abbreviated IDs;
prefixes shared by distinct IDs in the supplied inspections remain incomplete.
Offline build-only captures need an explicit `image` reference in the supplied
Compose JSON to associate the supplied image inspection. Offline inspection does
not infer default image names from project and service names.

With `--compose` and `--images` only, the report compares configuration and image
declarations without checking deployed mounts. File options accept a path or `-` for standard input;
use an explicit relative path such as `./--json` for a filename that is also an
option name.

## Findings and exit status

| Code | Meaning |
| --- | --- |
| `VH001` | Image-declared volume has no exact explicit mount. |
| `VH002` | Image-declared child volume hides part of a parent mount. |
| `VH003` | Compose requests an anonymous volume, or container evidence proves one is deployed. |
| `VH004` | Required image metadata is unavailable. |
| `VH005` | Observed mount or image differs from the supplied desired configuration. |
| `VH006` | Evidence is missing, unassociated, or insufficient to assess a mount. |
| `VH007` | Unsupported or ambiguous configuration. |
| `VH100` | Explicit tmpfs is intentionally transient. |

Saved reports and baselines using the earlier `CSA001`–`CSA007` and `CSA100` codes
still load. They are normalized to `VH` codes before validation, comparison and
baseline matching; new audit schema 5 and baseline schema 3 output uses `VH`
codes. Earlier readers reject these versions before interpreting renamed codes.

When an image volume lacks an exact or parent mount, `VH001` also names one
configured child mount, if present. That child does not cover the image volume;
the report chooses the first child target in lexical order.

Exit **0** means no warning was observed in the supported checks. Exit **1**
means at least one warning. Exit **2** means invalid input, a command/I/O error,
or incomplete evidence; incomplete evidence takes precedence over warnings.
Operational errors go to stderr; a report is emitted only after inputs have
been collected successfully.

Text reports show configured mount paths and `ro`/`rw` modes, with
`<anonymous>`, `<memory>`, or `<missing>` for absent sources. Terminal control
characters in text reports and comparisons are escaped.
Findings from deployed evidence name the affected container, using its ID when
the name is empty. Their optional JSON `container` field preserves the raw
identity. Service and image findings omit it; older saved reports still load.

The published [audit JSON schema](report.schema.json) describes current output
with `schema_version: 5`, `tool_version`, `project_name`, `daemon_id`, `complete`,
`actual_mounts_requested`, `services`, and `findings`. `complete` describes this
check's evidence, not overall persistence safety. No deployed containers is a
valid preflight state, and appears as an empty `containers` list. Without
`--containers`, only the image/configuration comparison runs.
When deployed evidence was requested but no containers are reported, text output
suggests checking the Compose project and profile options.
Containers with a case-insensitive `com.docker.compose.oneoff=true` label are
excluded from normal service replicas after their project and service labels
are checked. Missing, false or unrecognized one-off labels retain normal auditing.

`tool_version` records the installed package version; `project_name` records the
normalized Compose name and can be null when unknown offline. Live reports record
the Docker daemon ID; offline reports have a null `daemon_id`. Observed mounts use
`type`, matching configured mounts. Legacy schema 1 and 2 reports still load
without provenance metadata. Saved reports accept observed `kind`; supplying
both names is rejected. Schemas 3 and later validate provenance metadata. Known different daemon or
project identities cannot be compared when both reports requested deployed
evidence. Preflight-only reports can compare configuration across daemons; a
known project name change is reported as a `project` change with an empty service
field.

New schema 3 baselines retain known project and daemon context and optional
copied-file declarations. A baseline that records observed `volumes_from`
sources is written as schema 4, which earlier versions do not read. Baseline schemas 1 and 2 still load; schema 1 uses empty
copied-file context. A known project change
requires reviewing warnings again. A known daemon change also requires review
when both collections requested deployed evidence. Preflight and deployed reports
can share reviewed logical warnings when their storage intent matches. Legacy
baselines without provenance fields retain their earlier matching behavior.

Schema 2 added inspected `services[].image_id`, configured `resolved_source` for
named engine volumes, deployed `containers[].image`, and configured/observed
`mounts[].read_only`. Missing image identities or mount modes remain unknown
evidence: comparisons exit 2 and baselines cannot approve them. Omitted modes in
Compose input retain Compose's read-write default.

File-backed Compose secrets and configs appear as read-only configured bind
mounts, with optional `declaration` containing their `kind` (`secret` or `config`)
and Compose `source` key. Snapshots, comparisons and baselines retain that identity.
Schema 4 adds optional `services[].copied_files` entries containing only a
`declaration` (`kind` and logical `source` key) and canonical `target`. These record
inline config and environment config/secret copy intent. They establish no bind
mount and do not verify copied-file presence, contents, ownership or mode.
Nonempty copied-file metadata requires at least report schema 4 and baseline schema 2.
For file-backed mounts at an identical raw target, volumes take precedence over
secrets, then configs. Repeated file-backed secret or config declarations use the last entry. Equivalent target
spellings and duplicate explicit volume targets remain unknown.

`volhint --explain VH002` prints the finding's meaning, severity and guidance
without reading files or contacting Docker. ASCII letter case is ignored for `VH`
and legacy `CSA` aliases;
unknown codes exit 2. This standalone option cannot be combined with audit options.

`--sarif` emits a [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json)
log for either audit mode. Rules use the public finding codes. Warnings map to
SARIF `warning`, information to `note`, and unknown evidence to `warning` with
`properties.evidence_level: "unknown"`. Service, container and target context
stay in result properties; container paths are not reported as source file
locations. Service findings also carry a logical `services/SERVICE` location.
A single Compose JSON or explicit live `-f` input supplies whole-file physical
context. With multiple inputs, the primary location is logical and every file
appears as related whole-input context; no result is assigned blindly to the first
file. Stdin and live Compose discovery use logical context because normalized
Compose output does not retain declaration file provenance. All known input files
appear once in `artifacts`, including repeated diff operands. No source line
numbers, snippets or declaration file associations are inferred. Paths resolve
symlinks and percent-encode spaces, reserved characters and Unicode. Files within
the working directory use relative URIs; files outside it use absolute file URIs.
Paths must be valid Unicode.

For audit, diff or orphan SARIF, `--sarif-source FILE` explicitly associates every
result with an existing source file as its primary whole-file physical location;
known analysis inputs remain related context. This option requires `--sarif`,
rejects stdin and directories, and never reads or embeds source contents. The
caller must select the file that supplies useful context, for example:

```sh
docker compose config --format json | volhint --compose - --images images.json \
  --sarif --sarif-source compose.yaml
volhint --live --sarif --sarif-source compose.yaml
```

GitHub uses only the first physical result location to display a code-scanning
alert. Logical-only stdin, discovery and multiple-file results remain valid SARIF
but do not supply a source alert location. An explicit source association supplies
whole-file context; it does not establish pull-request line annotations, which
require source lines in the pull-request diff. Files must also be available to the
consumer at the recorded path. See [GitHub SARIF support](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support).
Project/daemon context and a supplied baseline summary are run properties.
Reviewed warnings remain visible at their original severity and carry standard
`suppressions: [{"kind":"external","status":"accepted"}]` in addition to
`properties.baseline_status`. Consumers decide how to apply suppressions; GitHub
code scanning may require a separate alert dismissal and is not guaranteed to
honor external suppressions. No hosted ingestion or dismissal is performed.
Incomplete analysis sets
`invocations[].executionSuccessful` to false and adds a warning notification;
`invocations[].exitCode` matches the selected exit policy, including exit 3 for
emitted incomplete reports with `--distinct-exit-codes`. Baseline validation errors
still exit 2 without a report. The 64 MiB/100,000 finding limits are unchanged. JSON and SARIF
are checked against the output byte limit before any bytes are emitted.

The schema describes current audit output, including nullable metadata and an
optional finding `container`. The saved-report reader additionally accepts schemas
1, 2, 3 and 4, old observed mount `kind` fields and earlier `CSA` codes; these are legacy input
formats rather than current output. Neither SARIF nor audit JSON contains raw
inspect environment values or command lines; names and storage paths remain
potentially sensitive.

`volhint diff BEFORE.json AFTER.json [--json | --sarif]` compares saved reports.
Diff SARIF uses rule `volhint/diff`, retains each complete change object in
`properties.change`, and links added/changed evidence to the after report and
removed evidence to the before report. Its run properties retain uncertainties.
`volhint orphans REPORT.json --sarif` uses rule `volhint/orphan`, links captured
volumes to the input report, and retains candidate count, project/daemon identity
and uncertainties. Both modes preserve their existing exit policy and incomplete
invocation status. Separate SARIF automation categories keep these operations
separate from audit results. `--json` and `--sarif` are mutually exclusive.

The self-contained output schemas are [audit](report.schema.json),
[diff](diff.schema.json), [reviewed baseline](baseline.schema.json) and
[orphans](orphans.schema.json). Their `$id` values identify raw JSON documents;
validation does not require fetching another schema. They describe current
output, while runtime readers retain the documented legacy input support. Exit 1
means changes and exit 2 means invalid or incomparable evidence.
`volhint baseline REPORT.json` emits a versioned reviewed-warning baseline.
Add `--baseline FILE` to live or offline audits to fail on new warnings while
retaining all findings. Incomplete evidence still exits 2. See the
[workflow recipes and matching rules](workflows.md).

`volhint orphans BEFORE.json [--docker PATH] [--timeout SECONDS] [--json]`
checks only proven anonymous volume names captured in a saved live report, using
matching project and daemon metadata. It runs `docker volume inspect -- NAME`
and `docker ps --all --quiet --filter volume=NAME`; the attachment query includes
stopped containers and other projects. If inspection fails, a successful
`docker volume ls --quiet --filter name=NAME` inventory must establish that the
exact name is absent before it is treated as deleted. No deletion commands are run. Exit 0 means
no orphan among captured candidates, 1 means an existing unattached candidate,
and 2 means unknown or failed evidence. See the [lineage workflow](workflows.md#check-captured-anonymous-volumes-after-replacement).

## Deliberate limits

- Reports have a 64 MiB output limit and an analysis budget of 100,000 findings
  or comparison changes and 64 MiB of expanded evidence. Reaching an analysis
  budget retains collected results, adds an unknown finding or uncertainty, and exits 2. Remaining evidence is
  not assessed. Oversized rendered output is rejected before any report is written.
- Linux container paths only. Path comparison uses components (`/data` is not
  `/database`); repeated separators and trailing slashes are normalized. `.` and
  `..` components are reported as unknown rather than guessed across symlinks.
  Host bind sources additionally accept absolute Windows drive paths and backslash-led
  UNC paths. Drive letters and separators are normalized; UNC names retain their case.
  Drive-relative paths, device namespaces, dot navigation and trailing dot/space
  components are unsupported. Forward-slash-led paths retain Linux semantics.
  Docker Desktop's `/host_mnt` prefix for absolute macOS sources and Windows drive to
  `/run/desktop/mnt/host/<drive>` rewrites are recognized only when the inspected
  bind declaration or proved inheritance establishes the matching host source.
  When both inspected sources use `/host_mnt`, minimal daemon metadata must also
  establish Docker Desktop. A Compose source that itself names that `/host_mnt`
  path is kept as written. Otherwise reports retain the canonical host path, so saved
  comparisons and reviewed baselines use the same source identity. Other rewrites,
  missing declaration evidence and symlink equivalence require manual review.
- Only bind, volume, and tmpfs mounts are assessed. Named volume subpaths are
  compared using relative paths and inspected `HostConfig.Mounts.VolumeOptions`;
  missing deployed options remain unknown. Rejected configured subpaths remain raw
  evidence in incomplete saved reports and can be compared; they never establish
  applied content or authorize a baseline. `volumes_from` uses supplied source
  container inspections and `HostConfig.VolumesFrom` links, including recursive
  inheritance. When inheritance was checked, each container report lists the
  sources it was observed to inherit from in `volumes_from`: a service's sole
  replica as `service:mode`, any other container as `container:name:mode`.
  Before deployment, with no containers supplied or an empty capture,
  it derives inherited intent from resolved Compose mounts and available source
  image declarations. This establishes configuration, not deployed storage.
  Direct mounts override inherited targets; later inheritance
  sources override earlier ones. `ro` restricts access and `rw` preserves the
  source's access mode. Missing sources, ambiguous replicas, cycles and excessive
  depth remain unknown. External `container:` sources must be supplied in offline
  inspections; live collection inspects only this Compose project's containers.
  Missing image configurations and services without an available referenced
  local image produce incomplete reports.
- Missing `RW` evidence makes the report incomplete rather than assuming that
  access modes match. For tmpfs, mode evidence can also come from Docker's
  `HostConfig.Tmpfs` options or long mount `ReadOnly` field; conflicting evidence
  is reported as unknown.
- Duplicate observed mount targets, including equivalent normalized paths, make
  the report incomplete because the supplied evidence is ambiguous.
- File-backed Compose secrets and configs are compared by source path, target
  and read-only mode. Linux defaults are `/run/secrets/<source>` for secrets and
  `/<source>` for configs; relative custom targets use the same directories.
  File contents, ownership and file permission bits are not inspected. Inline
  configs and environment configs/secrets record copy intent separately; they do
  not cover image volumes or become inherited mounts. External, driver and
  ambiguous definitions remain unknown because their storage cannot be established.
  Additional undeclared mounts remain
  unassessed, including mounts under `/run/secrets`.
- A volume's name shape never determines its origin. Actual `HostConfig` and
  `Config.Volumes` evidence distinguish anonymous storage from an explicit or
  reused volume. Named-volume classification requires the observed engine name
  to match the resolved Compose volume name. Proven anonymous volumes remain
  warnings even when image metadata is missing. Compose may explicitly reattach
  a previously anonymous volume; that is labeled `explicit_or_reused_volume`,
  not asserted to have a known original provenance. Missing origin evidence
  makes the report incomplete.
- Bind sources are compared as paths, without resolving host symlinks or remote
  daemon mappings. A path difference needs manual verification.
- Live collection has a 30-second total deadline across Docker commands. Use
  `--timeout SECONDS` (1 through 3600) for slower connections. Timeout exits 2;
  interruption (Ctrl-C, or SIGTERM/SIGHUP on Unix) exits 130. The inspector kills
  its Docker process group on Unix or job on Windows when abandoning a command.
  Cleanup cannot cover a process deliberately escaping that group, or SIGKILL
  sent to the inspector itself.
- Each offline JSON input and each Docker command's stdout is limited to 64 MiB.
  Offline inputs may be regular files, stdin (`-`), or named pipes. Docker
  receives closed stdin, and its stderr is discarded without buffering. These
  bounds do not limit the Docker daemon's own resource consumption.
- The report does not serialize environment variables or their values. Raw
  Docker stderr is omitted because interpolation errors may include expanded
  values. Reports still expose service names, image names, paths, and volume
  names; treat them as local configuration information.

## Troubleshooting

- **Compose configuration failed:** check the selected project/profile,
  default-file discovery, `COMPOSE_FILE`, and explicit `-f` paths using the same
  working directory and environment. A project with no deployed containers is
  preflight evidence only; it does not establish that the intended deployment
  was selected.
- **Docker could not run:** check the `--docker` executable or that `docker` is
  on `PATH`, and that your Docker connection has daemon access. Use the same environment as a working direct
  Docker command.
- **Docker context validation failed:** check `DOCKER_CONTEXT` and local Docker
  configuration. The selected context metadata could not be loaded. Its name and
  Docker stderr are omitted; an invalid context takes precedence if Compose files
  also failed to load.
- **Docker daemon access failed:** the read-only daemon-identity check could not
  reach the daemon. Check the Docker context, connection environment, and socket
  permissions before checking whether images exist locally.
- **Image metadata unavailable (`VH004`):** check `docker image inspect IMAGE`
  for the named image. Images must already exist locally. A successful daemon
  check does not prove that each image can be inspected with your permissions.
- **Exit 2 with a JSON report:** read the `unknown` findings and `complete` field.
  Missing evidence takes precedence over warnings. Exit 2 without a report
  means input, collection, or output failed; read stderr for the stage. An
  oversized rendered report is refused before any report is written.
- **Docker error details are omitted:** raw stderr can contain expanded secret
  values. Run the corresponding read-only Docker command locally to investigate,
  and redact its output before sharing it.

For checks, stress workloads, and the isolated state-changing Docker lifecycle
test, see [CONTRIBUTING.md](../CONTRIBUTING.md).


## Pipe resolved input without saving captures

```sh
docker compose config --format json | volhint --compose - --images images.json
volhint --compose <(docker compose config --format json) \
  --images <(docker image inspect your-image:tag) --json
```

The second form uses Bash process substitution on Unix. Each stream retains the
64 MiB input cap and defaults to a 30-second read deadline (`--timeout SECONDS`).
Use `-` for only one input per invocation. A producer that stays open after
writing JSON must close its output before the deadline. A named pipe waits for
initial data within that same deadline; no writer or an entirely empty stream
produces a timeout diagnostic.
Docker JSON and reports can contain local names and paths; pipe only trusted producers.

### Distinguishing incomplete reports

Audit and `diff` accept `--distinct-exit-codes`. With this opt-in flag, a valid
emitted report with `complete: false` exits **3**. Invalid input, collection,
validation and output failures still exit **2**; interruption still exits **130**.
Clean reports exit 0 and warnings or comparison changes exit 1. Applying an
existing baseline preserves reviewed warnings whose relevant evidence still
matches, even when other evidence is incomplete. Existing scripts keep the
default 0/1/2 contract unless they select this flag. Creating a baseline still
requires complete evidence. Applying one to incomplete evidence retains the
report and exits 2, or 3 with this flag; changed or uncertain warnings remain new.
Malformed baseline files still cause a validation error (2) without a report.
