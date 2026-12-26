# Deployment and CI workflows

[Quick start](../README.md) · [Reference](reference.md)

## Compare two deployments

Capture a report before and after a deployment, using the same Docker connection
and Compose project:

```sh
volhint --live -f compose.yaml --json > before.json
# Deploy through your usual process, then capture again.
volhint --live -f compose.yaml --json > after.json
volhint diff before.json after.json
```

The capture commands can exit 1 when warnings are found; the JSON is still valid.
Exit 2 requires investigation before proceeding. In a script using `set -e`, handle
exit 1 explicitly instead of ignoring every failure:

```sh
status=0
volhint --live -f compose.yaml --json > report.json || status=$?
if [ "$status" -gt 1 ]; then exit "$status"; fi
```

Comparison highlights added/removed services, image-declared volume paths,
configured mounts, inspected image identities, and observed mount sources,
types, origins and read-only modes. A changed anonymous volume name is a change
even when its mount target stays the same. A container ID changing alone is not.
Use `--json` for structured changes and uncertainty reasons.

| Comparison exit | Meaning |
| --- | --- |
| 0 | No changes found in complete, comparable evidence. |
| 1 | At least one change; review before proceeding. |
| 2 | Invalid input or incomplete/ambiguous evidence, including older missing metadata. |

Containers are associated first by preserved ID, then unique name. A sole
unmatched replica on each side can be paired. Multiple unmatched replicas on
both sides require manual review; Volhint does not guess the correspondence.
When only one report requested deployed evidence, observed removals are not
invented. Live captures are not atomic snapshots; inspect the deployment state
if containers were changing during collection.

An unchanged mount does not imply unchanged data. An image-path change does not
establish application data locations or database upgrade compatibility. Compare
local candidate-image audits before deployment when appropriate; Volhint never
pulls or starts the candidate image.

## Review existing warnings for CI

Some anonymous cache volumes are intentional. Capture a complete report, inspect
each warning, then create a baseline:

```sh
volhint baseline report.json > reviewed.json
volhint --live -f compose.yaml --baseline reviewed.json --json
```

The second command emits the full audit report plus `baseline_summary`:
`existing_warnings`, `new_warnings`, and `stale_warnings`. Existing warnings stay
in `findings`. Exit 0 means no new warnings, exit 1 means new warnings, and exit 2
means incomplete evidence or an error. A stale allowance means its warning or
matching service context is no longer present; review it before regenerating
the file.

Matching includes the service's image reference, the warning's volume declaration
and covering mount evidence, configured sources (including resolved engine volume names), and read-only modes. Bind and
named-volume source changes require review. For a configured anonymous volume or
an uncovered image-declared volume, generated volume names and the transition to
`explicit_or_reused_volume` do not change the logical warning. A preflight warning
can remain reviewed after deployment when the observed mounts agree with that
intent. Unexpected mount types, sources, modes, or targets require review.
When reviewed drift at a mount returns to its Compose declaration, the other
reviewed warnings at that target or beneath that parent stay reviewed. The drift
warning itself (`VH005`) always requires the same observed evidence.

Inspected image IDs changing alone do not invalidate storage warnings when the
image reference and declarations stay the same. Reviewed image mismatch warnings
(`VH005` without a target) still require the same inspected image identities.
Container IDs, names and input ordering do not affect matching. `diff` continues
to show physical image, source and origin changes. Text audits mark each warning
as `reviewed` or `new`; JSON warnings and SARIF result properties carry the same
`baseline_status`. Reviewed SARIF warnings also carry accepted external suppressions;
consumer support varies, and GitHub alert dismissal may require a separate action.
Saved statuses are discarded when reading reports and recomputed
from the supplied baseline.

Creating a baseline requires complete evidence. Unknown findings and warnings
with missing image or mount metadata cannot be approved. Applying an existing
baseline to incomplete evidence retains the full audit report and exits 2. Warnings
with matching, validated service evidence keep their reviewed status; missing or
changed evidence remains new. Unrelated mounts or services do not reopen an
established warning. Proved anonymous engine names may renew even when the
reviewed warning describes a configured named-volume mismatch. Regenerate older captures with the current version when
metadata is missing. Malformed baseline files remain errors.

New reports and baselines record the Compose project name when available; a
scoped baseline does not match another project. Older unscoped baselines remain
readable; regenerate them to record project scope.

Commit a baseline only after reviewing it. It contains local paths, image and
volume names, though it omits environment values and finding messages. CI should
use a reviewed baseline file and must not regenerate it automatically during
the check. JSON reports and exit codes work with existing CI runners; no separate
service or hosted account is required.

## Run in GitHub Actions

This workflow audits a Compose file before deployment, fails on warnings that
have not been reviewed, and sends every finding to code scanning. It needs no
deployed containers: without them Volhint compares Compose with the image
declarations.

```yaml
name: Storage audit

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write # only for the code-scanning upload

jobs:
  volhint:
    runs-on: ubuntu-24.04
    env:
      VOLHINT_VERSION: 0.2.0
    steps:
      - uses: actions/checkout@v7
      - name: Install volhint
        working-directory: ${{ runner.temp }}
        run: |
          name=volhint-$VOLHINT_VERSION-x86_64-unknown-linux-musl
          base=https://github.com/theinfosecguy/volhint/releases/download/v$VOLHINT_VERSION
          curl -fsSLO "$base/$name.tar.gz"
          curl -fsSLO "$base/$name.tar.gz.sha256"
          sha256sum -c "$name.tar.gz.sha256"
          tar -xzf "$name.tar.gz"
          sudo install "$name/volhint" /usr/local/bin/
      - name: Fetch the images Compose would run
        run: docker compose -f compose.yaml pull --quiet
      - name: Write findings for code scanning
        run: volhint --live -f compose.yaml --baseline reviewed.json --sarif > volhint.sarif || [ "$?" -eq 1 ]
      - uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: volhint.sarif
          category: volhint
      - name: Fail on storage warnings that were not reviewed
        id: gate
        run: volhint --live -f compose.yaml --baseline reviewed.json
      - name: Keep the report for review
        if: failure() && steps.gate.conclusion == 'failure'
        run: volhint --live -f compose.yaml --json > volhint-report.json || true
      - uses: actions/upload-artifact@v7
        if: failure() && steps.gate.conclusion == 'failure'
        with:
          name: volhint-report
          path: volhint-report.json
```

Until a baseline is committed, leave out `--baseline reviewed.json`; the job then
fails on any warning. A failed check attaches the JSON report. To accept
warnings, download that report, read each one, and commit the baseline:

```sh
gh run download RUN_ID -n volhint-report
volhint baseline volhint-report.json > reviewed.json
```

Create the baseline from a report the workflow captured, not from a local
checkout. A baseline records bind sources as absolute paths and is scoped to the
Compose project name, so one made in a directory with another location or name
reopens those warnings. A top-level `name:` in the Compose file, or `-p NAME`,
keeps the project name independent of the directory.

Code scanning lists each finding against the Compose file. Reviewed warnings stay
open there until dismissed. The upload needs `security-events: write`, which
pull requests from forks do not receive; remove the two code-scanning steps to
run the check alone. Use `docker compose build` in place of `pull` for images the
project builds.

## Check captured anonymous volumes after replacement

Save a live report before replacing or removing containers, then use the same
Docker connection to check the captured anonymous volume names:

```sh
volhint --live -f compose.yaml --json > before.json
# Replace containers through your usual deployment process.
volhint orphans before.json --json
```

This command requires a saved project name, Docker daemon identity and deployed
mount evidence. Older or offline reports without daemon identity cannot establish
this lineage; capture a new live report before replacement. The live daemon must
match the saved identity at the start and end of collection.

Only mounts recorded as proven `anonymous_volume` candidates are considered.
Names are deduplicated; named volumes, uncertain origins, and unrelated daemon
volumes are excluded. Volhint inspects each exact candidate and lists every
container attached to it, including stopped containers and other projects.
A candidate is reported as an orphan only when its volume exists and no current
container attachment is listed. After an inspection failure, a successful filtered
volume listing can establish that the captured name is absent. Such a deleted
candidate is clear. Failed or malformed listings, or a name that remains present
despite failed inspection, remain unknown.

The [orphan JSON schema](orphans.schema.json) describes this output. Use `--sarif`
with a saved report file to emit the same review signals and incomplete status
with whole-file input context. Neither output format grants permission to remove
a volume.

JSON contains `schema_version: 1`, `complete`, `project_name`, `daemon_id`,
`candidate_count`, `orphans` (volume names), and `uncertainties`. Exit 0 means no
orphans among the captured candidates; exit 1 means at least one orphan; exit 2
means incomplete or failed evidence. An incomplete input report keeps the result
incomplete even when some captured orphans are established. Zero candidates is
reported explicitly and does not establish a complete project or daemon inventory.
`--docker PATH`, `--timeout SECONDS`, long-option equals values and one stdin
report (`-`) follow the audit command's bounds. All Docker commands share the
collection deadline and combined inspection output is limited to 64 MiB.

This check does not delete or prune anything, determine whether data is useful,
or establish permission to remove it. Volume names can be reused, and attachment
state can change after listing; review the deployment and data before taking
any action. Reports expose volume and project names; keep captures private.
