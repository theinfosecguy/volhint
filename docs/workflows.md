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

Inspected image IDs changing alone do not invalidate storage warnings when the
image reference and declarations stay the same. Reviewed image mismatch warnings
(`CSA005` without a target) still require the same inspected image identities.
Container IDs, names and input ordering do not affect matching. `diff` continues
to show physical image, source and origin changes. Text audits mark each warning
as `reviewed` or `new`; JSON warnings carry the same `baseline_status`. Saved
statuses are discarded when reading reports and recomputed from the supplied baseline.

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
