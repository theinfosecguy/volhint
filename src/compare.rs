use crate::limits::{ByteBudget, MAX_FINDINGS, MAX_REPORT_BYTES};
use crate::{ContainerReport, Mount, ObservedMount, Report, ServiceReport, normalize_bind_source};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

#[derive(Serialize)]
pub struct Comparison {
    pub schema_version: u8,
    pub complete: bool,
    pub changes: Vec<Change>,
    pub uncertainties: BTreeSet<String>,
    #[serde(skip)]
    used_bytes: u64,
    #[serde(skip)]
    limited: bool,
}

#[derive(Serialize)]
pub struct Change {
    pub kind: &'static str,
    pub area: &'static str,
    pub service: String,
    pub container: Option<String>,
    pub target: Option<String>,
    pub before: Option<Value>,
    pub after: Option<Value>,
}

impl Comparison {
    pub fn exit_code(&self) -> i32 {
        if !self.complete {
            2
        } else if self.changes.is_empty() {
            0
        } else {
            1
        }
    }

    fn uncertain(&mut self, reason: &str) {
        self.complete = false;
        self.uncertainties.insert(reason.to_owned());
    }

    fn change(
        &mut self,
        area: &'static str,
        service: &str,
        container: Option<&str>,
        target: Option<&str>,
        before: Option<Value>,
        after: Option<Value>,
    ) {
        if self.limited || before == after {
            return;
        }
        let mut budget = ByteBudget::new(MAX_REPORT_BYTES.saturating_sub(self.used_bytes));
        // Reserve field names, punctuation and the fixed uncertainty messages as well as values.
        if self.changes.len() >= MAX_FINDINGS
            || budget.write_all(&[0; 256]).is_err()
            || serde_json::to_writer(
                &mut budget,
                &(area, service, container, target, &before, &after),
            )
            .is_err()
        {
            self.limited = true;
            self.uncertain(
                "Comparison resource limit reached; remaining changes were not assessed.",
            );
            return;
        }
        self.used_bytes = MAX_REPORT_BYTES - budget.remaining();
        self.changes.push(Change {
            kind: if before.is_none() {
                "added"
            } else if after.is_none() {
                "removed"
            } else {
                "changed"
            },
            area,
            service: service.to_owned(),
            container: container.map(str::to_owned),
            target: target.map(str::to_owned),
            before,
            after,
        });
    }
}

fn keys<'a, T, U>(
    before: &BTreeMap<&'a str, T>,
    after: &BTreeMap<&'a str, U>,
) -> BTreeSet<&'a str> {
    before.keys().chain(after.keys()).copied().collect()
}

fn source(kind: &str, value: &Option<String>, comparison: &mut Comparison) -> Option<String> {
    if kind == "bind" {
        match value.as_deref().map(normalize_bind_source) {
            Some(Ok(path)) => Some(path),
            _ => {
                comparison.uncertain("A bind mount source is missing or unsupported.");
                value.clone()
            }
        }
    } else {
        value.clone().filter(|value| !value.is_empty())
    }
}

fn configured(mount: &Mount, comparison: &mut Comparison) -> Value {
    if mount.read_only.is_none() {
        comparison.uncertain("A configured mount read-only mode is missing.");
    }
    if mount.kind == "volume"
        && mount
            .source
            .as_ref()
            .is_some_and(|source| !source.is_empty())
        && mount
            .resolved_source
            .as_ref()
            .is_none_or(|source| source.is_empty())
    {
        comparison.uncertain("A configured named volume engine name is missing.");
    }
    let mut value = json!({"type":mount.kind,"source":source(&mount.kind, &mount.source, comparison),
        "resolved_source":mount.resolved_source,"read_only":mount.read_only});
    if let Some(declaration) = &mount.declaration {
        value["declaration"] = json!(declaration);
    }
    if let Some(subpath) = mount.subpath() {
        value["subpath"] = json!(subpath);
    }
    value
}

fn service_state(service: &ServiceReport, comparison: &mut Comparison) -> Value {
    if service
        .image_id
        .as_ref()
        .is_none_or(|image| image.is_empty())
    {
        comparison.uncertain("An inspected target image identity is missing.");
    }
    json!({"image":service.image,"image_id":service.image_id,"volumes_from":service.volumes_from})
}

fn observed(mount: &ObservedMount, comparison: &mut Comparison) -> Value {
    let source = source(&mount.kind, &mount.source, comparison);
    if matches!(mount.kind.as_str(), "bind" | "volume") && source.is_none() {
        comparison.uncertain("An observed mount source is missing.");
    }
    if mount.read_only.is_none() {
        comparison.uncertain("An observed mount read-only mode is missing.");
    }
    let mut value = json!({"type":mount.kind,"source":source,"classification":mount.classification,
        "read_only":mount.read_only});
    if let Some(subpath) = mount.subpath.as_ref().filter(|path| !path.is_empty()) {
        value["subpath"] = json!(subpath);
    }
    value
}

fn compare_container(
    comparison: &mut Comparison,
    service: &str,
    before: Option<&ContainerReport>,
    after: Option<&ContainerReport>,
) {
    if comparison.limited {
        return;
    }
    let name = after.or(before).map(|container| container.name.as_str());
    let before_image = before
        .and_then(|container| container.image.as_deref())
        .filter(|image| !image.is_empty());
    let after_image = after
        .and_then(|container| container.image.as_deref())
        .filter(|image| !image.is_empty());
    if (before.is_some() && before_image.is_none()) || (after.is_some() && after_image.is_none()) {
        comparison.uncertain("A deployed container image identity is missing.");
    }
    if (before.is_none() || before_image.is_some()) && (after.is_none() || after_image.is_some()) {
        comparison.change(
            "container_image",
            service,
            name,
            None,
            before_image.map(|image| json!(image)),
            after_image.map(|image| json!(image)),
        );
    }
    let before: BTreeMap<_, _> = before
        .into_iter()
        .flat_map(|container| &container.mounts)
        .map(|mount| (mount.target.as_str(), mount))
        .collect();
    let after: BTreeMap<_, _> = after
        .into_iter()
        .flat_map(|container| &container.mounts)
        .map(|mount| (mount.target.as_str(), mount))
        .collect();
    for target in keys(&before, &after) {
        if comparison.limited {
            break;
        }
        let left = before.get(target).copied();
        let right = after.get(target).copied();
        let mut left_value = left.map(|mount| observed(mount, comparison));
        let mut right_value = right.map(|mount| observed(mount, comparison));
        if let (Some(left), Some(right), Some(left_value), Some(right_value)) =
            (left, right, &mut left_value, &mut right_value)
        {
            // Missing evidence is not a value change when an older report gains a field.
            if left.read_only.is_none() || right.read_only.is_none() {
                left_value["read_only"] = Value::Null;
                right_value["read_only"] = Value::Null;
            }
            if left.kind == "volume"
                && right.kind == "volume"
                && (left.subpath.is_none() || right.subpath.is_none())
                && (left.subpath.as_ref().is_some_and(|path| !path.is_empty())
                    || right.subpath.as_ref().is_some_and(|path| !path.is_empty()))
            {
                comparison.uncertain("Observed volume subpath evidence is missing.");
                left_value.as_object_mut().unwrap().remove("subpath");
                right_value.as_object_mut().unwrap().remove("subpath");
            }
            if left.kind == right.kind
                && matches!(left.kind.as_str(), "bind" | "volume")
                && (left.source.as_ref().is_none_or(|source| source.is_empty())
                    || right.source.as_ref().is_none_or(|source| source.is_empty()))
            {
                left_value["source"] = Value::Null;
                right_value["source"] = Value::Null;
            }
        }
        comparison.change(
            "observed_mount",
            service,
            name,
            Some(target),
            left_value,
            right_value,
        );
    }
}

fn compare_containers(
    comparison: &mut Comparison,
    service: &str,
    before: Option<&ServiceReport>,
    after: Option<&ServiceReport>,
) {
    if comparison.limited {
        return;
    }
    let mut left = BTreeMap::new();
    let mut right = BTreeMap::new();
    for (report, map) in [(before, &mut left), (after, &mut right)] {
        for container in report.into_iter().flat_map(|report| &report.containers) {
            if container.name.is_empty() || map.insert(container.name.as_str(), container).is_some()
            {
                comparison.uncertain("Deployed container names cannot identify replicas uniquely.");
                return;
            }
        }
    }
    let left_ids: BTreeMap<_, _> = left
        .values()
        .map(|container| (container.id.as_str(), *container))
        .collect();
    let right_ids: BTreeMap<_, _> = right
        .values()
        .map(|container| (container.id.as_str(), *container))
        .collect();
    for (id, before) in left_ids {
        if let Some(after) = right_ids.get(id) {
            compare_container(comparison, service, Some(before), Some(after));
            left.remove(before.name.as_str());
            right.remove(after.name.as_str());
        }
    }
    for name in keys(&left, &right) {
        if let (Some(before), Some(after)) = (left.get(name), right.get(name)) {
            compare_container(comparison, service, Some(before), Some(after));
        }
    }
    let unmatched_left: Vec<_> = left
        .iter()
        .filter(|(name, _)| !right.contains_key(*name))
        .map(|(_, container)| *container)
        .collect();
    let unmatched_right: Vec<_> = right
        .iter()
        .filter(|(name, _)| !left.contains_key(*name))
        .map(|(_, container)| *container)
        .collect();
    if unmatched_left.len() == 1 && unmatched_right.len() == 1 {
        compare_container(
            comparison,
            service,
            Some(unmatched_left[0]),
            Some(unmatched_right[0]),
        );
    } else if !unmatched_left.is_empty() && !unmatched_right.is_empty() {
        comparison.uncertain("Renamed deployed replicas cannot be associated unambiguously.");
    } else {
        for container in unmatched_left {
            compare_container(comparison, service, Some(container), None);
        }
        for container in unmatched_right {
            compare_container(comparison, service, None, Some(container));
        }
    }
}

/// Compares validated saved reports without Docker access. Incomplete evidence
/// can show known configuration changes, but never produces a successful result.
pub fn compare(before: &Report, after: &Report) -> Result<Comparison, String> {
    before.validate_snapshot()?;
    after.validate_snapshot()?;
    if before.actual_mounts_requested
        && after.actual_mounts_requested
        && before
            .daemon_id
            .as_ref()
            .zip(after.daemon_id.as_ref())
            .is_some_and(|(before, after)| before != after)
    {
        return Err("Cannot compare deployed evidence across different Docker daemons.".to_owned());
    }
    if before.actual_mounts_requested
        && after.actual_mounts_requested
        && before
            .project_name
            .as_ref()
            .zip(after.project_name.as_ref())
            .is_some_and(|(before, after)| before != after)
    {
        return Err(
            "Cannot compare deployed evidence across different Compose projects.".to_owned(),
        );
    }
    let mut comparison = Comparison {
        schema_version: 1,
        complete: true,
        changes: Vec::new(),
        uncertainties: BTreeSet::new(),
        used_bytes: 1024,
        limited: false,
    };
    if before.project_name.is_some() && after.project_name.is_some() {
        comparison.change(
            "project",
            "",
            None,
            None,
            before.project_name.as_ref().map(|name| json!(name)),
            after.project_name.as_ref().map(|name| json!(name)),
        );
    }
    if !before.complete || !after.complete {
        comparison.uncertain("One or both reports contain incomplete audit evidence.");
    }
    if before.actual_mounts_requested != after.actual_mounts_requested {
        comparison.uncertain("Deployed mount evidence was requested in only one report.");
    }
    let deployed = before.actual_mounts_requested && after.actual_mounts_requested;
    let unknown = [unknown_services(before), unknown_services(after)];
    let left: BTreeMap<_, _> = before
        .services
        .iter()
        .map(|service| (service.service.as_str(), service))
        .collect();
    let right: BTreeMap<_, _> = after
        .services
        .iter()
        .map(|service| (service.service.as_str(), service))
        .collect();
    for service in keys(&left, &right) {
        if comparison.limited {
            break;
        }
        let before = left.get(service).copied();
        let after = right.get(service).copied();
        let before_state = before.map(|service| service_state(service, &mut comparison));
        let after_state = after.map(|service| service_state(service, &mut comparison));
        if before.zip(after).is_none_or(|(before, after)| {
            before.image != after.image
                || before.volumes_from != after.volumes_from
                || before
                    .image_id
                    .as_ref()
                    .is_some_and(|image| !image.is_empty())
                    && after
                        .image_id
                        .as_ref()
                        .is_some_and(|image| !image.is_empty())
        }) {
            comparison.change("service", service, None, None, before_state, after_state);
        }
        let before_mounts: BTreeMap<_, _> = before
            .into_iter()
            .flat_map(|service| &service.configured_mounts)
            .map(|mount| (mount.target.as_str(), mount))
            .collect();
        let after_mounts: BTreeMap<_, _> = after
            .into_iter()
            .flat_map(|service| &service.configured_mounts)
            .map(|mount| (mount.target.as_str(), mount))
            .collect();
        for target in keys(&before_mounts, &after_mounts) {
            if comparison.limited {
                break;
            }
            let before_mount = before_mounts.get(target).copied();
            let after_mount = after_mounts.get(target).copied();
            let mut before = before_mounts
                .get(target)
                .map(|mount| configured(mount, &mut comparison));
            let mut after = after_mounts
                .get(target)
                .map(|mount| configured(mount, &mut comparison));
            if let (Some(left), Some(right), Some(before), Some(after)) =
                (before_mount, after_mount, &mut before, &mut after)
                && (left.read_only.is_none() || right.read_only.is_none())
            {
                before["read_only"] = Value::Null;
                after["read_only"] = Value::Null;
            }
            if let (Some(before_mount), Some(after_mount), Some(before), Some(after)) =
                (before_mount, after_mount, &mut before, &mut after)
                && before_mount.kind == "volume"
                && after_mount.kind == "volume"
                && before_mount
                    .source
                    .as_ref()
                    .is_some_and(|source| !source.is_empty())
                && after_mount
                    .source
                    .as_ref()
                    .is_some_and(|source| !source.is_empty())
                && (before_mount
                    .resolved_source
                    .as_ref()
                    .is_none_or(|source| source.is_empty())
                    || after_mount
                        .resolved_source
                        .as_ref()
                        .is_none_or(|source| source.is_empty()))
            {
                before["resolved_source"] = Value::Null;
                after["resolved_source"] = Value::Null;
            }
            comparison.change(
                "configured_mount",
                service,
                None,
                Some(target),
                before,
                after,
            );
        }
        let before_copied: BTreeMap<_, _> = before
            .into_iter()
            .flat_map(|service| &service.copied_files)
            .map(|entry| (entry.target.as_str(), &entry.declaration))
            .collect();
        let after_copied: BTreeMap<_, _> = after
            .into_iter()
            .flat_map(|service| &service.copied_files)
            .map(|entry| (entry.target.as_str(), &entry.declaration))
            .collect();
        for target in keys(&before_copied, &after_copied) {
            if comparison.limited {
                break;
            }
            comparison.change(
                "copied_file",
                service,
                None,
                Some(target),
                before_copied.get(target).map(|entry| json!(entry)),
                after_copied.get(target).map(|entry| json!(entry)),
            );
        }
        // A missing declaration list is unknown, rather than an empty list.
        if before.is_some_and(|service| service.image_volumes.is_none())
            || after.is_some_and(|service| service.image_volumes.is_none())
        {
            comparison.uncertain("An image volume declaration list is missing.");
        } else {
            let before_volumes: BTreeSet<_> = before
                .into_iter()
                .flat_map(|service| service.image_volumes.iter().flatten())
                .collect();
            let after_volumes: BTreeSet<_> = after
                .into_iter()
                .flat_map(|service| service.image_volumes.iter().flatten())
                .collect();
            for target in before_volumes.symmetric_difference(&after_volumes) {
                if comparison.limited {
                    break;
                }
                comparison.change(
                    "image_volume",
                    service,
                    None,
                    Some(target),
                    before_volumes.contains(target).then(|| json!(target)),
                    after_volumes.contains(target).then(|| json!(target)),
                );
            }
        }
        if deployed {
            if unknown.iter().all(|services| {
                services
                    .as_ref()
                    .is_some_and(|names| !names.contains(service))
            }) {
                compare_containers(&mut comparison, service, before, after);
            } else {
                comparison.uncertain(
                    "Deployed containers were not compared for a service with incomplete evidence.",
                );
            }
        }
    }
    Ok(comparison)
}

/// The services an unknown finding applies to, or `None` when no service's evidence is known.
fn unknown_services(report: &Report) -> Option<BTreeSet<&str>> {
    if report.complete {
        return Some(BTreeSet::new());
    }
    // An incomplete report that does not say where its evidence is missing covers no service.
    let services: Option<BTreeSet<_>> = report
        .findings
        .iter()
        .filter(|finding| finding.level == "unknown")
        .map(|finding| finding.service.as_deref())
        .collect();
    services.filter(|services| !services.is_empty())
}
