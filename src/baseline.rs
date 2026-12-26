use crate::{
    CopiedFile, FileDeclaration, Report, ServiceReport, normalize_bind_source, normalize_path,
};
use serde::{Deserialize, Serialize};
use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound::{Included, Unbounded};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    schema_version: u8,
    actual_mounts_requested: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    project_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    daemon_id: Option<String>,
    services: Vec<BaselineService>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BaselineService {
    service: String,
    context: ServiceContext,
    warnings: Vec<WarningAllowance>,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ServiceContext {
    image: String,
    image_id: Option<String>,
    image_volumes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    volumes_from: Vec<String>,
    configured_mounts: Vec<ConfiguredMount>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    copied_files: Vec<CopiedFile>,
    observed_containers: Vec<ContainerContext>,
}

#[derive(Clone, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
struct ConfiguredMount {
    kind: String,
    source: Option<String>,
    resolved_source: Option<String>,
    target: String,
    read_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    declaration: Option<FileDeclaration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    subpath: Option<String>,
}

#[derive(Clone, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
struct ContainerContext {
    image: String,
    mounts: Vec<ObservedMount>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    volumes_from: Option<Vec<String>>,
}

#[derive(Clone, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
struct ObservedMount {
    kind: String,
    source: Option<String>,
    target: String,
    read_only: Option<bool>,
    classification: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    subpath: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WarningAllowance {
    #[serde(deserialize_with = "crate::findings::deserialize_code")]
    code: String,
    target: Option<String>,
    count: usize,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct BaselineSummary {
    pub existing_warnings: usize,
    pub new_warnings: usize,
    pub stale_warnings: usize,
    #[serde(skip)]
    reviewed: BTreeSet<usize>,
}

impl BaselineSummary {
    pub fn exit_code(&self, report: &Report) -> i32 {
        if Baseline::from_report(report).is_err() {
            2
        } else {
            i32::from(self.new_warnings != 0)
        }
    }

    pub fn is_reviewed(&self, finding_index: usize) -> bool {
        self.reviewed.contains(&finding_index)
    }
}

impl Baseline {
    pub fn from_report(report: &Report) -> Result<Self, &'static str> {
        report
            .validate_snapshot()
            .map_err(|_| "Invalid report snapshot.")?;
        if !report.complete {
            return Err("An incomplete report cannot be baselined.");
        }
        let mut warnings: BTreeMap<&str, BTreeMap<(&str, Option<&str>), usize>> = BTreeMap::new();
        for finding in &report.findings {
            if finding.level == "warning" {
                let service = finding
                    .service
                    .as_deref()
                    .ok_or("A warning has no service.")?;
                *warnings
                    .entry(service)
                    .or_default()
                    .entry((finding.code.as_str(), finding.target.as_deref()))
                    .or_default() += 1;
            }
        }
        let mut services = Vec::with_capacity(warnings.len());
        for service in &report.services {
            let context = ServiceContext::from_report(service)?;
            context.validate(report.actual_mounts_requested)?;
            let Some(allowances) = warnings.remove(service.service.as_str()) else {
                continue;
            };
            services.push(BaselineService {
                service: service.service.clone(),
                context,
                warnings: allowances
                    .into_iter()
                    .map(|((code, target), count)| WarningAllowance {
                        code: code.to_owned(),
                        target: target.map(str::to_owned),
                        count,
                    })
                    .collect(),
            });
        }
        if !warnings.is_empty() {
            return Err("A warning refers to an absent service.");
        }
        services.sort_by(|left, right| left.service.cmp(&right.service));
        // Observed links are a schema 4 field; other baselines stay readable by schema 3 tools.
        let links = services.iter().any(|service: &BaselineService| {
            let mut containers = service.context.observed_containers.iter();
            containers.any(|container| container.volumes_from.is_some())
        });
        let baseline = Self {
            schema_version: if links { 4 } else { 3 },
            actual_mounts_requested: report.actual_mounts_requested,
            project_name: report.project_name.clone(),
            daemon_id: report.daemon_id.clone(),
            services,
        };
        baseline.validate()?;
        Ok(baseline)
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if !matches!(self.schema_version, 1..=4) {
            return Err("Unsupported baseline schema version.");
        }
        if self.project_name.as_deref().is_some_and(|name| !text(name))
            || self
                .daemon_id
                .as_deref()
                .is_some_and(|id| !crate::snapshot::valid_daemon_id(id))
        {
            return Err("Invalid baseline project or daemon identity.");
        }
        let mut services = BTreeSet::new();
        let mut total = 0usize;
        for service in &self.services {
            if self.schema_version < 2 && !service.context.copied_files.is_empty() {
                return Err("Copied-file context requires baseline schema version 2.");
            }
            let mut containers = service.context.observed_containers.iter();
            if self.schema_version < 4 && containers.any(|c| c.volumes_from.is_some()) {
                return Err("Observed volumes_from context requires baseline schema version 4.");
            }
            if !compose_key(&service.service) || !services.insert(&service.service) {
                return Err("Invalid or duplicate baseline service.");
            }
            service.context.validate(self.actual_mounts_requested)?;
            if service.warnings.is_empty() {
                return Err("A baseline service must contain a warning.");
            }
            let mut warnings = BTreeSet::new();
            for warning in &service.warnings {
                if crate::findings::lookup(&warning.code).is_none_or(|metadata| {
                    metadata.code != warning.code || metadata.level != "warning"
                }) || warning.count == 0
                    || warning.target.is_none() && warning.code != "VH005"
                    || !warnings.insert((&warning.code, &warning.target))
                {
                    return Err("Invalid or duplicate baseline warning.");
                }
                if let Some(target) = &warning.target {
                    path(target)?;
                }
                total = total
                    .checked_add(warning.count)
                    .ok_or("Too many baseline warnings.")?;
            }
        }
        Ok(())
    }

    pub fn apply(&self, report: &Report) -> Result<BaselineSummary, &'static str> {
        self.validate()?;
        let services: BTreeMap<_, _> = report
            .services
            .iter()
            .map(|s| (s.service.as_str(), s))
            .collect();
        let mut warnings = BTreeMap::<_, Vec<usize>>::new();
        let mut unknown_services = BTreeSet::new();
        let mut unknown_targets = BTreeMap::<_, BTreeMap<String, usize>>::new();
        for (index, finding) in report.findings.iter().enumerate() {
            if finding.level == "warning" {
                warnings
                    .entry((
                        finding.service.as_deref(),
                        finding.code.as_str(),
                        finding.target.as_deref(),
                    ))
                    .or_default()
                    .push(index);
            } else if finding.level == "unknown" {
                if let Some(service) = finding.service.as_deref()
                    && let Some(Ok(target)) = finding.target.as_deref().map(normalize_path)
                {
                    let length = target.len();
                    unknown_targets
                        .entry(service)
                        .or_default()
                        .insert(target, length);
                } else {
                    unknown_services.insert(finding.service.as_deref());
                }
            }
        }
        let mut summary = BaselineSummary {
            existing_warnings: 0,
            new_warnings: warnings.values().map(Vec::len).sum(),
            stale_warnings: self
                .services
                .iter()
                .flat_map(|s| &s.warnings)
                .map(|w| w.count)
                .sum(),
            reviewed: BTreeSet::new(),
        };
        if report.validate_snapshot().is_err()
            || unknown_services.contains(&None)
            || (self.actual_mounts_requested
                && report.actual_mounts_requested
                && self
                    .daemon_id
                    .as_ref()
                    .is_some_and(|id| report.daemon_id.as_ref() != Some(id)))
            || self
                .project_name
                .as_ref()
                .is_some_and(|name| report.project_name.as_ref() != Some(name))
        {
            return Ok(summary);
        }
        for previous in &self.services {
            if unknown_services.contains(&Some(previous.service.as_str())) {
                continue;
            }
            let Some(service) = services.get(previous.service.as_str()) else {
                continue;
            };
            let Ok(current) = ServiceContext::from_report(service) else {
                continue;
            };
            if current
                .validate_identity(report.actual_mounts_requested)
                .is_err()
            {
                continue;
            }
            let targets = unknown_targets.entry(service.service.as_str()).or_default();
            for mount in &current.configured_mounts {
                if mount.validate().is_err() {
                    targets.insert(mount.target.clone(), mount.target.len());
                }
            }
            for container in &current.observed_containers {
                let mut seen = BTreeSet::new();
                for mount in &container.mounts {
                    if mount.validate().is_err() || !seen.insert(&mount.target) {
                        targets.insert(mount.target.clone(), mount.target.len());
                    }
                }
            }
            let before = previous.context.canonical();
            let after = current.canonical();
            let before = ContextIndex::new(&before);
            let after = ContextIndex::new(&after);
            for allowance in &previous.warnings {
                if let Some(target) = allowance.target.as_deref()
                    && unknown_targets
                        .get(previous.service.as_str())
                        .is_some_and(|targets| {
                            covering(targets, target).is_some_and(|&length| {
                                covering(&before.configured, target)
                                    .is_none_or(|parent| length >= parent.target.len())
                            })
                        })
                {
                    continue;
                }
                let matches = match allowance.target.as_deref() {
                    Some(target) => before.matches(&after, &allowance.code, target),
                    None => {
                        previous.context.image == current.image
                            && previous.context.volumes_from == current.volumes_from
                            && previous.context.same_image_identities(&current)
                            && previous.context.same_observed_links(&current)
                    }
                };
                if !matches {
                    continue;
                }
                let Some(indices) = warnings.get(&(
                    Some(previous.service.as_str()),
                    allowance.code.as_str(),
                    allowance.target.as_deref(),
                )) else {
                    continue;
                };
                for &index in indices.iter().take(allowance.count) {
                    summary.reviewed.insert(index);
                    summary.existing_warnings += 1;
                    summary.new_warnings -= 1;
                    summary.stale_warnings -= 1;
                }
            }
        }
        Ok(summary)
    }
}

impl ServiceContext {
    fn same_image_identities(&self, other: &Self) -> bool {
        self.image_id == other.image_id
            && self
                .observed_containers
                .iter()
                .map(|c| &c.image)
                .collect::<BTreeSet<_>>()
                == other
                    .observed_containers
                    .iter()
                    .map(|c| &c.image)
                    .collect::<BTreeSet<_>>()
    }

    /// A reviewed link mismatch is bound to the observed sources. Baselines saved before
    /// those were recorded match any, and once the links match Compose again no such
    /// review is in use.
    fn same_observed_links(&self, other: &Self) -> bool {
        let links = |context: &Self| {
            context
                .observed_containers
                .iter()
                .map(|container| container.volumes_from.clone())
                .collect::<BTreeSet<_>>()
        };
        let (reviewed, current) = (links(self), links(other));
        reviewed.iter().all(Option::is_none)
            || current
                .iter()
                .flatten()
                .all(|observed| *observed == other.volumes_from)
            || reviewed == current
    }

    fn canonical(&self) -> Self {
        let mut context = self.clone();
        // Review logical storage intent; diff separately retains physical identities.
        context.image_id = None;
        context.image_volumes.sort();
        context.copied_files.sort();
        if !self.volumes_from.is_empty() && !self.observed_containers.is_empty() {
            let configured: BTreeMap<_, _> = self
                .configured_mounts
                .iter()
                .filter(|mount| {
                    mount.kind == "volume"
                        && mount.source.is_some()
                        && mount.source == mount.resolved_source
                })
                .map(|mount| (mount.target.as_str(), mount))
                .collect();
            let mut proved = BTreeMap::new();
            for container in &self.observed_containers {
                for mount in &container.mounts {
                    if mount.kind == "volume"
                        && matches!(
                            mount.classification.as_str(),
                            "anonymous_volume" | "explicit_or_reused_volume"
                        )
                        && let Some(configured) = configured.get(mount.target.as_str())
                        && mount.source == configured.source
                        && mount.read_only == configured.read_only
                        && mount.subpath == configured.subpath
                    {
                        *proved.entry(mount.target.as_str()).or_insert(0) += 1;
                    }
                }
            }
            for mount in &mut context.configured_mounts {
                if proved.get(mount.target.as_str()) == Some(&self.observed_containers.len()) {
                    mount.source = None;
                    mount.resolved_source = None;
                }
            }
        }
        context.configured_mounts.sort();
        let configured: BTreeMap<_, _> = context
            .configured_mounts
            .iter()
            .map(|m| (m.target.as_str(), m))
            .collect();
        let declarations: BTreeSet<_> = self.image_volumes.iter().map(String::as_str).collect();
        for container in &mut context.observed_containers {
            container.image.clear();
            container.volumes_from = None;
            container.mounts.retain(|mount| {
                !Self::matches_intent(
                    mount,
                    configured.get(mount.target.as_str()).copied(),
                    declarations.contains(mount.target.as_str()),
                )
            });
            for mount in &mut container.mounts {
                if mount.kind == "volume"
                    && mount.classification == "anonymous_volume"
                    && mount.validate().is_ok()
                {
                    mount.source = None;
                }
            }
            container.mounts.sort();
        }
        context
            .observed_containers
            .retain(|container| !container.mounts.is_empty());
        context.observed_containers.sort();
        context.observed_containers.dedup();
        context
    }

    fn matches_intent(
        mount: &ObservedMount,
        configured: Option<&ConfiguredMount>,
        image_declared: bool,
    ) -> bool {
        if mount.validate().is_err() || configured.is_some_and(|mount| mount.validate().is_err()) {
            return false;
        }
        if let Some(configured) = configured {
            if configured.kind != mount.kind
                || configured.read_only != mount.read_only
                || configured.subpath != mount.subpath
            {
                return false;
            }
            return match configured.kind.as_str() {
                "bind" => configured.source == mount.source,
                "tmpfs" => true,
                "volume" if configured.source.is_some() => {
                    configured.resolved_source == mount.source
                        && mount.classification == "named_volume"
                }
                "volume" => matches!(
                    mount.classification.as_str(),
                    "anonymous_volume" | "explicit_or_reused_volume"
                ),
                _ => false,
            };
        }
        image_declared
            && mount.kind == "volume"
            && mount.read_only == Some(false)
            && mount.subpath.is_none()
            && matches!(
                mount.classification.as_str(),
                "anonymous_volume" | "explicit_or_reused_volume"
            )
    }

    fn from_report(service: &ServiceReport) -> Result<Self, &'static str> {
        let mut image_volumes = service
            .image_volumes
            .clone()
            .ok_or("Image volume evidence is missing.")?;
        image_volumes.sort();
        let mut configured_mounts: Vec<_> = service
            .configured_mounts
            .iter()
            .map(|mount| ConfiguredMount {
                kind: mount.kind.clone(),
                source: mount
                    .source
                    .clone()
                    .filter(|source| !source.is_empty())
                    .map(|source| {
                        if mount.kind == "bind" {
                            normalize_bind_source(&source).unwrap_or(source)
                        } else {
                            source
                        }
                    }),
                resolved_source: mount.resolved_source.clone(),
                target: mount.target.clone(),
                read_only: mount.read_only,
                declaration: mount.declaration.clone(),
                subpath: mount.subpath().map(str::to_owned),
            })
            .collect();
        configured_mounts.sort();
        let mut observed_containers = Vec::with_capacity(service.containers.len());
        for container in &service.containers {
            let mut mounts = Vec::with_capacity(container.mounts.len());
            for mount in &container.mounts {
                mounts.push(ObservedMount {
                    kind: mount.kind.clone(),
                    source: mount
                        .source
                        .clone()
                        .filter(|source| !source.is_empty())
                        .map(|source| {
                            if mount.kind == "bind" {
                                normalize_bind_source(&source).unwrap_or(source)
                            } else {
                                source
                            }
                        }),
                    target: mount.target.clone(),
                    read_only: mount.read_only,
                    classification: mount.classification.clone(),
                    subpath: mount.subpath.clone().filter(|path| !path.is_empty()),
                });
            }
            mounts.sort();
            observed_containers.push(ContainerContext {
                image: container
                    .image
                    .clone()
                    .ok_or("Observed image identity is missing.")?,
                mounts,
                volumes_from: container.volumes_from.clone(),
            });
        }
        observed_containers.sort();
        observed_containers.dedup();
        Ok(Self {
            image: service.image.clone().ok_or("Image reference is missing.")?,
            image_id: service.image_id.clone(),
            image_volumes,
            volumes_from: service.volumes_from.clone(),
            configured_mounts,
            copied_files: service.copied_files.clone(),
            observed_containers,
        })
    }

    fn validate_identity(&self, actual_mounts_requested: bool) -> Result<(), &'static str> {
        if !text(&self.image) || self.image_id.as_deref().is_some_and(|id| !text(id)) {
            return Err("Invalid baseline image reference or identity.");
        }
        if self.image_id.is_none() {
            return Err("Expected image identity is missing.");
        }
        unique_paths(self.image_volumes.iter().map(String::as_str))?;
        if !actual_mounts_requested && !self.observed_containers.is_empty() {
            return Err("Unexpected observed evidence in an offline-only baseline.");
        }
        if self
            .observed_containers
            .iter()
            .any(|container| !text(&container.image))
        {
            return Err("Invalid baseline container image identity.");
        }
        Ok(())
    }

    fn validate(&self, actual_mounts_requested: bool) -> Result<(), &'static str> {
        self.validate_identity(actual_mounts_requested)?;
        let mut copied_targets = BTreeSet::new();
        for entry in &self.copied_files {
            if !entry.valid() || !copied_targets.insert(&entry.target) {
                return Err("Invalid or duplicate baseline copied-file evidence.");
            }
        }
        for reference in &self.volumes_from {
            if !crate::inheritance::Reference::parse(reference, true)
                .is_ok_and(|parsed| parsed.canonical() == *reference)
            {
                return Err("Invalid baseline volumes_from reference.");
            }
        }
        unique_paths(
            self.configured_mounts
                .iter()
                .map(|mount| mount.target.as_str()),
        )?;
        for mount in &self.configured_mounts {
            mount.validate()?;
        }
        let mut containers = BTreeSet::new();
        for container in &self.observed_containers {
            for reference in container.volumes_from.iter().flatten() {
                if !crate::inheritance::Reference::parse(reference, true)
                    .is_ok_and(|parsed| parsed.canonical() == *reference)
                {
                    return Err("Invalid baseline volumes_from reference.");
                }
            }
            let mut canonical = container.clone();
            canonical.mounts.sort();
            if !containers.insert(canonical) {
                return Err("Duplicate baseline container evidence.");
            }
            unique_paths(container.mounts.iter().map(|mount| mount.target.as_str()))?;
            for mount in &container.mounts {
                mount.validate()?;
            }
        }
        Ok(())
    }
}

impl ConfiguredMount {
    fn validate(&self) -> Result<(), &'static str> {
        path(&self.target)?;
        self.read_only
            .ok_or("Configured read-only evidence is missing.")?;
        source(&self.kind, self.source.as_deref())?;
        subpath(&self.kind, self.subpath.as_deref())?;
        if self.subpath.is_some() && self.source.is_none() {
            return Err("Baseline subpath requires a named volume.");
        }
        if self.declaration.as_ref().is_some_and(|declaration| {
            !declaration.valid() || self.kind != "bind" || self.read_only != Some(true)
        }) {
            return Err("Invalid baseline secret or config evidence.");
        }
        if self.kind == "volume" && self.source.is_some() {
            if self
                .resolved_source
                .as_deref()
                .is_none_or(|name| !identifier(name))
            {
                return Err("Expected volume engine source is missing or invalid.");
            }
        } else if self.resolved_source.is_some() {
            return Err("Unexpected resolved baseline source.");
        }
        Ok(())
    }
}

impl ObservedMount {
    fn validate(&self) -> Result<(), &'static str> {
        path(&self.target)?;
        self.read_only
            .ok_or("Observed read-only evidence is missing.")?;
        source(&self.kind, self.source.as_deref())?;
        subpath(&self.kind, self.subpath.as_deref())?;
        if !matches!(
            (self.kind.as_str(), self.classification.as_str()),
            ("bind", "bind")
                | ("tmpfs", "tmpfs")
                | (
                    "volume",
                    "named_volume" | "anonymous_volume" | "explicit_or_reused_volume"
                )
        ) {
            return Err("Invalid baseline mount classification.");
        }
        if self.kind == "volume" && self.source.as_deref().is_none_or(|name| !identifier(name)) {
            return Err("Observed volume source is missing or invalid.");
        }
        Ok(())
    }
}

struct ContextIndex<'a> {
    context: &'a ServiceContext,
    configured: BTreeMap<&'a str, &'a ConfiguredMount>,
    observed: BTreeMap<&'a str, BTreeSet<&'a ObservedMount>>,
    copied: BTreeMap<&'a str, &'a CopiedFile>,
}

impl<'a> ContextIndex<'a> {
    fn new(context: &'a ServiceContext) -> Self {
        let configured = context
            .configured_mounts
            .iter()
            .map(|m| (m.target.as_str(), m))
            .collect();
        let mut observed = BTreeMap::<_, BTreeSet<_>>::new();
        for mount in context.observed_containers.iter().flat_map(|c| &c.mounts) {
            observed
                .entry(mount.target.as_str())
                .or_default()
                .insert(mount);
        }
        Self {
            context,
            configured,
            observed,
            copied: context
                .copied_files
                .iter()
                .map(|entry| (entry.target.as_str(), entry))
                .collect(),
        }
    }

    fn matches(&self, other: &Self, code: &str, target: &str) -> bool {
        // Drift that has returned to the declared mount adds no evidence to the other
        // warnings there. VH005 reports the drift itself, where a missing mount also
        // leaves no observed entry, so it stays exact.
        let observed = |path: &str| {
            let (before, after) = (self.observed.get(path), other.observed.get(path));
            before == after
                || code != "VH005"
                    && after
                        .is_none_or(|after| before.is_some_and(|before| after.is_subset(before)))
        };
        // shortcut: inherited references stay service-scoped until reports track declaration ownership.
        self.context.volumes_from == other.context.volumes_from
            && self.context.image == other.context.image
            && covering(&self.copied, target) == covering(&other.copied, target)
            && self
                .context
                .image_volumes
                .binary_search_by(|path| path.as_str().cmp(target))
                .is_ok()
                == other
                    .context
                    .image_volumes
                    .binary_search_by(|path| path.as_str().cmp(target))
                    .is_ok()
            && covering(&self.configured, target) == covering(&other.configured, target)
            && observed(target)
            && (!matches!(code, "VH001" | "VH002")
                || covering(&self.configured, target)
                    .is_none_or(|parent| observed(parent.target.as_str())))
    }
}

fn covering<'a, K: Borrow<str> + Ord, T>(index: &'a BTreeMap<K, T>, target: &str) -> Option<&'a T> {
    let mut upper = target;
    loop {
        let (path, value) = index
            .range::<str, _>((Unbounded, Included(upper)))
            .next_back()?;
        let path: &str = path.borrow();
        if path == "/"
            || path == target
            || target
                .strip_prefix(path)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            return Some(value);
        }
        // Skip sibling subtrees without probing every component of a deep path.
        let common = target
            .bytes()
            .zip(path.bytes())
            .take_while(|(a, b)| a == b)
            .count();
        let boundary = target.as_bytes()[..=common]
            .iter()
            .rposition(|&byte| byte == b'/')
            .unwrap();
        upper = if boundary == 0 {
            "/"
        } else {
            &target[..boundary]
        };
    }
}

fn identifier(value: &str) -> bool {
    value
        .bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && compose_key(value)
}

fn subpath(kind: &str, path: Option<&str>) -> Result<(), &'static str> {
    if path.is_some_and(|path| {
        kind != "volume"
            || !crate::normalize_subpath(path).is_ok_and(|normalized| normalized == path)
    }) {
        Err("Invalid or noncanonical baseline volume subpath.")
    } else {
        Ok(())
    }
}

fn compose_key(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

fn text(value: &str) -> bool {
    !value.is_empty()
        && !value
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
}

fn path(value: &str) -> Result<(), &'static str> {
    if normalize_path(value).is_ok_and(|normalized| normalized == value) {
        Ok(())
    } else {
        Err("Invalid or noncanonical baseline path.")
    }
}

fn unique_paths<'a>(values: impl Iterator<Item = &'a str>) -> Result<(), &'static str> {
    let mut seen = BTreeSet::new();
    for value in values {
        path(value)?;
        if !seen.insert(value) {
            return Err("Duplicate baseline path.");
        }
    }
    Ok(())
}

fn source(kind: &str, value: Option<&str>) -> Result<(), &'static str> {
    match (kind, value) {
        ("bind", Some(value))
            if normalize_bind_source(value).is_ok_and(|normalized| normalized == value) =>
        {
            Ok(())
        }
        ("volume", None) | ("tmpfs", None) => Ok(()),
        ("volume", Some(value)) if compose_key(value) => Ok(()),
        _ => Err("Invalid baseline mount type or source."),
    }
}
