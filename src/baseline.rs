use crate::{Report, ServiceReport, normalize_path};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    schema_version: u8,
    actual_mounts_requested: bool,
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
    configured_mounts: Vec<ConfiguredMount>,
    observed_containers: Vec<ContainerContext>,
}

#[derive(Clone, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
struct ConfiguredMount {
    kind: String,
    source: Option<String>,
    resolved_source: Option<String>,
    target: String,
    read_only: bool,
}

#[derive(Clone, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
struct ContainerContext {
    image: String,
    mounts: Vec<ObservedMount>,
}

#[derive(Clone, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
struct ObservedMount {
    kind: String,
    source: Option<String>,
    target: String,
    read_only: bool,
    classification: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WarningAllowance {
    code: String,
    target: Option<String>,
    count: usize,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct BaselineSummary {
    pub existing_warnings: usize,
    pub new_warnings: usize,
    pub stale_warnings: usize,
}

impl BaselineSummary {
    pub fn exit_code(&self, report: &Report) -> i32 {
        if !report.complete || report.validate_snapshot().is_err() {
            2
        } else {
            i32::from(self.new_warnings != 0)
        }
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
            let Some(allowances) = warnings.remove(service.service.as_str()) else {
                continue;
            };
            services.push(BaselineService {
                service: service.service.clone(),
                context: ServiceContext::from_report(service)?,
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
        let baseline = Self {
            schema_version: 1,
            actual_mounts_requested: report.actual_mounts_requested,
            services,
        };
        baseline.validate()?;
        Ok(baseline)
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.schema_version != 1 {
            return Err("Unsupported baseline schema version.");
        }
        let mut services = BTreeSet::new();
        let mut total = 0usize;
        for service in &self.services {
            if !compose_key(&service.service) || !services.insert(&service.service) {
                return Err("Invalid or duplicate baseline service.");
            }
            service.context.validate(self.actual_mounts_requested)?;
            if service.warnings.is_empty() {
                return Err("A baseline service must contain a warning.");
            }
            let mut warnings = BTreeSet::new();
            for warning in &service.warnings {
                if !matches!(
                    warning.code.as_str(),
                    "CSA001" | "CSA002" | "CSA003" | "CSA005"
                ) || warning.count == 0
                    || warning.target.is_none() && warning.code != "CSA005"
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
        let current = Self::from_report(report)?;
        let accepted: BTreeMap<_, _> = self
            .services
            .iter()
            .map(|s| (s.service.as_str(), s))
            .collect();
        let mut summary = BaselineSummary {
            existing_warnings: 0,
            new_warnings: 0,
            stale_warnings: self
                .services
                .iter()
                .flat_map(|s| &s.warnings)
                .map(|w| w.count)
                .sum(),
        };
        for service in &current.services {
            // shortcut: storage changes require reviewing all service warnings; narrow this if review noise becomes a problem.
            let previous = accepted.get(service.service.as_str()).filter(|previous| {
                self.actual_mounts_requested == current.actual_mounts_requested
                    && previous.context.canonical() == service.context
            });
            let allowances: BTreeMap<_, _> = previous
                .into_iter()
                .flat_map(|s| &s.warnings)
                .map(|w| ((w.code.as_str(), w.target.as_deref()), w.count))
                .collect();
            for warning in &service.warnings {
                let existing = allowances
                    .get(&(warning.code.as_str(), warning.target.as_deref()))
                    .copied()
                    .unwrap_or(0)
                    .min(warning.count);
                summary.existing_warnings += existing;
                summary.new_warnings += warning.count - existing;
                summary.stale_warnings -= existing;
            }
        }
        Ok(summary)
    }
}

impl ServiceContext {
    fn canonical(&self) -> Self {
        let mut context = self.clone();
        context.image_volumes.sort();
        context.configured_mounts.sort();
        for container in &mut context.observed_containers {
            container.mounts.sort();
        }
        context.observed_containers.sort();
        context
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
                source: mount.source.clone().filter(|source| !source.is_empty()),
                resolved_source: mount.resolved_source.clone(),
                target: mount.target.clone(),
                read_only: mount.read_only,
            })
            .collect();
        configured_mounts.sort();
        let mut observed_containers = Vec::with_capacity(service.containers.len());
        for container in &service.containers {
            let mut mounts = Vec::with_capacity(container.mounts.len());
            for mount in &container.mounts {
                mounts.push(ObservedMount {
                    kind: mount.kind.clone(),
                    source: if mount.kind == "bind" {
                        Some(normalize_path(
                            mount
                                .source
                                .as_deref()
                                .ok_or("Observed bind source is missing.")?,
                        )?)
                    } else {
                        mount.source.clone().filter(|source| !source.is_empty())
                    },
                    target: mount.target.clone(),
                    read_only: mount
                        .read_only
                        .ok_or("Observed read-only evidence is missing.")?,
                    classification: mount.classification.clone(),
                });
            }
            mounts.sort();
            observed_containers.push(ContainerContext {
                image: container
                    .image
                    .clone()
                    .ok_or("Observed image identity is missing.")?,
                mounts,
            });
        }
        observed_containers.sort();
        observed_containers.dedup();
        Ok(Self {
            image: service.image.clone().ok_or("Image reference is missing.")?,
            image_id: service.image_id.clone(),
            image_volumes,
            configured_mounts,
            observed_containers,
        })
    }

    fn validate(&self, actual_mounts_requested: bool) -> Result<(), &'static str> {
        if !text(&self.image) || self.image_id.as_deref().is_some_and(|id| !text(id)) {
            return Err("Invalid baseline image reference or identity.");
        }
        if self.image_id.is_none() {
            return Err("Expected image identity is missing.");
        }
        unique_paths(self.image_volumes.iter().map(String::as_str))?;
        unique_paths(
            self.configured_mounts
                .iter()
                .map(|mount| mount.target.as_str()),
        )?;
        for mount in &self.configured_mounts {
            source(&mount.kind, mount.source.as_deref())?;
            if mount.kind == "volume" && mount.source.is_some() {
                if mount
                    .resolved_source
                    .as_deref()
                    .is_none_or(|name| !identifier(name))
                {
                    return Err("Expected volume engine source is missing or invalid.");
                }
            } else if mount.resolved_source.is_some() {
                return Err("Unexpected resolved baseline source.");
            }
        }
        if !actual_mounts_requested && !self.observed_containers.is_empty() {
            return Err("Unexpected observed evidence in an offline-only baseline.");
        }
        let mut containers = BTreeSet::new();
        for container in &self.observed_containers {
            let mut canonical = container.clone();
            canonical.mounts.sort();
            if !text(&container.image) || !containers.insert(canonical) {
                return Err("Invalid or duplicate baseline container evidence.");
            }
            unique_paths(container.mounts.iter().map(|mount| mount.target.as_str()))?;
            for mount in &container.mounts {
                source(&mount.kind, mount.source.as_deref())?;
                if !matches!(
                    (mount.kind.as_str(), mount.classification.as_str()),
                    ("bind", "bind")
                        | ("tmpfs", "tmpfs")
                        | (
                            "volume",
                            "named_volume" | "anonymous_volume" | "explicit_or_reused_volume"
                        )
                ) {
                    return Err("Invalid baseline mount classification.");
                }
                if mount.kind == "volume"
                    && mount.source.as_deref().is_none_or(|name| !identifier(name))
                {
                    return Err("Observed volume source is missing or invalid.");
                }
            }
        }
        Ok(())
    }
}

fn identifier(value: &str) -> bool {
    value
        .bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && compose_key(value)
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
        ("bind", Some(value)) => path(value),
        ("volume", None) | ("tmpfs", None) => Ok(()),
        ("volume", Some(value)) if compose_key(value) => Ok(()),
        _ => Err("Invalid baseline mount type or source."),
    }
}
