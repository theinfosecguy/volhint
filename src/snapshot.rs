use crate::{Report, normalize_path};
use std::collections::BTreeSet;

fn target(path: &str) -> Result<(), String> {
    if normalize_path(path).is_ok_and(|normalized| normalized == path) {
        Ok(())
    } else {
        Err("Snapshot contains an invalid or noncanonical target path.".to_owned())
    }
}

impl Report {
    /// Checks saved-report structure, including incomplete reports. Raw malformed
    /// audit evidence may be reported, but is not suitable for a saved snapshot.
    pub fn validate_snapshot(&self) -> Result<(), String> {
        if !matches!(self.schema_version, 1..=5) {
            return Err("Unsupported report schema version.".to_owned());
        }
        if self.project_name.as_deref().is_some_and(|name| {
            name.is_empty() || name.chars().any(|c| c.is_control() || c.is_whitespace())
        }) {
            return Err("Snapshot contains an invalid Compose project name.".to_owned());
        }
        if self.schema_version >= 3 {
            if self.tool_version.as_deref().is_none_or(|version| {
                version.is_empty()
                    || version.len() > 128
                    || version.chars().any(char::is_whitespace)
                    || version.chars().any(char::is_control)
            }) {
                return Err("Snapshot is missing a valid tool version.".to_owned());
            }
            if self.complete
                && self
                    .services
                    .iter()
                    .any(|service| !service.containers.is_empty())
                && self.project_name.is_none()
            {
                return Err("Snapshot is missing a valid Compose project name.".to_owned());
            }
            if self
                .daemon_id
                .as_deref()
                .is_some_and(|id| !valid_daemon_id(id))
            {
                return Err("Snapshot contains an invalid Docker daemon identity.".to_owned());
            }
        }
        let rejected_subpaths: BTreeSet<_> = self
            .findings
            .iter()
            .filter(|finding| {
                finding.code == "VH007" && finding.level == "unknown" && finding.container.is_none()
            })
            .filter_map(|finding| Some((finding.service.as_deref()?, finding.target.as_deref()?)))
            .collect();
        let mut services = BTreeSet::new();
        let mut containers = BTreeSet::new();
        let mut container_references = BTreeSet::new();
        for service in &self.services {
            if self.schema_version < 4 && !service.copied_files.is_empty() {
                return Err("Copied-file evidence requires report schema version 4.".to_owned());
            }
            if service.service.is_empty() || !services.insert(service.service.as_str()) {
                return Err("Snapshot contains an empty or duplicate service name.".to_owned());
            }
            if self.complete && service.image_volumes.is_none() {
                return Err("Complete snapshot is missing image volume evidence.".to_owned());
            }
            let mut copied_targets = BTreeSet::new();
            for entry in &service.copied_files {
                if !entry.valid() || !copied_targets.insert(&entry.target) {
                    return Err(
                        "Snapshot contains invalid or duplicate copied-file evidence.".to_owned(),
                    );
                }
            }
            for reference in &service.volumes_from {
                if !crate::inheritance::Reference::parse(reference, true)
                    .is_ok_and(|parsed| parsed.canonical() == *reference)
                {
                    return Err("Snapshot contains invalid volumes_from evidence.".to_owned());
                }
            }
            let mut declarations = BTreeSet::new();
            for path in service.image_volumes.iter().flatten() {
                target(path)?;
                if !declarations.insert(path) {
                    return Err("Snapshot contains duplicate image volume targets.".to_owned());
                }
            }
            let mut configured = BTreeSet::new();
            let mut configured_subpaths = BTreeSet::new();
            for mount in &service.configured_mounts {
                target(&mount.target)?;
                if mount.subpath().is_some_and(|path| {
                    mount.kind != "volume"
                        || mount.source.as_ref().is_none_or(|source| source.is_empty())
                        || path.is_empty()
                        || !crate::normalize_subpath(path)
                            .is_ok_and(|normalized| normalized == path)
                }) && (self.complete
                    || !rejected_subpaths
                        .contains(&(service.service.as_str(), mount.target.as_str())))
                {
                    return Err(
                        "Snapshot contains invalid configured volume subpath evidence.".to_owned(),
                    );
                }
                if mount.subpath().is_some() {
                    configured_subpaths.insert(mount.target.as_str());
                }
                if !configured.insert(&mount.target) {
                    return Err("Snapshot contains duplicate configured mount targets.".to_owned());
                }
                if self.complete && !matches!(mount.kind.as_str(), "bind" | "volume" | "tmpfs") {
                    return Err("Complete snapshot contains unsupported mount evidence.".to_owned());
                }
                if mount.declaration.as_ref().is_some_and(|declaration| {
                    !declaration.valid() || mount.kind != "bind" || mount.read_only != Some(true)
                }) {
                    return Err("Snapshot contains invalid secret or config evidence.".to_owned());
                }
            }
            if !self.actual_mounts_requested && !service.containers.is_empty() {
                return Err("Snapshot contains unrequested deployed evidence.".to_owned());
            }
            for container in &service.containers {
                if container.id.is_empty() || !containers.insert(container.id.as_str()) {
                    return Err("Snapshot contains an empty or duplicate container ID.".to_owned());
                }
                for reference in container.volumes_from.iter().flatten() {
                    if !crate::inheritance::Reference::parse(reference, true)
                        .is_ok_and(|parsed| parsed.canonical() == *reference)
                    {
                        return Err("Snapshot contains invalid volumes_from evidence.".to_owned());
                    }
                }
                container_references.insert((
                    service.service.as_str(),
                    if container.name.is_empty() {
                        container.id.as_str()
                    } else {
                        container.name.as_str()
                    },
                ));
                let mut observed = BTreeSet::new();
                for mount in &container.mounts {
                    target(&mount.target)?;
                    if mount.subpath.as_deref().is_some_and(|path| {
                        mount.kind != "volume"
                            || !crate::normalize_subpath(path)
                                .is_ok_and(|normalized| normalized == path)
                    }) {
                        return Err(
                            "Snapshot contains invalid observed volume subpath evidence."
                                .to_owned(),
                        );
                    }
                    if self.complete
                        && mount.kind == "volume"
                        && configured_subpaths.contains(mount.target.as_str())
                        && mount.subpath.is_none()
                    {
                        return Err(
                            "Complete snapshot is missing observed volume subpath evidence."
                                .to_owned(),
                        );
                    }
                    if !observed.insert(&mount.target) && self.complete {
                        return Err(
                            "Snapshot contains duplicate observed mount targets.".to_owned()
                        );
                    }
                    let supported = match mount.classification.as_str() {
                        "bind" => mount.kind == "bind",
                        "tmpfs" => mount.kind == "tmpfs",
                        "named_volume"
                        | "anonymous_volume"
                        | "explicit_or_reused_volume"
                        | "volume_origin_unknown" => mount.kind == "volume",
                        "unsupported" => {
                            !matches!(mount.kind.as_str(), "bind" | "volume" | "tmpfs")
                        }
                        _ => false,
                    };
                    if !supported {
                        return Err(
                            "Snapshot contains an unsupported mount classification.".to_owned()
                        );
                    }
                    if self.complete
                        && matches!(
                            mount.classification.as_str(),
                            "unsupported" | "volume_origin_unknown"
                        )
                    {
                        return Err(
                            "Complete snapshot contains uncertain mount evidence.".to_owned()
                        );
                    }
                }
            }
        }
        if self.complete && self.services.is_empty() {
            return Err("Complete snapshot contains no services.".to_owned());
        }
        for finding in &self.findings {
            let expected = crate::findings::lookup(&finding.code)
                .filter(|metadata| metadata.code == finding.code)
                .ok_or("Snapshot contains an unsupported finding code.")?
                .level;
            if finding.level != expected || (self.complete && finding.level == "unknown") {
                return Err("Snapshot finding level is inconsistent with its evidence.".to_owned());
            }
            if finding
                .service
                .as_deref()
                .is_some_and(|name| !services.contains(name))
            {
                return Err("Snapshot finding references an unknown service.".to_owned());
            }
            if let Some(container) = finding.container.as_deref()
                && (container.is_empty()
                    || !self.actual_mounts_requested
                    // Incomplete evidence can omit unassociated or unassessed containers.
                    || self.complete
                        && !finding.service.as_deref().is_some_and(|service| {
                            container_references.contains(&(service, container))
                        }))
            {
                return Err("Snapshot finding references an unknown container.".to_owned());
            }
            // Incomplete audits preserve rejected raw targets in their findings.
            if let Some(path) = &finding.target
                && self.complete
            {
                target(path)?;
            }
        }
        Ok(())
    }
}

pub fn valid_daemon_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && !id
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
}
