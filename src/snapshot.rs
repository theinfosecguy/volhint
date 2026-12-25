use crate::{Mount, Report, normalize_path};
use serde::{Deserialize, Deserializer};
use std::collections::BTreeSet;

pub(crate) fn configured_mounts<'de, D>(deserializer: D) -> Result<Vec<Mount>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    struct SavedMount {
        read_only: bool,
        #[serde(flatten)]
        mount: Mount,
    }

    // Compose defaults an omitted mode; saved reports must carry the evidence.
    Ok(Vec::<SavedMount>::deserialize(deserializer)?
        .into_iter()
        .map(|mut saved| {
            saved.mount.read_only = saved.read_only;
            saved.mount
        })
        .collect())
}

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
        if self.schema_version != 1 {
            return Err("Unsupported report schema version.".to_owned());
        }
        let mut services = BTreeSet::new();
        let mut containers = BTreeSet::new();
        for service in &self.services {
            if service.service.is_empty() || !services.insert(service.service.as_str()) {
                return Err("Snapshot contains an empty or duplicate service name.".to_owned());
            }
            if self.complete && service.image_volumes.is_none() {
                return Err("Complete snapshot is missing image volume evidence.".to_owned());
            }
            let mut declarations = BTreeSet::new();
            for path in service.image_volumes.iter().flatten() {
                target(path)?;
                if !declarations.insert(path) {
                    return Err("Snapshot contains duplicate image volume targets.".to_owned());
                }
            }
            let mut configured = BTreeSet::new();
            for mount in &service.configured_mounts {
                target(&mount.target)?;
                if !configured.insert(&mount.target) {
                    return Err("Snapshot contains duplicate configured mount targets.".to_owned());
                }
                if self.complete && !matches!(mount.kind.as_str(), "bind" | "volume" | "tmpfs") {
                    return Err("Complete snapshot contains unsupported mount evidence.".to_owned());
                }
            }
            if !self.actual_mounts_requested && !service.containers.is_empty() {
                return Err("Snapshot contains unrequested deployed evidence.".to_owned());
            }
            for container in &service.containers {
                if container.id.is_empty() || !containers.insert(container.id.as_str()) {
                    return Err("Snapshot contains an empty or duplicate container ID.".to_owned());
                }
                let mut observed = BTreeSet::new();
                for mount in &container.mounts {
                    target(&mount.target)?;
                    if !observed.insert(&mount.target) {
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
            let expected = match finding.code.as_str() {
                "CSA001" | "CSA002" | "CSA003" | "CSA005" => "warning",
                "CSA004" | "CSA006" | "CSA007" => "unknown",
                "CSA100" => "info",
                _ => return Err("Snapshot contains an unsupported finding code.".to_owned()),
            };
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
            if let Some(path) = &finding.target {
                target(path)?;
            }
        }
        Ok(())
    }
}
