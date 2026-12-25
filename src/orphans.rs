use crate::{check_daemon, daemon_id, docker::Docker, input, parse};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use volhint::Report;
use volhint::limits::{ByteBudget, MAX_FINDINGS, MAX_REPORT_BYTES};

#[derive(Serialize)]
pub struct OrphanReport {
    schema_version: u8,
    pub complete: bool,
    pub(crate) project_name: String,
    pub(crate) daemon_id: String,
    pub(crate) candidate_count: usize,
    pub(crate) orphans: Vec<String>,
    pub(crate) uncertainties: BTreeSet<&'static str>,
}

impl OrphanReport {
    fn uncertain(&mut self, reason: &'static str) {
        self.complete = false;
        self.uncertainties.insert(reason);
    }

    pub fn exit_code(&self) -> i32 {
        if !self.complete {
            2
        } else {
            i32::from(!self.orphans.is_empty())
        }
    }

    pub fn display(&self) -> String {
        let mut text = format!(
            "Captured anonymous-volume check\n\n{} candidate volume(s) from project {}.\n",
            self.candidate_count,
            self.project_name.escape_debug()
        );
        for name in &self.orphans {
            text.push_str(&format!(
                "\nUnattached captured volume: {}\n",
                name.escape_debug()
            ));
        }
        if self.complete && self.orphans.is_empty() {
            text.push_str("\nNo unattached volumes found among the captured candidates.\n");
        }
        for reason in &self.uncertainties {
            text.push_str(&format!("\nINCOMPLETE: {reason}\n"));
        }
        text.push_str("\nScope: only proven anonymous mounts in the saved report; current attachments include stopped containers from every project. This is not a complete daemon inventory or permission to delete data.\n");
        text
    }
}

#[derive(Deserialize)]
struct Volume {
    #[serde(rename = "Name")]
    name: String,
}

fn volume_name(name: &str) -> bool {
    name.bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

pub fn collect(before: &Report, docker: &Docker) -> Result<OrphanReport, String> {
    before.validate_snapshot()?;
    if !before.actual_mounts_requested {
        return Err("Orphan checks require captured deployed mount evidence.".to_owned());
    }
    let project = before
        .project_name
        .as_deref()
        .filter(|name| {
            !name.is_empty()
                && !name
                    .chars()
                    .any(|character| character.is_control() || character.is_whitespace())
        })
        .ok_or(
            "Orphan checks require a saved Compose project identity; capture a new live report.",
        )?;
    let daemon = before
        .daemon_id
        .as_deref()
        .filter(|id| volhint::snapshot::valid_daemon_id(id))
        .ok_or(
            "Orphan checks require a saved Docker daemon identity; capture a new live report.",
        )?;
    let mut budget = ByteBudget::new(MAX_REPORT_BYTES - 2048);
    serde_json::to_writer(&mut budget, &(project, daemon))
        .map_err(|_| "Orphan report metadata exceeds the 64 MiB limit.")?;
    let mut report = OrphanReport {
        schema_version: 1,
        complete: before.complete,
        project_name: project.to_owned(),
        daemon_id: daemon.to_owned(),
        candidate_count: 0,
        orphans: Vec::new(),
        uncertainties: BTreeSet::new(),
    };
    if !before.complete {
        report.uncertain("The saved report contains incomplete audit evidence.");
    }
    let mut candidates = BTreeSet::new();
    'inventory: for service in &before.services {
        for container in &service.containers {
            for mount in &container.mounts {
                docker.check("orphan candidate collection")?;
                if mount.kind != "volume" || mount.classification != "anonymous_volume" {
                    continue;
                }
                let Some(name) = mount.source.as_deref().filter(|name| volume_name(name)) else {
                    report.uncertain("A captured anonymous volume has no usable engine name.");
                    continue;
                };
                if candidates.contains(name) {
                    continue;
                }
                if candidates.len() >= MAX_FINDINGS
                    || serde_json::to_writer(&mut budget, name).is_err()
                {
                    report.uncertain("Orphan candidate resource limit reached; remaining evidence was not assessed.");
                    break 'inventory;
                }
                candidates.insert(name);
            }
        }
    }
    report.candidate_count = candidates.len();
    if daemon_id(docker)? != daemon {
        return Err("The saved report belongs to a different Docker daemon; select the original connection or capture a new report.".to_owned());
    }
    let mut remaining = input::MAX_BYTES;
    for name in candidates {
        let (status, bytes) = docker.output(
            &["volume", "inspect", "--", name],
            "captured volume inspection",
        )?;
        remaining = remaining
            .checked_sub(bytes.len() as u64)
            .ok_or("Combined orphan inspection output exceeds the 64 MiB limit.")?;
        if !status.success() {
            let filter = format!("name={name}");
            let (listed, bytes) = docker.output(
                &["volume", "ls", "--quiet", "--filter", &filter],
                "captured volume existence check",
            )?;
            remaining = remaining
                .checked_sub(bytes.len() as u64)
                .ok_or("Combined orphan inspection output exceeds the 64 MiB limit.")?;
            if listed.success()
                && let Ok(text) = std::str::from_utf8(&bytes)
            {
                let mut count = 0;
                let mut present = false;
                let valid = text.split_whitespace().all(|listed_name| {
                    count += 1;
                    present |= listed_name == name;
                    count <= MAX_FINDINGS && volume_name(listed_name)
                });
                if valid && !present {
                    continue;
                }
            }
            report.uncertain(
                "A captured volume could not be inspected; absence was not established.",
            );
            continue;
        }
        let inspected = parse::<[Volume; 1]>(&bytes, "volume inspection");
        if !inspected
            .as_ref()
            .is_ok_and(|volumes| volumes[0].name == name)
        {
            report
                .uncertain("A captured volume returned invalid or ambiguous inspection evidence.");
            continue;
        }
        let filter = format!("volume={name}");
        let (status, bytes) = docker.output(
            &["ps", "--all", "--quiet", "--filter", &filter],
            "volume attachment listing",
        )?;
        remaining = remaining
            .checked_sub(bytes.len() as u64)
            .ok_or("Combined orphan inspection output exceeds the 64 MiB limit.")?;
        if !status.success() {
            report.uncertain("A captured volume's current attachments could not be listed.");
            continue;
        }
        let Ok(text) = std::str::from_utf8(&bytes) else {
            report.uncertain("A captured volume returned invalid attachment evidence.");
            continue;
        };
        let mut count = 0;
        let invalid = text.split_whitespace().any(|id| {
            count += 1;
            count > MAX_FINDINGS
                || !(12..=64).contains(&id.len())
                || !id.bytes().all(|byte| byte.is_ascii_hexdigit())
        });
        if invalid {
            report
                .uncertain("A captured volume returned invalid or excessive attachment evidence.");
        } else if count == 0 {
            if serde_json::to_writer(&mut budget, name).is_err() {
                report.uncertain(
                    "Orphan report resource limit reached; remaining evidence was not assessed.",
                );
                break;
            }
            report.orphans.push(name.to_owned());
        }
    }
    check_daemon(docker, daemon)?;
    Ok(report)
}
