use serde::{Deserialize, Deserializer};

pub struct FindingMetadata {
    pub code: &'static str,
    pub level: &'static str,
    pub title: &'static str,
    pub explanation: &'static str,
}

pub const FINDING_CODES: &[FindingMetadata] = &[
    FindingMetadata {
        code: "VH001",
        level: "warning",
        title: "Image volume has no explicit mount",
        explanation: "The image declares a volume without an exact explicit mount. Docker may create an anonymous volume that a later down/up will not automatically reattach. If the data must persist, mount the target explicitly using a named volume or bind. Back up and migrate existing data before recreating the service; changing mounts does not move data.",
    },
    FindingMetadata {
        code: "VH002",
        level: "warning",
        title: "Child image volume hides a parent mount",
        explanation: "An image-declared child volume hides part of a parent mount. Writes to the child do not reach the parent source. If the data must persist, mount the child target explicitly using a named volume or bind. Back up and migrate existing data before recreating the service; changing mounts does not move data.",
    },
    FindingMetadata {
        code: "VH003",
        level: "warning",
        title: "Anonymous volume is configured or deployed",
        explanation: "Compose requests an anonymous volume, or container evidence proves one is deployed. A later down/up will not automatically reattach it. If the data must persist, use an explicit named volume or bind at the affected target. Back up and migrate existing data before recreating the service; changing mounts does not move data.",
    },
    FindingMetadata {
        code: "VH004",
        level: "unknown",
        title: "Image metadata is unavailable",
        explanation: "Make the referenced image available in the same Docker daemon, then rerun the audit. Volhint does not pull images.",
    },
    FindingMetadata {
        code: "VH005",
        level: "warning",
        title: "Deployed storage differs from configuration",
        explanation: "Compare the configured and observed entries. Verify the image, source, target and read-only mode before changing the service; preserve existing data first.",
    },
    FindingMetadata {
        code: "VH006",
        level: "unknown",
        title: "Evidence is insufficient",
        explanation: "Collect image and container inspections from the same Compose project. Resolve missing, unassociated or insufficient evidence before relying on this report.",
    },
    FindingMetadata {
        code: "VH007",
        level: "unknown",
        title: "Configuration is unsupported or ambiguous",
        explanation: "Review the unsupported or ambiguous configuration named in the finding. Check its storage behavior directly; Volhint cannot assess it.",
    },
    FindingMetadata {
        code: "VH100",
        level: "info",
        title: "Explicit tmpfs is transient",
        explanation: "Explicit tmpfs storage is intentionally transient. Its contents are not retained when the container stops.",
    },
];

pub fn lookup(code: &str) -> Option<&'static FindingMetadata> {
    let suffix = code
        .strip_prefix("CSA")
        .or_else(|| code.strip_prefix("VH"))?;
    FINDING_CODES
        .iter()
        .find(|entry| &entry.code[2..] == suffix)
}

pub(crate) fn deserialize_code<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let code = String::deserialize(deserializer)?;
    Ok(match lookup(&code) {
        Some(entry) => entry.code.to_owned(),
        None => code,
    })
}
