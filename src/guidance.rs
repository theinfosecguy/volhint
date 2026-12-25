use volhint::Finding;

pub(crate) fn hint(finding: &Finding) -> Option<String> {
    Some(match finding.code.as_str() {
        "CSA001" | "CSA002" | "CSA003" => {
            let target = finding.target.as_deref()?;
            format!(
                "If this data must persist, mount {target:?} explicitly using a named volume or bind. Back up and migrate data from the current source before recreating the service; changing mounts does not move data."
            )
        }
        "CSA004" => "Make the referenced image available in the same Docker daemon, then rerun the audit. Volhint does not pull images.".to_owned(),
        "CSA005" => "Compare the configured and observed entries above. Verify the image, source, target and read-only mode before changing the service; preserve existing data first.".to_owned(),
        "CSA006" => "Collect image and container inspections from the same Compose project. Resolve missing evidence before relying on this report.".to_owned(),
        "CSA007" => "Review the unsupported configuration named above. Check its storage behavior directly; Volhint cannot assess it.".to_owned(),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_guidance_names_the_target_without_terminal_control_sequences() {
        let finding = Finding {
            code: "CSA002".into(),
            level: "warning".into(),
            service: Some("db".into()),
            container: None,
            target: Some("/data/\x1b[31m\nsecret".into()),
            message: "A child volume shadows its parent.".into(),
            baseline_status: None,
        };
        let text = hint(&finding).unwrap();
        assert!(text.contains("/data/\\u{1b}[31m\\nsecret"));
        assert!(!text.contains('\x1b'));
        assert!(!text.contains('\n'));
        assert!(text.contains("Back up and migrate"));
        assert!(text.contains("does not move data"));
    }
}
