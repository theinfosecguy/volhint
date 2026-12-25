use volhint::Finding;

pub(crate) fn hint(finding: &Finding) -> Option<String> {
    Some(match finding.code.as_str() {
        "VH001" | "VH002" | "VH003" => {
            let target = finding.target.as_deref()?;
            format!(
                "If this data must persist, mount {target:?} explicitly using a named volume or bind. Back up and migrate data from the current source before recreating the service; changing mounts does not move data."
            )
        }
        "VH100" => return None,
        _ => volhint::findings::lookup(&finding.code)?
            .explanation
            .to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_guidance_names_the_target_without_terminal_control_sequences() {
        let finding = Finding {
            code: "VH002".into(),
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
