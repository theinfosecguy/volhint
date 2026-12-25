use serde_json::json;
use volhint::{Compose, Container, Image, audit};

fn fanout(services: usize, paths: Vec<String>) -> volhint::Report {
    let compose: Compose = serde_json::from_value(json!({
        "services": (0..services).map(|i| (format!("s{i}"), json!({"image":"fixture:1"})))
            .collect::<serde_json::Map<_, _>>()
    }))
    .unwrap();
    let images: Vec<Image> = serde_json::from_value(json!([{
        "Id":"sha256:fixture", "RepoTags":["fixture:1"], "Os":"linux",
        "Config":{"Volumes":paths.into_iter().map(|path| (path, json!({})))
            .collect::<serde_json::Map<_, _>>()}
    }]))
    .unwrap();
    audit(&compose, &images, None)
}

#[test]
fn shared_image_fanout_stops_with_visible_warnings_and_incomplete_evidence() {
    let report = fanout(20_000, (0..500).map(|i| format!("/data/p{i}")).collect());
    assert!(!report.complete);
    assert_eq!(report.exit_code(), 2);
    assert!(report.services.len() < 20_000);
    assert_eq!(report.findings.len(), volhint::limits::MAX_FINDINGS + 1);
    assert_eq!(report.findings[0].code, "CSA001");
    assert_eq!(report.findings.last().unwrap().level, "unknown");
    assert!(report.validate_snapshot().is_ok());
}

#[test]
fn repeated_long_paths_are_bounded_before_the_finding_count_limit() {
    let report = fanout(1_000, vec![format!("/{}", "x".repeat(1024 * 1024))]);
    assert!(!report.complete);
    assert_eq!(report.exit_code(), 2);
    assert!(report.services.len() < 50);
    assert!(report.findings.len() < 50);
    assert!(report.validate_snapshot().is_ok());
}

#[test]
fn ordinary_shared_images_keep_complete_inventory() {
    let report = fanout(2, (0..500).map(|i| format!("/data/p{i}")).collect());
    assert!(report.complete);
    assert_eq!(report.exit_code(), 1);
    assert_eq!(report.services.len(), 2);
    assert_eq!(report.findings.len(), 1_000);
    assert!(
        report
            .findings
            .iter()
            .all(|finding| finding.code == "CSA001")
    );
}

#[test]
fn resolved_volume_names_cannot_expand_shared_project_metadata_without_bound() {
    let compose: Compose = serde_json::from_value(json!({
        "name":"p".repeat(1024 * 1024),
        "services":{"db":{"image":"fixture:1","volumes":(0..1_000).map(|i| json!({
            "type":"volume","source":"data","target":format!("/data/p{i}")
        })).collect::<Vec<_>>() }},
        "volumes":{"data":{}}
    }))
    .unwrap();
    let images: Vec<Image> = serde_json::from_value(json!([{
        "Id":"sha256:fixture","RepoTags":["fixture:1"],"Os":"linux","Config":{}
    }]))
    .unwrap();
    let report = audit(&compose, &images, None);
    assert!(!report.complete);
    assert_eq!(report.exit_code(), 2);
    assert_eq!(report.findings.last().unwrap().level, "unknown");
    assert!(report.validate_snapshot().is_ok());
}

#[test]
fn shared_image_identity_is_charged_before_saved_report_expansion() {
    let compose: Compose = serde_json::from_value(json!({
        "services": (0..100).map(|i| (format!("s{i}"), json!({"image":"fixture:1"})))
            .collect::<serde_json::Map<_, _>>()
    }))
    .unwrap();
    let images: Vec<Image> = serde_json::from_value(json!([{
        "Id": "x".repeat(1024 * 1024), "RepoTags":["fixture:1"], "Config":{}
    }]))
    .unwrap();
    let report = audit(&compose, &images, None);
    assert!(!report.complete);
    assert_eq!(report.exit_code(), 2);
    assert!(report.services.len() < 100);
    assert_eq!(report.findings.last().unwrap().level, "unknown");
    assert!(report.validate_snapshot().is_ok());
}

#[test]
fn repeated_replica_names_are_charged_before_copying_into_findings() {
    let compose: Compose = serde_json::from_value(json!({
        "name":"fixture", "services":{"db":{"image":"fixture:1", "volumes":
            (0..1_000).map(|i| json!({"type":"bind","source":"/host",
                "target":format!("/data/p{i}")})).collect::<Vec<_>>()}}
    }))
    .unwrap();
    let images: Vec<Image> = serde_json::from_value(json!([{
        "Id":"sha256:fixture", "RepoTags":["fixture:1"], "Config":{}
    }]))
    .unwrap();
    let name = format!("/{}", "replica".repeat(150_000));
    let containers: Vec<Container> = serde_json::from_value(json!([{
        "Id":"replica", "Name":name, "Image":"sha256:fixture",
        "Config":{"Labels":{"com.docker.compose.project":"fixture", "com.docker.compose.service":"db"}},
        "Mounts":[]
    }])).unwrap();
    let report = audit(&compose, &images, Some(&containers));
    assert!(!report.complete);
    assert_eq!(report.exit_code(), 2);
    assert!(report.findings.len() < 50);
    assert_eq!(report.findings[0].container.as_deref(), Some(name.as_str()));
    assert!(report.findings.last().unwrap().container.is_none());
    assert!(report.validate_snapshot().is_ok());
}
