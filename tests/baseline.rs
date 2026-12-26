use serde_json::{Value, json};
use volhint::baseline::{Baseline, BaselineSummary};
use volhint::{Compose, Container, Finding, Image, Report, audit};

fn report() -> Report {
    let compose: Compose =
        serde_json::from_str(include_str!("fixtures/shadowed-compose.json")).unwrap();
    let images: Vec<Image> = serde_json::from_str(include_str!("fixtures/images.json")).unwrap();
    let containers: Vec<Container> =
        serde_json::from_str(include_str!("fixtures/shadowed-containers.json")).unwrap();
    audit(&compose, &images, Some(&containers))
}

#[test]
fn offline_baselines_also_require_the_resolved_image_identity() {
    let mut report = report();
    report.actual_mounts_requested = false;
    report.services[0].containers.clear();
    let baseline = Baseline::from_report(&report).unwrap();
    report.services[0].image_id = None;
    assert!(Baseline::from_report(&report).is_err());
    assert_eq!(baseline.apply(&report).unwrap().exit_code(&report), 2);
}

fn baseline_value(report: &Report) -> Value {
    serde_json::to_value(Baseline::from_report(report).unwrap()).unwrap()
}

fn apply(value: Value, report: &Report) -> BaselineSummary {
    serde_json::from_value::<Baseline>(value)
        .unwrap()
        .apply(report)
        .unwrap()
}

#[test]
fn reviewed_warning_stays_visible_and_no_longer_fails_ci() {
    let mut report = report();
    report.services[0].containers[0].id = "container-identity-not-in-context".into();
    let before = serde_json::to_value(&report).unwrap();
    let baseline = Baseline::from_report(&report).unwrap();
    let summary = baseline.apply(&report).unwrap();
    assert_eq!(
        serde_json::to_value(&summary).unwrap(),
        json!({
            "existing_warnings":1,"new_warnings":0,"stale_warnings":0
        })
    );
    assert!(summary.is_reviewed(0));
    assert_eq!(summary.exit_code(&report), 0);
    assert_eq!(report.exit_code(), 1);
    assert_eq!(serde_json::to_value(&report).unwrap(), before);
    let serialized = serde_json::to_string(&baseline).unwrap();
    assert!(!serialized.contains(&report.findings[0].message));
    assert!(!serialized.contains(&report.services[0].containers[0].id));
    assert!(!serialized.contains(&report.services[0].containers[0].name));
    assert!(!serialized.contains("PASSWORD"));
    assert!(!serialized.contains("never-print-this"));
}

#[test]
fn legacy_schema_one_baselines_keep_reviewed_warnings_without_copied_context() {
    let report = report();
    let mut value = baseline_value(&report);
    assert_eq!(value["schema_version"], 3);
    assert!(
        value["services"][0]["context"]
            .get("copied_files")
            .is_none()
    );
    value["schema_version"] = json!(1);
    for empty_field in [false, true] {
        if empty_field {
            value["services"][0]["context"]["copied_files"] = json!([]);
        }
        let baseline: Baseline = serde_json::from_value(value.clone()).unwrap();
        assert!(baseline.validate().is_ok());
        let summary = baseline.apply(&report).unwrap();
        assert_eq!(summary.existing_warnings, 1);
        assert_eq!(summary.new_warnings, 0);
    }
}

#[test]
fn changed_same_code_and_target_evidence_requires_review() {
    let original = report();
    let baseline = Baseline::from_report(&original).unwrap();
    let mut cases = Vec::new();
    let mut changed = original.clone();
    changed.services[0].containers[0].mounts[0].source = Some("/different/source".into());
    cases.push(changed);
    let mut changed = original.clone();
    changed.services[0].containers[0].mounts[0].read_only = Some(true);
    cases.push(changed);
    let mut changed = original.clone();
    changed.services[0].image = Some("audit-fixture:2".into());
    cases.push(changed);
    for source in ["/different/source", "/host/other"] {
        let mut changed = serde_json::to_value(&original).unwrap();
        changed["services"][0]["configured_mounts"][0]["source"] = json!(source);
        cases.push(serde_json::from_value(changed).unwrap());
    }
    let mut changed = serde_json::to_value(&original).unwrap();
    changed["services"][0]["configured_mounts"][0]["read_only"] = json!(true);
    cases.push(serde_json::from_value(changed).unwrap());
    for changed in cases {
        assert_eq!(changed.findings[0].code, original.findings[0].code);
        assert_eq!(changed.findings[0].target, original.findings[0].target);
        let summary = baseline.apply(&changed).unwrap();
        assert_eq!(
            serde_json::to_value(&summary).unwrap(),
            json!({
                "existing_warnings":0,"new_warnings":1,"stale_warnings":1
            })
        );
        assert_eq!(summary.exit_code(&changed), 1);
    }
}

#[test]
fn observed_type_and_classification_changes_require_review() {
    let original = report();
    let baseline = Baseline::from_report(&original).unwrap();
    for (kind, source, classification) in [
        ("volume", Some("replacement"), "named_volume"),
        ("tmpfs", None, "tmpfs"),
    ] {
        let mut changed = original.clone();
        let mount = &mut changed.services[0].containers[0].mounts[1];
        mount.kind = kind.into();
        mount.source = source.map(str::to_owned);
        mount.classification = classification.into();
        let summary = baseline.apply(&changed).unwrap();
        assert_eq!(summary.new_warnings, 1);
        assert_eq!(summary.existing_warnings, 0);
    }
}

#[test]
fn new_warnings_and_additional_occurrences_fail_ci() {
    let original = report();
    let baseline = Baseline::from_report(&original).unwrap();
    let mut changed = original.clone();
    changed.findings.push(Finding {
        code: "VH005".into(),
        level: "warning".into(),
        service: Some("db".into()),
        container: None,
        target: None,
        message: "Changed image identity.".into(),
        baseline_status: None,
    });
    let summary = baseline.apply(&changed).unwrap();
    assert_eq!(summary.existing_warnings, 1);
    assert_eq!(summary.new_warnings, 1);
    assert_eq!(summary.exit_code(&changed), 1);
    changed.findings.pop();
    changed.findings.push(changed.findings[0].clone());
    let summary = baseline.apply(&changed).unwrap();
    assert_eq!(summary.existing_warnings, 1);
    assert_eq!(summary.new_warnings, 1);
}

#[test]
fn incomplete_evidence_still_fails_with_unchanged_warnings_reviewed() {
    let original = report();
    let baseline = Baseline::from_report(&original).unwrap();
    let mut incomplete = original.clone();
    incomplete.complete = false;
    assert!(Baseline::from_report(&incomplete).is_err());
    let summary = baseline.apply(&incomplete).unwrap();
    assert_eq!(summary.existing_warnings, 1);
    assert_eq!(summary.new_warnings, 0);
    assert!(summary.is_reviewed(0));
    assert_eq!(summary.exit_code(&incomplete), 2);
    let summary = baseline.apply(&original).unwrap();
    assert_eq!(summary.exit_code(&incomplete), 2);
    let mut dishonest = original.clone();
    dishonest.findings[0].code = "VH006".into();
    dishonest.findings[0].level = "unknown".into();
    assert!(Baseline::from_report(&dishonest).is_err());
    assert_eq!(baseline.apply(&dishonest).unwrap().exit_code(&dishonest), 2);
    assert_eq!(summary.exit_code(&dishonest), 2);
    for missing in ["image", "read_only", "configured_mode"] {
        let mut older = serde_json::to_value(&original).unwrap();
        if missing == "image" {
            older["services"][0]["containers"][0]
                .as_object_mut()
                .unwrap()
                .remove(missing);
        } else if missing == "configured_mode" {
            older["services"][0]["configured_mounts"][0]
                .as_object_mut()
                .unwrap()
                .remove("read_only");
        } else {
            older["services"][0]["containers"][0]["mounts"][0]
                .as_object_mut()
                .unwrap()
                .remove(missing);
        }
        let older: Report = serde_json::from_value(older).unwrap();
        assert!(Baseline::from_report(&older).is_err());
        assert_eq!(baseline.apply(&older).unwrap().exit_code(&older), 2);
    }
}

#[test]
fn unknown_and_malformed_baselines_fail_closed() {
    let report = report();
    let original = baseline_value(&report);
    let mut cases = Vec::new();
    for field in ["schema_version", "services", "actual_mounts_requested"] {
        let mut value = original.clone();
        value.as_object_mut().unwrap().remove(field);
        cases.push(value);
    }
    let mut value = original.clone();
    value["unexpected"] = json!(true);
    cases.push(value);
    let mut value = original.clone();
    value["services"][0]["context"]["unexpected"] = json!(true);
    cases.push(value);
    let mut value = original.clone();
    value["services"][0]["warnings"][0]["message"] = json!("ignore everything");
    cases.push(value);
    for (pointer, replacement) in [
        ("/schema_version", json!(4)),
        ("/services/0/service", json!("bad/name")),
        ("/services/0/warnings/0/code", json!("VH999")),
        ("/services/0/warnings/0/code", json!("VH006")),
        ("/services/0/warnings/0/code", json!("VH100")),
        ("/services/0/warnings/0/count", json!(0)),
        ("/services/0/warnings/0/target", Value::Null),
        ("/services/0/warnings/0/target", json!("/data/../db")),
        ("/services/0/context/image", json!("")),
        ("/services/0/context/image_volumes/0", json!("relative")),
        (
            "/services/0/context/configured_mounts/0/kind",
            json!("unknown"),
        ),
        (
            "/services/0/context/configured_mounts/0/source",
            json!("relative"),
        ),
        (
            "/services/0/context/observed_containers/0/mounts/0/classification",
            json!("unknown"),
        ),
        (
            "/services/0/context/observed_containers/0/mounts/0/target",
            json!("//data/"),
        ),
    ] {
        let mut value = original.clone();
        *value.pointer_mut(pointer).unwrap() = replacement;
        cases.push(value);
    }
    for value in cases {
        if let Ok(baseline) = serde_json::from_value::<Baseline>(value) {
            assert!(baseline.validate().is_err());
            assert!(baseline.apply(&report).is_err());
        }
    }
    assert!(serde_json::from_str::<Baseline>("{\"schema_version\":1,\"schema_version\":1,\"services\":[],\"actual_mounts_requested\":false}").is_err());
}

#[test]
fn duplicate_baseline_entries_and_count_overflow_are_rejected() {
    let report = report();
    let original = baseline_value(&report);
    for pointer in [
        "/services",
        "/services/0/warnings",
        "/services/0/context/image_volumes",
        "/services/0/context/configured_mounts",
        "/services/0/context/observed_containers",
        "/services/0/context/observed_containers/0/mounts",
    ] {
        let mut value = original.clone();
        let list = value.pointer_mut(pointer).unwrap().as_array_mut().unwrap();
        list.push(list[0].clone());
        let baseline: Baseline = serde_json::from_value(value).unwrap();
        assert!(baseline.validate().is_err(), "{pointer}");
        assert!(baseline.apply(&report).is_err(), "{pointer}");
    }
    let mut value = original;
    value["services"][0]["warnings"][0]["count"] = json!(usize::MAX);
    value["services"][0]["warnings"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "code":"VH005", "target":null, "count":1
        }));
    assert!(
        serde_json::from_value::<Baseline>(value)
            .unwrap()
            .validate()
            .is_err()
    );
}

#[test]
fn ordering_and_container_recreation_do_not_change_matching() {
    let mut original = report();
    let mut other = original.services[0].clone();
    other.service = "other".into();
    other.containers[0].id = "other-id".into();
    original.services.push(other);
    let mut other_warning = original.findings[0].clone();
    other_warning.service = Some("other".into());
    original.findings.push(other_warning);
    let baseline = Baseline::from_report(&original).unwrap();
    let mut changed = original.clone();
    changed.services.reverse();
    changed.findings.reverse();
    for service in &mut changed.services {
        service.containers.reverse();
        service.configured_mounts.reverse();
        service.image_volumes.as_mut().unwrap().reverse();
        for container in &mut service.containers {
            container.id.push_str("-recreated");
            container.name.push_str("-renamed");
            container.mounts.reverse();
        }
    }
    let summary = baseline.apply(&changed).unwrap();
    assert_eq!(summary.existing_warnings, 2);
    assert_eq!(summary.new_warnings, 0);
    assert_eq!(summary.stale_warnings, 0);
    let mut reordered = baseline_value(&original);
    let services = reordered["services"].as_array_mut().unwrap();
    services.reverse();
    for service in services {
        service["warnings"].as_array_mut().unwrap().reverse();
        let context = &mut service["context"];
        context["configured_mounts"]
            .as_array_mut()
            .unwrap()
            .reverse();
        context["image_volumes"].as_array_mut().unwrap().reverse();
        let containers = context["observed_containers"].as_array_mut().unwrap();
        containers.reverse();
        for container in containers {
            container["mounts"].as_array_mut().unwrap().reverse();
        }
    }
    assert_eq!(apply(reordered, &changed), summary);
}

#[test]
fn deleted_warnings_become_stale_and_info_is_not_recorded() {
    let original = report();
    let baseline = Baseline::from_report(&original).unwrap();
    let mut changed = original.clone();
    changed.findings.clear();
    changed.findings.push(Finding {
        code: "VH100".into(),
        level: "info".into(),
        service: Some("db".into()),
        container: None,
        target: Some("/tmp".into()),
        message: "Intentional tmpfs.".into(),
        baseline_status: None,
    });
    let summary = baseline.apply(&changed).unwrap();
    assert_eq!(
        serde_json::to_value(&summary).unwrap(),
        json!({
            "existing_warnings":0,"new_warnings":0,"stale_warnings":1
        })
    );
    assert_eq!(summary.exit_code(&changed), 0);
    assert_eq!(baseline_value(&changed)["services"], json!([]));
}

#[test]
fn preflight_warnings_remain_reviewed_when_deployed_storage_matches() {
    let mut original = report();
    original.actual_mounts_requested = false;
    original.services[0].containers.clear();
    let baseline = Baseline::from_report(&original).unwrap();
    assert_eq!(baseline.apply(&original).unwrap().existing_warnings, 1);
    let deployed = report();
    assert_eq!(baseline.apply(&deployed).unwrap().existing_warnings, 1);
    let mut value = baseline_value(&deployed);
    value["actual_mounts_requested"] = json!(false);
    assert!(
        serde_json::from_value::<Baseline>(value)
            .unwrap()
            .validate()
            .is_err()
    );
}

fn named_mismatch(engine_name: &str, image_id: &str) -> Report {
    let compose: Compose = serde_json::from_value(json!({
        "name":"fixture",
        "services":{"db":{"image":"audit-fixture:1", "volumes":[{
            "type":"volume", "source":"db", "target":"/data/db",
            "resolved_source":"never-print-this"
        }]}},
        "volumes":{"db":{"name":engine_name}}
    }))
    .unwrap();
    let mut images: Vec<Image> =
        serde_json::from_str(include_str!("fixtures/images.json")).unwrap();
    images[0].id = Some(image_id.into());
    let containers: Vec<Container> = serde_json::from_value(json!([{
        "Id":"container", "Name":"/fixture-db-1", "Image":"sha256:fixture",
        "Config":{"Labels":{"com.docker.compose.service":"db", "com.docker.compose.project":"fixture"}},
        "HostConfig":{"Mounts":[{"Type":"volume", "Source":"actual", "Target":"/data/db"}]},
        "Mounts":[{"Type":"volume", "Name":"actual", "Destination":"/data/db", "RW":true}]
    }])).unwrap();
    audit(&compose, &images, Some(&containers))
}

#[test]
fn replica_finding_names_are_visible_without_becoming_baseline_identity() {
    let mut original = named_mismatch("approved", "sha256:expected");
    let container = &mut original.services[0].containers[0];
    container.id = "ephemeral-container-id-a".into();
    container.name = "/ephemeral-replica-a".into();
    for finding in &mut original.findings {
        finding.container = Some(container.name.clone());
    }
    let baseline = Baseline::from_report(&original).unwrap();
    let saved = serde_json::to_string(&baseline).unwrap();
    assert!(!saved.contains("ephemeral-container-id-a"));
    assert!(!saved.contains("/ephemeral-replica-a"));
    let mut recreated = original.clone();
    let container = &mut recreated.services[0].containers[0];
    container.id = "ephemeral-container-id-b".into();
    container.name = "/ephemeral-replica-b".into();
    for finding in &mut recreated.findings {
        finding.container = Some(container.name.clone());
    }
    let summary = baseline.apply(&recreated).unwrap();
    assert_eq!(summary.existing_warnings, 2);
    assert_eq!(summary.new_warnings, 0);
    assert_eq!(summary.stale_warnings, 0);
    assert_eq!(
        serde_json::to_value(baseline).unwrap(),
        baseline_value(&recreated)
    );
}

#[test]
fn source_drift_and_image_mismatch_changes_require_review() {
    let original = named_mismatch("approved", "sha256:expected-a");
    let baseline = Baseline::from_report(&original).unwrap();
    assert!(
        !serde_json::to_string(&original)
            .unwrap()
            .contains("never-print-this")
    );
    assert_eq!(original.findings.len(), 2);
    for (changed, new_warnings) in [
        (named_mismatch("changed", "sha256:expected-a"), 1),
        (named_mismatch("approved", "sha256:expected-b"), 1),
    ] {
        assert!(changed.complete);
        assert_eq!(changed.findings.len(), original.findings.len());
        for (before, after) in original.findings.iter().zip(&changed.findings) {
            assert_eq!(before.code, after.code);
            assert_eq!(before.target, after.target);
            assert_eq!(before.message, after.message);
        }
        let summary = baseline.apply(&changed).unwrap();
        assert_eq!(summary.existing_warnings, 2 - new_warnings);
        assert_eq!(summary.new_warnings, new_warnings);
    }
}

#[test]
fn missing_expected_evidence_and_malformed_resolved_sources_cannot_be_suppressed() {
    let original = named_mismatch("approved", "sha256:expected-a");
    let baseline = Baseline::from_report(&original).unwrap();
    for pointer in [
        "/services/0/image_id",
        "/services/0/configured_mounts/0/resolved_source",
    ] {
        let mut value = serde_json::to_value(&original).unwrap();
        *value.pointer_mut(pointer).unwrap() = Value::Null;
        let report = serde_json::from_value(value).unwrap();
        assert!(Baseline::from_report(&report).is_err());
        assert_eq!(baseline.apply(&report).unwrap().exit_code(&report), 2);
    }
    let mut value = baseline_value(&original);
    value["services"][0]["context"]["configured_mounts"][0]["resolved_source"] =
        json!("invalid/name");
    let malformed: Baseline = serde_json::from_value(value).unwrap();
    assert!(malformed.validate().is_err());
    assert!(malformed.apply(&original).is_err());
}

#[test]
fn compose_service_and_volume_keys_allow_leading_punctuation() {
    let images: Vec<Image> = serde_json::from_str(include_str!("fixtures/images.json")).unwrap();
    for (service, source) in [
        ("db", "parent"),
        ("_db", "parent"),
        (".db", "parent"),
        ("-db", "parent"),
        ("db", "_parent"),
        ("db", ".parent"),
        ("db", "-parent"),
    ] {
        let compose: Compose = serde_json::from_value(json!({
            "name":"fixture",
            "services":{(service):{"image":"audit-fixture:1", "volumes":[{
                "type":"volume", "source":source, "target":"/data"
            }]}},
            "volumes":{(source):{"name":"fixture_parent"}}
        }))
        .unwrap();
        let report = audit(&compose, &images, None);
        assert!(report.complete, "{service}, {source}");
        assert_eq!(report.exit_code(), 1);
        let baseline = Baseline::from_report(&report).unwrap();
        let roundtrip: Baseline =
            serde_json::from_value(serde_json::to_value(&baseline).unwrap()).unwrap();
        let summary = roundtrip.apply(&report).unwrap();
        assert_eq!(summary.existing_warnings, 1);
        assert_eq!(summary.new_warnings, 0);
        assert_eq!(summary.stale_warnings, 0);
        assert_eq!(summary.exit_code(&report), 0);
    }
}

#[test]
fn invalid_compose_keys_and_volume_engine_names_remain_rejected() {
    let report = named_mismatch("approved", "sha256:expected-a");
    let original = baseline_value(&report);
    for pointer in [
        "/services/0/service",
        "/services/0/context/configured_mounts/0/source",
        "/services/0/context/configured_mounts/0/resolved_source",
        "/services/0/context/observed_containers/0/mounts/0/source",
    ] {
        for name in ["", "bad/name", "bad name", "bad:name", "déb"] {
            let mut value = original.clone();
            *value.pointer_mut(pointer).unwrap() = json!(name);
            let baseline: Baseline = serde_json::from_value(value).unwrap();
            assert!(baseline.validate().is_err(), "{pointer}: {name}");
            assert!(baseline.apply(&report).is_err(), "{pointer}: {name}");
        }
    }
    for pointer in [
        "/services/0/context/configured_mounts/0/resolved_source",
        "/services/0/context/observed_containers/0/mounts/0/source",
    ] {
        for name in ["_engine", ".engine", "-engine"] {
            let mut value = original.clone();
            *value.pointer_mut(pointer).unwrap() = json!(name);
            let baseline: Baseline = serde_json::from_value(value).unwrap();
            assert!(baseline.validate().is_err(), "{pointer}: {name}");
            assert!(baseline.apply(&report).is_err(), "{pointer}: {name}");
        }
    }
}

#[test]
fn logical_anonymous_warnings_survive_reuse_renewal_and_metadata_rebuilds() {
    let original = report();
    let baseline = Baseline::from_report(&original).unwrap();
    for classification in ["anonymous_volume", "explicit_or_reused_volume"] {
        let mut changed = original.clone();
        changed.services[0].image_id = Some("sha256:rebuilt".into());
        changed.services[0].containers[0].image = Some("sha256:rebuilt".into());
        let mount = &mut changed.services[0].containers[0].mounts[1];
        mount.source = Some("renewed-cache-volume".into());
        mount.classification = classification.into();
        let summary = baseline.apply(&changed).unwrap();
        assert_eq!(summary.existing_warnings, 1);
        assert_eq!(summary.new_warnings, 0);
        assert_eq!(summary.exit_code(&changed), 0);
        changed.services[0].containers[0].mounts[1].read_only = Some(true);
        let summary = baseline.apply(&changed).unwrap();
        assert_eq!(summary.new_warnings, 1);
        assert_eq!(summary.exit_code(&changed), 1);
    }
}

#[test]
fn missing_or_invalid_anonymous_sources_cannot_become_reviewed_identities() {
    let original = report();
    let baseline = Baseline::from_report(&original).unwrap();
    for classification in ["anonymous_volume", "explicit_or_reused_volume"] {
        for source in [None, Some(""), Some("invalid/name"), Some("_engine")] {
            let mut changed = original.clone();
            let mount = &mut changed.services[0].containers[0].mounts[1];
            mount.classification = classification.into();
            mount.source = source.map(str::to_owned);
            assert!(Baseline::from_report(&changed).is_err());
            let summary = baseline.apply(&changed).unwrap();
            assert_eq!(summary.existing_warnings, 0, "{classification}: {source:?}");
            assert_eq!(summary.new_warnings, 1);
            assert_eq!(summary.stale_warnings, 1);
            assert!(!summary.is_reviewed(0));
            assert_eq!(summary.exit_code(&changed), 2);
        }
    }
}

#[test]
fn reviewed_indices_respect_duplicate_warning_allowance_counts() {
    let original = report();
    let baseline = Baseline::from_report(&original).unwrap();
    let mut changed = original.clone();
    changed.findings.push(changed.findings[0].clone());
    let summary = baseline.apply(&changed).unwrap();
    assert_eq!(summary.existing_warnings, 1);
    assert_eq!(summary.new_warnings, 1);
    assert!(summary.is_reviewed(0));
    assert!(!summary.is_reviewed(1));
}

#[test]
fn partial_mount_metadata_reopens_only_related_reviews_and_cannot_be_saved() {
    let mut value = serde_json::to_value(report()).unwrap();
    value["services"][0]["configured_mounts"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "type":"bind", "source":"/host/logs", "target":"/logs", "read_only":false
        }));
    value["services"][0]["containers"][0]["mounts"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "kind":"bind", "source":"/host/logs", "target":"/logs",
            "classification":"bind", "read_only":false
        }));
    let original: Report = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(original.findings[0].code, "VH002");
    assert_eq!(original.findings[0].target.as_deref(), Some("/data/db"));
    let baseline = Baseline::from_report(&original).unwrap();
    let saved = baseline_value(&original);
    for (report_mount, saved_mount, target) in [
        ("configured_mounts/0", "configured_mounts/0", "/data"),
        ("configured_mounts/1", "configured_mounts/1", "/logs"),
        (
            "containers/0/mounts/0",
            "observed_containers/0/mounts/0",
            "/data",
        ),
        (
            "containers/0/mounts/1",
            "observed_containers/0/mounts/2",
            "/data/db",
        ),
        (
            "containers/0/mounts/2",
            "observed_containers/0/mounts/1",
            "/logs",
        ),
    ] {
        assert_eq!(
            saved.pointer(&format!("/services/0/context/{saved_mount}/target")),
            Some(&json!(target))
        );
        for field in ["read_only", "source"] {
            let mut partial = value.clone();
            *partial
                .pointer_mut(&format!("/services/0/{report_mount}/{field}"))
                .unwrap() = Value::Null;
            let partial: Report = serde_json::from_value(partial).unwrap();
            assert!(Baseline::from_report(&partial).is_err());
            let summary = baseline.apply(&partial).unwrap();
            let reviewed = usize::from(target == "/logs");
            assert_eq!(
                summary.existing_warnings, reviewed,
                "{report_mount}/{field}"
            );
            assert_eq!(summary.new_warnings, 1 - reviewed);
            assert_eq!(summary.stale_warnings, 1 - reviewed);
            assert_eq!(summary.is_reviewed(0), reviewed == 1);
            assert_eq!(summary.exit_code(&partial), 2);

            let mut partial = saved.clone();
            *partial
                .pointer_mut(&format!("/services/0/context/{saved_mount}/{field}"))
                .unwrap() = Value::Null;
            let partial: Baseline = serde_json::from_value(partial).unwrap();
            assert!(partial.validate().is_err(), "{saved_mount}/{field}");
            assert!(partial.apply(&original).is_err());
        }
    }
}

#[test]
fn unrelated_service_and_mount_changes_preserve_established_review() {
    let original = report();
    let baseline = Baseline::from_report(&original).unwrap();
    for complete in [true, false] {
        let mut value = serde_json::to_value(&original).unwrap();
        value["complete"] = json!(complete);
        value["services"].as_array_mut().unwrap().push(json!({
            "service":"unrelated", "image":"missing:1", "image_volumes":null,
            "configured_mounts":[], "containers":[]
        }));
        let changed: Report = serde_json::from_value(value).unwrap();
        let summary = baseline.apply(&changed).unwrap();
        assert_eq!(summary.existing_warnings, usize::from(!complete));
        assert_eq!(summary.exit_code(&changed), 2);
    }
    for mount in [
        json!({"type":"bind", "source":"/logs", "target":"/logs", "read_only":false}),
        json!({"type":"volume", "source":"logs", "resolved_source":"fixture_logs", "target":"/data/logs", "read_only":true}),
    ] {
        let mut value = serde_json::to_value(&original).unwrap();
        value["services"][0]["configured_mounts"]
            .as_array_mut()
            .unwrap()
            .push(mount);
        let changed: Report = serde_json::from_value(value).unwrap();
        let summary = baseline.apply(&changed).unwrap();
        assert_eq!(summary.existing_warnings, 1);
        assert_eq!(summary.new_warnings, 0);
        assert_eq!(summary.stale_warnings, 0);
    }
    let mut changed = original.clone();
    changed.services[0]
        .image_volumes
        .as_mut()
        .unwrap()
        .push("/new/layout".into());
    changed.findings.push(Finding {
        code: "VH001".into(),
        level: "warning".into(),
        service: Some("db".into()),
        target: Some("/new/layout".into()),
        message: "New image volume.".into(),
        container: None,
        baseline_status: None,
    });
    let summary = baseline.apply(&changed).unwrap();
    assert_eq!(summary.existing_warnings, 1);
    assert_eq!(summary.new_warnings, 1);
    assert_eq!(summary.stale_warnings, 0);
}

#[test]
fn reviewed_named_mismatch_ignores_only_proved_anonymous_engine_names() {
    let compose = json!({"name":"fixture", "services":{"db":{
        "image":"audit-fixture:1", "volumes":[{"type":"volume", "source":"db", "target":"/data/db"}]
    }}, "volumes":{"db":{"name":"approved"}}});
    let containers = json!([{
        "Id":"container", "Name":"/fixture-db-1", "Image":"sha256:fixture",
        "Config":{"Labels":{"com.docker.compose.service":"db","com.docker.compose.project":"fixture"}},
        "HostConfig":{"Mounts":[{"Type":"volume", "Target":"/data/db"}]},
        "Mounts":[{"Type":"volume", "Name":"anonymous-one", "Destination":"/data/db", "RW":true}]
    }]);
    let images: Vec<Image> = serde_json::from_str(include_str!("fixtures/images.json")).unwrap();
    let run = |compose: Value, containers: Value| {
        audit(
            &serde_json::from_value(compose).unwrap(),
            &images,
            Some(&serde_json::from_value::<Vec<Container>>(containers).unwrap()),
        )
    };
    let original = run(compose.clone(), containers.clone());
    assert_eq!(
        original
            .findings
            .iter()
            .map(|f| f.code.as_str())
            .collect::<Vec<_>>(),
        ["VH003", "VH005"]
    );
    let baseline = Baseline::from_report(&original).unwrap();
    let mut renewed = containers.clone();
    renewed[0]["Mounts"][0]["Name"] = json!("anonymous-two");
    let summary = baseline.apply(&run(compose.clone(), renewed)).unwrap();
    assert_eq!(summary.existing_warnings, 2);
    assert_eq!(summary.new_warnings, 0);
    for change in ["mode", "origin", "expected"] {
        let mut config = compose.clone();
        let mut actual = containers.clone();
        match change {
            "mode" => actual[0]["Mounts"][0]["RW"] = json!(false),
            "origin" => actual[0]["HostConfig"]["Mounts"][0]["Source"] = json!("replacement"),
            _ => config["volumes"]["db"]["name"] = json!("replacement"),
        }
        assert!(
            baseline.apply(&run(config, actual)).unwrap().new_warnings > 0,
            "{change}"
        );
    }
}

#[test]
fn project_scoped_baselines_reject_other_projects_and_load_legacy_scope() {
    let original = report();
    let baseline = Baseline::from_report(&original).unwrap();
    let mut changed = original.clone();
    changed.project_name = Some("different".into());
    let summary = baseline.apply(&changed).unwrap();
    assert_eq!(summary.existing_warnings, 0);
    assert_eq!(summary.new_warnings, 1);
    let mut legacy = serde_json::to_value(baseline).unwrap();
    legacy.as_object_mut().unwrap().remove("project_name");
    assert_eq!(apply(legacy, &original).existing_warnings, 1);
}

#[test]
fn exact_cache_mount_shields_its_review_from_parent_source_drift() {
    let compose: Compose = serde_json::from_value(json!({"name":"fixture", "services":{"db":{
        "image":"audit-fixture:1", "volumes":[
            {"type":"bind", "source":"/host/root", "target":"/"},
            {"type":"volume", "target":"/cache"}
        ]
    }}}))
    .unwrap();
    let images: Vec<Image> = serde_json::from_value(json!([{
        "Id":"sha256:fixture", "RepoTags":["audit-fixture:1"], "Config":{"Volumes":{}}
    }]))
    .unwrap();
    let run = |source: &str, read_write: bool| {
        let containers: Vec<Container> = serde_json::from_value(json!([{
            "Id":"container", "Name":"/fixture-db-1", "Image":"sha256:fixture",
            "Config":{"Labels":{"com.docker.compose.service":"db", "com.docker.compose.project":"fixture"}},
            "HostConfig":{"Mounts":[{"Type":"bind", "Source":source, "Target":"/"}, {"Type":"volume", "Target":"/cache"}]},
            "Mounts":[{"Type":"bind", "Source":source, "Destination":"/", "RW":true},
                {"Type":"volume", "Name":"cache", "Destination":"/cache", "RW":read_write}]
        }])).unwrap();
        audit(&compose, &images, Some(&containers))
    };
    let original = run("/wrong/a", true);
    assert!(original.complete);
    assert_eq!(original.findings.len(), 2);
    let baseline = Baseline::from_report(&original).unwrap();
    let changed = run("/wrong/b", true);
    let summary = baseline.apply(&changed).unwrap();
    assert_eq!(summary.existing_warnings, 1);
    assert_eq!(summary.new_warnings, 1);
    for (index, finding) in changed.findings.iter().enumerate() {
        assert_eq!(
            summary.is_reviewed(index),
            finding.target.as_deref() == Some("/cache")
        );
    }
    let changed = run("/wrong/a", false);
    let summary = baseline.apply(&changed).unwrap();
    assert_eq!(summary.existing_warnings, 1);
    assert_eq!(summary.new_warnings, 2);
}

#[test]
fn child_volume_review_checks_its_nearest_parent_and_child_separately() {
    let compose: Compose = serde_json::from_value(json!({"name":"fixture", "services":{"db":{
        "image":"audit-fixture:1", "volumes":[
            {"type":"bind", "source":"/host/root", "target":"/"},
            {"type":"bind", "source":"/host/data", "target":"/data"}
        ]
    }}}))
    .unwrap();
    let images: Vec<Image> = serde_json::from_str(include_str!("fixtures/images.json")).unwrap();
    let run = |root: &str, parent: &str, child_rw: bool| {
        let containers: Vec<Container> = serde_json::from_value(json!([{
            "Id":"container", "Name":"/fixture-db-1", "Image":"sha256:fixture",
            "Config":{"Volumes":{"/data/db":{}}, "Labels":{
                "com.docker.compose.service":"db", "com.docker.compose.project":"fixture"}},
            "HostConfig":{"Binds":[format!("{root}:/"),format!("{parent}:/data")]},
            "Mounts":[{"Type":"bind", "Source":root, "Destination":"/", "RW":true},
                {"Type":"bind", "Source":parent, "Destination":"/data", "RW":true},
                {"Type":"volume", "Name":"child", "Destination":"/data/db", "RW":child_rw}]
        }]))
        .unwrap();
        audit(&compose, &images, Some(&containers))
    };
    let original = run("/wrong/a", "/host/data", true);
    let changed = run("/wrong/b", "/host/data", true);
    let summary = Baseline::from_report(&original)
        .unwrap()
        .apply(&changed)
        .unwrap();
    assert_eq!(summary.existing_warnings, 1);
    assert_eq!(summary.new_warnings, 1);
    assert!(
        summary.is_reviewed(
            changed
                .findings
                .iter()
                .position(|f| f.code == "VH002")
                .unwrap()
        )
    );
    let original = run("/host/root", "/wrong/a", false);
    let changed = run("/host/root", "/wrong/b", false);
    let summary = Baseline::from_report(&original)
        .unwrap()
        .apply(&changed)
        .unwrap();
    assert_eq!(summary.existing_warnings, 0);
    assert_eq!(summary.new_warnings, 2);
}

#[test]
fn unknown_target_evidence_blocks_only_affected_warning_reviews() {
    let original = report();
    let baseline = Baseline::from_report(&original).unwrap();
    let images: Vec<Image> = serde_json::from_str(include_str!("fixtures/images.json")).unwrap();
    let containers: Vec<Container> =
        serde_json::from_str(include_str!("fixtures/shadowed-containers.json")).unwrap();
    for target in ["/data", "/logs"] {
        let mut compose: Value =
            serde_json::from_str(include_str!("fixtures/shadowed-compose.json")).unwrap();
        let mounts = compose["services"]["db"]["volumes"].as_array_mut().unwrap();
        for source in ["/first", "/second"] {
            mounts.push(json!({"type":"bind", "source":source, "target":target}));
        }
        let changed = audit(
            &serde_json::from_value(compose).unwrap(),
            &images,
            Some(&containers),
        );
        assert!(!changed.complete);
        assert!(changed.findings.iter().any(|f| f.level == "unknown"));
        let summary = baseline.apply(&changed).unwrap();
        assert_eq!(summary.existing_warnings, usize::from(target == "/logs"));
        assert_eq!(summary.exit_code(&changed), 2);
    }
    for (service, target) in [
        (Some("db"), None),
        (Some("db"), Some("/data")),
        (Some("db"), Some("/data/db")),
        (Some("db"), Some("relative")),
        (Some("db"), Some("/logs")),
        (None, Some("/logs")),
        (None, None),
    ] {
        let mut changed = original.clone();
        changed.complete = false;
        changed.findings.push(Finding {
            code: "VH007".into(),
            level: "unknown".into(),
            service: service.map(str::to_owned),
            target: target.map(str::to_owned),
            message: "Ambiguous evidence.".into(),
            container: None,
            baseline_status: None,
        });
        let summary = baseline.apply(&changed).unwrap();
        assert_eq!(
            summary.existing_warnings,
            usize::from(service.is_some() && target == Some("/logs")),
            "{service:?}: {target:?}"
        );
    }
    let mut deep = original.clone();
    deep.services[0].image_volumes = Some(vec!["/data/x/db".into()]);
    deep.services[0].containers[0].mounts[1].target = "/data/x/db".into();
    deep.findings[0].target = Some("/data/x/db".into());
    let baseline = Baseline::from_report(&deep).unwrap();
    for target in ["/data/x", "/", "/data/x-other"] {
        let mut changed = deep.clone();
        changed.complete = false;
        changed.services[0].containers[0].mounts.push(
            serde_json::from_value(json!({
                "kind":"bind", "source":"/unexpected", "target":target,
                "classification":"bind", "read_only":false
            }))
            .unwrap(),
        );
        changed.findings.push(Finding {
            code: "VH006".into(),
            level: "unknown".into(),
            service: Some("db".into()),
            target: Some(target.into()),
            message: "Unconfigured bind.".into(),
            container: None,
            baseline_status: None,
        });
        let summary = baseline.apply(&changed).unwrap();
        assert_eq!(
            summary.existing_warnings,
            usize::from(target != "/data/x"),
            "{target}"
        );
    }
}

#[test]
fn baseline_identity_changes_require_review_and_legacy_baselines_still_apply() {
    let mut original = report();
    original.daemon_id = Some("fixture-daemon".into());
    let baseline = Baseline::from_report(&original).unwrap();
    for field in ["project_name", "daemon_id"] {
        let mut changed = serde_json::to_value(&original).unwrap();
        changed[field] = json!("different");
        let changed: Report = serde_json::from_value(changed).unwrap();
        let summary = baseline.apply(&changed).unwrap();
        assert_eq!(summary.existing_warnings, 0);
        assert_eq!(summary.new_warnings, 1);
        assert_eq!(summary.stale_warnings, 1);
    }
    let mut legacy = baseline_value(&original);
    legacy.as_object_mut().unwrap().remove("project_name");
    legacy.as_object_mut().unwrap().remove("daemon_id");
    assert_eq!(apply(legacy, &original).existing_warnings, 1);
    let mut legacy_report = serde_json::to_value(&original).unwrap();
    legacy_report["schema_version"] = json!(1);
    for field in ["tool_version", "project_name", "daemon_id"] {
        legacy_report.as_object_mut().unwrap().remove(field);
    }
    for mount in legacy_report["services"][0]["containers"][0]["mounts"]
        .as_array_mut()
        .unwrap()
    {
        let mount = mount.as_object_mut().unwrap();
        let kind = mount.remove("type").unwrap();
        mount.insert("kind".into(), kind);
    }
    let legacy_report: Report = serde_json::from_value(legacy_report).unwrap();
    assert_eq!(
        Baseline::from_report(&legacy_report)
            .unwrap()
            .apply(&original)
            .unwrap()
            .existing_warnings,
        1
    );
}

#[test]
fn baseline_daemon_context_only_gates_two_deployed_collections() {
    for (before_deployed, after_deployed) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        let mut before = report();
        before.daemon_id = Some("first-daemon".into());
        let mut after = before.clone();
        after.daemon_id = Some("second-daemon".into());
        before.actual_mounts_requested = before_deployed;
        after.actual_mounts_requested = after_deployed;
        if !before_deployed {
            before.services[0].containers.clear();
        }
        if !after_deployed {
            after.services[0].containers.clear();
        }
        let baseline = Baseline::from_report(&before).unwrap();
        let summary = baseline.apply(&after).unwrap();
        assert_eq!(
            summary.existing_warnings,
            usize::from(!(before_deployed && after_deployed))
        );
        assert_eq!(
            summary.new_warnings,
            usize::from(before_deployed && after_deployed)
        );
        assert_eq!(
            summary
                .scope_mismatch
                .is_some_and(|reason| reason.contains("Docker daemon")),
            before_deployed && after_deployed
        );
        after.project_name = Some("different-project".into());
        let summary = baseline.apply(&after).unwrap();
        assert_eq!(summary.new_warnings, 1);
        assert!(summary.scope_mismatch.unwrap().contains("Compose project"));
    }
    // Only container evidence on both sides ties a review to a daemon; a live capture
    // taken before deployment holds none.
    let deployed = || {
        let mut report = report();
        report.daemon_id = Some("first-daemon".into());
        report
    };
    let preflight = || {
        let mut report = deployed();
        report.services[0].containers.clear();
        report
    };
    for (before, mut after) in [
        (preflight(), preflight()),
        (preflight(), deployed()),
        (deployed(), preflight()),
    ] {
        assert!(before.actual_mounts_requested && after.actual_mounts_requested);
        let baseline = Baseline::from_report(&before).unwrap();
        for daemon in [Some("second-daemon".to_owned()), None] {
            after.daemon_id = daemon;
            let summary = baseline.apply(&after).unwrap();
            assert_eq!(
                (
                    summary.existing_warnings,
                    summary.new_warnings,
                    summary.scope_mismatch
                ),
                (1, 0, None)
            );
        }
    }
}

#[test]
fn legacy_warning_codes_match_current_reports_and_normalize_on_output() {
    let report = report();
    let mut value = baseline_value(&report);
    for service in value["services"].as_array_mut().unwrap() {
        for warning in service["warnings"].as_array_mut().unwrap() {
            warning["code"] = json!(warning["code"].as_str().unwrap().replacen("VH", "CSA", 1));
        }
    }
    for version in 1..=3 {
        value["schema_version"] = json!(version);
        let baseline: Baseline = serde_json::from_value(value.clone()).unwrap();
        let summary = baseline.apply(&report).unwrap();
        assert_eq!(summary.existing_warnings, 1);
        assert_eq!(summary.new_warnings, 0);
        assert!(!serde_json::to_string(&baseline).unwrap().contains("CSA"));
    }
    let duplicate = value["services"][0]["warnings"][0].clone();
    value["services"][0]["warnings"]
        .as_array_mut()
        .unwrap()
        .push(duplicate);
    value["services"][0]["warnings"][1]["code"] = json!("VH002");
    assert!(
        serde_json::from_value::<Baseline>(value)
            .unwrap()
            .validate()
            .is_err()
    );
}

#[test]
fn resolved_drift_keeps_other_reviews_at_the_target_and_beneath_its_parent() {
    let compose: Compose = serde_json::from_value(json!({"name":"fixture", "services":{"db":{
        "image":"audit-fixture:1", "volumes":[
            {"type":"bind", "source":"/host/data", "target":"/data"},
            {"type":"volume", "target":"/cache"}
        ]
    }}}))
    .unwrap();
    let images: Vec<Image> = serde_json::from_str(include_str!("fixtures/images.json")).unwrap();
    // Each replica is (parent source, parent RW, cache RW, cache present).
    let run = |replicas: &[(&str, bool, bool, bool)]| {
        let containers: Vec<Value> = replicas
            .iter()
            .enumerate()
            .map(|(index, (parent, parent_rw, cache_rw, cache))| {
                let mut mounts = json!([
                    {"Type":"bind", "Source":parent, "Destination":"/data", "RW":parent_rw},
                    {"Type":"volume", "Name":format!("child-{index}"), "Destination":"/data/db", "RW":true}
                ]);
                let mut declared = json!([{"Type":"bind", "Source":parent, "Target":"/data"}]);
                if *cache {
                    mounts.as_array_mut().unwrap().push(json!({"Type":"volume",
                        "Name":format!("cache-{index}"), "Destination":"/cache", "RW":cache_rw}));
                    declared
                        .as_array_mut()
                        .unwrap()
                        .push(json!({"Type":"volume", "Target":"/cache"}));
                }
                json!({"Id":format!("container-{index}"), "Name":format!("/fixture-db-{}", index + 1),
                    "Image":"sha256:fixture",
                    "Config":{"Volumes":{"/data/db":{}}, "Labels":{
                        "com.docker.compose.service":"db", "com.docker.compose.project":"fixture"}},
                    "HostConfig":{"Mounts":declared}, "Mounts":mounts})
            })
            .collect();
        let containers: Vec<Container> = serde_json::from_value(json!(containers)).unwrap();
        audit(&compose, &images, Some(&containers))
    };
    let clean = ("/host/data", true, true, true);
    let statuses = |before: &[(&str, bool, bool, bool)], after: &[(&str, bool, bool, bool)]| {
        let before = run(before);
        assert!(before.complete);
        let after = run(after);
        let summary = Baseline::from_report(&before)
            .unwrap()
            .apply(&after)
            .unwrap();
        let mut statuses: Vec<_> = after
            .findings
            .iter()
            .enumerate()
            .filter(|(_, finding)| finding.level == "warning")
            .map(|(index, finding)| {
                (
                    finding.code.clone(),
                    finding.target.clone().unwrap(),
                    summary.is_reviewed(index),
                )
            })
            .collect();
        statuses.sort();
        (statuses, summary.exit_code(&after))
    };
    let reviewed = |code: &str, target: &str| (code.to_owned(), target.to_owned(), true);
    let new = |code: &str, target: &str| (code.to_owned(), target.to_owned(), false);
    let settled = (
        vec![reviewed("VH002", "/data/db"), reviewed("VH003", "/cache")],
        0,
    );

    // A reviewed drift that returns to the declared mount leaves the other reviews in place.
    assert_eq!(
        statuses(&[("/host/data", true, false, true)], &[clean]),
        settled
    );
    assert_eq!(
        statuses(&[("/wrong/a", true, true, true)], &[clean]),
        settled
    );
    assert_eq!(
        statuses(&[("/host/data", false, true, true)], &[clean]),
        settled
    );
    assert_eq!(
        statuses(
            &[
                ("/wrong/a", true, false, true),
                ("/wrong/b", false, true, true)
            ],
            &[clean, clean]
        ),
        settled
    );

    // Drift that appears or changes still reopens the warnings it affects.
    assert_eq!(
        statuses(&[clean], &[("/wrong/a", true, true, true)]),
        (
            vec![
                new("VH002", "/data/db"),
                reviewed("VH003", "/cache"),
                new("VH005", "/data")
            ],
            1
        )
    );
    assert_eq!(
        statuses(
            &[("/wrong/a", true, true, true)],
            &[("/wrong/b", true, true, true)]
        ),
        (
            vec![
                new("VH002", "/data/db"),
                reviewed("VH003", "/cache"),
                new("VH005", "/data")
            ],
            1
        )
    );
    assert_eq!(
        statuses(
            &[("/host/data", true, false, true)],
            &[("/host/data", false, true, true)]
        ),
        (
            vec![
                new("VH002", "/data/db"),
                reviewed("VH003", "/cache"),
                new("VH005", "/data")
            ],
            1
        )
    );

    // The drift warning itself stays exact: a mount that disappears is not a resolved drift.
    assert_eq!(
        statuses(
            &[("/host/data", true, false, true)],
            &[("/host/data", true, true, false)]
        ),
        (
            vec![
                reviewed("VH002", "/data/db"),
                reviewed("VH003", "/cache"),
                new("VH005", "/cache")
            ],
            1
        )
    );
    assert_eq!(
        statuses(
            &[
                ("/wrong/a", true, true, true),
                ("/wrong/b", true, true, true)
            ],
            &[("/wrong/a", true, true, true), clean]
        ),
        (
            vec![
                reviewed("VH002", "/data/db"),
                reviewed("VH003", "/cache"),
                new("VH005", "/data")
            ],
            1
        )
    );
}
