use serde_json::{Value, json};
use volhint::{Compose, Container, Image, Report, audit};

fn snapshot() -> Value {
    json!({"schema_version":1,"complete":true,"actual_mounts_requested":true,
        "services":[{"service":"db","image":"fixture:1","image_volumes":["/data"],
            "configured_mounts":[{"type":"volume","source":"db","target":"/data","read_only":false}],
            "containers":[{"id":"container-1","name":"/fixture-db-1","mounts":[
                {"kind":"volume","source":"fixture_db","target":"/data","classification":"named_volume"}]}]}],
        "findings":[]})
}

fn canonical(mut value: Value) -> Value {
    value["tool_version"] = Value::Null;
    value["project_name"] = Value::Null;
    value["daemon_id"] = Value::Null;
    let mount = value["services"][0]["containers"][0]["mounts"][0]
        .as_object_mut()
        .unwrap();
    let kind = mount.remove("kind").unwrap();
    mount.insert("type".into(), kind);
    value
}

fn validate(value: Value) -> Result<(), String> {
    serde_json::from_value::<Report>(value)
        .unwrap()
        .validate_snapshot()
}

#[test]
fn owned_snapshots_round_trip_and_accept_older_optional_evidence() {
    for schema in [1, 2] {
        let mut value = snapshot();
        value["schema_version"] = json!(schema);
        let report: Report = serde_json::from_value(value.clone()).unwrap();
        assert!(report.validate_snapshot().is_ok());
        assert_eq!(
            serde_json::to_value(report.clone()).unwrap(),
            canonical(value)
        );
        assert!(report.project_name.is_none());
        assert!(report.daemon_id.is_none());
        assert!(report.services[0].containers[0].image.is_none());
        assert!(
            report.services[0].containers[0].mounts[0]
                .read_only
                .is_none()
        );
    }
}

#[test]
fn current_audits_preserve_new_observed_evidence() {
    let compose: Compose =
        serde_json::from_str(include_str!("fixtures/shadowed-compose.json")).unwrap();
    let images: Vec<Image> = serde_json::from_str(include_str!("fixtures/images.json")).unwrap();
    let containers: Vec<Container> =
        serde_json::from_str(include_str!("fixtures/shadowed-containers.json")).unwrap();
    let report = audit(&compose, &images, Some(&containers));
    assert!(report.validate_snapshot().is_ok());
    assert_eq!(serde_json::to_value(&report).unwrap()["schema_version"], 5);
    let container = &report.services[0].containers[0];
    assert_eq!(container.image.as_deref(), Some("sha256:fixture"));
    assert_eq!(container.mounts[0].read_only, Some(false));
    let loaded: Report = serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
    assert!(loaded.validate_snapshot().is_ok());
}

#[test]
fn renamed_findings_preserve_all_supported_saved_report_versions() {
    let compose: Compose =
        serde_json::from_str(include_str!("fixtures/shadowed-compose.json")).unwrap();
    let images: Vec<Image> = serde_json::from_str(include_str!("fixtures/images.json")).unwrap();
    let current = audit(&compose, &images, None);
    for version in 1..=5 {
        for prefix in ["CSA", "VH"] {
            let mut value = serde_json::to_value(&current).unwrap();
            value["schema_version"] = json!(version);
            value["findings"][0]["code"] = json!(format!("{prefix}002"));
            let saved: Report = serde_json::from_value(value).unwrap();
            saved.validate_snapshot().unwrap();
            assert_eq!(saved.findings[0].code, "VH002");
            assert!(
                volhint::compare::compare(&current, &saved)
                    .unwrap()
                    .changes
                    .is_empty()
            );
        }
    }
    let mut future = serde_json::to_value(&current).unwrap();
    future["schema_version"] = json!(6);
    future["findings"][0]["code"] = json!("FUTURE002");
    assert_eq!(
        validate(future).unwrap_err(),
        "Unsupported report schema version."
    );
}

#[test]
fn finding_container_references_are_optional_and_checked_with_available_evidence() {
    let mut value = snapshot();
    value["findings"] = json!([{"code":"VH005","level":"warning","service":"db",
        "container":"/fixture-db-1","target":"/data","message":"Synthetic drift."}]);
    assert!(validate(value.clone()).is_ok());
    for identity in ["", "/absent-container", "container-1"] {
        let mut invalid = value.clone();
        invalid["findings"][0]["container"] = json!(identity);
        assert!(validate(invalid).is_err(), "{identity}");
    }
    let mut other = value["services"][0].clone();
    other["service"] = json!("other");
    other["containers"][0]["id"] = json!("container-2");
    other["containers"][0]["name"] = json!("/other-1");
    value["services"].as_array_mut().unwrap().push(other);
    value["findings"][0]["container"] = json!("/other-1");
    assert!(validate(value.clone()).is_err());
    value["services"].as_array_mut().unwrap().pop();
    value["services"][0]["containers"][0]["name"] = json!("");
    value["findings"][0]["container"] = json!("container-1");
    assert!(validate(value.clone()).is_ok());
    value["findings"][0]
        .as_object_mut()
        .unwrap()
        .remove("container");
    let legacy: Report = serde_json::from_value(value.clone()).unwrap();
    assert!(legacy.findings[0].container.is_none());
    assert_eq!(
        serde_json::to_value(legacy).unwrap(),
        canonical(value.clone())
    );

    value["complete"] = json!(false);
    value["services"][0]["containers"] = json!([]);
    value["findings"][0]["container"] = json!("/missing-evidence-1");
    assert!(validate(value.clone()).is_ok());
    value["findings"][0]["service"] = Value::Null;
    assert!(validate(value.clone()).is_ok());
    value["actual_mounts_requested"] = json!(false);
    assert!(validate(value).is_err());
}

#[test]
fn saved_mount_access_modes_are_preserved_and_legacy_missing_modes_stay_unknown() {
    for mode in [json!(false), json!(true)] {
        let mut value = snapshot();
        value["services"][0]["configured_mounts"][0]["read_only"] = mode;
        let loaded: Report = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(loaded).unwrap(), canonical(value));
    }
    for mode in [None, Some(Value::Null)] {
        let mut value = snapshot();
        let mount = value["services"][0]["configured_mounts"][0]
            .as_object_mut()
            .unwrap();
        mount.remove("read_only");
        if let Some(mode) = mode {
            mount.insert("read_only".into(), mode);
        }
        let loaded: Report = serde_json::from_value(value).unwrap();
        assert!(loaded.validate_snapshot().is_ok());
        assert!(
            serde_json::to_value(loaded).unwrap()["services"][0]["configured_mounts"][0]
                .get("read_only")
                .is_none()
        );
    }
    let mut invalid = snapshot();
    invalid["services"][0]["configured_mounts"][0]["read_only"] = json!("false");
    assert!(serde_json::from_value::<Report>(invalid).is_err());
    let duplicate = serde_json::to_string(&snapshot()).unwrap().replace(
        "\"read_only\":false",
        "\"read_only\":false,\"read_only\":true",
    );
    assert!(serde_json::from_str::<Report>(&duplicate).is_err());
}

#[test]
fn incomplete_evidence_is_valid_but_cannot_claim_complete() {
    let mut value = snapshot();
    value["complete"] = json!(false);
    value["services"][0]["image_volumes"] = Value::Null;
    value["findings"] = json!([{"code":"VH004","level":"unknown","service":"db","target":null,"message":"Missing image."}]);
    assert!(validate(value.clone()).is_ok());
    value["complete"] = json!(true);
    assert!(validate(value).is_err());
    let mut value = snapshot();
    value["findings"] = json!([{"code":"VH006","level":"unknown","service":"db","target":null,"message":"Missing evidence."}]);
    assert!(validate(value).is_err());
}

#[test]
fn duplicate_inventory_and_noncanonical_targets_are_rejected_privately() {
    let original = snapshot();
    for section in [
        "services",
        "containers",
        "configured_mounts",
        "image_volumes",
        "mounts",
    ] {
        let mut value = original.clone();
        let list = match section {
            "services" => value["services"].as_array_mut().unwrap(),
            "containers" | "configured_mounts" | "image_volumes" => {
                value["services"][0][section].as_array_mut().unwrap()
            }
            _ => value["services"][0]["containers"][0]["mounts"]
                .as_array_mut()
                .unwrap(),
        };
        list.push(list[0].clone());
        assert!(validate(value).is_err(), "{section}");
    }
    for path in [
        "relative-secret",
        "/secret/../data",
        "//secret/data",
        "/secret/data/",
    ] {
        let mut value = original.clone();
        value["services"][0]["configured_mounts"][0]["target"] = json!(path);
        let error = validate(value).unwrap_err();
        assert!(!error.contains("secret"));
    }
}

#[test]
fn unsupported_and_inconsistent_snapshot_fields_are_rejected() {
    for (field, replacement) in [
        ("schema_version", json!(6)),
        ("actual_mounts_requested", json!(false)),
    ] {
        let mut value = snapshot();
        value[field] = replacement;
        assert!(validate(value).is_err());
    }
    for (code, level) in [
        ("VH999", "warning"),
        ("VH001", "info"),
        ("VH100", "unknown"),
    ] {
        let mut value = snapshot();
        value["complete"] = json!(false);
        value["findings"] = json!([{"code":code,"level":level,"service":"db","target":null,"message":"Synthetic."}]);
        assert!(validate(value).is_err());
    }
    for classification in ["new_kind", "bind", "volume_origin_unknown"] {
        let mut value = snapshot();
        value["services"][0]["containers"][0]["mounts"][0]["classification"] =
            json!(classification);
        assert!(validate(value).is_err());
    }
}

#[test]
fn owned_incomplete_audits_preserve_rejected_targets_and_duplicate_observations() {
    let images: Vec<Image> = serde_json::from_str(include_str!("fixtures/images.json")).unwrap();
    for duplicate in [false, true] {
        let mut compose: Value =
            serde_json::from_str(include_str!("fixtures/shadowed-compose.json")).unwrap();
        let mut containers: Value =
            serde_json::from_str(include_str!("fixtures/shadowed-containers.json")).unwrap();
        if duplicate {
            let mount = containers[0]["Mounts"][0].clone();
            containers[0]["Mounts"].as_array_mut().unwrap().push(mount);
        } else {
            compose["services"]["db"]["volumes"]
                .as_array_mut()
                .unwrap()
                .push(json!({"type":"volume","target":"relative-private-path"}));
        }
        let report = audit(
            &serde_json::from_value(compose).unwrap(),
            &images,
            Some(&serde_json::from_value::<Vec<Container>>(containers).unwrap()),
        );
        assert!(!report.complete);
        assert!(report.validate_snapshot().is_ok());
        let saved: Report = serde_json::from_value(serde_json::to_value(report).unwrap()).unwrap();
        assert!(saved.validate_snapshot().is_ok());
        let diff = volhint::compare::compare(&saved, &saved).unwrap();
        assert_eq!(diff.exit_code(), 2);
        assert!(diff.changes.is_empty());
    }
}

#[test]
fn schema_three_metadata_and_observed_alias_are_validated() {
    let mut value = canonical(snapshot());
    value["schema_version"] = json!(3);
    value["tool_version"] = json!(env!("CARGO_PKG_VERSION"));
    value["project_name"] = json!("fixture");
    value["daemon_id"] = json!("fixture-daemon");
    let report: Report = serde_json::from_value(value.clone()).unwrap();
    report.validate_snapshot().unwrap();
    assert_eq!(serde_json::to_value(report).unwrap(), value);
    for (field, replacement) in [
        ("tool_version", Value::Null),
        ("tool_version", json!("")),
        ("tool_version", json!("private canary")),
        ("project_name", json!("")),
        ("project_name", Value::Null),
        ("daemon_id", json!("private\ncanary")),
    ] {
        let mut invalid = value.clone();
        invalid[field] = replacement;
        let error = validate(invalid).unwrap_err();
        assert!(!error.contains("private"));
        assert!(!error.contains("canary"));
    }
    value["daemon_id"] = Value::Null;
    validate(value.clone()).unwrap();
    value["services"][0]["containers"][0]["mounts"][0]["kind"] = json!("volume");
    assert!(serde_json::from_value::<Report>(value).is_err());
}

#[test]
fn offline_unknown_project_and_incomplete_unassociated_evidence_remain_valid() {
    let compose: Compose =
        serde_json::from_value(json!({"services":{"db":{"image":"fixture"}}})).unwrap();
    let images: Vec<Image> =
        serde_json::from_value(json!([{"Id":"fixture", "Config":{"Volumes":{}}}])).unwrap();
    for containers in [None, Some(&[][..])] {
        let report = audit(&compose, &images, containers);
        assert!(report.project_name.is_none());
        assert!(report.daemon_id.is_none());
        report.validate_snapshot().unwrap();
    }
}

#[test]
fn every_legacy_finding_code_normalizes_before_validation_and_comparison() {
    for metadata in volhint::findings::FINDING_CODES {
        let mut value = snapshot();
        value["complete"] = json!(metadata.level != "unknown");
        value["findings"] = json!([{"code":metadata.code.replacen("VH", "CSA", 1),
            "level":metadata.level,"service":"db","target":"/data","message":"Synthetic evidence."}]);
        let legacy: Report = serde_json::from_value(value.clone()).unwrap();
        assert!(legacy.validate_snapshot().is_ok(), "{}", metadata.code);
        assert_eq!(legacy.findings[0].code, metadata.code);
        assert!(!serde_json::to_string(&legacy).unwrap().contains("CSA"));
        value["findings"][0]["code"] = json!(metadata.code);
        let current: Report = serde_json::from_value(value).unwrap();
        assert!(
            volhint::compare::compare(&legacy, &current)
                .unwrap()
                .changes
                .is_empty()
        );
    }
    let mut invalid = snapshot();
    invalid["findings"] = json!([{"code":"CSA999","level":"warning","service":"db", "target":"/data","message":"Invalid."}]);
    assert!(validate(invalid).is_err());
}
