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

fn validate(value: Value) -> Result<(), String> {
    serde_json::from_value::<Report>(value)
        .unwrap()
        .validate_snapshot()
}

#[test]
fn owned_snapshots_round_trip_and_accept_older_optional_evidence() {
    let value = snapshot();
    let report: Report = serde_json::from_value(value.clone()).unwrap();
    assert!(report.validate_snapshot().is_ok());
    assert_eq!(serde_json::to_value(report.clone()).unwrap(), value);
    assert!(report.services[0].containers[0].image.is_none());
    assert!(
        report.services[0].containers[0].mounts[0]
            .read_only
            .is_none()
    );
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
    let container = &report.services[0].containers[0];
    assert_eq!(container.image.as_deref(), Some("sha256:fixture"));
    assert_eq!(container.mounts[0].read_only, Some(false));
    let loaded: Report = serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
    assert!(loaded.validate_snapshot().is_ok());
}

#[test]
fn saved_mount_access_modes_are_required_and_preserved() {
    for mode in [json!(false), json!(true)] {
        let mut value = snapshot();
        value["services"][0]["configured_mounts"][0]["read_only"] = mode;
        let loaded: Report = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(loaded).unwrap(), value);
    }
    for mode in [None, Some(Value::Null), Some(json!("false"))] {
        let mut value = snapshot();
        let mount = value["services"][0]["configured_mounts"][0]
            .as_object_mut()
            .unwrap();
        mount.remove("read_only");
        if let Some(mode) = mode {
            mount.insert("read_only".into(), mode);
        }
        assert!(serde_json::from_value::<Report>(value).is_err());
    }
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
    value["findings"] = json!([{"code":"CSA004","level":"unknown","service":"db","target":null,"message":"Missing image."}]);
    assert!(validate(value.clone()).is_ok());
    value["complete"] = json!(true);
    assert!(validate(value).is_err());
    let mut value = snapshot();
    value["findings"] = json!([{"code":"CSA006","level":"unknown","service":"db","target":null,"message":"Missing evidence."}]);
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
        ("schema_version", json!(2)),
        ("actual_mounts_requested", json!(false)),
    ] {
        let mut value = snapshot();
        value[field] = replacement;
        assert!(validate(value).is_err());
    }
    for (code, level) in [
        ("CSA999", "warning"),
        ("CSA001", "info"),
        ("CSA100", "unknown"),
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
