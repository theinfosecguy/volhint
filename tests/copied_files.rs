use serde_json::{Value, json};
use volhint::{Compose, Container, Image, Report, audit, baseline::Baseline, compare::compare};

fn desired(kind: &str, definition: Value) -> Value {
    let mut desired = json!({"name":"fixture","services":{"app":{"image":"fixture:1"}}});
    desired["services"]["app"][kind] = json!(["entry"]);
    desired[kind] = json!({"entry":definition});
    desired
}

fn inspect(desired: Value, volumes: Value, mounts: Option<Value>) -> Report {
    let compose: Compose = serde_json::from_value(desired).unwrap();
    let images: Vec<Image> = serde_json::from_value(json!([{
        "Id":"sha256:fixture","RepoTags":["fixture:1"],"Os":"linux","Config":{"Volumes":volumes}
    }]))
    .unwrap();
    let containers: Option<Vec<Container>> = mounts.map(|mounts| serde_json::from_value(json!([{
        "Id":"app-id","Name":"/fixture-app-1","Image":"sha256:fixture",
        "Config":{"Labels":{"com.docker.compose.project":"fixture","com.docker.compose.service":"app"},
            "Volumes":volumes},"HostConfig":{},"Mounts":mounts
    }])).unwrap());
    audit(&compose, &images, containers.as_deref())
}

#[test]
fn copied_declarations_record_only_logical_identity_and_target() {
    for (kind, definition, target, declaration) in [
        (
            "configs",
            json!({"content":"PRIVATE_CONTENT"}),
            "/entry",
            "config",
        ),
        ("configs", json!({"content":""}), "/entry", "config"),
        (
            "configs",
            json!({"environment":"PRIVATE_ENV_NAME"}),
            "/entry",
            "config",
        ),
        (
            "secrets",
            json!({"environment":"PRIVATE_ENV_NAME"}),
            "/run/secrets/entry",
            "secret",
        ),
    ] {
        for mounts in [None, Some(json!([]))] {
            let report = inspect(desired(kind, definition.clone()), json!({}), mounts);
            assert_eq!(report.exit_code(), 0);
            assert!(report.services[0].configured_mounts.is_empty());
            let value = serde_json::to_value(&report).unwrap();
            assert_eq!(value["schema_version"], 4);
            assert_eq!(
                value["services"][0]["copied_files"],
                json!([{
                    "declaration":{"kind":declaration,"source":"entry"},"target":target
                }])
            );
            assert!(!value.to_string().contains("PRIVATE_"));
            let loaded: Report = serde_json::from_value(value).unwrap();
            assert!(loaded.validate_snapshot().is_ok());
            assert_eq!(compare(&report, &loaded).unwrap().exit_code(), 0);
        }
    }
}

#[test]
fn copied_files_do_not_cover_image_volumes_or_establish_observed_binds() {
    let mut compose = desired("configs", json!({"content":"PRIVATE_CONTENT"}));
    compose["services"]["app"]["configs"] = json!([{"source":"entry","target":"//data/"}]);
    let preflight = inspect(compose.clone(), json!({"/data":{}}), None);
    assert_eq!(preflight.exit_code(), 1);
    assert_eq!(preflight.findings[0].code, "CSA001");
    assert_eq!(
        serde_json::to_value(&preflight).unwrap()["services"][0]["copied_files"][0]["target"],
        "/data"
    );
    let unexpected = inspect(
        compose,
        json!({"/data":{}}),
        Some(json!([
            {"Type":"bind","Source":"/arbitrary","Destination":"/data","RW":false}
        ])),
    );
    assert_eq!(unexpected.exit_code(), 2);
    assert!(
        unexpected
            .findings
            .iter()
            .any(|finding| finding.code == "CSA006")
    );
}

#[test]
fn inline_copy_targets_do_not_replace_explicit_mount_intent_or_hide_source_drift() {
    let mut compose = desired("configs", json!({"content":"PRIVATE_CONTENT"}));
    compose["services"]["app"]["configs"] = json!([{"source":"entry","target":"/data"}]);
    compose["services"]["app"]["volumes"] = json!([
        {"type":"bind","source":"/host/data","target":"/data"}
    ]);
    for (source, exit) in [("/host/data", 0), ("/host/other", 1)] {
        let report = inspect(
            compose.clone(),
            json!({"/data":{}}),
            Some(json!([
                {"Type":"bind","Source":source,"Destination":"/data","RW":true}
            ])),
        );
        assert_eq!(report.exit_code(), exit);
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(
            value["services"][0]["configured_mounts"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            value["services"][0]["configured_mounts"][0]["source"],
            "/host/data"
        );
        assert_eq!(
            value["services"][0]["configured_mounts"][0]["read_only"],
            false
        );
        assert!(
            value["services"][0]["configured_mounts"][0]
                .get("declaration")
                .is_none()
        );
        assert_eq!(value["services"][0]["copied_files"][0]["target"], "/data");
        assert_eq!(
            report
                .findings
                .iter()
                .any(|finding| finding.code == "CSA005"),
            exit == 1
        );
    }
}

#[test]
fn copied_intent_changes_only_reopen_warnings_at_affected_targets() {
    for target in ["/entry", "/warning"] {
        let mut compose = desired("configs", json!({"content":"PRIVATE_FIRST"}));
        compose["services"]["app"]["configs"] = json!([{"source":"entry","target":target}]);
        compose["services"]["app"]["volumes"] = json!([{"type":"volume","target":"/warning"}]);
        let original = inspect(compose.clone(), json!({}), None);
        let baseline = Baseline::from_report(&original).unwrap();
        compose["configs"]["entry"]["content"] = json!("PRIVATE_SECOND");
        let new_payload = inspect(compose, json!({}), None);
        assert_eq!(compare(&original, &new_payload).unwrap().exit_code(), 0);
        assert_eq!(baseline.apply(&new_payload).unwrap().existing_warnings, 1);
        for (key, replacement) in [("source", "renamed"), ("kind", "secret")] {
            let mut value = serde_json::to_value(&original).unwrap();
            value["services"][0]["copied_files"][0]["declaration"][key] = json!(replacement);
            let changed: Report = serde_json::from_value(value).unwrap();
            let summary = baseline.apply(&changed).unwrap();
            assert_eq!(summary.new_warnings, usize::from(target == "/warning"));
            assert_eq!(summary.existing_warnings, usize::from(target != "/warning"));
            let comparison = compare(&original, &changed).unwrap();
            assert_eq!(comparison.changes.len(), 1);
            assert_eq!(comparison.changes[0].area, "copied_file");
            assert_eq!(comparison.changes[0].target.as_deref(), Some(target));
            assert!(
                !serde_json::to_string(&comparison)
                    .unwrap()
                    .contains("PRIVATE_")
            );
        }
    }
}

#[test]
fn copied_metadata_is_validated_and_ambiguous_sources_stay_unknown() {
    let original = inspect(
        desired("configs", json!({"content":"PRIVATE_CONTENT"})),
        json!({}),
        None,
    );
    for (path, replacement) in [
        ("/target", json!("relative")),
        ("/target", json!("/data/../entry")),
        ("/declaration/kind", json!("bind")),
        ("/declaration/source", json!("../entry")),
    ] {
        let mut value = serde_json::to_value(&original).unwrap();
        *value["services"][0]["copied_files"][0]
            .pointer_mut(path)
            .unwrap() = replacement;
        let invalid: Report = serde_json::from_value(value).unwrap();
        assert!(invalid.validate_snapshot().is_err());
        assert!(Baseline::from_report(&invalid).is_err());
    }
    let mut duplicate = serde_json::to_value(&original).unwrap();
    let entry = duplicate["services"][0]["copied_files"][0].clone();
    duplicate["services"][0]["copied_files"]
        .as_array_mut()
        .unwrap()
        .push(entry);
    assert!(
        serde_json::from_value::<Report>(duplicate)
            .unwrap()
            .validate_snapshot()
            .is_err()
    );
    for definition in [
        json!({"file":"/host/entry","content":"PRIVATE_CONTENT"}),
        json!({"environment":"PRIVATE_ENV","content":"PRIVATE_CONTENT"}),
        json!({"external":true}),
        json!({"content":"PRIVATE_CONTENT","driver":"PRIVATE_DRIVER"}),
    ] {
        let report = inspect(desired("configs", definition), json!({}), None);
        assert_eq!(report.exit_code(), 2);
        assert!(report.services[0].copied_files.is_empty());
        assert!(!serde_json::to_string(&report).unwrap().contains("PRIVATE_"));
    }
    let unsupported_secret = inspect(
        desired("secrets", json!({"content":"PRIVATE_CONTENT"})),
        json!({}),
        None,
    );
    assert_eq!(unsupported_secret.exit_code(), 2);
    assert!(unsupported_secret.services[0].copied_files.is_empty());
    assert!(
        !serde_json::to_string(&unsupported_secret)
            .unwrap()
            .contains("PRIVATE_")
    );
}

#[test]
fn copied_metadata_requires_its_declared_report_and_baseline_versions() {
    let mut compose = desired("configs", json!({"content":"PRIVATE_CONTENT"}));
    compose["services"]["app"]["volumes"] = json!([{"type":"volume","target":"/warning"}]);
    let original = inspect(compose, json!({}), None);
    for version in 1..=3 {
        let mut value = serde_json::to_value(&original).unwrap();
        value["schema_version"] = json!(version);
        let inconsistent: Report = serde_json::from_value(value.clone()).unwrap();
        assert!(inconsistent.validate_snapshot().is_err());
        assert!(Baseline::from_report(&inconsistent).is_err());
        assert!(compare(&original, &inconsistent).is_err());
        value["services"][0]["copied_files"] = json!([]);
        assert!(
            serde_json::from_value::<Report>(value)
                .unwrap()
                .validate_snapshot()
                .is_ok()
        );
    }
    let mut baseline = serde_json::to_value(Baseline::from_report(&original).unwrap()).unwrap();
    assert_eq!(baseline["schema_version"], 2);
    assert_eq!(
        baseline["services"][0]["context"]["copied_files"][0]["target"],
        "/entry"
    );
    baseline["schema_version"] = json!(1);
    let inconsistent: Baseline = serde_json::from_value(baseline).unwrap();
    assert!(inconsistent.validate().is_err());
    assert!(inconsistent.apply(&original).is_err());
    let mut unknown_field = serde_json::to_value(&original).unwrap();
    unknown_field["services"][0]["copied_files"][0]["content"] = json!("PRIVATE_CONTENT");
    assert!(serde_json::from_value::<Report>(unknown_field).is_err());
}

#[test]
fn copied_files_are_not_inherited_as_mounts() {
    let compose: Compose = serde_json::from_value(json!({"name":"fixture","services":{
        "app":{"image":"fixture:1","volumes_from":["source"]},
        "source":{"image":"fixture:1","configs":["entry"]}},
        "configs":{"entry":{"content":"PRIVATE_CONTENT"}}}))
    .unwrap();
    let images: Vec<Image> = serde_json::from_value(json!([{
        "Id":"sha256:fixture","RepoTags":["fixture:1"],"Os":"linux","Config":{}}]))
    .unwrap();
    let containers: Vec<Container> = serde_json::from_value(json!([
        {"Id":"source-id","Name":"/fixture-source-1","Image":"sha256:fixture","Mounts":[],
            "Config":{"Labels":{"com.docker.compose.project":"fixture","com.docker.compose.service":"source"}},"HostConfig":{}},
        {"Id":"app-id","Name":"/fixture-app-1","Image":"sha256:fixture","Mounts":[],
            "Config":{"Labels":{"com.docker.compose.project":"fixture","com.docker.compose.service":"app"}},
            "HostConfig":{"VolumesFrom":["source-id:rw"]}}
    ])).unwrap();
    let report = audit(&compose, &images, Some(&containers));
    assert_eq!(report.exit_code(), 0);
    let app = report
        .services
        .iter()
        .find(|service| service.service == "app")
        .unwrap();
    assert!(app.copied_files.is_empty());
    assert!(app.configured_mounts.is_empty());
}
