use serde_json::{Value, json};
use volhint::{Compose, Container, Image, Report, audit, baseline::Baseline, compare::compare};

fn desired(path: &str) -> Value {
    json!({"name":"fixture", "services":{"app":{"image":"fixture:1", "volumes":[
        {"type":"volume","source":"data","target":"/data","volume":{"subpath":path}},
        {"type":"bind","source":"/host/tree/child","target":"/bind"}
    ]}}, "volumes":{"data":{"name":"engine-data"}}})
}

fn container(options: Value) -> Value {
    json!([{"Id":"app-1","Name":"/fixture-app-1","Image":"sha256:fixture",
        "Config":{"Labels":{"com.docker.compose.project":"fixture","com.docker.compose.service":"app"}},
        "HostConfig":{"Mounts":[{"Type":"volume","Source":"engine-data","Target":"/data","VolumeOptions":options}]},
        "Mounts":[{"Type":"volume","Name":"engine-data","Destination":"/data","RW":true},
            {"Type":"bind","Source":"/host/tree/child","Destination":"/bind","RW":true}]}])
}

fn inspect(desired: Value, containers: Option<Value>) -> Report {
    let desired: Compose = serde_json::from_value(desired).unwrap();
    let images: Vec<Image> = serde_json::from_value(json!([{
        "Id":"sha256:fixture","RepoTags":["fixture:1"],"Os":"linux","Config":{}
    }]))
    .unwrap();
    let containers: Option<Vec<Container>> =
        containers.map(|value| serde_json::from_value(value).unwrap());
    audit(&desired, &images, containers.as_deref())
}

#[test]
fn named_subpaths_compare_canonical_content_and_keep_bind_sources() {
    let report = inspect(
        desired("tree//child/"),
        Some(container(json!({"Subpath":"tree/child"}))),
    );
    assert_eq!(
        report.exit_code(),
        0,
        "{}",
        serde_json::to_string(&report).unwrap()
    );
    let value = serde_json::to_value(&report).unwrap();
    assert_eq!(
        value["services"][0]["configured_mounts"][0]["volume"]["subpath"],
        "tree/child"
    );
    assert_eq!(
        value["services"][0]["containers"][0]["mounts"][0]["subpath"],
        "tree/child"
    );
    assert_eq!(
        value["services"][0]["configured_mounts"][1]["source"],
        "/host/tree/child"
    );
    let saved: Report = serde_json::from_value(value).unwrap();
    assert!(saved.validate_snapshot().is_ok());
    assert_eq!(compare(&report, &saved).unwrap().exit_code(), 0);
    assert_eq!(inspect(desired("tree/child"), None).exit_code(), 0);
}

#[test]
fn content_changes_warn_but_missing_options_and_identity_remain_unknown() {
    for options in [
        json!({"Subpath":"different"}),
        json!({"Subpath":""}),
        json!({}),
        // Docker omits the options of a volume mounted at its root.
        Value::Null,
    ] {
        let report = inspect(desired("tree/child"), Some(container(options)));
        assert_eq!(report.exit_code(), 1);
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.code == "VH005")
        );
    }
    let mut actual = container(Value::Null);
    actual[0]["HostConfig"] = json!({});
    let report = inspect(desired("tree/child"), Some(actual));
    assert_eq!(report.exit_code(), 2);
    assert!(
        !report
            .findings
            .iter()
            .any(|finding| finding.code == "VH005")
    );
    let mut actual = container(json!({"Subpath":"tree/child"}));
    actual[0]["Mounts"][0]
        .as_object_mut()
        .unwrap()
        .remove("Name");
    let report = inspect(desired("tree/child"), Some(actual));
    assert_eq!(report.exit_code(), 2);
    assert!(
        !report
            .findings
            .iter()
            .any(|finding| finding.code == "VH005")
    );
    for (field, value) in [
        ("Name", json!("different")),
        ("RW", json!(false)),
        ("Type", json!("bind")),
    ] {
        let mut actual = container(json!({"Subpath":"tree/child"}));
        actual[0]["Mounts"][0][field] = value;
        assert!(
            inspect(desired("tree/child"), Some(actual))
                .findings
                .iter()
                .any(|finding| finding.code == "VH005")
        );
    }
}

#[test]
fn root_mounts_without_options_are_evidence_for_drift_and_comparison() {
    let mut root = desired("");
    root["services"]["app"]["volumes"][0]
        .as_object_mut()
        .unwrap()
        .remove("volume");
    let mut bound = container(Value::Null);
    bound[0]["HostConfig"] = json!({"Binds":["engine-data:/data:rw"]});
    for actual in [container(Value::Null), bound] {
        let before = inspect(root.clone(), Some(actual.clone()));
        assert_eq!(before.exit_code(), 0);
        let value = serde_json::to_value(&before).unwrap();
        assert_eq!(
            value["services"][0]["containers"][0]["mounts"][0]["subpath"],
            ""
        );

        let drift = inspect(desired("tree/child"), Some(actual));
        assert_eq!(drift.exit_code(), 1);
        assert!(drift.findings.iter().all(|finding| finding.code == "VH005"));

        let after = inspect(
            desired("tree/child"),
            Some(container(json!({"Subpath":"tree/child"}))),
        );
        for (left, right) in [(&before, &after), (&after, &before)] {
            let comparison = serde_json::to_value(compare(left, right).unwrap()).unwrap();
            assert_eq!(comparison["complete"], true, "{comparison}");
            assert!(
                comparison["changes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|change| change["area"] == "observed_mount"),
                "{comparison}"
            );
        }
    }
}

#[test]
fn only_matching_host_evidence_proves_a_root_mount() {
    let finds = |report: &Report, code: &str| report.findings.iter().any(|f| f.code == code);
    // A bind entry for another volume, or two entries that disagree, prove nothing.
    for binds in [
        json!(["unrelated:/data:rw"]),
        json!(["/host/dir:/data:rw"]),
        json!(["engine-data:/data:rw", "unrelated:/data:rw"]),
    ] {
        let mut actual = container(Value::Null);
        actual[0]["HostConfig"] = json!({"Binds":binds});
        let report = inspect(desired("tree/child"), Some(actual));
        assert_eq!(report.exit_code(), 2);
        assert!(finds(&report, "VH006") && !finds(&report, "VH005"));
    }
    // An entry without options is held to the same identity check as one with options.
    let mut actual = container(Value::Null);
    actual[0]["HostConfig"]["Mounts"][0]["Source"] = json!("unrelated");
    let report = inspect(desired("tree/child"), Some(actual));
    assert_eq!(report.exit_code(), 2);
    assert!(finds(&report, "VH007") && !finds(&report, "VH005"));

    // An anonymous volume has no HostConfig entry and is always a volume root.
    let anonymous = json!({"name":"fixture","services":{"app":{"image":"fixture:1"}}});
    let mut actual = container(Value::Null);
    actual[0]["HostConfig"] = json!({});
    actual[0]["Config"]["Volumes"] = json!({"/data":{}});
    actual[0]["Mounts"] =
        json!([{"Type":"volume","Name":"anonymous","Destination":"/data","RW":true}]);
    let subpath = |report: &Report| {
        serde_json::to_value(report).unwrap()["services"][0]["containers"][0]["mounts"][0]
            .get("subpath")
            .cloned()
    };
    let before = inspect(anonymous, Some(actual.clone()));
    assert_eq!(subpath(&before), Some(json!("")));
    // Covering it with a named subpath is then drift, not missing evidence.
    let drift = inspect(desired("tree/child"), Some(actual.clone()));
    assert_eq!(drift.exit_code(), 1);
    assert!(!finds(&drift, "VH006"));
    assert!(
        drift
            .findings
            .iter()
            .any(|f| f.code == "VH005" && f.target.as_deref() == Some("/data"))
    );
    // The declaration alone proves nothing for a volume that is not anonymous.
    actual[0]["Mounts"][0]["Name"] = json!("engine-data");
    let report = inspect(desired("tree/child"), Some(actual));
    assert_eq!((report.exit_code(), subpath(&report)), (2, None));
    let at_data = |code: &str| {
        report
            .findings
            .iter()
            .any(|f| f.code == code && f.target.as_deref() == Some("/data"))
    };
    assert!(at_data("VH006") && !at_data("VH005"));
}

#[test]
fn inherited_root_mounts_carry_their_evidence_to_the_consumer() {
    let project = |options: Value| {
        let mut volume = json!({"type":"volume","source":"data","target":"/data"});
        let mut host = json!({"Type":"volume","Source":"engine-data","Target":"/data"});
        if !options.is_null() {
            volume["volume"] = json!({"subpath":options["Subpath"]});
            host["VolumeOptions"] = options;
        }
        let compose = json!({"name":"fixture","services":{
            "source":{"image":"fixture:1","volumes":[volume]},
            "app":{"image":"fixture:1","volumes_from":["source"]}
        },"volumes":{"data":{"name":"engine-data"}}});
        let mounts =
            json!([{"Type":"volume","Name":"engine-data","Destination":"/data","RW":true}]);
        let labels = |service: &str| {
            json!({"Labels":{
            "com.docker.compose.project":"fixture","com.docker.compose.service":service}})
        };
        let containers = json!([
            {"Id":"source-1","Name":"/fixture-source-1","Image":"sha256:fixture",
                "Config":labels("source"),"HostConfig":{"Mounts":[host]},"Mounts":mounts},
            {"Id":"app-1","Name":"/fixture-app-1","Image":"sha256:fixture",
                "Config":labels("app"),"HostConfig":{"VolumesFrom":["source-1"]},"Mounts":mounts}
        ]);
        inspect(compose, Some(containers))
    };
    let root = project(Value::Null);
    let moved = project(json!({"Subpath":"tree/child"}));
    assert_eq!((root.exit_code(), moved.exit_code()), (0, 0));
    for (left, right) in [(&root, &moved), (&moved, &root)] {
        let comparison = serde_json::to_value(compare(left, right).unwrap()).unwrap();
        assert_eq!(comparison["complete"], true, "{comparison}");
        let observed = comparison["changes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|change| change["area"] == "observed_mount")
            .count();
        assert_eq!(observed, 2, "{comparison}");
    }
}

#[test]
fn unsafe_or_ambiguous_subpaths_are_unknown_and_rejected_when_saved() {
    for path in [
        "/absolute",
        "../escape",
        "tree/../child",
        "tree/./child",
        "tree\\child",
        "tree\0child",
    ] {
        assert_eq!(inspect(desired(path), None).exit_code(), 2, "{path:?}");
        assert_eq!(
            inspect(desired("tree"), Some(container(json!({"Subpath":path})))).exit_code(),
            2,
            "{path:?}"
        );
    }
    let mut bind_options = desired("tree");
    bind_options["services"]["app"]["volumes"][1]["volume"] = json!({"subpath":"child"});
    assert_eq!(inspect(bind_options, None).exit_code(), 2);
    let mut anonymous = desired("tree");
    anonymous["services"]["app"]["volumes"][0]
        .as_object_mut()
        .unwrap()
        .remove("source");
    assert_eq!(inspect(anonymous, None).exit_code(), 2);
    let mut duplicate = container(json!({"Subpath":"tree"}));
    duplicate[0]["HostConfig"]["Mounts"]
        .as_array_mut()
        .unwrap()
        .push(json!({"Type":"volume","Target":"//data/"}));
    assert_eq!(inspect(desired("tree"), Some(duplicate)).exit_code(), 2);
    let valid = inspect(desired("tree"), Some(container(json!({"Subpath":"tree"}))));
    for pointer in [
        "/services/0/configured_mounts/0/volume/subpath",
        "/services/0/containers/0/mounts/0/subpath",
    ] {
        let mut value = serde_json::to_value(&valid).unwrap();
        *value.pointer_mut(pointer).unwrap() = json!("../escape");
        let saved: Report = serde_json::from_value(value).unwrap();
        assert!(saved.validate_snapshot().is_err());
    }
}

#[test]
fn rejected_configured_subpaths_remain_comparable_without_authorizing_baselines() {
    for path in ["./a", "../x", "/absolute", "tree\\child"] {
        let report = inspect(desired(path), None);
        assert!(!report.complete);
        report.validate_snapshot().unwrap();
        assert_eq!(report.services[0].configured_mounts.len(), 2);
        let saved: Report = serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
        let comparison = compare(&report, &saved).unwrap();
        assert_eq!(comparison.exit_code(), 2);
        assert!(comparison.changes.is_empty());
        assert!(Baseline::from_report(&saved).is_err());
        let comparison = compare(&saved, &inspect(desired("valid"), None)).unwrap();
        assert_eq!(comparison.exit_code(), 2);
        assert_eq!(
            comparison.changes[0].before.as_ref().unwrap()["subpath"],
            path
        );
        let deployed = inspect(desired(path), Some(container(json!({"Subpath":""}))));
        assert!(!deployed.complete);
        deployed.validate_snapshot().unwrap();
        assert!(
            !deployed
                .findings
                .iter()
                .any(|finding| finding.code == "VH005")
        );
        assert!(
            deployed.services[0].containers[0].mounts[0]
                .subpath
                .as_deref()
                == Some("")
        );
        let mut unmarked = serde_json::to_value(&saved).unwrap();
        unmarked["findings"] = json!([]);
        let unmarked: Report = serde_json::from_value(unmarked).unwrap();
        assert!(unmarked.validate_snapshot().is_err());
    }
}

#[test]
fn unrelated_subpath_changes_remain_in_diff_without_reopening_warning() {
    let mut configured = desired("one");
    configured["services"]["app"]["volumes"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"volume","target":"/warning"}));
    let original = inspect(configured.clone(), None);
    let baseline = Baseline::from_report(&original).unwrap();
    let value = serde_json::to_value(&baseline).unwrap();
    assert_eq!(
        value["services"][0]["context"]["configured_mounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|mount| mount["target"] == "/data")
            .unwrap()["subpath"],
        "one"
    );
    configured["services"]["app"]["volumes"][0]["volume"]["subpath"] = json!("two");
    let changed = inspect(configured, None);
    assert_eq!(baseline.apply(&changed).unwrap().new_warnings, 0);
    assert_eq!(baseline.apply(&changed).unwrap().existing_warnings, 1);
    assert_eq!(
        compare(&original, &changed).unwrap().changes[0].area,
        "configured_mount"
    );
    let original = inspect(desired("one"), Some(container(json!({"Subpath":"one"}))));
    let changed = inspect(desired("one"), Some(container(json!({"Subpath":"two"}))));
    let comparison = compare(&original, &changed).unwrap();
    assert_eq!(comparison.changes[0].area, "observed_mount");
    assert_eq!(
        comparison.changes[0].after.as_ref().unwrap()["subpath"],
        "two"
    );
    let mut legacy = serde_json::to_value(&original).unwrap();
    legacy["services"][0]["containers"][0]["mounts"][0]
        .as_object_mut()
        .unwrap()
        .remove("subpath");
    legacy["complete"] = json!(false);
    let legacy: Report = serde_json::from_value(legacy).unwrap();
    let comparison = compare(&legacy, &original).unwrap();
    assert_eq!(comparison.exit_code(), 2);
    assert!(comparison.changes.is_empty());
}

#[test]
fn observed_subpath_is_part_of_warning_baseline_context() {
    let mut desired = desired("one");
    desired["services"]["app"]["volumes"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"volume","target":"/warning"}));
    let mut actual = container(json!({"Subpath":"one"}));
    actual[0]["Config"]["Volumes"] = json!({"/warning":{}});
    actual[0]["Mounts"]
        .as_array_mut()
        .unwrap()
        .push(json!({"Type":"volume","Name":"anonymous","Destination":"/warning","RW":true}));
    let original = inspect(desired.clone(), Some(actual.clone()));
    let baseline = Baseline::from_report(&original).unwrap();
    let mut renewed = serde_json::to_value(&original).unwrap();
    renewed["services"][0]["image_id"] = json!("sha256:rebuilt");
    renewed["services"][0]["containers"][0]["image"] = json!("sha256:rebuilt");
    renewed["services"][0]["containers"][0]["mounts"][2]["source"] = json!("renewed-anonymous");
    let renewed: Report = serde_json::from_value(renewed).unwrap();
    let summary = baseline.apply(&renewed).unwrap();
    assert_eq!(summary.existing_warnings, 1);
    assert_eq!(summary.new_warnings, 0);
    let value = serde_json::to_value(&baseline).unwrap();
    assert_eq!(
        value["services"][0]["context"]["observed_containers"][0]["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|mount| mount["target"] == "/data")
            .unwrap()["subpath"],
        "one"
    );
    actual[0]["HostConfig"]["Mounts"][0]["VolumeOptions"]["Subpath"] = json!("two");
    let changed = inspect(desired, Some(actual));
    let summary = baseline.apply(&changed).unwrap();
    assert_eq!(summary.existing_warnings, 1);
    assert_eq!(summary.new_warnings, 1);
}

#[test]
fn subpath_options_cannot_prove_content_for_a_different_volume() {
    for (path, options) in [
        ("tree/child", json!({"Subpath":"tree/child"})),
        ("", json!({"Subpath":""})),
        ("", json!({})),
    ] {
        let actual = container(options);
        assert_eq!(inspect(desired(path), Some(actual.clone())).exit_code(), 0);
        let mut conflicting = actual;
        conflicting[0]["HostConfig"]["Mounts"][0]["Source"] = json!("unrelated-volume");
        let report = inspect(desired(path), Some(conflicting));
        assert!(!report.complete);
        assert_eq!(report.exit_code(), 2);
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.code == "VH007")
        );
        assert!(
            serde_json::to_value(&report).unwrap()["services"][0]["containers"][0]["mounts"][0]
                .get("subpath")
                .is_none()
        );
    }
}
