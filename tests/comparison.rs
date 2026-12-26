use serde_json::{Value, json};
use volhint::{Compose, Image, Report, audit, compare::compare};

fn snapshot() -> Value {
    json!({"schema_version":1,"complete":true,"actual_mounts_requested":true,
        "services":[{"service":"db","image":"fixture:1","image_id":"sha256:image-1","image_volumes":["/data"],
            "configured_mounts":[{"type":"volume","target":"/data","read_only":false}],
            "containers":[{"id":"old-id","name":"/fixture-db-1","image":"sha256:image-1","mounts":[
                {"kind":"volume","source":"anonymous-1","target":"/data","classification":"anonymous_volume","read_only":false}]}]}],
        "findings":[]})
}

fn report(value: Value) -> Report {
    serde_json::from_value(value).unwrap()
}

#[test]
fn identical_reports_and_container_recreation_are_unchanged() {
    let original = report(snapshot());
    let result = compare(&original, &original.clone()).unwrap();
    assert_eq!(result.exit_code(), 0);
    assert!(result.changes.is_empty());
    let mut changed = snapshot();
    changed["services"][0]["containers"][0]["id"] = json!("new-id");
    changed["services"][0]["containers"][0]["name"] = json!("/renamed-db-1");
    assert_eq!(compare(&original, &report(changed)).unwrap().exit_code(), 0);
}

#[test]
fn anonymous_volume_source_changes_are_not_hidden_by_recreation() {
    let before = report(snapshot());
    let mut after = snapshot();
    after["services"][0]["containers"][0]["id"] = json!("new-id");
    after["services"][0]["containers"][0]["mounts"][0]["source"] = json!("anonymous-2");
    let changes = compare(&before, &report(after)).unwrap();
    assert_eq!(changes.exit_code(), 1);
    assert_eq!(changes.changes.len(), 1);
    let change = &changes.changes[0];
    assert_eq!(change.area, "observed_mount");
    assert_eq!(change.kind, "changed");
    assert_eq!(change.before.as_ref().unwrap()["source"], "anonymous-1");
    assert_eq!(change.after.as_ref().unwrap()["source"], "anonymous-2");
}

#[test]
fn configuration_declarations_and_service_changes_are_deterministic() {
    let before = report(snapshot());
    let mut after = snapshot();
    after["actual_mounts_requested"] = json!(false);
    after["services"][0]["containers"] = json!([]);
    let mut offline_before = snapshot();
    offline_before["actual_mounts_requested"] = json!(false);
    offline_before["services"][0]["containers"] = json!([]);
    after["services"][0]["image"] = json!("fixture:2");
    after["services"][0]["image_volumes"] = json!(["/new"]);
    after["services"][0]["configured_mounts"] =
        json!([{"type":"bind","source":"/host","target":"/new","read_only":true}]);
    let result = compare(&report(offline_before), &report(after.clone())).unwrap();
    assert_eq!(result.exit_code(), 1);
    assert_eq!(
        result
            .changes
            .iter()
            .map(|change| (change.area, change.kind, change.target.as_deref()))
            .collect::<Vec<_>>(),
        vec![
            ("service", "changed", None),
            ("configured_mount", "removed", Some("/data")),
            ("configured_mount", "added", Some("/new")),
            ("image_volume", "removed", Some("/data")),
            ("image_volume", "added", Some("/new"))
        ]
    );
    after["actual_mounts_requested"] = json!(true);
    after["services"][0]["service"] = json!("new-service");
    let result = compare(&before, &report(after)).unwrap();
    assert!(result.changes.iter().any(|change| change.area == "service"
        && change.kind == "removed"
        && change.service == "db"));
    assert!(result.changes.iter().any(|change| change.area == "service"
        && change.kind == "added"
        && change.service == "new-service"));
}

#[test]
fn observed_modes_types_classifications_and_image_identities_change() {
    let before = report(snapshot());
    for (field, replacement) in [
        ("read_only", json!(true)),
        ("classification", json!("explicit_or_reused_volume")),
    ] {
        let mut after = snapshot();
        after["services"][0]["containers"][0]["mounts"][0][field] = replacement;
        let result = compare(&before, &report(after)).unwrap();
        assert_eq!(result.exit_code(), 1);
        assert_eq!(result.changes[0].area, "observed_mount");
    }
    let mut after = snapshot();
    after["services"][0]["containers"][0]["mounts"][0] = json!({"kind":"bind","source":"/host","target":"/data","classification":"bind","read_only":false});
    assert_eq!(compare(&before, &report(after)).unwrap().changes.len(), 1);
    let mut after = snapshot();
    after["services"][0]["containers"][0]["image"] = json!("sha256:image-2");
    let result = compare(&before, &report(after)).unwrap();
    assert_eq!(result.changes.len(), 1);
    assert_eq!(result.changes[0].area, "container_image");
}

#[test]
fn equivalent_bind_paths_and_inventory_order_are_unchanged() {
    let mut before = snapshot();
    before["services"][0]["image_volumes"] = json!(["/z", "/data"]);
    before["services"][0]["configured_mounts"] = json!([
        {"type":"bind","source":"/host/data","target":"/data","read_only":false},
        {"type":"tmpfs","target":"/z","read_only":true}]);
    before["services"][0]["containers"][0]["mounts"] = json!([
        {"kind":"bind","source":"/host/data","target":"/data","classification":"bind","read_only":false},
        {"kind":"tmpfs","source":null,"target":"/z","classification":"tmpfs","read_only":true}]);
    let mut replica = before["services"][0]["containers"][0].clone();
    replica["id"] = json!("second-id");
    replica["name"] = json!("/fixture-db-2");
    before["services"][0]["containers"]
        .as_array_mut()
        .unwrap()
        .push(replica);
    let mut after = before.clone();
    after["services"][0]["image_volumes"]
        .as_array_mut()
        .unwrap()
        .reverse();
    after["services"][0]["configured_mounts"][0]["source"] = json!("//host///data/");
    after["services"][0]["configured_mounts"]
        .as_array_mut()
        .unwrap()
        .reverse();
    after["services"][0]["containers"]
        .as_array_mut()
        .unwrap()
        .reverse();
    for container in after["services"][0]["containers"].as_array_mut().unwrap() {
        container["mounts"][0]["source"] = json!("//host///data/");
        container["mounts"].as_array_mut().unwrap().reverse();
    }
    assert_eq!(
        compare(&report(before), &report(after))
            .unwrap()
            .exit_code(),
        0
    );
}

#[test]
fn multiple_replicas_match_names_and_ambiguous_reassociation_is_incomplete() {
    let mut before = snapshot();
    let mut replica = before["services"][0]["containers"][0].clone();
    replica["id"] = json!("second-id");
    replica["name"] = json!("/fixture-db-2");
    replica["mounts"][0]["source"] = json!("anonymous-second");
    before["services"][0]["containers"]
        .as_array_mut()
        .unwrap()
        .push(replica);
    let mut renamed = before.clone();
    renamed["services"][0]["containers"][0]["name"] = json!("/fixture-db-2");
    renamed["services"][0]["containers"][1]["name"] = json!("/fixture-db-1");
    assert_eq!(
        compare(&report(before.clone()), &report(renamed))
            .unwrap()
            .exit_code(),
        0
    );
    let mut after = before.clone();
    after["services"][0]["containers"]
        .as_array_mut()
        .unwrap()
        .reverse();
    after["services"][0]["containers"][0]["mounts"][0]["source"] = json!("anonymous-renewed");
    let result = compare(&report(before.clone()), &report(after.clone())).unwrap();
    assert_eq!(result.exit_code(), 1);
    assert_eq!(result.changes.len(), 1);
    assert_eq!(
        result.changes[0].container.as_deref(),
        Some("/fixture-db-2")
    );
    after["services"][0]["containers"][0]["name"] = json!("/new-1");
    after["services"][0]["containers"][1]["name"] = json!("/new-2");
    after["services"][0]["containers"][0]["id"] = json!("new-id-1");
    after["services"][0]["containers"][1]["id"] = json!("new-id-2");
    let result = compare(&report(before), &report(after)).unwrap();
    assert_eq!(result.exit_code(), 2);
    assert!(result.changes.is_empty());
}

#[test]
fn replica_additions_and_removals_preserve_mount_changes() {
    let before = report(snapshot());
    let mut after = snapshot();
    let mut replica = after["services"][0]["containers"][0].clone();
    replica["id"] = json!("second-id");
    replica["name"] = json!("/fixture-db-2");
    after["services"][0]["containers"]
        .as_array_mut()
        .unwrap()
        .push(replica);
    let after = report(after);
    let added = compare(&before, &after).unwrap();
    let removed = compare(&after, &before).unwrap();
    assert_eq!(added.exit_code(), 1);
    assert_eq!(removed.exit_code(), 1);
    assert!(added.changes.iter().all(|change| change.kind == "added"));
    assert!(
        removed
            .changes
            .iter()
            .all(|change| change.kind == "removed")
    );
    assert!(
        added
            .changes
            .iter()
            .any(|change| change.area == "observed_mount")
    );
}

#[test]
fn omitted_or_incomplete_deployed_evidence_never_invents_removals() {
    let before = report(snapshot());
    for requested in [false, true] {
        let mut after = snapshot();
        after["actual_mounts_requested"] = json!(requested);
        after["services"][0]["containers"] = json!([]);
        if requested {
            after["complete"] = json!(false);
            after["findings"] = json!([{"code":"VH006","level":"unknown","service":"db","target":null,"message":"Missing mounts."}]);
        }
        let result = compare(&before, &report(after)).unwrap();
        assert_eq!(result.exit_code(), 2);
        assert!(result.changes.is_empty());
    }
    let mut incomplete = snapshot();
    incomplete["complete"] = json!(false);
    incomplete["services"][0]["image_volumes"] = Value::Null;
    let result = compare(&before, &report(incomplete)).unwrap();
    assert_eq!(result.exit_code(), 2);
    assert!(result.changes.is_empty());
}

#[test]
fn incomplete_evidence_for_one_service_does_not_hide_changes_in_another() {
    let unknown = |service: Value| json!([{"code":"VH004","level":"unknown","service":service,"target":null,"message":"No image."}]);
    let mut before = snapshot();
    let other = json!({"service":"web","image":"missing:1","image_id":null,"image_volumes":null,
        "configured_mounts":[],"containers":[]});
    before["services"].as_array_mut().unwrap().push(other);
    before["complete"] = json!(false);
    before["findings"] = unknown(json!("web"));
    let mut after = before.clone();
    after["services"][0]["containers"][0]["mounts"][0]["source"] = json!("anonymous-2");
    let result = compare(&report(before.clone()), &report(after.clone())).unwrap();
    assert_eq!(result.exit_code(), 2);
    let changed: Vec<_> = result
        .changes
        .iter()
        .map(|change| (change.area, change.service.as_str()))
        .collect();
    assert_eq!(changed, [("observed_mount", "db")]);
    assert!(
        result.uncertainties.contains(
            "Deployed containers were not compared for a service with incomplete evidence."
        )
    );
    // A finding on the changed service or on no service, or an incomplete report that names
    // no finding at all, leaves its containers uncompared.
    for findings in [unknown(json!("db")), unknown(Value::Null), json!([])] {
        after["findings"] = findings;
        let result = compare(&report(before.clone()), &report(after.clone())).unwrap();
        assert_eq!(result.exit_code(), 2);
        assert!(result.changes.is_empty());
    }
}

#[test]
fn older_optional_evidence_does_not_invent_an_upgrade_change() {
    let after = report(snapshot());
    let mut before = snapshot();
    before["services"][0]["containers"][0]
        .as_object_mut()
        .unwrap()
        .remove("image");
    before["services"][0]["containers"][0]["mounts"][0]
        .as_object_mut()
        .unwrap()
        .remove("read_only");
    let before = report(before);
    for (before, after) in [(&before, &after), (&before, &before)] {
        let result = compare(before, after).unwrap();
        assert_eq!(result.exit_code(), 2);
        assert!(result.changes.is_empty());
    }
}

fn offline_audit(image_id: &str, engine_volume_name: &str) -> Report {
    let compose: Compose = serde_json::from_value(json!({"name":"fixture",
        "services":{"db":{"image":"fixture:latest","volumes":[{"type":"volume","source":"db","target":"/data"}]}},
        "volumes":{"db":{"name":engine_volume_name}}})).unwrap();
    let images: Vec<Image> = serde_json::from_value(json!([{"Id":image_id,
        "RepoTags":["fixture:latest"],"Config":{"Volumes":{"/data":{}}}}]))
    .unwrap();
    audit(&compose, &images, None)
}

#[test]
fn mutable_target_images_and_expected_named_volume_sources_are_compared() {
    let before = offline_audit("sha256:old", "old_data");
    for (after, area) in [
        (offline_audit("sha256:new", "old_data"), "service"),
        (offline_audit("sha256:old", "new_data"), "configured_mount"),
    ] {
        assert_eq!(before.exit_code(), 0);
        assert_eq!(after.exit_code(), 0);
        let result = compare(&before, &after).unwrap();
        assert_eq!(result.exit_code(), 1);
        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].area, area);
    }
}

#[test]
fn missing_expected_metadata_is_uncertainty_instead_of_an_upgrade_change() {
    let current = offline_audit("sha256:known", "known_data");
    let mut older = serde_json::to_value(&current).unwrap();
    older["services"][0]
        .as_object_mut()
        .unwrap()
        .remove("image_id");
    older["services"][0]["configured_mounts"][0]
        .as_object_mut()
        .unwrap()
        .remove("resolved_source");
    let older = report(older);
    for (before, after) in [(&older, &current), (&current, &older), (&older, &older)] {
        let result = compare(before, after).unwrap();
        assert_eq!(result.exit_code(), 2);
        assert!(result.changes.is_empty());
    }
}

#[test]
fn changed_image_references_preserve_the_available_inspected_identity() {
    let current = offline_audit("sha256:known", "known_data");
    for missing in [Value::Null, json!("")] {
        let mut older = serde_json::to_value(&current).unwrap();
        older["services"][0]["image_id"] = missing.clone();
        let older_report = report(older.clone());
        for (before, after) in [(&older_report, &current), (&current, &older_report)] {
            let result = compare(before, after).unwrap();
            assert_eq!(result.exit_code(), 2);
            assert!(result.changes.is_empty());
        }
        older["services"][0]["image"] = json!("fixture:2");
        let changed = report(older);
        for (before, after, known_side, unknown_side) in [
            (&current, &changed, "before", "after"),
            (&changed, &current, "after", "before"),
        ] {
            let result = compare(before, after).unwrap();
            assert_eq!(result.exit_code(), 2);
            assert_eq!(result.changes.len(), 1);
            assert_eq!(result.changes[0].area, "service");
            let change = serde_json::to_value(&result.changes[0]).unwrap();
            assert_eq!(change[known_side]["image_id"], "sha256:known");
            assert_eq!(change[unknown_side]["image_id"], missing);
            assert!(
                result
                    .uncertainties
                    .iter()
                    .any(|reason| reason.contains("image identity"))
            );
        }
    }
}

#[test]
fn duplicate_inputs_fail_without_exposing_names_and_escaped_values_round_trip() {
    let before = report(snapshot());
    let mut after = snapshot();
    let duplicate = after["services"][0].clone();
    after["services"].as_array_mut().unwrap().push(duplicate);
    let error = compare(&before, &report(after)).err().unwrap();
    assert!(!error.contains("db"));
    let mut original = snapshot();
    let service = "a\n\"service";
    let name = "/replica\n\"name";
    original["services"][0]["service"] = json!(service);
    original["services"][0]["containers"][0]["name"] = json!(name);
    let mut after = original.clone();
    after["services"][0]["containers"][0]["mounts"][0]["source"] = json!("changed\n\"volume");
    let result = compare(&report(original), &report(after)).unwrap();
    let serialized = serde_json::to_string(&result).unwrap();
    let parsed: Value = serde_json::from_str(&serialized).unwrap();
    assert_eq!(parsed["changes"][0]["service"], service);
    assert_eq!(parsed["changes"][0]["container"], name);
    assert!(!serialized.contains('\n'));
}

#[test]
fn large_inventory_compares_every_target() {
    let mut before = snapshot();
    before["actual_mounts_requested"] = json!(false);
    before["services"][0]["containers"] = json!([]);
    let mounts: Vec<_> = (0..20_000).map(|index| json!({"type":"volume","source":"old","resolved_source":"old_data","target":format!("/data/{index}"),"read_only":false})).collect();
    before["services"][0]["configured_mounts"] = json!(mounts);
    let mut after = before.clone();
    for mount in after["services"][0]["configured_mounts"]
        .as_array_mut()
        .unwrap()
    {
        mount["source"] = json!("new");
        mount["resolved_source"] = json!("new_data");
    }
    let result = compare(&report(before), &report(after)).unwrap();
    assert_eq!(result.exit_code(), 1);
    assert_eq!(result.changes.len(), 20_000);
}

#[test]
fn changed_mounts_cannot_expand_shared_service_or_container_names_without_bound() {
    for deployed in [false, true] {
        let mut before = snapshot();
        before["services"][0]["service"] = json!("s".repeat(32_768));
        let mounts = (0..10_000).map(|i| {
            if deployed {
                json!({"kind":"tmpfs","target":format!("/p{i}"),"classification":"tmpfs","read_only":false})
            } else {
                json!({"type":"tmpfs","target":format!("/p{i}"),"read_only":false})
            }
        }).collect::<Vec<_>>();
        before["actual_mounts_requested"] = json!(deployed);
        let pointer = if deployed {
            before["services"][0]["containers"][0]["name"] = json!("c".repeat(32_768));
            "/services/0/containers/0/mounts"
        } else {
            before["services"][0]["containers"] = json!([]);
            "/services/0/configured_mounts"
        };
        *before.pointer_mut(pointer).unwrap() = json!(mounts);
        let mut after = before.clone();
        for mount in after.pointer_mut(pointer).unwrap().as_array_mut().unwrap() {
            mount["read_only"] = json!(true);
        }
        let before = report(before);
        let after = report(after);
        assert_eq!(compare(&before, &before).unwrap().exit_code(), 0);
        let result = compare(&before, &after).unwrap();
        assert_eq!(result.exit_code(), 2);
        assert!(!result.changes.is_empty());
        assert!(result.changes.len() < 2_100);
        assert!(
            result
                .uncertainties
                .iter()
                .any(|reason| reason.contains("resource limit"))
        );
        assert!(
            serde_json::to_vec(&result).unwrap().len() < volhint::limits::MAX_REPORT_BYTES as usize
        );
    }
}

#[test]
fn comparison_count_limit_preserves_changes_and_marks_the_result_incomplete() {
    let mut before = snapshot();
    before["actual_mounts_requested"] = json!(false);
    before["services"][0]["containers"] = json!([]);
    before["services"][0]["configured_mounts"] = json!(
        (0..=volhint::limits::MAX_FINDINGS)
            .map(|i| json!({"type":"tmpfs","target":format!("/p{i}"),"read_only":false}))
            .collect::<Vec<_>>()
    );
    let mut after = before.clone();
    for mount in after["services"][0]["configured_mounts"]
        .as_array_mut()
        .unwrap()
    {
        mount["read_only"] = json!(true);
    }
    let result = compare(&report(before), &report(after)).unwrap();
    assert_eq!(result.exit_code(), 2);
    assert_eq!(result.changes.len(), volhint::limits::MAX_FINDINGS);
    assert!(result.changes.iter().all(|change| change.kind == "changed"));
    assert_eq!(result.uncertainties.len(), 1);
}

#[test]
fn legacy_configured_modes_remain_unknown_without_invented_upgrade_changes() {
    let current = report(snapshot());
    for schema in [1, 2] {
        let mut legacy = snapshot();
        legacy["schema_version"] = json!(schema);
        legacy["services"][0]["configured_mounts"][0]
            .as_object_mut()
            .unwrap()
            .remove("read_only");
        let legacy = report(legacy);
        for (before, after) in [(&legacy, &current), (&current, &legacy), (&legacy, &legacy)] {
            let diff = compare(before, after).unwrap();
            assert_eq!(diff.exit_code(), 2);
            assert!(diff.changes.is_empty());
            assert!(
                diff.uncertainties
                    .iter()
                    .any(|r| r.contains("configured mount read-only"))
            );
        }
    }
}

#[test]
fn incomplete_duplicate_observations_do_not_hide_known_configuration_changes() {
    let mut before = snapshot();
    before["complete"] = json!(false);
    let mount = before["services"][0]["containers"][0]["mounts"][0].clone();
    before["services"][0]["containers"][0]["mounts"]
        .as_array_mut()
        .unwrap()
        .push(mount);
    before["findings"] = json!([{"code":"CSA007","level":"unknown","service":"db",
        "target":"relative-rejected-target","message":"Ambiguous evidence."}]);
    let mut after = before.clone();
    after["services"][0]["configured_mounts"][0]["read_only"] = json!(true);
    let diff = compare(&report(before), &report(after)).unwrap();
    assert_eq!(diff.exit_code(), 2);
    assert_eq!(diff.changes.len(), 1);
    assert_eq!(diff.changes[0].area, "configured_mount");
}

#[test]
fn serialization_upgrade_and_metadata_changes_do_not_invent_storage_changes() {
    let before = snapshot();
    let mut after = before.clone();
    after["schema_version"] = json!(3);
    after["tool_version"] = json!(env!("CARGO_PKG_VERSION"));
    after["project_name"] = json!("fixture");
    after["daemon_id"] = json!("fixture-daemon");
    let mount = after["services"][0]["containers"][0]["mounts"][0]
        .as_object_mut()
        .unwrap();
    let kind = mount.remove("kind").unwrap();
    mount.insert("type".into(), kind);
    assert_eq!(
        compare(&report(before), &report(after.clone()))
            .unwrap()
            .exit_code(),
        0
    );
    let before = report(after.clone());
    after["tool_version"] = json!("99.0.0");
    assert_eq!(
        compare(&before, &report(after.clone()))
            .unwrap()
            .exit_code(),
        0
    );
    for field in ["daemon_id", "project_name"] {
        let mut different = after.clone();
        different[field] = json!("private-canary");
        let error = compare(&before, &report(different)).err().unwrap();
        assert!(!error.contains("private-canary"));
    }
}

#[test]
fn preflight_comparisons_report_project_changes_without_requiring_the_same_daemon() {
    let mut before = snapshot();
    before["actual_mounts_requested"] = json!(false);
    before["services"][0]["containers"] = json!([]);
    before["project_name"] = json!("first-project");
    before["daemon_id"] = json!("first-daemon");
    let mut after = before.clone();
    after["project_name"] = json!("second-project");
    after["daemon_id"] = json!("second-daemon");
    let comparison = compare(&report(before.clone()), &report(after.clone())).unwrap();
    assert_eq!(comparison.exit_code(), 1);
    assert_eq!(comparison.changes.len(), 1);
    assert_eq!(comparison.changes[0].area, "project");
    assert!(comparison.changes[0].service.is_empty());
    assert_eq!(
        comparison.changes[0].before.as_ref().unwrap(),
        "first-project"
    );
    assert_eq!(
        comparison.changes[0].after.as_ref().unwrap(),
        "second-project"
    );
    after["project_name"] = before["project_name"].clone();
    assert_eq!(
        compare(&report(before.clone()), &report(after.clone()))
            .unwrap()
            .exit_code(),
        0
    );
    after["actual_mounts_requested"] = json!(true);
    assert_eq!(
        compare(&report(before), &report(after))
            .unwrap()
            .exit_code(),
        2
    );
}
