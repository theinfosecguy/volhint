use serde_json::{Value, json};
use volhint::{Compose, Container, Image, Report, audit, baseline::Baseline, compare::compare};

fn desired() -> Value {
    json!({"name":"fixture", "services":{
        "app":{"image":"fixture:1","volumes_from":["source"]},
        "source":{"image":"fixture:1","volumes":[
            {"type":"volume","source":"data","target":"/data"},
            {"type":"bind","source":"/host/child","target":"/bind"}
        ]}}, "volumes":{"data":{"name":"engine-data"}}})
}

fn containers() -> Value {
    let mounts = json!([
        {"Type":"volume","Name":"engine-data","Destination":"/data","RW":true},
        {"Type":"bind","Source":"/host/child","Destination":"/bind","RW":true}
    ]);
    json!([
        {"Id":"source-id","Name":"/fixture-source-1","Image":"sha256:fixture",
            "Config":{"Labels":{"com.docker.compose.project":"fixture","com.docker.compose.service":"source"},"Volumes":{"/data":{}}},
            "HostConfig":{"Mounts":[{"Type":"volume","Source":"engine-data","Target":"/data"}],"Binds":["/host/child:/bind:rw"]},"Mounts":mounts},
        {"Id":"app-id","Name":"/fixture-app-1","Image":"sha256:fixture",
            "Config":{"Labels":{"com.docker.compose.project":"fixture","com.docker.compose.service":"app"},"Volumes":{"/data":{}}},
            "HostConfig":{"VolumesFrom":["source-id:rw"]},"Mounts":mounts}
    ])
}

fn inspect(desired: Value, containers: Option<Value>) -> Report {
    let desired: Compose = serde_json::from_value(desired).unwrap();
    let images: Vec<Image> = serde_json::from_value(json!([{
        "Id":"sha256:fixture","RepoTags":["fixture:1"],"Os":"linux","Config":{"Volumes":{"/data":{}}}
    }])).unwrap();
    let containers: Option<Vec<Container>> =
        containers.map(|value| serde_json::from_value(value).unwrap());
    audit(&desired, &images, containers.as_deref())
}

fn app(report: &Report) -> &volhint::ServiceReport {
    report
        .services
        .iter()
        .find(|service| service.service == "app")
        .unwrap()
}

fn inherited_warning_report(engine_source: &str, origin: &str) -> Report {
    let mut desired = desired();
    desired["services"]["app"]["volumes"] = json!([{"type":"volume","target":"/warning"}]);
    if origin == "named" {
        desired["volumes"]["data"]["name"] = json!(engine_source);
    } else {
        desired["services"]["source"]["volumes"][0]
            .as_object_mut()
            .unwrap()
            .remove("source");
    }
    let mut actual = containers();
    for container in actual.as_array_mut().unwrap() {
        container["Mounts"][0]["Name"] = json!(engine_source);
    }
    if origin == "anonymous" {
        actual[0]["HostConfig"]["Mounts"][0]
            .as_object_mut()
            .unwrap()
            .remove("Source");
    } else {
        actual[0]["HostConfig"]["Mounts"][0]["Source"] = json!(engine_source);
    }
    actual[1]["HostConfig"]["Mounts"] = json!([{"Type":"volume","Target":"/warning"}]);
    actual[1]["Mounts"]
        .as_array_mut()
        .unwrap()
        .push(json!({"Type":"volume","Name":"warning-cache","Destination":"/warning","RW":true}));
    inspect(desired, Some(actual))
}

#[test]
fn renewed_inherited_anonymous_and_reused_storage_keeps_logical_warnings() {
    for origin in ["anonymous", "reused"] {
        let original = inherited_warning_report("old-cache", origin);
        assert_eq!(original.exit_code(), 1);
        let baseline = Baseline::from_report(&original).unwrap();
        let renewed = inherited_warning_report("new-cache", origin);
        let summary = baseline.apply(&renewed).unwrap();
        assert_eq!(summary.new_warnings, 0, "{origin}");
        assert_eq!(summary.stale_warnings, 0, "{origin}");
        assert_eq!(
            summary.existing_warnings,
            original
                .findings
                .iter()
                .filter(|finding| finding.level == "warning")
                .count()
        );
        assert!(
            compare(&original, &renewed)
                .unwrap()
                .changes
                .iter()
                .any(|change| change.area == "configured_mount" && change.service == "app")
        );
    }
    let original = inherited_warning_report("old-named", "named");
    let baseline = Baseline::from_report(&original).unwrap();
    let changed = inherited_warning_report("new-named", "named");
    assert_eq!(baseline.apply(&changed).unwrap().new_warnings, 0);
    assert_eq!(baseline.apply(&changed).unwrap().existing_warnings, 1);
    assert!(!compare(&original, &changed).unwrap().changes.is_empty());
}

#[test]
fn inherited_anonymous_review_requires_matching_sources_modes_subpaths_and_references() {
    let original = inherited_warning_report("old-cache", "anonymous");
    let baseline = Baseline::from_report(&original).unwrap();
    for change in [
        "source",
        "mode",
        "subpath",
        "reference",
        "named",
        "unproved",
        "replica",
    ] {
        let mut value = serde_json::to_value(&original).unwrap();
        let app = value["services"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|service| service["service"] == "app")
            .unwrap();
        let configured = app["configured_mounts"]
            .as_array()
            .unwrap()
            .iter()
            .position(|mount| mount["target"] == "/data")
            .unwrap();
        match change {
            "source" => app["containers"][0]["mounts"][0]["source"] = json!("drift"),
            "mode" => {
                app["configured_mounts"][configured]["read_only"] = json!(true);
                app["containers"][0]["mounts"][0]["read_only"] = json!(true);
            }
            "subpath" => {
                app["configured_mounts"][configured]["volume"] = json!({"subpath":"child"});
                app["containers"][0]["mounts"][0]["subpath"] = json!("child");
            }
            "reference" => app["volumes_from"] = json!(["source:ro"]),
            "named" => app["containers"][0]["mounts"][0]["classification"] = json!("named_volume"),
            "unproved" => app["volumes_from"] = json!([]),
            "replica" => {
                let mut replica = app["containers"][0].clone();
                replica["id"] = json!("app-replica");
                replica["name"] = json!("/fixture-app-2");
                replica["mounts"][0]["source"] = json!("drift");
                app["containers"].as_array_mut().unwrap().push(replica);
            }
            _ => unreachable!(),
        }
        let changed: Report = serde_json::from_value(value).unwrap();
        assert_eq!(
            baseline.apply(&changed).unwrap().new_warnings,
            if matches!(change, "reference" | "unproved") {
                2
            } else {
                1
            },
            "{change}"
        );
    }
}

#[test]
fn desktop_bind_aliases_follow_proved_inheritance_links() {
    for (source, observed) in [
        ("/", "/host_mnt"),
        ("/", "/host_mnt/"),
        ("/private/project/child", "/host_mnt/private/project/child"),
        (
            "/Users/example/project/child",
            "/host_mnt/Users/example/project/child",
        ),
        ("/Volumes/storage/child", "/host_mnt/Volumes/storage/child"),
        (r"C:\work\child", "/run/desktop/mnt/host/c/work/child"),
    ] {
        let mut configured = desired();
        configured["services"]["source"]["volumes"][1]["source"] = json!(source);
        let mut actual = containers();
        actual[0]["HostConfig"]["Binds"] = json!([format!("{source}:/bind:rw")]);
        for container in actual.as_array_mut().unwrap() {
            container["Mounts"][1]["Source"] = json!(observed);
        }
        let report = inspect(configured, Some(actual));
        assert_eq!(report.exit_code(), 0, "{source}");
        assert_eq!(
            app(&report).containers[0].mounts[1].source.as_deref(),
            Some(volhint::normalize_bind_source(source).unwrap().as_str())
        );
    }
}

#[test]
fn service_inheritance_covers_exact_image_volumes_and_bind_mounts() {
    let report = inspect(desired(), Some(containers()));
    assert_eq!(
        report.exit_code(),
        0,
        "{}",
        serde_json::to_string(&report).unwrap()
    );
    assert!(report.findings.is_empty());
    assert_eq!(app(&report).configured_mounts.len(), 2);
    assert_eq!(app(&report).volumes_from, ["source:rw"]);
    assert_eq!(
        app(&report).containers[0].mounts[0].classification,
        "named_volume"
    );
    assert_eq!(app(&report).containers[0].mounts[1].classification, "bind");
    let saved: Report = serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
    assert!(saved.validate_snapshot().is_ok());
    assert_eq!(compare(&report, &saved).unwrap().exit_code(), 0);
    for target in ["/data/", "//data/"] {
        let mut actual = containers();
        actual[1]["Mounts"][0]["Destination"] = json!(target);
        assert_eq!(inspect(desired(), Some(actual)).exit_code(), 0, "{target}");
    }
}

#[test]
fn explicit_source_origins_override_config_volume_fallback_on_normalized_targets() {
    for target in ["/data", "/data/", "//data/"] {
        for config_target in ["/data", "//data/"] {
            for use_bind in [false, true] {
                let mut actual = containers();
                actual[0]["Config"]["Volumes"] = json!({config_target:{}});
                if use_bind {
                    actual[0]["HostConfig"]["Mounts"] = json!([]);
                    actual[0]["HostConfig"]["Binds"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!(format!("engine-data:{target}:rw")));
                } else {
                    actual[0]["HostConfig"]["Mounts"][0]["Target"] = json!(target);
                }
                let report = inspect(desired(), Some(actual));
                assert_eq!(
                    report.exit_code(),
                    0,
                    "{target} {config_target} {use_bind}: {}",
                    serde_json::to_string(&report).unwrap()
                );
                assert!(report.complete);
                assert_eq!(
                    app(&report).containers[0].mounts[0].classification,
                    "named_volume"
                );
            }
        }
    }
}

#[test]
fn conflicting_direct_source_origins_remain_unknown_on_normalized_targets() {
    for target in ["/data/", "//data/"] {
        for use_bind in [false, true] {
            let mut actual = containers();
            if use_bind {
                actual[0]["HostConfig"]["Binds"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!(target));
            } else {
                actual[0]["HostConfig"]["Mounts"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"Type":"volume","Target":target}));
            }
            let report = inspect(desired(), Some(actual));
            assert_eq!(report.exit_code(), 2);
            assert!(!report.complete);
            assert_eq!(
                app(&report).containers[0].mounts[0].classification,
                "volume_origin_unknown"
            );
            assert!(report.findings.iter().any(|finding| {
                finding
                    .message
                    .contains("conflicting direct mount origin evidence")
            }));
        }
    }
}

#[test]
fn read_only_restricts_each_source_and_rw_preserves_source_read_only() {
    for requested in ["source", "source:rw", "source:ro"] {
        for source_ro in [false, true] {
            let mut desired = desired();
            desired["services"]["app"]["volumes_from"] = json!([requested]);
            for mount in desired["services"]["source"]["volumes"]
                .as_array_mut()
                .unwrap()
            {
                mount["read_only"] = json!(source_ro);
            }
            let mut actual = containers();
            let requested_ro = requested.ends_with(":ro");
            actual[1]["HostConfig"]["VolumesFrom"] = json!([if requested_ro {
                "source-id:ro"
            } else {
                "source-id:rw"
            }]);
            for mount in actual[0]["Mounts"].as_array_mut().unwrap() {
                mount["RW"] = json!(!source_ro);
            }
            for mount in actual[1]["Mounts"].as_array_mut().unwrap() {
                mount["RW"] = json!(!(source_ro || requested_ro));
            }
            let report = inspect(desired, Some(actual));
            assert_eq!(
                report.exit_code(),
                0,
                "{requested} {source_ro}: {}",
                serde_json::to_string(&report).unwrap()
            );
        }
    }
}

#[test]
fn anonymous_and_reused_origins_follow_source_creation_evidence() {
    let mut desired = desired();
    desired["services"]["source"]["volumes"][0]
        .as_object_mut()
        .unwrap()
        .remove("source");
    let mut actual = containers();
    actual[0]["HostConfig"]["Mounts"][0]
        .as_object_mut()
        .unwrap()
        .remove("Source");
    for container in actual.as_array_mut().unwrap() {
        container["Mounts"][0]["Name"] = json!("created-data");
    }
    let report = inspect(desired.clone(), Some(actual.clone()));
    assert_eq!(report.exit_code(), 1);
    assert_eq!(
        app(&report).containers[0].mounts[0].classification,
        "anonymous_volume"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.code == "VH003" && finding.service.as_deref() == Some("app"))
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|finding| finding.code == "VH001")
    );
    actual[0]["HostConfig"]["Mounts"][0]["Source"] = json!("created-data");
    let report = inspect(desired, Some(actual));
    assert_eq!(report.exit_code(), 1);
    assert_eq!(
        app(&report).containers[0].mounts[0].classification,
        "explicit_or_reused_volume"
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|finding| finding.service.as_deref() == Some("app"))
    );
}

#[test]
fn inherited_volume_origins_require_actual_links_while_direct_mounts_keep_their_proof() {
    for anonymous in [false, true] {
        let mut desired = desired();
        let mut actual = containers();
        if anonymous {
            desired["services"]["source"]["volumes"][0]
                .as_object_mut()
                .unwrap()
                .remove("source");
            actual[0]["HostConfig"]["Mounts"][0]
                .as_object_mut()
                .unwrap()
                .remove("Source");
            for container in actual.as_array_mut().unwrap() {
                container["Mounts"][0]["Name"] = json!("created-data");
            }
        }
        let proven = if anonymous {
            "anonymous_volume"
        } else {
            "named_volume"
        };
        for links in ["proved", "missing", "empty", "missing-host"] {
            let mut actual = actual.clone();
            match links {
                "missing" => {
                    actual[1]["HostConfig"]
                        .as_object_mut()
                        .unwrap()
                        .remove("VolumesFrom");
                }
                "empty" => actual[1]["HostConfig"]["VolumesFrom"] = json!([]),
                "missing-host" => {
                    actual[1].as_object_mut().unwrap().remove("HostConfig");
                }
                _ => {}
            }
            let report = inspect(desired.clone(), Some(actual));
            assert_eq!(
                app(&report).containers[0].mounts[0].classification,
                if links == "proved" {
                    proven
                } else {
                    "volume_origin_unknown"
                },
                "{anonymous} {links}"
            );
            assert_eq!(
                report.exit_code(),
                if links == "proved" {
                    i32::from(anonymous)
                } else {
                    2
                }
            );
            assert_eq!(report.complete, links == "proved");
            if links == "proved" && anonymous {
                assert!(
                    report
                        .findings
                        .iter()
                        .any(|finding| finding.service.as_deref() == Some("app")
                            && finding.code == "VH003")
                );
            }
            if links != "proved" {
                assert!(
                    report
                        .findings
                        .iter()
                        .any(|finding| finding.service.as_deref() == Some("app")
                            && finding.code == "VH006"
                            && finding.target.as_deref() == Some("/data"))
                );
            }
            let saved: Report =
                serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
            saved.validate_snapshot().unwrap();
        }
        desired["services"]["app"]["volumes"] =
            json!([desired["services"]["source"]["volumes"][0].clone()]);
        actual[1]["HostConfig"] = json!({"Mounts":actual[0]["HostConfig"]["Mounts"].clone()});
        let report = inspect(desired, Some(actual));
        assert_eq!(report.exit_code(), 2);
        assert_eq!(app(&report).containers[0].mounts[0].classification, proven);
    }
}

#[test]
fn transitive_inheritance_preserves_mode_and_subpath() {
    let mut desired = desired();
    desired["services"]["source"]["volumes"][0]["volume"] = json!({"subpath":"tree/child"});
    desired["services"]["middle"] = json!({"image":"fixture:1","volumes_from":["source:ro"]});
    desired["services"]["app"]["volumes_from"] = json!(["middle:rw"]);
    let mut actual = containers();
    actual[0]["HostConfig"]["Mounts"][0]["VolumeOptions"] = json!({"Subpath":"tree/child"});
    let mut middle = actual[1].clone();
    middle["Id"] = json!("middle-id");
    middle["Name"] = json!("/fixture-middle-1");
    middle["Config"]["Labels"]["com.docker.compose.service"] = json!("middle");
    middle["HostConfig"]["VolumesFrom"] = json!(["source-id:ro"]);
    actual[1]["HostConfig"]["VolumesFrom"] = json!(["middle-id:rw"]);
    for container in [&mut middle, &mut actual[1]] {
        for mount in container["Mounts"].as_array_mut().unwrap() {
            mount["RW"] = json!(false);
        }
    }
    actual.as_array_mut().unwrap().push(middle);
    let report = inspect(desired, Some(actual));
    assert_eq!(
        report.exit_code(),
        0,
        "{}",
        serde_json::to_string(&report).unwrap()
    );
    let value = serde_json::to_value(&report).unwrap();
    let app = value["services"]
        .as_array()
        .unwrap()
        .iter()
        .find(|service| service["service"] == "app")
        .unwrap();
    let mount = app["configured_mounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|mount| mount["target"] == "/data")
        .unwrap();
    assert_eq!(mount["volume"]["subpath"], "tree/child");
    assert_eq!(app["containers"][0]["mounts"][0]["subpath"], "tree/child");
}

#[test]
fn missing_external_sources_and_ambiguous_service_replicas_stay_unknown() {
    for reference in [
        "missing",
        "container:external",
        "source:bad",
        "service:source",
    ] {
        let mut desired = desired();
        desired["services"]["app"]["volumes_from"] = json!([reference]);
        let report = inspect(desired, Some(containers()));
        assert_eq!(report.exit_code(), 2, "{reference}");
        assert!(
            !report.findings.iter().any(
                |finding| finding.code == "VH001" && finding.service.as_deref() == Some("app")
            )
        );
    }
    assert_eq!(inspect(desired(), None).exit_code(), 0);
    let mut actual = containers();
    let mut duplicate = actual[0].clone();
    duplicate["Id"] = json!("source-second");
    duplicate["Name"] = json!("/fixture-source-2");
    actual.as_array_mut().unwrap().push(duplicate);
    assert_eq!(inspect(desired(), Some(actual)).exit_code(), 2);
    for field in ["Mounts", "HostConfig"] {
        let mut actual = containers();
        actual[0].as_object_mut().unwrap().remove(field);
        let report = inspect(desired(), Some(actual));
        // Named identities can establish origin without HostConfig, but Mounts cannot be omitted.
        assert_eq!(report.exit_code(), if field == "Mounts" { 2 } else { 0 });
    }
}

#[test]
fn supplied_external_container_identities_are_used_without_project_name_guesses() {
    let mut desired = desired();
    desired["services"]["app"]["volumes_from"] = json!(["container:external:rw"]);
    let mut actual = containers();
    actual[0]["Id"] = json!("external-id");
    actual[0]["Name"] = json!("/external");
    actual[0]["Config"]
        .as_object_mut()
        .unwrap()
        .remove("Labels");
    actual[1]["HostConfig"]["VolumesFrom"] = json!(["external-id:rw"]);
    let report = inspect(desired.clone(), Some(actual.clone()));
    assert_eq!(
        report.exit_code(),
        0,
        "{}",
        serde_json::to_string(&report).unwrap()
    );
    assert_eq!(
        app(&report).containers[0].mounts[0].classification,
        "explicit_or_reused_volume"
    );
    let mut duplicate = actual[0].clone();
    duplicate["Id"] = json!("different-id");
    actual.as_array_mut().unwrap().push(duplicate);
    assert_eq!(inspect(desired, Some(actual)).exit_code(), 2);
}

#[test]
fn cycles_and_missing_deployed_link_evidence_are_incomplete() {
    let mut desired = desired();
    desired["services"]["source"]["volumes_from"] = json!(["app"]);
    let mut actual = containers();
    actual[0]["HostConfig"]["VolumesFrom"] = json!(["app-id:rw"]);
    assert_eq!(inspect(desired, Some(actual)).exit_code(), 2);
    let mut actual = containers();
    actual[1]["HostConfig"]
        .as_object_mut()
        .unwrap()
        .remove("VolumesFrom");
    let report = inspect(self::desired(), Some(actual));
    assert_eq!(report.exit_code(), 2);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.message.contains("HostConfig.VolumesFrom"))
    );
}

#[test]
fn direct_mounts_override_inheritance_and_mode_changes_still_warn() {
    let mut desired = desired();
    desired["services"]["app"]["volumes"] =
        json!([{"type":"bind","source":"/override","target":"/data"}]);
    let mut actual = containers();
    actual[1]["HostConfig"]["Binds"] = json!(["/override:/data:rw"]);
    actual[1]["Mounts"][0] =
        json!({"Type":"bind","Source":"/override","Destination":"/data","RW":true});
    for target in ["/data", "/data/", "//data"] {
        let mut actual = actual.clone();
        actual[1]["HostConfig"]["Binds"] = json!([format!("/override:{target}:rw")]);
        assert_eq!(
            inspect(desired.clone(), Some(actual)).exit_code(),
            0,
            "{target}"
        );
    }
    let mut actual = containers();
    actual[1]["HostConfig"]["VolumesFrom"] = json!(["source-id:ro"]);
    for mount in actual[1]["Mounts"].as_array_mut().unwrap() {
        mount["RW"] = json!(false);
    }
    let report = inspect(self::desired(), Some(actual));
    assert_eq!(report.exit_code(), 1);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.code == "VH005" && finding.service.as_deref() == Some("app"))
    );
}

#[test]
fn later_sources_override_earlier_targets_in_declaration_order() {
    let mut desired = desired();
    desired["services"]["other"] = desired["services"]["source"].clone();
    desired["services"]["other"]["volumes"][0]["source"] = json!("other");
    desired["services"]["other"]["volumes"][1]["source"] = json!("/other");
    desired["volumes"]["other"] = json!({"name":"engine-other"});
    desired["services"]["app"]["volumes_from"] = json!(["source", "other"]);
    let mut actual = containers();
    let mut other = actual[0].clone();
    other["Id"] = json!("other-id");
    other["Name"] = json!("/fixture-other-1");
    other["Config"]["Labels"]["com.docker.compose.service"] = json!("other");
    other["HostConfig"]["Mounts"][0]["Source"] = json!("engine-other");
    other["HostConfig"]["Binds"] = json!(["/other:/bind:rw"]);
    other["Mounts"][0]["Name"] = json!("engine-other");
    other["Mounts"][1]["Source"] = json!("/other");
    actual[1]["HostConfig"]["VolumesFrom"] = json!(["source-id:rw", "other-id:rw"]);
    actual[1]["Mounts"] = other["Mounts"].clone();
    actual.as_array_mut().unwrap().push(other);
    let report = inspect(desired.clone(), Some(actual.clone()));
    assert_eq!(
        report.exit_code(),
        0,
        "{}",
        serde_json::to_string(&report).unwrap()
    );
    desired["services"]["app"]["volumes_from"] = json!(["other", "source"]);
    assert_eq!(inspect(desired, Some(actual)).exit_code(), 1);
}

#[test]
fn declaration_changes_are_visible_to_diff_and_warning_baselines() {
    let mut desired = desired();
    desired["services"]["source"]["volumes"][0]
        .as_object_mut()
        .unwrap()
        .remove("source");
    let mut actual = containers();
    actual[0]["HostConfig"]["Mounts"][0]
        .as_object_mut()
        .unwrap()
        .remove("Source");
    let original = inspect(desired, Some(actual));
    let baseline = Baseline::from_report(&original).unwrap();
    let mut changed = serde_json::to_value(&original).unwrap();
    changed["services"][0]["volumes_from"] = json!(["container:fixture-source-1:rw"]);
    let changed: Report = serde_json::from_value(changed).unwrap();
    let comparison = compare(&original, &changed).unwrap();
    assert_eq!(comparison.exit_code(), 1);
    assert_eq!(comparison.changes[0].area, "service");
    assert!(baseline.apply(&changed).unwrap().new_warnings > 0);
    let mut invalid = serde_json::to_value(&changed).unwrap();
    invalid["services"][0]["volumes_from"] = json!(["source:bad"]);
    assert!(
        serde_json::from_value::<Report>(invalid)
            .unwrap()
            .validate_snapshot()
            .is_err()
    );
}

#[test]
fn targetless_drift_reviews_follow_inherited_reference_intent() {
    let mut configured = desired();
    let mut actual = containers();
    for name in ["other", "third"] {
        configured["services"][name] = configured["services"]["source"].clone();
        let mut source = actual[0].clone();
        source["Id"] = json!(format!("{name}-id"));
        source["Name"] = json!(format!("/fixture-{name}-1"));
        source["Config"]["Labels"]["com.docker.compose.service"] = json!(name);
        actual.as_array_mut().unwrap().push(source);
    }
    actual[1]["HostConfig"]["VolumesFrom"] = json!(["other-id:rw"]);
    let original = inspect(configured.clone(), Some(actual.clone()));
    assert_eq!(original.exit_code(), 1);
    assert_eq!(original.findings.len(), 1);
    assert_eq!(original.findings[0].code, "VH005");
    assert!(original.findings[0].target.is_none());
    let baseline = Baseline::from_report(&original).unwrap();
    assert_eq!(baseline.apply(&original).unwrap().existing_warnings, 1);

    for reference in ["third", "source:ro"] {
        let mut changed = configured.clone();
        changed["services"]["app"]["volumes_from"] = json!([reference]);
        let report = inspect(changed, Some(actual.clone()));
        let summary = baseline.apply(&report).unwrap();
        assert_eq!(summary.existing_warnings, 0, "{reference}");
        assert!(summary.new_warnings > 0, "{reference}");
        assert_eq!(summary.stale_warnings, 1, "{reference}");
    }

    configured["services"]["app"]["volumes"] =
        json!([{"type":"bind","source":"/unrelated","target":"/unrelated"}]);
    actual[1]["HostConfig"]["Binds"] = json!(["/unrelated:/unrelated:rw"]);
    actual[1]["Mounts"]
        .as_array_mut()
        .unwrap()
        .push(json!({"Type":"bind","Source":"/unrelated","Destination":"/unrelated","RW":true}));
    let unrelated = inspect(configured, Some(actual));
    let summary = baseline.apply(&unrelated).unwrap();
    assert_eq!(summary.existing_warnings, 1);
    assert_eq!(summary.new_warnings, 0);
    assert_eq!(summary.stale_warnings, 0);
}

#[test]
fn reviewed_link_drift_is_bound_to_the_observed_sources() {
    let mut configured = desired();
    let mut actual = containers();
    for name in ["second", "third"] {
        configured["services"][name] = configured["services"]["source"].clone();
        let mut container = actual[0].clone();
        container["Id"] = json!(format!("{name}-id"));
        container["Name"] = json!(format!("/fixture-{name}-1"));
        container["Config"]["Labels"]["com.docker.compose.service"] = json!(name);
        actual.as_array_mut().unwrap().push(container);
    }
    // `edit` adjusts the supplied containers after the app's link is set.
    let inheriting = |link: &str, edit: &dyn Fn(&mut Value)| {
        let mut actual = actual.clone();
        actual[1]["HostConfig"]["VolumesFrom"] = json!([link]);
        edit(&mut actual);
        inspect(configured.clone(), Some(actual))
    };
    let unchanged = |_: &mut Value| {};
    let links = |report: &Report| app(report).containers[0].volumes_from.clone();
    let new_warnings =
        |baseline: &Baseline, report: &Report| baseline.apply(report).unwrap().new_warnings;
    let matching = inheriting("source-id:rw", &unchanged);
    assert_eq!(matching.exit_code(), 0);
    assert_eq!(links(&matching), Some(vec!["source:rw".to_owned()]));
    let drifted = inheriting("second-id", &unchanged);
    assert_eq!(drifted.exit_code(), 1);
    assert_eq!(links(&drifted), Some(vec!["second:rw".to_owned()]));
    drifted.validate_snapshot().unwrap();
    let baseline = Baseline::from_report(&drifted).unwrap();
    assert_eq!(
        serde_json::to_value(&baseline).unwrap()["schema_version"],
        4
    );
    // Recreating either container keeps the review; another source or mode reopens it.
    let recreated = inheriting("recreated-second:rw", &|actual| {
        actual[1]["Id"] = json!("recreated-app");
        actual[2]["Id"] = json!("recreated-second");
    });
    assert_eq!(new_warnings(&baseline, &recreated), 0);
    assert_eq!(
        new_warnings(&baseline, &inheriting("third-id", &unchanged)),
        1
    );
    assert_eq!(
        new_warnings(&baseline, &inheriting("second-id:ro", &unchanged)),
        1
    );
    // Another replica of the same service is another source.
    let replicas = |link: &str| {
        inheriting(link, &|actual| {
            let mut replica = actual[2].clone();
            replica["Id"] = json!("second-id-2");
            replica["Name"] = json!("/fixture-second-2");
            actual.as_array_mut().unwrap().push(replica);
        })
    };
    let first = replicas("second-id");
    assert_eq!(
        links(&first),
        Some(vec!["container:fixture-second-1:rw".to_owned()])
    );
    let first = Baseline::from_report(&first).unwrap();
    assert_eq!(new_warnings(&first, &replicas("second-id")), 0);
    assert_eq!(new_warnings(&first, &replicas("second-id-2")), 1);
    // A source outside the project that has no name is identified by its ID.
    let unnamed = |index: usize| {
        let link = actual[index]["Id"].as_str().unwrap().to_owned();
        inheriting(&link, &|actual| {
            actual[index]["Name"] = json!("");
            actual[index]["Config"]
                .as_object_mut()
                .unwrap()
                .remove("Labels");
            actual.as_array_mut().unwrap().remove(5 - index);
        })
    };
    let external = unnamed(2);
    assert_eq!(
        links(&external),
        Some(vec!["container:second-id:rw".to_owned()])
    );
    let external = Baseline::from_report(&external).unwrap();
    assert_eq!(new_warnings(&external, &unnamed(2)), 0);
    assert_eq!(new_warnings(&external, &unnamed(3)), 1);
    // A baseline saved before links were recorded keeps matching any of them.
    let mut legacy = serde_json::to_value(&baseline).unwrap();
    let saved = serde_json::from_value::<Baseline>(legacy.clone()).unwrap();
    assert_eq!(new_warnings(&saved, &drifted), 0);
    legacy["schema_version"] = json!(3);
    assert!(
        serde_json::from_value::<Baseline>(legacy.clone()).is_ok_and(|b| b.validate().is_err())
    );
    for container in legacy["services"][0]["context"]["observed_containers"]
        .as_array_mut()
        .unwrap()
    {
        container.as_object_mut().unwrap().remove("volumes_from");
    }
    let legacy: Baseline = serde_json::from_value(legacy).unwrap();
    assert_eq!(
        new_warnings(&legacy, &inheriting("third-id", &unchanged)),
        0
    );
}

#[test]
fn resolving_link_drift_keeps_the_review_of_an_image_mismatch() {
    let both = |link: &str| {
        let mut actual = containers();
        actual[1]["Image"] = json!("sha256:other");
        actual[1]["HostConfig"]["VolumesFrom"] = json!([link]);
        let mut configured = desired();
        configured["services"]["second"] = configured["services"]["source"].clone();
        let mut second = actual[0].clone();
        second["Id"] = json!("second-id");
        second["Name"] = json!("/fixture-second-1");
        second["Config"]["Labels"]["com.docker.compose.service"] = json!("second");
        actual.as_array_mut().unwrap().push(second);
        inspect(configured, Some(actual))
    };
    let targetless = |report: &Report| {
        report
            .findings
            .iter()
            .filter(|finding| finding.code == "VH005" && finding.target.is_none())
            .count()
    };
    let drifted = both("second-id");
    assert_eq!(targetless(&drifted), 2);
    let baseline = Baseline::from_report(&drifted).unwrap();
    // Both warnings share one allowance; fixing the link must not reopen the image review.
    let resolved = both("source-id");
    assert_eq!(targetless(&resolved), 1);
    let summary = baseline.apply(&resolved).unwrap();
    assert_eq!((summary.existing_warnings, summary.new_warnings), (1, 0));
}

#[test]
fn missing_images_do_not_hide_known_inherited_reference_changes() {
    let mut configured = desired();
    configured["services"]["other"] = configured["services"]["source"].clone();
    configured["services"]["app"]["image"] = json!("missing:1");
    let original = inspect(configured.clone(), None);
    configured["services"]["app"]["volumes_from"] = json!(["other"]);
    let changed = inspect(configured, None);
    assert!(!original.complete && !changed.complete);
    assert_eq!(
        serde_json::to_value(&app(&original).configured_mounts).unwrap(),
        serde_json::to_value(&app(&changed).configured_mounts).unwrap()
    );
    for (before, after, first, second) in [
        (&original, &changed, "source:rw", "other:rw"),
        (&changed, &original, "other:rw", "source:rw"),
    ] {
        let comparison = compare(before, after).unwrap();
        assert_eq!(comparison.exit_code(), 2);
        assert_eq!(comparison.changes.len(), 1);
        let change = &comparison.changes[0];
        assert_eq!(change.area, "service");
        assert_eq!(change.service, "app");
        assert_eq!(
            change.before.as_ref().unwrap()["volumes_from"],
            json!([first])
        );
        assert_eq!(
            change.after.as_ref().unwrap()["volumes_from"],
            json!([second])
        );
        assert!(change.before.as_ref().unwrap()["image_id"].is_null());
        assert!(change.after.as_ref().unwrap()["image_id"].is_null());
    }
    assert!(compare(&original, &original).unwrap().changes.is_empty());
}

#[test]
fn preflight_derives_recursive_configured_intent_without_deployed_containers() {
    for actual in [None, Some(json!([]))] {
        let report = inspect(desired(), actual);
        assert_eq!(
            report.exit_code(),
            0,
            "{}",
            serde_json::to_string(&report).unwrap()
        );
        report.validate_snapshot().unwrap();
        assert_eq!(app(&report).volumes_from, ["source:rw"]);
        let value = serde_json::to_value(app(&report)).unwrap();
        assert_eq!(value["configured_mounts"][1]["source"], "engine-data");
    }
    let mut configured = desired();
    configured["services"]["middle"] = json!({"image":"fixture:1","volumes_from":["source:ro"]});
    configured["services"]["app"]["volumes_from"] = json!(["middle:rw"]);
    let report = inspect(configured.clone(), None);
    assert_eq!(report.exit_code(), 0);
    let value = serde_json::to_value(app(&report)).unwrap();
    assert!(
        value["configured_mounts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|mount| mount["read_only"] == true)
    );
    configured["services"]["app"]["volumes"] =
        json!([{"type":"bind","source":"/override","target":"/data"}]);
    let report = inspect(configured, None);
    assert_eq!(report.exit_code(), 0);
    let value = serde_json::to_value(app(&report)).unwrap();
    assert_eq!(
        value["configured_mounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|mount| mount["target"] == "/data")
            .unwrap()["source"],
        "/override"
    );
}

#[test]
fn preflight_inheritance_preserves_anonymous_warnings_and_unresolved_sources() {
    let mut configured = desired();
    configured["services"]["source"]["volumes"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    let report = inspect(configured, None);
    assert_eq!(report.exit_code(), 1);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.code == "VH003" && finding.service.as_deref() == Some("app"))
    );
    for change in ["missing", "external", "cycle", "image", "subpath"] {
        let mut configured = desired();
        match change {
            "missing" => configured["services"]["app"]["volumes_from"] = json!(["missing"]),
            "external" => {
                configured["services"]["app"]["volumes_from"] = json!(["container:external"])
            }
            "cycle" => configured["services"]["source"]["volumes_from"] = json!(["app"]),
            "image" => configured["services"]["source"]["image"] = json!("unavailable"),
            "subpath" => {
                configured["services"]["source"]["volumes"][0]["volume"] =
                    json!({"subpath":"../escape"})
            }
            _ => unreachable!(),
        }
        let report = inspect(configured, None);
        assert_eq!(report.exit_code(), 2, "{change}");
        assert!(
            report.findings.iter().any(
                |finding| finding.code == "VH007" && finding.service.as_deref() == Some("app")
            ),
            "{change}"
        );
        assert!(
            !report.findings.iter().any(
                |finding| finding.code == "VH001" && finding.service.as_deref() == Some("app")
            ),
            "{change}"
        );
        report.validate_snapshot().unwrap();
        assert!(Baseline::from_report(&report).is_err());
    }
}

#[test]
fn desktop_metadata_normalizes_prefixed_inherited_source_declarations() {
    let mut configured = desired();
    configured["services"]["source"]["volumes"][1]["source"] = json!("/Users/fixture/child");
    let mut actual = containers();
    actual[0]["HostConfig"]["Binds"] = json!(["/host_mnt/Users/fixture/child:/bind:rw"]);
    for container in actual.as_array_mut().unwrap() {
        container["Mounts"][1]["Source"] = json!("/host_mnt/Users/fixture/child");
    }
    let configured: Compose = serde_json::from_value(configured).unwrap();
    let actual: Vec<Container> = serde_json::from_value(actual).unwrap();
    let images: Vec<Image> = serde_json::from_value(
        json!([{"Id":"sha256:fixture","RepoTags":["fixture:1"],"Config":{"Volumes":{"/data":{}}}}]),
    )
    .unwrap();
    let metadata: volhint::DaemonInfo =
        serde_json::from_value(json!({"OperatingSystem":"Docker Desktop"})).unwrap();
    let report =
        volhint::audit_with_daemon_info(&configured, &images, Some(&actual), Some(&metadata));
    assert_eq!(
        report.exit_code(),
        0,
        "{}",
        serde_json::to_string(&report).unwrap()
    );
    assert_eq!(
        app(&report).containers[0].mounts[1].source.as_deref(),
        Some("/Users/fixture/child")
    );
}

#[test]
fn desktop_metadata_keeps_inherited_sources_that_name_the_desktop_path() {
    let literal = "/host_mnt/Users/fixture/child";
    let mut configured = desired();
    configured["services"]["source"]["volumes"][1]["source"] = json!(literal);
    let mut actual = containers();
    actual[0]["HostConfig"]["Binds"] = json!([format!("{literal}:/bind:rw")]);
    for container in actual.as_array_mut().unwrap() {
        container["Mounts"][1]["Source"] = json!(literal);
    }
    let compose: Compose = serde_json::from_value(configured).unwrap();
    let images: Vec<Image> = serde_json::from_value(
        json!([{"Id":"sha256:fixture","RepoTags":["fixture:1"],"Config":{"Volumes":{"/data":{}}}}]),
    )
    .unwrap();
    let metadata: volhint::DaemonInfo =
        serde_json::from_value(json!({"OperatingSystem":"Docker Desktop"})).unwrap();
    let inspect = |actual: &Value| {
        let actual: Vec<Container> = serde_json::from_value(actual.clone()).unwrap();
        volhint::audit_with_daemon_info(&compose, &images, Some(&actual), Some(&metadata))
    };
    let report = inspect(&actual);
    assert_eq!(
        report.exit_code(),
        0,
        "{}",
        serde_json::to_string(&report).unwrap()
    );
    for service in &report.services {
        assert_eq!(
            service.containers[0].mounts[1].source.as_deref(),
            Some(literal),
            "{}",
            service.service
        );
    }
    report.validate_snapshot().unwrap();
    assert_eq!(compare(&report, &report).unwrap().exit_code(), 0);
    for container in actual.as_array_mut().unwrap() {
        container["Mounts"][1]["Source"] = json!("/host_mnt/Users/fixture/other");
    }
    assert!(
        inspect(&actual)
            .findings
            .iter()
            .any(|finding| finding.code == "VH005")
    );
}

#[test]
fn inherited_desktop_file_sources_keep_effective_declaration_identity() {
    for kind in ["secret", "config"] {
        for shape in ["short", "long", "last-reference", "volume-override"] {
            let literal = "/host_mnt/Users/fixture/entry";
            let target = if kind == "secret" && shape == "short" {
                "/run/secrets/entry"
            } else {
                "/entry"
            };
            let key = format!("{kind}s");
            let mut configured = desired();
            configured[&key] = json!({
                "entry":{"file":literal},
                "discarded":{"file":"/host_mnt/Users/fixture/discarded"}
            });
            configured["services"]["source"][&key] = match shape {
                "short" => json!(["entry"]),
                "last-reference" => json!([
                    {"source":"discarded","target":target},
                    {"source":"entry","target":target}
                ]),
                _ => json!([{"source":"entry","target":target}]),
            };
            if shape == "volume-override" {
                configured[&key]["entry"]["file"] = json!("/host_mnt/Users/fixture/discarded");
                configured["services"]["source"]["volumes"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"type":"bind","source":literal,"target":target,"read_only":true}));
            }
            let mut actual = containers();
            actual[0]["HostConfig"]["Mounts"]
                .as_array_mut()
                .unwrap()
                .push(json!({"Type":"bind","Source":literal,"Target":target,"ReadOnly":true}));
            for container in actual.as_array_mut().unwrap() {
                container["Mounts"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"Type":"bind","Source":literal,"Destination":target,"RW":false}));
            }
            let compose: Compose = serde_json::from_value(configured).unwrap();
            let images: Vec<Image> = serde_json::from_value(json!([{
                "Id":"sha256:fixture","RepoTags":["fixture:1"],
                "Config":{"Volumes":{"/data":{}}}
            }]))
            .unwrap();
            let metadata: volhint::DaemonInfo =
                serde_json::from_value(json!({"OperatingSystem":"Docker Desktop"})).unwrap();
            let inspect = |actual: &Value| {
                let actual: Vec<Container> = serde_json::from_value(actual.clone()).unwrap();
                volhint::audit_with_daemon_info(&compose, &images, Some(&actual), Some(&metadata))
            };
            let report = inspect(&actual);
            assert_eq!(report.exit_code(), 0, "{kind} {shape}");
            for service in &report.services {
                let mount = service.containers[0]
                    .mounts
                    .iter()
                    .find(|mount| mount.target == target)
                    .unwrap();
                assert_eq!(mount.source.as_deref(), Some(literal), "{kind} {shape}");
            }
            report.validate_snapshot().unwrap();
            actual[1]["Mounts"][2]["Source"] = json!("/Users/fixture/entry");
            let changed = inspect(&actual);
            assert_eq!(changed.exit_code(), 2, "{kind} {shape}");
            assert!(changed.findings.iter().any(|finding| {
                finding.code == "VH005"
                    && finding.service.as_deref() == Some("app")
                    && finding.target.as_deref() == Some(target)
            }));
        }
    }
}

#[test]
fn inherited_file_projections_share_the_report_byte_budget() {
    for (shape, count, bytes, references) in [
        ("file", 65, 1024 * 1024, 1),
        ("duplicate-file", 32, 256 * 1024, 9),
        ("discarded-bind", 65, 1024 * 1024, 0),
    ] {
        for exhaust in [false, true] {
            let path = format!("/host/{}", "x".repeat(bytes));
            let mut configured = json!({"name":"fixture","services":{
                "app":{"image":"fixture:1","volumes_from":[]},
                "source":{"image":"fixture:1","configs":vec!["entry"; references]}
            },"configs":{"entry":{"file":path}}});
            if shape == "discarded-bind" {
                configured["services"]["source"]["volumes"] = json!([
                    {"type":"bind","source":"/host/kept","target":"/entry"},
                    {"type":"bind","source":path,"target":"/entry"}
                ]);
            }
            let mut actual = Vec::new();
            for index in 0..if exhaust { count } else { 1 } {
                let id = format!("source-{index}");
                configured["services"]["app"]["volumes_from"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!(format!("container:{id}")));
                actual.push(json!({"Id":id,"Name":format!("/fixture-source-{index}"),
                    "Image":"sha256:fixture","Mounts":[],"HostConfig":{},
                    "Config":{"Labels":{"com.docker.compose.project":"fixture",
                                          "com.docker.compose.service":"source"}}}));
            }
            let compose: Compose = serde_json::from_value(configured).unwrap();
            let images: Vec<Image> = serde_json::from_value(json!([{
                "Id":"sha256:fixture","RepoTags":["fixture:1"],"Config":{}
            }]))
            .unwrap();
            let actual: Vec<Container> = serde_json::from_value(json!(actual)).unwrap();
            let report = audit(&compose, &images, Some(&actual));
            let limited = report.findings.iter().any(|finding| {
                finding.code == "VH006" && finding.message.contains("report resource limit")
            });
            assert_eq!(limited, exhaust, "{shape}");
            if exhaust {
                assert_eq!(report.exit_code(), 2, "{shape}");
                assert!(!report.complete);
            }
            report.validate_snapshot().unwrap();
        }
    }
}

#[test]
fn preflight_tmpfs_source_override_does_not_inherit_hidden_storage() {
    let mut configured = desired();
    configured["services"]["middle"] = json!({"image":"fixture:1",
        "volumes_from":["source"],"tmpfs":["/data"]});
    configured["services"]["app"]["volumes_from"] = json!(["middle"]);
    let report = inspect(configured, None);
    assert_eq!(report.exit_code(), 1);
    report.validate_snapshot().unwrap();
    let value = serde_json::to_value(app(&report)).unwrap();
    assert_eq!(value["configured_mounts"].as_array().unwrap().len(), 1);
    assert_eq!(value["configured_mounts"][0]["target"], "/bind");
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.code == "VH001" && finding.service.as_deref() == Some("app"))
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|finding| finding.code == "VH003" && finding.service.as_deref() == Some("app"))
    );
}

#[test]
fn unresolved_sources_do_not_hide_known_inherited_reference_changes() {
    for (first, second, canonical_first, canonical_second) in [
        ("source", "other", "source:rw", "other:rw"),
        (
            "container:/external:ro",
            "container:other:ro",
            "container:external:ro",
            "container:other:ro",
        ),
    ] {
        let mut configured = desired();
        configured["services"]["source"]["image"] = json!("missing:1");
        configured["services"]["other"] = configured["services"]["source"].clone();
        configured["services"]["app"]["volumes_from"] = json!([first]);
        let original = inspect(configured.clone(), None);
        configured["services"]["app"]["volumes_from"] = json!([second]);
        let changed = inspect(configured, None);
        for (report, reference) in [(&original, canonical_first), (&changed, canonical_second)] {
            assert_eq!(report.exit_code(), 2);
            assert_eq!(app(report).volumes_from, [reference]);
            assert!(app(report).configured_mounts.is_empty());
            assert!(report.findings.iter().any(
                |finding| finding.code == "VH007" && finding.service.as_deref() == Some("app")
            ));
            assert!(Baseline::from_report(report).is_err());
            report.validate_snapshot().unwrap();
        }
        let original: Report =
            serde_json::from_value(serde_json::to_value(original).unwrap()).unwrap();
        let changed: Report =
            serde_json::from_value(serde_json::to_value(changed).unwrap()).unwrap();
        for (before, after, first, second) in [
            (&original, &changed, canonical_first, canonical_second),
            (&changed, &original, canonical_second, canonical_first),
        ] {
            let comparison = compare(before, after).unwrap();
            assert_eq!(comparison.exit_code(), 2);
            assert_eq!(comparison.changes.len(), 1);
            let change = &comparison.changes[0];
            assert_eq!(change.area, "service");
            assert_eq!(change.service, "app");
            assert_eq!(
                change.before.as_ref().unwrap()["volumes_from"],
                json!([first])
            );
            assert_eq!(
                change.after.as_ref().unwrap()["volumes_from"],
                json!([second])
            );
        }
        assert!(compare(&original, &original).unwrap().changes.is_empty());
    }
}

#[test]
fn malformed_inherited_references_never_enter_saved_evidence() {
    for reference in [json!("source:bad"), json!("container:"), json!(17)] {
        let mut configured = desired();
        configured["services"]["app"]["volumes_from"] = json!([reference]);
        let report = inspect(configured, None);
        assert_eq!(report.exit_code(), 2);
        assert!(app(&report).volumes_from.is_empty());
        assert!(app(&report).configured_mounts.is_empty());
        report.validate_snapshot().unwrap();
        assert!(Baseline::from_report(&report).is_err());
    }
}
