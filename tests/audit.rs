use serde_json::{Value, json};
use volhint::{Compose, Container, Image, Report, audit};

fn inspect(compose: Value, containers: Option<Value>) -> Report {
    let compose: Compose = serde_json::from_value(compose).unwrap();
    let images: Vec<Image> = serde_json::from_str(include_str!("fixtures/images.json")).unwrap();
    let containers: Option<Vec<Container>> = containers.map(|v| serde_json::from_value(v).unwrap());
    audit(&compose, &images, containers.as_deref())
}

fn compose(volumes: Value) -> Value {
    json!({"name":"fixture", "services":{"db":{"image":"audit-fixture:1", "volumes":volumes}}, "volumes":{"db":{"name":"fixture_db"}}})
}

fn container(mounts: Value, host: Value) -> Value {
    json!([{"Id":"aaaaaaaaaaaa", "Name":"/fixture-db-1", "Image":"sha256:fixture", "Config":{"Labels":{"com.docker.compose.service":"db", "com.docker.compose.project":"fixture"}, "Volumes":{"/data/db":{}}}, "HostConfig":host, "Mounts":mounts}])
}

#[test]
fn desktop_bind_aliases_require_matching_declared_source_evidence() {
    for (source, observed) in [
        ("/", "/host_mnt"),
        ("/", "/host_mnt/"),
        ("/private/project/entry", "/host_mnt/private/project/entry"),
        (
            "/Users/example/project/entry",
            "/host_mnt/Users/example/project/entry",
        ),
        ("/Volumes/storage/entry", "/host_mnt/Volumes/storage/entry"),
        ("/tmp/entry", "/host_mnt/tmp/entry"),
        (
            "/var/folders/project/entry",
            "/host_mnt/var/folders/project/entry",
        ),
        (r"C:\work\entry", "/run/desktop/mnt/host/c/work/entry"),
        (r"C:\work\entry", "/run/desktop/mnt/host/C/work/entry"),
    ] {
        for kind in ["secret", "config", "bind"] {
            let mut desired = compose(json!([{"type":"volume","target":"/warning"}]));
            if kind == "bind" {
                desired["services"]["db"]["volumes"]
                    .as_array_mut()
                    .unwrap()
                    .push(
                        json!({"type":"bind","source":source,"target":"/data/db","read_only":true,
                        "bind":{"create_host_path":false}}),
                    );
            } else {
                let key = format!("{kind}s");
                desired["services"]["db"][&key] = json!([{"source":"entry","target":"/data/db"}]);
                desired[&key] = json!({"entry":{"file":source}});
            }
            let actual = container(
                json!([
                    {"Type":"bind","Source":observed,"Destination":"/data/db","RW":false},
                    {"Type":"volume","Name":"warning-cache","Destination":"/warning","RW":true}
                ]),
                json!({"Mounts":[
                    {"Type":"bind","Source":source,"Target":"/data/db","ReadOnly":true},
                    {"Type":"volume","Target":"/warning"}
                ]}),
            );
            let report = inspect(desired.clone(), Some(actual.clone()));
            assert!(report.complete, "{kind} {source}");
            assert_eq!(report.findings.len(), 1, "{kind} {source}");
            assert_eq!(report.findings[0].code, "VH003");
            assert_eq!(
                report.services[0].containers[0].mounts[0].source.as_deref(),
                Some(volhint::normalize_bind_source(source).unwrap().as_str())
            );
            let mut exact = actual.clone();
            exact[0]["Mounts"][0]["Source"] = json!(source);
            let exact = inspect(desired.clone(), Some(exact));
            assert_eq!(
                volhint::compare::compare(&report, &exact)
                    .unwrap()
                    .exit_code(),
                0
            );
            let summary = volhint::baseline::Baseline::from_report(&report)
                .unwrap()
                .apply(&exact)
                .unwrap();
            assert_eq!(summary.existing_warnings, 1);
            assert_eq!(summary.new_warnings, 0);
            let mut short = actual.clone();
            short[0]["HostConfig"]["Mounts"]
                .as_array_mut()
                .unwrap()
                .remove(0);
            short[0]["HostConfig"]["Binds"] = json!([format!("{source}:/data/db:ro")]);
            assert_eq!(inspect(desired.clone(), Some(short)).findings.len(), 1);
            for change in ["source", "mode", "missing", "conflicting"] {
                let mut changed = actual.clone();
                match change {
                    "source" => {
                        changed[0]["Mounts"][0]["Source"] = json!(format!("{observed}-different"))
                    }
                    "mode" => changed[0]["Mounts"][0]["RW"] = json!(true),
                    "missing" => {
                        changed[0]["HostConfig"]["Mounts"]
                            .as_array_mut()
                            .unwrap()
                            .remove(0);
                    }
                    "conflicting" => {
                        changed[0]["HostConfig"]["Binds"] = json!(["/other:/data/db:ro"])
                    }
                    _ => unreachable!(),
                }
                let changed = inspect(desired.clone(), Some(changed));
                assert!(
                    changed
                        .findings
                        .iter()
                        .any(|finding| finding.code == "VH005"),
                    "{kind} {source} {change}"
                );
            }
        }
    }
    let report = inspect(
        compose(json!([{"type":"bind","source":"/host_mnt/private/entry",
        "target":"/data/db","read_only":true}])),
        Some(container(
            json!([{"Type":"bind","Source":"/private/entry","Destination":"/data/db","RW":false}]),
            json!({"Mounts":[{"Type":"bind","Source":"/host_mnt/private/entry","Target":"/data/db"}]}),
        )),
    );
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.code == "VH005")
    );
}

#[test]
fn one_letter_volume_sources_are_not_windows_drive_prefixes() {
    for (bind, source, classification) in [
        ("x:/data/db", "x", "explicit_or_reused_volume"),
        ("d:/data/db:ro", "d", "explicit_or_reused_volume"),
        ("data:/data/db:ro", "data", "explicit_or_reused_volume"),
        ("1:/data/db", "1", "explicit_or_reused_volume"),
        ("/data/db", "anonymous", "anonymous_volume"),
        ("/data/db:ro", "anonymous", "anonymous_volume"),
    ] {
        let report = inspect(
            compose(json!([])),
            Some(container(
                json!([{"Type":"volume","Name":source,"Destination":"/data/db","RW":!bind.ends_with(":ro")}]),
                json!({"Binds":[bind]}),
            )),
        );
        assert!(report.complete, "{bind}");
        assert_eq!(
            report.services[0].containers[0].mounts[0].classification, classification,
            "{bind}"
        );
    }
}

#[test]
fn deployed_findings_identify_only_the_affected_replica() {
    let desired = compose(json!([{"type":"volume","source":"db","target":"/data/db"}]));
    let regular = container(
        json!([{"Type":"volume","Name":"fixture_db","Destination":"/data/db","RW":true}]),
        json!({}),
    )[0]
    .clone();
    for (field, value, message) in [
        ("/Image", json!("sha256:other"), "different image ID"),
        ("/Image", Value::Null, "Image evidence is missing"),
        ("/Mounts", Value::Null, "Mounts evidence is missing"),
        ("/Mounts", json!([]), "Configured mount is absent"),
        ("/Mounts/0/RW", Value::Null, "RW mode is missing"),
        ("/Mounts/0/Name", json!("other"), "differs from Compose"),
        (
            "/Mounts/0/Type",
            json!("unsupported"),
            "Unsupported observed mount type",
        ),
        (
            "/HostConfig",
            json!({"Mounts":[{"Target":"/data/db","VolumeOptions":{"Subpath":"child"}}]}),
            "Volume subpath options",
        ),
        (
            "/Mounts",
            json!([{"Type":"volume","Name":"extra","Destination":"/extra","RW":true}]),
            "cannot establish this volume's origin",
        ),
    ] {
        let mut changed = regular.clone();
        changed["Id"] = json!("replica-2");
        changed["Name"] = json!("/fixture-db-2");
        *changed.pointer_mut(field).unwrap() = value;
        let report = inspect(desired.clone(), Some(json!([regular.clone(), changed])));
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.message.contains(message)),
            "{field}: {message}"
        );
        assert!(
            report.findings.iter().all(|finding| {
                finding.service.as_deref() == Some("db")
                    && finding.container.as_deref() == Some("/fixture-db-2")
            }),
            "{field}: {message}"
        );
    }
}

#[test]
fn empty_container_names_fall_back_to_ids_and_service_findings_stay_service_wide() {
    let mut actual = container(
        json!([{"Type":"volume","Name":"anonymous","Destination":"/data/db","RW":true}]),
        json!({}),
    );
    actual[0]["Name"] = json!("");
    actual[0]["Image"] = json!("sha256:other");
    let report = inspect(
        compose(json!([{"type":"volume","target":"/data/db"}])),
        Some(actual),
    );
    assert_eq!(report.findings.len(), 2);
    assert_eq!(report.findings[0].code, "VH003");
    assert!(report.findings[0].container.is_none());
    assert_eq!(report.findings[1].code, "VH005");
    assert_eq!(
        report.findings[1].container.as_deref(),
        Some("aaaaaaaaaaaa")
    );
    assert!(report.validate_snapshot().is_ok());
}

#[test]
fn proven_compose_oneoffs_are_excluded_from_normal_replicas() {
    let desired = compose(json!([{"type":"volume","source":"db","target":"/data/db"}]));
    let regular = container(
        json!([{"Type":"volume","Name":"fixture_db","Destination":"/data/db","RW":true}]),
        json!({}),
    );
    for oneoff in ["True", "true", "TRUE"] {
        let mut task = container(
            json!([{"Type":"bind","Source":"/task","Destination":"/scratch","RW":false}]),
            json!({}),
        )[0]
        .clone();
        task["Id"] = json!("task-1");
        task["Image"] = json!("sha256:other");
        task["Config"]["Labels"]["com.docker.compose.oneoff"] = json!(oneoff);
        let report = inspect(
            desired.clone(),
            Some(json!([regular[0].clone(), task.clone()])),
        );
        assert_eq!(report.exit_code(), 0);
        assert!(report.findings.is_empty());
        assert_eq!(report.services[0].containers.len(), 1);
        assert_eq!(report.services[0].containers[0].id, "aaaaaaaaaaaa");
        let only_task = inspect(desired.clone(), Some(json!([task])));
        assert_eq!(only_task.exit_code(), 0);
        assert!(only_task.services[0].containers.is_empty());
    }
}

#[test]
fn missing_false_or_unrecognized_oneoff_labels_keep_container_evidence() {
    let desired = compose(json!([{"type":"volume","source":"db","target":"/data/db"}]));
    for oneoff in [
        None,
        Some("False"),
        Some("false"),
        Some("unknown"),
        Some("1"),
    ] {
        let mut actual = container(
            json!([{"Type":"bind","Source":"/task","Destination":"/scratch","RW":false}]),
            json!({}),
        );
        if let Some(oneoff) = oneoff {
            actual[0]["Config"]["Labels"]["com.docker.compose.oneoff"] = json!(oneoff);
        }
        let report = inspect(desired.clone(), Some(actual));
        assert_eq!(report.exit_code(), 2, "{oneoff:?}");
        assert_eq!(report.services[0].containers.len(), 1);
        assert!(report.findings.iter().any(
            |finding| finding.code == "VH006" && finding.target.as_deref() == Some("/scratch")
        ));
    }
}

#[test]
fn oneoff_labels_cannot_bypass_offline_project_association() {
    let desired = compose(json!([{"type":"volume","source":"db","target":"/data/db"}]));
    for (field, replacement) in [
        ("com.docker.compose.project", json!("foreign")),
        ("com.docker.compose.service", json!("foreign")),
        ("com.docker.compose.project", Value::Null),
        ("com.docker.compose.service", Value::Null),
    ] {
        let mut actual = container(json!([]), json!({}));
        actual[0]["Config"]["Labels"]["com.docker.compose.oneoff"] = json!("True");
        if replacement.is_null() {
            actual[0]["Config"]["Labels"]
                .as_object_mut()
                .unwrap()
                .remove(field);
        } else {
            actual[0]["Config"]["Labels"][field] = replacement;
        }
        let report = inspect(desired.clone(), Some(actual));
        assert_eq!(report.exit_code(), 2);
        assert!(report.services[0].containers.is_empty());
        assert_eq!(report.findings.len(), 1);
        assert_eq!(
            report.findings[0].container.as_deref(),
            Some("/fixture-db-1")
        );
        assert!(report.validate_snapshot().is_ok());
        assert!(
            report.findings[0]
                .message
                .contains("could not be associated")
        );
    }
}

#[test]
fn shadowed_parent_fixture_reports_the_implicit_child() {
    let compose: Compose =
        serde_json::from_str(include_str!("fixtures/shadowed-compose.json")).unwrap();
    let images: Vec<Image> = serde_json::from_str(include_str!("fixtures/images.json")).unwrap();
    let containers: Vec<Container> =
        serde_json::from_str(include_str!("fixtures/shadowed-containers.json")).unwrap();
    let report = audit(&compose, &images, Some(&containers));
    assert_eq!(report.exit_code(), 1);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].code, "VH002");
    assert_eq!(
        report.services[0].containers[0].mounts[1].classification,
        "anonymous_volume"
    );
}

#[test]
fn exact_named_and_bind_mounts_are_controls() {
    for mount in [
        json!({"type":"volume","source":"db","target":"/data/db"}),
        json!({"type":"bind","source":"/host/db","target":"/data/db"}),
    ] {
        let report = inspect(compose(json!([mount])), None);
        assert_eq!(report.exit_code(), 0);
        assert!(report.findings.is_empty());
    }
}

#[test]
fn explicit_anonymous_is_a_warning_but_exact_tmpfs_is_an_intentional_control() {
    let anonymous = inspect(
        compose(json!([{"type":"volume","target":"/data/db"}])),
        None,
    );
    assert_eq!(anonymous.exit_code(), 1);
    assert_eq!(anonymous.findings[0].code, "VH003");
    let tmpfs = inspect(compose(json!([{"type":"tmpfs","target":"/data/db"}])), None);
    assert_eq!(tmpfs.exit_code(), 0);
    assert_eq!(tmpfs.findings[0].level, "info");
}

#[test]
fn distinct_path_prefixes_are_not_parent_mounts() {
    let report = inspect(
        compose(json!([{"type":"bind","source":"/host","target":"/database"}])),
        None,
    );
    assert_eq!(report.findings[0].code, "VH001");
    assert!(!report.findings.iter().any(|f| f.code == "VH002"));
}

#[test]
fn uncovered_image_volumes_name_one_configured_child_at_a_component_boundary() {
    for (path, targets, child) in [
        (
            "/var/lib/postgresql",
            vec!["/var/lib/postgresql/data"],
            Some("/var/lib/postgresql/data"),
        ),
        (
            "/data",
            vec!["/data-a", "/data/z", "/data/a/nested"],
            Some("/data/a/nested"),
        ),
        ("/", vec!["/z", "/a/data"], Some("/a/data")),
        ("/data", vec!["/database", "/data-a"], None),
        ("/data", vec!["/data-a", "/elsewhere/child"], None),
    ] {
        for targets in [targets.clone(), targets.into_iter().rev().collect()] {
            let mounts: Vec<_> = targets
                .iter()
                .map(|target| json!({"type":"bind", "source":"/host", "target":target}))
                .collect();
            let desired = serde_json::from_value(compose(json!(mounts))).unwrap();
            let images: Vec<Image> = serde_json::from_value(json!([
                {"RepoTags":["audit-fixture:1"], "Config":{"Volumes":{path:{}}}}
            ]))
            .unwrap();
            let report = audit(&desired, &images, None);
            assert_eq!(report.findings.len(), 1);
            let finding = &report.findings[0];
            assert_eq!(finding.code, "VH001");
            assert_eq!(finding.target.as_deref(), Some(path));
            if let Some(child) = child {
                assert!(
                    finding
                        .message
                        .contains(&format!("bind mount at {child} is below"))
                );
                assert_eq!(finding.message.matches("is below this volume").count(), 1);
            } else {
                assert!(!finding.message.contains("is below this volume"));
            }
        }
    }
}

#[test]
fn image_indexes_preserve_aliases_and_first_matching_inspection() {
    let images: Vec<Image> = serde_json::from_value(json!([
        {"Id":"sha256:first", "RepoTags":["redis:7", "sha256:conflict", "odd-id:latest"],
         "RepoDigests":["redis@sha256:digest"], "Config":{"Volumes":{"/first":{}}}},
        {"Id":"sha256:conflict", "RepoTags":["docker.io/library/redis:7", "busybox:latest"],
         "Config":{"Volumes":{"/second":{}}}},
        {"Id":"odd-id", "Config":{"Volumes":{"/third":{}}}},
        {"Id":"raw-id", "Config":{"Volumes":{"/fourth":{}}}}
    ]))
    .unwrap();
    for (reference, target) in [
        ("sha256:first", "/first"),
        ("index.docker.io/redis:7", "/first"),
        ("redis:7@sha256:digest", "/first"),
        ("sha256:conflict", "/first"),
        ("odd-id", "/first"),
        ("busybox", "/second"),
        ("raw-id", "/fourth"),
    ] {
        let desired =
            serde_json::from_value(json!({"services":{"app":{"image":reference}}})).unwrap();
        let report = audit(&desired, &images, None);
        assert_eq!(
            report.services[0].image_volumes.as_deref(),
            Some(&[target.to_owned()][..]),
            "{reference}"
        );
    }
}

#[test]
fn image_id_references_accept_full_ids_and_unique_prefixes() {
    let hex = format!("abcd{}", "1".repeat(60));
    let images: Vec<Image> = serde_json::from_value(json!([
        {"Id":format!("sha256:{hex}"), "Config":{"Volumes":{}}}
    ]))
    .unwrap();
    for reference in [
        hex.clone(),
        format!("sha256:{hex}"),
        hex[..4].to_owned(),
        hex[..12].to_owned(),
        hex[..63].to_owned(),
        format!("sha256:{}", &hex[..4]),
        format!("sha256:{}", &hex[..12]),
        format!("sha256:{}", &hex[..63]),
    ] {
        let desired =
            serde_json::from_value(json!({"services":{"app":{"image":reference}}})).unwrap();
        let report = audit(&desired, &images, None);
        assert_eq!(report.exit_code(), 0, "{reference}");
        assert!(report.complete, "{reference}");
    }
    for reference in ["abc", "sha256:abc", "ABCD", "abcg", "abcd/other"] {
        let desired =
            serde_json::from_value(json!({"services":{"app":{"image":reference}}})).unwrap();
        let report = audit(&desired, &images, None);
        assert_eq!(report.exit_code(), 2, "{reference}");
        assert!(!report.complete, "{reference}");
    }
}

#[test]
fn image_id_resolution_uses_names_before_prefixes_and_full_ids_before_names() {
    let hex = format!("abcd{}", "1".repeat(60));
    let id = json!({"Id":format!("sha256:{hex}"), "Config":{"Volumes":{"/id":{}}}});
    let tag = json!({"Id":format!("sha256:{}", "f".repeat(64)), "RepoTags":[
        "docker.io/library/abcd:latest", "docker.io/library/sha256:abcd",
        format!("docker.io/library/{hex}:latest"), format!("docker.io/library/sha256:{hex}")
    ], "Config":{"Volumes":{"/tag":{}}}});
    let other =
        json!({"Id":format!("sha256:abcd{}", "2".repeat(60)), "Config":{"Volumes":{"/other":{}}}});
    for values in [
        json!([id.clone(), tag.clone(), other.clone()]),
        json!([tag.clone(), other, id]),
    ] {
        let images: Vec<Image> = serde_json::from_value(values).unwrap();
        for (reference, target) in [
            ("abcd".to_owned(), "/tag"),
            ("sha256:abcd".to_owned(), "/tag"),
            ("index.docker.io/library/abcd".to_owned(), "/tag"),
            (format!("{hex}:latest"), "/tag"),
            (hex.clone(), "/id"),
            (format!("sha256:{hex}"), "/id"),
        ] {
            let desired =
                serde_json::from_value(json!({"services":{"app":{"image":reference}}})).unwrap();
            let report = audit(&desired, &images, None);
            assert_eq!(
                report.services[0].image_volumes.as_deref(),
                Some(&[target.to_owned()][..]),
                "{reference}"
            );
        }
    }
    let images: Vec<Image> = serde_json::from_value(json!([tag])).unwrap();
    for reference in [hex.clone(), format!("sha256:{hex}")] {
        let desired =
            serde_json::from_value(json!({"services":{"app":{"image":reference}}})).unwrap();
        assert_eq!(audit(&desired, &images, None).exit_code(), 2);
    }
}

#[test]
fn image_id_prefixes_require_one_distinct_id_not_one_inspection() {
    let first_hex = format!("abcd00000000{}", "1".repeat(52));
    let first = json!({"Id":format!("sha256:{first_hex}"), "RepoTags":["one:latest"], "Config":{"Volumes":{}}});
    let mut alias = first.clone();
    alias["RepoTags"] = json!(["another:latest"]);
    let second =
        json!({"Id":format!("sha256:abcd00000000{}", "2".repeat(52)), "Config":{"Volumes":{}}});
    for (values, exit_code) in [
        (json!([first.clone(), alias.clone()]), 0),
        (json!([first, alias, second]), 2),
    ] {
        let images: Vec<Image> = serde_json::from_value(values).unwrap();
        for reference in ["abcd", "sha256:abcd", "abcd00000000", "sha256:abcd00000000"] {
            let desired =
                serde_json::from_value(json!({"services":{"app":{"image":reference}}})).unwrap();
            let report = audit(&desired, &images, None);
            assert_eq!(report.exit_code(), exit_code, "{reference}");
            assert_eq!(report.complete, exit_code == 0, "{reference}");
        }
        let desired =
            serde_json::from_value(json!({"services":{"app":{"image":&first_hex[..13]}}})).unwrap();
        assert_eq!(audit(&desired, &images, None).exit_code(), 0);
    }
}

#[test]
fn image_volumes_use_the_nearest_component_ancestor_and_exact_mounts() {
    let desired = serde_json::from_value(compose(json!([
        {"type":"bind","source":"/host/root","target":"/"},
        {"type":"bind","source":"/host/data","target":"//data/"},
        {"type":"tmpfs","target":"/data/db"}
    ])))
    .unwrap();
    let images: Vec<Image> = serde_json::from_value(json!([
        {"RepoTags":["audit-fixture:1"], "Config":{"Volumes":{
            "/":{}, "/data":{}, "/data/db/log":{}, "/database":{}
        }}}
    ]))
    .unwrap();
    let report = audit(&desired, &images, None);
    let findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.code == "VH002")
        .collect();
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].target.as_deref(), Some("/data/db/log"));
    assert!(findings[0].message.contains("tmpfs mount at /data/db."));
    assert_eq!(findings[1].target.as_deref(), Some("/database"));
    assert!(findings[1].message.contains("bind mount at /."));
    assert!(!report.findings.iter().any(|f| f.code == "VH001"));
}

#[test]
fn image_volume_ancestors_skip_sibling_mounts_at_component_boundaries() {
    for (targets, path, parent) in [
        (
            vec!["/data", "/data/db-a", "/data/db/log-a"],
            "/data/db/log/cache",
            Some("/data"),
        ),
        (
            vec!["/data", "/data/db", "/data/db-a"],
            "/data/db/log",
            Some("/data/db"),
        ),
        (vec!["/", "/data-a"], "/data/db", Some("/")),
        (vec!["/data", "/data/è"], "/data/é/log", Some("/data")),
        (vec!["/data/è"], "/data/é/log", None),
        (vec!["/database"], "/data/db", None),
        (vec!["/data/db/child"], "/data/db", None),
    ] {
        let mounts: Vec<_> = targets
            .iter()
            .map(|target| json!({"type":"bind", "source":"/host", "target":target}))
            .collect();
        let desired = serde_json::from_value(compose(json!(mounts))).unwrap();
        let images: Vec<Image> = serde_json::from_value(json!([
            {"RepoTags":["audit-fixture:1"], "Config":{"Volumes":{path:{}}}}
        ]))
        .unwrap();
        let report = audit(&desired, &images, None);
        assert_eq!(report.findings.len(), 1, "{targets:?}: {path}");
        let finding = &report.findings[0];
        assert_eq!(finding.target.as_deref(), Some(path));
        if let Some(parent) = parent {
            assert_eq!(finding.code, "VH002");
            assert!(
                finding
                    .message
                    .contains(&format!("bind mount at {parent}."))
            );
        } else {
            assert_eq!(finding.code, "VH001");
        }
    }
}

#[test]
fn image_volume_ancestors_handle_deep_paths_with_long_sibling_mounts() {
    let common = "/dir".repeat(400_000);
    let path = format!("{common}/y");
    let desired = serde_json::from_value(compose(json!([
        {"type":"bind", "source":"/host", "target":"/dir"},
        {"type":"bind", "source":"/host", "target":format!("{common}/x")}
    ])))
    .unwrap();
    let images: Vec<Image> = serde_json::from_value(json!([
        {"RepoTags":["audit-fixture:1"], "Config":{"Volumes":{&path:{}}}}
    ]))
    .unwrap();
    let report = audit(&desired, &images, None);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].code, "VH002");
    assert_eq!(report.findings[0].target.as_deref(), Some(path.as_str()));
    assert!(report.findings[0].message.contains("bind mount at /dir."));
}

#[test]
fn origin_indexes_normalize_targets_and_keep_first_raw_evidence_precedence() {
    for (target, host, classification) in [
        (
            "/data/db",
            json!({"Mounts":[{"Target":"/data/db"},{"Target":"/data/db","Source":"explicit"}], "Binds":["named:/data/db"]}),
            "anonymous_volume",
        ),
        (
            "/data/db",
            json!({"Binds":["/data/db", "named:/data/db"]}),
            "anonymous_volume",
        ),
        (
            "/data/db",
            json!({"Binds":["named:/data/db", "/data/db"]}),
            "explicit_or_reused_volume",
        ),
        (
            "/data/db",
            json!({"VolumesFrom":["other"]}),
            "volume_origin_unknown",
        ),
        (
            "//data//db/",
            json!({"Mounts":[{"Target":"/data/db"}]}),
            "anonymous_volume",
        ),
    ] {
        let actual = container(
            json!([{"Type":"volume","Name":"storage","Destination":target,"RW":true}]),
            host,
        );
        let report = inspect(compose(json!([])), Some(actual));
        assert_eq!(
            report.services[0].containers[0].mounts[0].classification, classification,
            "{target}"
        );
    }
}

#[test]
fn direct_volume_origins_use_normalized_creation_and_observed_targets() {
    for target in ["/data/db", "/data/db/", "//data//db/"] {
        for observed in ["/data/db", "/data/db/", "//data//db/"] {
            for use_bind in [false, true] {
                for (volumes, source, classification) in [
                    (json!([]), None, "anonymous_volume"),
                    (
                        json!([{"type":"volume","target":"/data/db"}]),
                        None,
                        "anonymous_volume",
                    ),
                    (
                        json!([{"type":"volume","target":"/data/db"}]),
                        Some("fixture_db"),
                        "explicit_or_reused_volume",
                    ),
                    (
                        json!([{"type":"volume","source":"db","target":"/data/db"}]),
                        Some("fixture_db"),
                        "named_volume",
                    ),
                ] {
                    let host = if use_bind {
                        json!({"Binds":[source.map_or_else(|| target.to_owned(), |source| format!("{source}:{target}:rw"))]})
                    } else {
                        json!({"Mounts":[{"Type":"volume","Source":source,"Target":target}]})
                    };
                    let actual = container(
                        json!([{"Type":"volume","Name":"fixture_db","Destination":observed,"RW":true}]),
                        host,
                    );
                    let report = inspect(compose(volumes), Some(actual));
                    assert!(
                        report.complete,
                        "{target} {observed} {use_bind} {classification}: {}",
                        serde_json::to_string(&report).unwrap()
                    );
                    assert_eq!(
                        report.services[0].containers[0].mounts[0].classification,
                        classification
                    );
                    assert_eq!(
                        report.exit_code(),
                        i32::from(classification != "named_volume")
                    );
                }
            }
        }
    }
}

#[test]
fn conflicting_direct_alias_origins_and_missing_creation_evidence_remain_unknown() {
    for named in [false, true] {
        let desired = compose(if named {
            json!([{"type":"volume","source":"db","target":"/data/db"}])
        } else {
            json!([])
        });
        for target in ["/data/db/", "//data//db/"] {
            for host in [
                json!({"Mounts":[{"Target":"/data/db"},{"Target":target,"Source":"fixture_db"}]}),
                json!({"Mounts":[{"Target":"/data/db","Source":"fixture_db"},{"Target":target}]}),
                json!({"Mounts":[{"Target":"/data/db"}],"Binds":[format!("fixture_db:{target}:rw")]}),
                Value::Null,
            ] {
                let named_without_creation_metadata = named && host.is_null();
                let actual = container(
                    json!([{"Type":"volume","Name":"fixture_db","Destination":target,"RW":true}]),
                    host,
                );
                let report = inspect(desired.clone(), Some(actual));
                if named_without_creation_metadata {
                    assert_eq!(report.exit_code(), 0);
                    assert!(report.complete);
                    assert_eq!(
                        report.services[0].containers[0].mounts[0].classification,
                        "named_volume"
                    );
                    continue;
                }
                assert_eq!(report.exit_code(), 2);
                assert!(!report.complete);
                assert_eq!(
                    report.services[0].containers[0].mounts[0].classification,
                    "volume_origin_unknown"
                );
            }
        }
    }
}

#[test]
fn missing_image_build_only_and_inheritance_are_incomplete() {
    let value = compose(json!([]));
    let config: Compose = serde_json::from_value(value).unwrap();
    assert_eq!(audit(&config, &[], None).exit_code(), 2);
    let report = inspect(
        json!({"services":{"db":{"build":{"context":"/tmp/build"}}}}),
        None,
    );
    assert_eq!(report.exit_code(), 2);
    let mut value = compose(json!([]));
    value["services"]["db"]["volumes_from"] = json!(["service:other"]);
    assert_eq!(inspect(value, None).exit_code(), 2);
}

#[test]
fn image_volume_aliases_do_not_hide_invalid_declarations() {
    let desired = serde_json::from_value(compose(json!([]))).unwrap();
    let images: Vec<Image> = serde_json::from_value(json!([{
        "Id":"sha256:fixture", "RepoTags":["audit-fixture:1"],
        "Config":{"Volumes":{"/data":{}, "/data/":{}, "/data/../other":{}, "relative":{}}}
    }]))
    .unwrap();
    let report = audit(&desired, &images, None);
    assert_eq!(report.exit_code(), 2);
    assert!(!report.complete);
    assert_eq!(
        report.services[0].image_volumes.as_deref(),
        Some(&["/data".to_owned()][..])
    );
    for target in ["/data/../other", "relative"] {
        assert!(report.findings.iter().any(|finding| {
            finding.code == "VH007" && finding.target.as_deref() == Some(target)
        }));
    }
    assert_eq!(
        report.findings.iter().filter(|f| f.code == "VH001").count(),
        1
    );
}

#[test]
fn ambiguous_paths_and_unsupported_mounts_are_incomplete() {
    for mount in [
        json!({"type":"bind","source":"/host","target":"/data/../data/db"}),
        json!({"type":"bind","source":"relative","target":"/data/db"}),
        json!({"type":"image","source":"other:1","target":"/data/db"}),
    ] {
        assert_eq!(inspect(compose(json!([mount])), None).exit_code(), 2);
    }
}

#[test]
fn actual_wrong_source_type_mode_or_missing_mount_is_reported() {
    let desired = compose(json!([{"type":"volume","source":"db","target":"/data/db"}]));
    for actual in [
        json!([]),
        json!([{"Type":"volume","Name":"wrong","Destination":"/data/db","RW":true}]),
        json!([{"Type":"bind","Source":"/host","Destination":"/data/db","RW":true}]),
        json!([{"Type":"volume","Name":"fixture_db","Destination":"/data/db","RW":false}]),
    ] {
        let report = inspect(desired.clone(), Some(container(actual, json!({}))));
        assert_eq!(report.exit_code(), 1);
        assert!(report.findings.iter().any(|f| f.code == "VH005"));
    }
}

#[test]
fn another_mount_at_an_uncovered_image_volume_is_drift() {
    let desired = json!({"name":"fixture","services":{"db":{"image":"audit-fixture:1"}}});
    let drift = |report: &Report| {
        report
            .findings
            .iter()
            .filter(|f| f.code == "VH005" && f.target.as_deref() == Some("/data/db"))
            .count()
    };
    for (mount, host) in [
        (
            json!({"Type":"bind","Source":"/host/db","Destination":"/data/db","RW":true}),
            json!({"Binds":["/host/db:/data/db:rw"]}),
        ),
        // Docker lists a `--tmpfs` mount only in HostConfig.
        (Value::Null, json!({"Tmpfs":{"/data/db":""}})),
        (
            json!({"Type":"volume","Name":"kept","Destination":"/data/db","RW":false}),
            json!({"Binds":["kept:/data/db:ro"]}),
        ),
        (
            json!({"Type":"volume","Name":"kept","Destination":"/data/db","RW":true}),
            json!({"Mounts":[{"Type":"volume","Source":"kept","Target":"/data/db",
                "VolumeOptions":{"Subpath":"part"}}]}),
        ),
    ] {
        let mounts = if mount.is_null() {
            json!([])
        } else {
            json!([mount])
        };
        let report = inspect(desired.clone(), Some(container(mounts, host)));
        assert_eq!(report.exit_code(), 1, "{:?}", report.findings.len());
        assert_eq!(drift(&report), 1);
        assert!(report.findings.iter().any(|f| f.code == "VH001"));
    }
    // The volumes Docker and Compose create or reuse here are what Compose asked for.
    for (name, host) in [
        ("anonymous", json!({})),
        ("reused", json!({"Binds":["reused:/data/db:rw"]})),
    ] {
        let mut actual = container(
            json!([{"Type":"volume","Name":name,"Destination":"/data/db","RW":true}]),
            host,
        );
        actual[0]["Config"]["Volumes"] = json!({"/data/db":{}});
        let report = inspect(desired.clone(), Some(actual));
        assert_eq!((report.exit_code(), drift(&report)), (1, 0));
    }
    // Unresolved inheritance leaves the intent at this path unknown.
    let mut inheriting = desired.clone();
    inheriting["services"]["db"]["volumes_from"] = json!(["missing"]);
    let report = inspect(
        inheriting,
        Some(container(
            json!([{"Type":"bind","Source":"/host/db","Destination":"/data/db","RW":true}]),
            json!({"Binds":["/host/db:/data/db:rw"]}),
        )),
    );
    assert_eq!((report.exit_code(), drift(&report)), (2, 0));
    // A mount Compose does configure is compared by the existing check alone.
    let report = inspect(
        compose(json!([{"type":"bind","source":"/host/db","target":"/data/db"}])),
        Some(container(
            json!([{"Type":"bind","Source":"/host/db","Destination":"/data/db","RW":true}]),
            json!({"Binds":["/host/db:/data/db:rw"]}),
        )),
    );
    assert_eq!((report.exit_code(), drift(&report)), (0, 0));
}

#[test]
fn missing_or_empty_container_image_identity_is_incomplete() {
    let desired = compose(json!([{"type":"volume","source":"db","target":"/data/db"}]));
    for image in [None, Some(Value::Null), Some(json!(""))] {
        let mut actual = container(
            json!([{"Type":"volume","Name":"fixture_db","Destination":"/data/db","RW":true}]),
            json!({}),
        );
        actual[0].as_object_mut().unwrap().remove("Image");
        if let Some(image) = image {
            actual[0]["Image"] = image;
        }
        let report = inspect(desired.clone(), Some(actual));
        assert!(!report.complete);
        assert_eq!(report.exit_code(), 2);
        assert!(report.findings.iter().any(|f| {
            f.code == "VH006" && f.level == "unknown" && f.service.as_deref() == Some("db")
        }));
        assert!(!report.findings.iter().any(|f| f.code == "VH005"));
    }
}

#[test]
fn missing_or_empty_target_image_identity_is_incomplete_only_for_deployed_comparison() {
    let desired: Compose = serde_json::from_value(compose(
        json!([{"type":"volume","source":"db","target":"/data/db"}]),
    ))
    .unwrap();
    let containers: Vec<Container> = serde_json::from_value(container(
        json!([{"Type":"volume","Name":"fixture_db","Destination":"/data/db","RW":true}]),
        json!({}),
    ))
    .unwrap();
    for id in [None, Some(String::new())] {
        let mut images: Vec<Image> =
            serde_json::from_str(include_str!("fixtures/images.json")).unwrap();
        images[0].id = id;
        let report = audit(&desired, &images, Some(&containers));
        assert!(!report.complete);
        assert_eq!(report.exit_code(), 2);
        assert!(report.findings.iter().any(|f| {
            f.code == "VH006" && f.level == "unknown" && f.service.as_deref() == Some("db")
        }));
        assert!(!report.findings.iter().any(|f| f.code == "VH005"));
        for containers in [None, Some(&[][..])] {
            let report = audit(&desired, &images, containers);
            assert!(report.complete);
            assert_eq!(report.exit_code(), 0);
            assert!(report.findings.is_empty());
        }
    }
}

#[test]
fn known_container_image_identities_are_compared() {
    let desired = compose(json!([{"type":"volume","source":"db","target":"/data/db"}]));
    for (image, exit_code) in [("sha256:fixture", 0), ("sha256:other", 1)] {
        let mut actual = container(
            json!([{"Type":"volume","Name":"fixture_db","Destination":"/data/db","RW":true}]),
            json!({}),
        );
        actual[0]["Image"] = json!(image);
        let report = inspect(desired.clone(), Some(actual));
        assert!(report.complete);
        assert_eq!(report.exit_code(), exit_code);
        assert_eq!(
            report.findings.iter().any(|f| f.code == "VH005"),
            exit_code == 1
        );
    }
}

#[test]
fn duplicate_observed_targets_are_incomplete_after_normalization() {
    let desired = compose(json!([{"type":"bind","source":"/host/db","target":"/data/db"}]));
    for (target, source) in [
        ("/data/db", "/host/db"),
        ("/data/db", "/wrong"),
        ("//data///db/", "/wrong"),
    ] {
        let actual = container(
            json!([
                {"Type":"bind","Source":"/host/db","Destination":"/data/db","RW":true},
                {"Type":"bind","Source":source,"Destination":target,"RW":true}
            ]),
            json!({}),
        );
        let report = inspect(desired.clone(), Some(actual));
        assert_eq!(report.exit_code(), 2, "{target} from {source}");
        assert!(!report.complete);
        assert!(report.findings.iter().any(|f| {
            f.code == "VH007"
                && f.level == "unknown"
                && f.target.as_deref() == Some("/data/db")
                && f.message.contains("Duplicate observed mount target")
        }));
    }
}

#[test]
fn distinct_observed_targets_are_not_duplicates() {
    let desired = compose(json!([
        {"type":"bind","source":"/host/db","target":"/data/db"},
        {"type":"bind","source":"/host/other","target":"/data/other"}
    ]));
    let actual = container(
        json!([
            {"Type":"bind","Source":"/host/db","Destination":"//data//db/","RW":true},
            {"Type":"bind","Source":"/host/other","Destination":"/data/other","RW":true}
        ]),
        json!({}),
    );
    let report = inspect(desired, Some(actual));
    assert_eq!(report.exit_code(), 0);
    assert!(report.complete);
}

#[test]
fn named_volume_with_hex_name_is_never_classified_by_its_shape() {
    let source = "a".repeat(64);
    let mut desired = compose(json!([{"type":"volume","source":"db","target":"/data/db"}]));
    desired["volumes"]["db"]["name"] = json!(source);
    let actual = container(
        json!([{"Type":"volume","Name":source,"Destination":"/data/db","RW":true}]),
        json!({"Mounts":[{"Source":source,"Target":"/data/db"}]}),
    );
    let report = inspect(desired, Some(actual));
    assert_eq!(report.exit_code(), 0);
    assert_eq!(
        report.services[0].containers[0].mounts[0].classification,
        "named_volume"
    );
}

#[test]
fn configured_named_volume_does_not_override_a_different_deployed_origin() {
    let desired = compose(json!([{"type":"volume","source":"db","target":"/data/db"}]));
    for (host, classification) in [
        (json!({}), "anonymous_volume"),
        (
            json!({"Mounts":[{"Type":"volume","Source":"old-storage","Target":"/data/db"}]}),
            "explicit_or_reused_volume",
        ),
        (Value::Null, "volume_origin_unknown"),
    ] {
        let actual = container(
            json!([{"Type":"volume","Name":"old-storage","Destination":"/data/db","RW":true}]),
            host,
        );
        let report = inspect(desired.clone(), Some(actual));
        assert_eq!(
            report.services[0].containers[0].mounts[0].classification,
            classification
        );
        assert!(report.findings.iter().any(|f| f.code == "VH005"));
        assert_eq!(report.complete, classification != "volume_origin_unknown");
        assert_eq!(
            report.findings.iter().any(|f| f.code == "VH003"),
            classification == "anonymous_volume"
        );
    }
}

#[test]
fn named_volume_classification_requires_a_resolved_engine_name() {
    let mut desired = compose(json!([{"type":"volume","source":"db","target":"/data/db"}]));
    desired["volumes"] = json!({});
    let actual = container(
        json!([{"Type":"volume","Name":"fixture_db","Destination":"/data/db","RW":true}]),
        json!({"Binds":["fixture_db:/data/db:rw"]}),
    );
    let report = inspect(desired, Some(actual));
    assert_eq!(report.exit_code(), 2);
    assert_eq!(
        report.services[0].containers[0].mounts[0].classification,
        "explicit_or_reused_volume"
    );
    assert!(!report.findings.iter().any(|f| f.code == "VH003"));
}

#[test]
fn proven_anonymous_volumes_warn_with_missing_or_build_only_image_metadata() {
    for service in [
        json!({"image":"not-inspected:1"}),
        json!({"build":{"context":"/tmp/build"}}),
    ] {
        let mut actual = container(
            json!([{"Type":"volume","Name":"old-storage","Destination":"/extra","RW":true}]),
            json!({}),
        );
        actual[0]["Config"]["Volumes"] = json!({"/extra":{}});
        let report = inspect(
            json!({"name":"fixture","services":{"db":service}}),
            Some(actual),
        );
        assert_eq!(report.exit_code(), 2);
        assert_eq!(
            report.services[0].containers[0].mounts[0].classification,
            "anonymous_volume"
        );
        assert!(report.findings.iter().any(|f| {
            f.code == "VH003" && f.level == "warning" && f.target.as_deref() == Some("/extra")
        }));
        assert!(report.findings.iter().any(|f| f.code == "VH004"));
        assert!(
            report
                .findings
                .iter()
                .any(|f| { f.code == "VH006" && f.target.as_deref() == Some("/extra") })
        );
    }
}

#[test]
fn observed_anonymous_warning_does_not_duplicate_a_configured_or_image_warning() {
    let actual = container(
        json!([{"Type":"volume","Name":"old-storage","Destination":"/data/db","RW":true}]),
        json!({}),
    );
    for (volumes, code) in [
        (json!([{"type":"volume","target":"/data/db"}]), "VH003"),
        (json!([]), "VH001"),
    ] {
        let report = inspect(compose(volumes), Some(actual.clone()));
        assert_eq!(report.exit_code(), 1);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].code, code);
    }
}

#[test]
fn unknown_actual_origin_and_extra_mounts_are_incomplete() {
    let mut actual = container(
        json!([{"Type":"volume","Name":"friendly-name","Destination":"/data/db","RW":true}]),
        Value::Null,
    );
    let report = inspect(compose(json!([])), Some(actual.clone()));
    assert_eq!(report.exit_code(), 2);
    assert!(!report.findings.iter().any(|f| f.code == "VH003"));
    actual[0]["Mounts"] =
        json!([{"Type":"bind","Source":"/secret","Destination":"/run/secrets/config","RW":false}]);
    let report = inspect(compose(json!([])), Some(actual));
    assert_eq!(report.exit_code(), 2);
    assert!(!report.findings.iter().any(|f| f.code == "VH003"));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.message.contains("config, secret"))
    );
}

#[test]
fn short_and_long_tmpfs_read_only_modes_are_preserved_and_compared() {
    for desired_ro in [false, true] {
        for actual_ro in [false, true] {
            for short in [false, true] {
                let mut desired = compose(json!([]));
                if short {
                    desired["services"]["db"]["tmpfs"] = json!([format!(
                        "/data/db:{}",
                        if desired_ro {
                            "ro,size=1m"
                        } else {
                            "ro,rw,size=1m"
                        }
                    )]);
                } else {
                    desired["services"]["db"]["volumes"] = json!([
                        {"type":"tmpfs","target":"/data/db","read_only":desired_ro}
                    ]);
                }
                let actual = container(
                    json!([]),
                    json!({"Tmpfs":{
                        "/data/db": if actual_ro { "rw,ro,size=1m" } else { "size=1m" }
                    }}),
                );
                let report = inspect(desired, Some(actual));
                assert!(report.complete);
                assert_eq!(report.exit_code(), i32::from(desired_ro != actual_ro));
                assert_eq!(
                    report.findings.iter().any(|f| f.code == "VH005"),
                    desired_ro != actual_ro
                );
                let json = serde_json::to_value(report).unwrap();
                assert_eq!(
                    json["services"][0]["configured_mounts"][0]["read_only"],
                    desired_ro
                );
            }
        }
    }
}

#[test]
fn tmpfs_mode_can_be_recovered_from_both_host_config_forms() {
    let desired = compose(json!([{"type":"tmpfs","target":"/data/db","read_only":true}]));
    for host in [
        json!({"Tmpfs":{"/data/db":"ro"}}),
        json!({"Mounts":[{"Type":"tmpfs","Target":"/data/db","ReadOnly":true}]}),
    ] {
        let actual = container(json!([{"Type":"tmpfs","Destination":"//data/db/"}]), host);
        let report = inspect(desired.clone(), Some(actual));
        assert!(report.complete);
        assert_eq!(report.exit_code(), 0);
        assert_eq!(report.services[0].containers[0].mounts.len(), 1);
    }
}

#[test]
fn missing_or_conflicting_tmpfs_mode_evidence_is_incomplete() {
    let desired = compose(json!([{"type":"tmpfs","target":"/data/db"}]));
    for (mounts, host) in [
        (
            json!([{"Type":"tmpfs","Destination":"/data/db"}]),
            json!({}),
        ),
        (
            json!([{"Type":"tmpfs","Destination":"/data/db","RW":true}]),
            json!({"Tmpfs":{"/data/db":"ro"}}),
        ),
        (
            json!([]),
            json!({"Tmpfs":{"/data/db":"ro","//data/db/":"rw"}}),
        ),
    ] {
        let report = inspect(desired.clone(), Some(container(mounts, host)));
        assert!(!report.complete);
        assert_eq!(report.exit_code(), 2);
        assert!(report.findings.iter().any(|f| f.level == "unknown"));
    }
}

#[test]
fn tmpfs_host_config_is_used_when_absent_from_inspect_mounts() {
    let actual = container(json!([]), json!({"Tmpfs":{"/data/db":"rw,size=1m"}}));
    let report = inspect(
        compose(json!([{"type":"tmpfs","target":"/data/db"}])),
        Some(actual),
    );
    assert_eq!(report.exit_code(), 0);
    assert_eq!(
        report.services[0].containers[0].mounts[0].classification,
        "tmpfs"
    );
}

#[test]
fn tmpfs_host_config_does_not_duplicate_a_normalized_observed_target() {
    let actual = container(
        json!([{"Type":"tmpfs","Destination":"//data//db/","RW":true}]),
        json!({"Tmpfs":{"/data/db":"rw,size=1m"}}),
    );
    let report = inspect(
        compose(json!([{"type":"tmpfs","target":"/data/db"}])),
        Some(actual),
    );
    assert_eq!(report.exit_code(), 0);
    assert!(report.complete);
    assert_eq!(report.services[0].containers[0].mounts.len(), 1);
}

#[test]
fn external_volume_without_name_uses_its_declared_source() {
    let mut desired = compose(json!([{"type":"volume","source":"db","target":"/data/db"}]));
    desired["volumes"]["db"] = json!({"external":true});
    let report = inspect(
        desired,
        Some(container(
            json!([{"Type":"volume","Name":"db","Destination":"/data/db","RW":true}]),
            json!({}),
        )),
    );
    assert_eq!(report.exit_code(), 0);
}

#[test]
fn foreign_or_unlabelled_container_is_not_misassociated() {
    let mut actual = container(json!([]), json!({}));
    actual[0]["Config"]["Labels"]["com.docker.compose.project"] = json!("other");
    let report = inspect(compose(json!([])), Some(actual));
    assert_eq!(report.exit_code(), 2);
    assert!(report.services[0].containers.is_empty());
    let finding = report
        .findings
        .iter()
        .find(|finding| finding.code == "VH006")
        .unwrap();
    assert!(finding.message.contains("/fixture-db-1"));
    assert!(finding.message.contains("aaaaaaaaaaaa"));
}

#[test]
fn unassociated_container_diagnostics_escape_and_bound_identities() {
    let mut actual = container(json!([]), json!({}));
    actual[0]["Config"]["Labels"]["com.docker.compose.project"] = json!("other");
    actual[0]["Name"] = json!(format!(
        "/foreign\n{}private-name-tail",
        "資料".repeat(4000)
    ));
    actual[0]["Id"] = json!(format!("foreign\u{1b}{}private-id-tail", "y".repeat(4000)));
    let report = inspect(compose(json!([])), Some(actual));
    assert_eq!(report.exit_code(), 2);
    let message = &report
        .findings
        .iter()
        .find(|finding| finding.code == "VH006")
        .unwrap()
        .message;
    assert!(message.contains(r"/foreign\n"));
    assert!(message.contains(r"foreign\u{1b}"));
    assert!(message.contains("..."));
    assert!(!message.contains('\n'));
    assert!(!message.contains('\u{1b}'));
    assert!(!message.contains("private-name-tail"));
    assert!(!message.contains("private-id-tail"));
    assert!(message.len() < 4000);
}

#[test]
fn container_evidence_without_compose_project_name_is_not_associated_by_service_alone() {
    let mut desired = compose(json!([{"type":"bind","source":"/host/db","target":"/data/db"}]));
    desired.as_object_mut().unwrap().remove("name");
    let actual = container(
        json!([{"Type":"bind","Source":"/host/db","Destination":"/data/db","RW":true}]),
        json!({}),
    );
    let report = inspect(desired, Some(actual));
    assert_eq!(report.exit_code(), 2);
    assert!(report.services[0].containers.is_empty());
}

#[test]
fn reports_never_include_environment_values() {
    let config: Compose =
        serde_json::from_str(include_str!("fixtures/shadowed-compose.json")).unwrap();
    let images: Vec<Image> = serde_json::from_str(include_str!("fixtures/images.json")).unwrap();
    let containers: Vec<Container> =
        serde_json::from_str(include_str!("fixtures/shadowed-containers.json")).unwrap();
    let output = serde_json::to_string(&audit(&config, &images, Some(&containers))).unwrap();
    assert!(!output.contains("never-print-this"));
    assert!(!output.contains("PASSWORD"));
}

#[test]
fn observed_subpath_differs_from_configured_volume_root() {
    let mut desired = compose(json!([{"type":"volume","source":"db","target":"/data/db"}]));
    let actual = container(
        json!([{"Type":"volume","Name":"fixture_db","Destination":"/data/db","RW":true}]),
        json!({"Mounts":[{"Type":"volume","Source":"fixture_db","Target":"/data/db","VolumeOptions":{"Subpath":"different"}}]}),
    );
    assert_eq!(inspect(desired.clone(), Some(actual)).exit_code(), 1);
    desired["services"]["db"]["volumes"][0]["volume"] = json!({"subpath":"expected"});
    assert_eq!(inspect(desired, None).exit_code(), 0);
}

#[test]
fn missing_actual_access_mode_is_not_assumed_to_match() {
    let desired = compose(json!([{"type":"volume","source":"db","target":"/data/db"}]));
    let actual = container(
        json!([{"Type":"volume","Name":"fixture_db","Destination":"/data/db"}]),
        json!({}),
    );
    let report = inspect(desired, Some(actual));
    assert_eq!(report.exit_code(), 2);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "VH006" && f.message.contains("RW"))
    );
}
