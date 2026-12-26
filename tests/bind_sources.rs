use serde_json::{Value, json};
use volhint::{Compose, Container, Image, Report, audit, baseline::Baseline, compare::compare};
use volhint::{normalize_bind_source, normalize_path};

fn replay(configured: &str, observed: &str, read_only: bool) -> Report {
    let compose: Compose = serde_json::from_value(json!({"name":"fixture", "services":{"db":{
        "image":"fixture:1", "volumes":[{"type":"bind", "source":configured,
            "target":"/data", "read_only":false}]}}}))
    .unwrap();
    let images: Vec<Image> = serde_json::from_value(json!([{"Id":"sha256:fixture",
        "RepoTags":["fixture:1"], "Os":"linux", "Config":{"Volumes":{"/data/db":{}}}}]))
    .unwrap();
    let containers: Vec<Container> = serde_json::from_value(json!([{
        "Id":"container-1", "Name":"/fixture-db-1", "Image":"sha256:fixture",
        "Config":{"Labels":{"com.docker.compose.service":"db", "com.docker.compose.project":"fixture"},
            "Volumes":{"/data/db":{}}},
        "HostConfig":{"Mounts":[{"Type":"bind", "Source":observed, "Target":"/data"}]},
        "Mounts":[{"Type":"bind", "Source":observed, "Destination":"/data", "RW":!read_only},
            {"Type":"volume", "Name":"anonymous-child", "Destination":"/data/db", "RW":true}]
    }])).unwrap();
    audit(&compose, &images, Some(&containers))
}

#[test]
fn host_sources_support_drives_unc_and_linux_without_changing_container_paths() {
    for (source, expected) in [
        ("/host///data/", "/host/data"),
        ("//host///data/", "/host/data"),
        (r"c:\data\db\", "C:/data/db"),
        ("C:/data//db/", "C:/data/db"),
        (r"z:\", "Z:/"),
        (r"\\server\share\data\", r"\\server\share\data"),
        (r"\\server/share/data/", r"\\server\share\data"),
        (r"\\server\share", r"\\server\share"),
    ] {
        let normalized = normalize_bind_source(source).unwrap();
        assert_eq!(normalized, expected, "{source}");
        assert_eq!(normalize_bind_source(&normalized).unwrap(), normalized);
    }
    for source in [
        "relative",
        "C:data",
        "C:",
        r"\data",
        r"\\server",
        r"\\?\C:\data",
        r"\\.\pipe\name",
        r"C:\data\..\db",
        "C:/data/./db",
        "C:/data./db",
        "C:/data /db",
        "C:/data:stream",
        "C:/data\0db",
        r"\\server\..\db",
        "C:/NUL",
        "C:/aux.txt",
        "C:/COM1",
        "C:/COM¹",
        "C:/LPT².txt",
        "C:/com³.data",
        r"\\\server\share",
    ] {
        assert!(normalize_bind_source(source).is_err(), "{source:?}");
    }
    assert!(normalize_path(r"C:\data").is_err());
    assert!(normalize_path(r"\\server\share").is_err());
    assert_eq!(normalize_path("//data///db/"), Ok("/data/db".into()));
}

#[test]
fn an_unsupported_bind_source_is_unknown_without_a_drift_warning() {
    let at_data = |report: &Report, code: &str| {
        report
            .findings
            .iter()
            .any(|f| f.code == code && f.target.as_deref() == Some("/data"))
    };
    for (configured, observed) in [
        ("./pgdata", "/host/pgdata"),
        ("relative", "/host/pgdata"),
        ("C:data", "/host/pgdata"),
        ("/host/pgdata", "./pgdata"),
        ("/host/pgdata", "/host/x/../pgdata"),
        ("./pgdata", "./pgdata"),
    ] {
        let report = replay(configured, observed, false);
        assert_eq!(report.exit_code(), 2, "{configured} {observed}");
        assert!(
            at_data(&report, "VH007") && !at_data(&report, "VH005"),
            "{configured} {observed}"
        );
        // What can still be compared is: the configured mount is read-write.
        let report = replay(configured, observed, true);
        assert!(
            at_data(&report, "VH007") && at_data(&report, "VH005"),
            "{configured} {observed}"
        );
    }
    let report = replay("/host/other", "/host/pgdata", false);
    assert!(!at_data(&report, "VH007") && at_data(&report, "VH005"));
    // A source left out is as unknown as an unsupported one; another mount type is not.
    let edited = |configured: Value, mount: Value| {
        let compose: Compose = serde_json::from_value(
            json!({"name":"fixture","services":{"db":{"image":"fixture:1","volumes":[configured]}}}),
        )
        .unwrap();
        let images: Vec<Image> = serde_json::from_value(
            json!([{"Id":"sha256:fixture","RepoTags":["fixture:1"],"Os":"linux","Config":{}}]),
        )
        .unwrap();
        let containers: Vec<Container> = serde_json::from_value(json!([{
            "Id":"container-1","Name":"/fixture-db-1","Image":"sha256:fixture",
            "Config":{"Labels":{"com.docker.compose.service":"db","com.docker.compose.project":"fixture"}},
            "HostConfig":{"Binds":["/host/pgdata:/data:rw"]},"Mounts":[mount]}]))
        .unwrap();
        audit(&compose, &images, Some(&containers))
    };
    let bind = json!({"Type":"bind","Source":"/host/pgdata","Destination":"/data","RW":true});
    let report = edited(
        json!({"type":"bind","target":"/data","read_only":false}),
        bind,
    );
    assert!(at_data(&report, "VH007") && !at_data(&report, "VH005"));
    let report = edited(
        json!({"type":"bind","source":"./pgdata","target":"/data","read_only":false}),
        json!({"Type":"volume","Name":"kept","Destination":"/data","RW":true}),
    );
    assert!(at_data(&report, "VH007") && at_data(&report, "VH005"));
}

#[test]
fn windows_host_replays_compare_and_apply_baselines_across_drive_slashes() {
    for (configured, observed, equivalent) in [
        (r"c:\storage\data", "C:/storage/data/", r"c:\storage\data\"),
        (
            r"\\server\share\data",
            r"\\server/share/data/",
            r"\\server\share\data\",
        ),
    ] {
        let original = replay(configured, observed, false);
        assert!(original.complete);
        original.validate_snapshot().unwrap();
        assert_eq!(original.findings.len(), 1);
        assert_eq!(original.findings[0].code, "VH002");
        let current = replay(equivalent, equivalent, false);
        assert!(current.complete);
        assert_eq!(compare(&original, &current).unwrap().exit_code(), 0);
        let baseline = Baseline::from_report(&original).unwrap();
        assert_eq!(baseline.apply(&current).unwrap().existing_warnings, 1);
        let saved = serde_json::to_value(&original).unwrap();
        let loaded: Report = serde_json::from_value(saved).unwrap();
        assert_eq!(compare(&loaded, &current).unwrap().exit_code(), 0);
        for changed in [
            replay(configured, "C:/different/data", false),
            replay(configured, "/host_mnt/c/storage/data", false),
            replay(configured, observed, true),
        ] {
            assert!(changed.complete);
            assert!(compare(&original, &changed).unwrap().exit_code() == 1);
            assert_eq!(baseline.apply(&changed).unwrap().existing_warnings, 0);
        }
    }
}

#[test]
fn windows_source_ambiguity_stays_incomplete_in_either_evidence_side() {
    for source in ["C:relative", r"C:\data\..\db", r"\\server"] {
        for report in [
            replay(source, "C:/data", false),
            replay("C:/data", source, false),
        ] {
            assert!(!report.complete);
            assert_eq!(report.exit_code(), 2);
            assert!(
                report
                    .findings
                    .iter()
                    .any(|finding| finding.code == "VH007")
            );
            assert!(Baseline::from_report(&report).is_err());
        }
    }
}

#[test]
fn legacy_linux_baseline_keeps_its_reviewed_context() {
    let original = replay("/host/data", "/host/data", false);
    let mut value = serde_json::to_value(Baseline::from_report(&original).unwrap()).unwrap();
    value.as_object_mut().unwrap().remove("project_name");
    value.as_object_mut().unwrap().remove("daemon_id");
    let legacy: Baseline = serde_json::from_value(value).unwrap();
    assert_eq!(
        legacy
            .apply(&replay("//host///data/", "/host//data/", false))
            .unwrap()
            .existing_warnings,
        1
    );
}

#[test]
fn windows_images_and_container_destinations_are_still_unsupported() {
    let original = replay("C:/data", "C:/data", false);
    let mut value = serde_json::to_value(&original).unwrap();
    value["services"][0]["configured_mounts"][0]["target"] = json!(r"C:\data");
    let saved: Report = serde_json::from_value(value).unwrap();
    assert!(saved.validate_snapshot().is_err());
    let compose: Compose =
        serde_json::from_value(json!({"services":{"db":{"image":"fixture"}}})).unwrap();
    let images: Vec<Image> =
        serde_json::from_value(json!([{"Id":"fixture", "Os":"windows", "Config":{"Volumes":{}}}]))
            .unwrap();
    assert!(!audit(&compose, &images, None).complete);
}

#[test]
fn windows_drive_colon_in_host_binds_does_not_reclassify_another_volume() {
    let compose: Compose = serde_json::from_value(json!({"name":"fixture", "services":{"db":{
        "image":"fixture:1", "volumes":[{"type":"bind", "source":"C:/data", "target":"/backup"}]}}})).unwrap();
    let images: Vec<Image> = serde_json::from_value(json!([{"Id":"sha256:fixture",
        "RepoTags":["fixture:1"], "Config":{"Volumes":{"/data":{}}}}]))
    .unwrap();
    for source in ["C:/data", r"C:\data"] {
        let containers: Vec<Container> = serde_json::from_value(json!([{
            "Id":"container-1", "Name":"/fixture-db-1", "Image":"sha256:fixture",
            "Config":{"Labels":{"com.docker.compose.service":"db", "com.docker.compose.project":"fixture"},
                "Volumes":{"/data":{}}},
            "HostConfig":{"Binds":[format!("{source}:/backup:rw")]},
            "Mounts":[{"Type":"bind", "Source":source, "Destination":"/backup", "RW":true},
                {"Type":"volume", "Name":"anonymous-data", "Destination":"/data", "RW":true}]
        }])).unwrap();
        let report = audit(&compose, &images, Some(&containers));
        assert!(report.complete);
        assert_eq!(
            report.services[0].containers[0].mounts[1].classification,
            "anonymous_volume"
        );
    }
}

#[test]
fn desktop_metadata_proves_rewritten_bind_declarations_without_aliasing_linux_sources() {
    use volhint::{DaemonInfo, audit_with_daemon_info};
    for kind in ["secret", "config", "bind"] {
        let mut desired = json!({"name":"fixture","services":{"db":{"image":"fixture:1",
            "volumes":[{"type":"volume","source":"data","target":"/data"},
                {"type":"volume","target":"/warning"}]}},
            "volumes":{"data":{"name":"engine-data"}}});
        if kind == "bind" {
            desired["services"]["db"]["volumes"]
                .as_array_mut()
                .unwrap()
                .push(
                    json!({"type":"bind","source":"/Users/fixture/entry","target":"/entry",
                    "read_only":true,"bind":{"create_host_path":false}}),
                );
        } else {
            let key = format!("{kind}s");
            desired["services"]["db"][&key] = json!([{"source":"entry","target":"/entry"}]);
            desired[&key] = json!({"entry":{"file":"/Users/fixture/entry"}});
        }
        let compose: Compose = serde_json::from_value(desired).unwrap();
        let images: Vec<Image> = serde_json::from_value(json!([{"Id":"sha256:fixture",
            "RepoTags":["fixture:1"],"Os":"linux","Config":{}}]))
        .unwrap();
        let actual = json!([{"Id":"db-id","Name":"/fixture-db-1","Image":"sha256:fixture",
            "Config":{"Labels":{"com.docker.compose.project":"fixture","com.docker.compose.service":"db"}},
            "HostConfig":{"Mounts":[{"Type":"volume","Source":"engine-data","Target":"/data"},
                {"Type":"volume","Target":"/warning"},
                {"Type":"bind","Source":"/host_mnt/Users/fixture/entry","Target":"/entry","ReadOnly":true}]},
            "Mounts":[{"Type":"volume","Name":"engine-data","Destination":"/data","RW":true},
                {"Type":"volume","Name":"warning-cache","Destination":"/warning","RW":true},
                {"Type":"bind","Source":"/host_mnt/Users/fixture/entry","Destination":"/entry","RW":false}]}]);
        let containers: Vec<Container> = serde_json::from_value(actual.clone()).unwrap();
        let metadata: DaemonInfo =
            serde_json::from_value(json!({"OperatingSystem":"Docker Desktop"})).unwrap();
        let report = audit_with_daemon_info(&compose, &images, Some(&containers), Some(&metadata));
        assert_eq!(report.exit_code(), 1, "{kind}");
        assert_eq!(report.findings.len(), 1, "{kind}");
        assert_eq!(report.findings[0].code, "VH003");
        assert_eq!(
            report.services[0].containers[0].mounts[2].source.as_deref(),
            Some("/Users/fixture/entry")
        );
        report.validate_snapshot().unwrap();
        let mut exact = actual.clone();
        exact[0]["HostConfig"]["Mounts"][2]["Source"] = json!("/Users/fixture/entry");
        exact[0]["Mounts"][2]["Source"] = json!("/Users/fixture/entry");
        let exact: Vec<Container> = serde_json::from_value(exact).unwrap();
        let exact = audit(&compose, &images, Some(&exact));
        assert_eq!(compare(&report, &exact).unwrap().exit_code(), 0);
        assert_eq!(
            Baseline::from_report(&report)
                .unwrap()
                .apply(&exact)
                .unwrap()
                .existing_warnings,
            1
        );
        for os in [None, Some("Ubuntu 24.04"), Some("docker desktop")] {
            let metadata = os.map(|os| {
                serde_json::from_value::<DaemonInfo>(json!({"OperatingSystem":os})).unwrap()
            });
            let report =
                audit_with_daemon_info(&compose, &images, Some(&containers), metadata.as_ref());
            assert!(
                report
                    .findings
                    .iter()
                    .any(|finding| finding.code == "VH005"),
                "{kind} {os:?}"
            );
        }
        for change in ["source", "mode", "missing", "conflict"] {
            let mut changed = actual.clone();
            match change {
                "source" => {
                    changed[0]["Mounts"][2]["Source"] = json!("/host_mnt/Users/fixture/other")
                }
                "mode" => changed[0]["Mounts"][2]["RW"] = json!(true),
                "missing" => {
                    changed[0]["HostConfig"]["Mounts"]
                        .as_array_mut()
                        .unwrap()
                        .remove(2);
                }
                "conflict" => changed[0]["HostConfig"]["Binds"] = json!(["/other:/entry:ro"]),
                _ => unreachable!(),
            }
            let changed: Vec<Container> = serde_json::from_value(changed).unwrap();
            let report = audit_with_daemon_info(&compose, &images, Some(&changed), Some(&metadata));
            assert!(
                report
                    .findings
                    .iter()
                    .any(|finding| finding.code == "VH005"),
                "{kind} {change}"
            );
        }
    }
}

#[test]
fn desktop_metadata_keeps_compose_sources_that_name_the_desktop_path() {
    use volhint::{DaemonInfo, audit_with_daemon_info};
    let literal = "/host_mnt/Users/fixture/entry";
    let metadata: DaemonInfo =
        serde_json::from_value(json!({"OperatingSystem":"Docker Desktop"})).unwrap();
    let images: Vec<Image> = serde_json::from_value(json!([{"Id":"sha256:fixture",
        "RepoTags":["fixture:1"],"Os":"linux","Config":{}}]))
    .unwrap();
    for kind in ["secret", "config", "bind", "short"] {
        for named in [false, true] {
            let mut desired = json!({"name":"fixture","services":{"db":{"image":"fixture:1",
                "volumes":[]}},"volumes":{"data":{"name":"engine-data"}}});
            let mut declared = json!({"Mounts":[]});
            let mut observed = json!([]);
            if named {
                desired["services"]["db"]["volumes"] =
                    json!([{"type":"volume","source":"data","target":"/data"}]);
                declared["Mounts"] =
                    json!([{"Type":"volume","Source":"engine-data","Target":"/data"}]);
                observed =
                    json!([{"Type":"volume","Name":"engine-data","Destination":"/data","RW":true}]);
            }
            if matches!(kind, "bind" | "short") {
                desired["services"]["db"]["volumes"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"type":"bind","source":literal,"target":"/entry",
                        "read_only":true,"bind":{"create_host_path":kind == "short"}}));
            } else {
                let key = format!("{kind}s");
                desired["services"]["db"][&key] = json!([{"source":"entry","target":"/entry"}]);
                desired[&key] = json!({"entry":{"file":literal}});
            }
            if kind == "short" {
                declared["Binds"] = json!([format!("{literal}:/entry:ro")]);
            } else {
                declared["Mounts"].as_array_mut().unwrap().push(
                    json!({"Type":"bind","Source":literal,"Target":"/entry","ReadOnly":true}),
                );
            }
            observed
                .as_array_mut()
                .unwrap()
                .push(json!({"Type":"bind","Source":literal,"Destination":"/entry","RW":false}));
            let position = observed.as_array().unwrap().len() - 1;
            let compose: Compose = serde_json::from_value(desired).unwrap();
            let actual = json!([{"Id":"db-id","Name":"/fixture-db-1","Image":"sha256:fixture",
                "Config":{"Labels":{"com.docker.compose.project":"fixture",
                    "com.docker.compose.service":"db"}},
                "HostConfig":declared,"Mounts":observed}]);
            let containers: Vec<Container> = serde_json::from_value(actual.clone()).unwrap();
            for metadata in [Some(&metadata), None] {
                let report = audit_with_daemon_info(&compose, &images, Some(&containers), metadata);
                assert_eq!(
                    report.exit_code(),
                    0,
                    "{kind} {named} {}",
                    serde_json::to_string(&report.findings).unwrap()
                );
                let mount = report.services[0].containers[0]
                    .mounts
                    .iter()
                    .find(|mount| mount.target == "/entry")
                    .unwrap();
                assert_eq!(mount.source.as_deref(), Some(literal), "{kind} {named}");
                report.validate_snapshot().unwrap();
                assert_eq!(compare(&report, &report).unwrap().exit_code(), 0);
            }
            for change in ["source", "stripped", "mode"] {
                let mut changed = actual.clone();
                match change {
                    "source" => {
                        changed[0]["Mounts"][position]["Source"] =
                            json!("/host_mnt/Users/fixture/other")
                    }
                    "stripped" => {
                        changed[0]["Mounts"][position]["Source"] = json!("/Users/fixture/entry")
                    }
                    "mode" => changed[0]["Mounts"][position]["RW"] = json!(true),
                    _ => unreachable!(),
                }
                let changed: Vec<Container> = serde_json::from_value(changed).unwrap();
                let report =
                    audit_with_daemon_info(&compose, &images, Some(&changed), Some(&metadata));
                assert!(
                    report
                        .findings
                        .iter()
                        .any(|finding| finding.code == "VH005"),
                    "{kind} {named} {change}"
                );
            }
        }
    }
}
