use serde_json::{Value, json};
use volhint::{Compose, Container, Image, Report, audit, baseline::Baseline, compare::compare};

fn inspect(desired: Value, mounts: Option<Value>) -> Report {
    let desired: Compose = serde_json::from_value(desired).unwrap();
    let images: Vec<Image> = serde_json::from_value(json!([{
        "Id":"sha256:fixture", "RepoTags":["fixture:1"], "Os":"linux", "Config":{}
    }]))
    .unwrap();
    let containers: Option<Vec<Container>> = mounts.map(|mounts| serde_json::from_value(json!([{
        "Id":"fixture-1", "Name":"/fixture-app-1", "Image":"sha256:fixture",
        "Config":{"Labels":{"com.docker.compose.project":"fixture","com.docker.compose.service":"app"}},
        "Mounts":mounts
    }])).unwrap());
    audit(&desired, &images, containers.as_deref())
}

fn compose(kind: &str, references: Value, definition: Value) -> Value {
    let mut value = json!({"name":"fixture", "services":{"app":{"image":"fixture:1"}}});
    value["services"]["app"][kind] = references;
    value[kind] = json!({"entry":definition});
    value
}

fn actual(target: &str) -> Value {
    json!([{"Type":"bind","Source":"/host/entry","Destination":target,"RW":false}])
}

#[test]
fn file_backed_secrets_and_configs_keep_defaults_and_custom_targets() {
    for (kind, base, declaration) in [
        ("secrets", "/run/secrets/", "secret"),
        ("configs", "/", "config"),
    ] {
        for (reference, target) in [
            (json!("entry"), format!("{base}entry")),
            (json!({"source":"entry"}), format!("{base}entry")),
            (
                json!({"source":"entry","target":""}),
                format!("{base}entry"),
            ),
            (
                json!({"source":"entry","target":"renamed"}),
                format!("{base}renamed"),
            ),
            (
                json!({"source":"entry","target":"/custom/entry","mode":256,"uid":"1000"}),
                "/custom/entry".into(),
            ),
        ] {
            let report = inspect(
                compose(kind, json!([reference]), json!({"file":"/host/entry"})),
                Some(actual(&target)),
            );
            assert_eq!(
                report.exit_code(),
                0,
                "{kind} {target}: {:?}",
                serde_json::to_value(&report).unwrap()
            );
            assert!(report.findings.is_empty());
            assert_eq!(
                report.services[0].containers[0].mounts[0].classification,
                "bind"
            );
            let value = serde_json::to_value(&report).unwrap();
            assert_eq!(
                value["services"][0]["configured_mounts"][0],
                json!({
                    "type":"bind","source":"/host/entry","target":target,"read_only":true,
                    "declaration":{"kind":declaration,"source":"entry"}
                })
            );
            let saved: Report = serde_json::from_value(value).unwrap();
            assert!(saved.validate_snapshot().is_ok());
            assert_eq!(compare(&report, &saved).unwrap().exit_code(), 0);
        }
    }
}

#[test]
fn file_mounts_follow_volume_then_secret_then_config_precedence() {
    for target in ["/entry", "/run/secrets/entry"] {
        for (volume, secret, config, source, declaration) in [
            (true, true, true, "/host/volume", None),
            (true, true, false, "/host/volume", None),
            (true, false, true, "/host/volume", None),
            (false, true, true, "/host/secret", Some("secret")),
            (false, true, false, "/host/secret", Some("secret")),
            (false, false, true, "/host/config", Some("config")),
        ] {
            let mut desired = json!({"name":"fixture","services":{"app":{"image":"fixture:1"}},
                "secrets":{"entry":{"file":"/host/secret"}},
                "configs":{"entry":{"file":"/host/config"}}});
            if volume {
                desired["services"]["app"]["volumes"] =
                    json!([{"type":"bind","source":source,"target":target}]);
            }
            for (kind, enabled, default) in [
                ("secrets", secret, "/run/secrets/entry"),
                ("configs", config, "/entry"),
            ] {
                if enabled {
                    desired["services"]["app"][kind] = if target == default {
                        json!(["entry"])
                    } else {
                        json!([{"source":"entry","target":target}])
                    };
                }
            }
            let read_only = !volume;
            let report = inspect(
                desired,
                Some(json!([{
                    "Type":"bind","Source":source,"Destination":target,"RW":!read_only
                }])),
            );
            assert_eq!(
                report.exit_code(),
                0,
                "{target}: {volume} {secret} {config}"
            );
            assert!(report.findings.is_empty());
            let mut expected = json!({"type":"bind","source":source,
                "target":target,"read_only":read_only});
            if let Some(kind) = declaration {
                expected["declaration"] = json!({"kind":kind,"source":"entry"});
            }
            let value = serde_json::to_value(&report).unwrap();
            assert_eq!(value["services"][0]["configured_mounts"], json!([expected]));
            let saved: Report = serde_json::from_value(value).unwrap();
            saved.validate_snapshot().unwrap();
            assert_eq!(compare(&report, &saved).unwrap().exit_code(), 0);
            assert_eq!(
                Baseline::from_report(&saved)
                    .unwrap()
                    .apply(&report)
                    .unwrap()
                    .new_warnings,
                0
            );
        }
    }
}

#[test]
fn repeated_file_targets_keep_the_last_declaration_of_each_kind() {
    for (kind, base, declaration) in [
        ("secrets", "/run/secrets/entry", "secret"),
        ("configs", "/entry", "config"),
    ] {
        let mut desired = compose(
            kind,
            json!(["entry",{"source":"last","target":base},{"source":"last","target":base}]),
            json!({"file":"/host/first"}),
        );
        desired[kind]["last"] = json!({"file":"/host/last"});
        let report = inspect(
            desired,
            Some(json!([{
                "Type":"bind","Source":"/host/last","Destination":base,"RW":false
            }])),
        );
        assert_eq!(report.exit_code(), 0, "{kind}");
        assert!(report.findings.is_empty());
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(
            value["services"][0]["configured_mounts"],
            json!([{
                "type":"bind","source":"/host/last","target":base,"read_only":true,
                "declaration":{"kind":declaration,"source":"last"}
            }])
        );
        report.validate_snapshot().unwrap();
    }
}

#[test]
fn file_target_aliases_and_duplicate_explicit_volumes_stay_unknown() {
    for kind in ["secrets", "configs"] {
        for volume in [false, true] {
            let mut desired = compose(
                kind,
                json!([{"source":"entry","target":"//entry/"}]),
                json!({"file":"/host/entry"}),
            );
            if volume {
                desired["services"]["app"]["volumes"] =
                    json!([{"type":"bind","source":"/host/data","target":"/entry"}]);
            } else {
                desired["services"]["app"][kind]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"source":"entry","target":"/entry"}));
            }
            let report = inspect(desired, None);
            assert_eq!(report.exit_code(), 2, "{kind} {volume}");
            assert!(
                report
                    .findings
                    .iter()
                    .any(|finding| finding.code == "CSA007"
                        && finding.message == "Duplicate mount target.")
            );
            assert_eq!(report.services[0].configured_mounts.len(), 1);
            assert!(Baseline::from_report(&report).is_err());
            report.validate_snapshot().unwrap();
        }
    }
    for target in ["/entry", "//entry/"] {
        let report = inspect(
            json!({"name":"fixture","services":{"app":{"image":"fixture:1",
            "volumes":[{"type":"bind","source":"/host/first","target":"/entry"},
                {"type":"bind","source":"/host/second","target":target}]}}}),
            None,
        );
        assert_eq!(report.exit_code(), 2);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].code, "CSA007");
        assert_eq!(report.findings[0].message, "Duplicate mount target.");
    }
}

#[test]
fn covered_file_declarations_still_validate_definitions_and_identities() {
    for kind in ["secrets", "configs"] {
        for definition in [
            json!({"external":true}),
            json!({"file":"/host/entry","environment":"PRIVATE_ENV"}),
            json!({"file":"/host/entry","content":"PRIVATE_CONTENT"}),
            json!({"file":"/host/entry","driver":"PRIVATE_DRIVER"}),
            json!({"file":"/host/entry","template_driver":"PRIVATE_TEMPLATE"}),
        ] {
            let mut desired = compose(
                kind,
                json!([{"source":"entry","target":"/entry"}]),
                definition,
            );
            desired["services"]["app"]["volumes"] =
                json!([{"type":"bind","source":"/host/data","target":"/entry"}]);
            let report = inspect(desired, None);
            assert_eq!(report.exit_code(), 2, "{kind}");
            assert_eq!(report.findings.len(), 1);
            assert_eq!(report.findings[0].code, "CSA006");
            assert!(!serde_json::to_string(&report).unwrap().contains("PRIVATE_"));
        }
        let mut desired = compose(
            kind,
            json!([{"source":"PRIVATE_SOURCE/name","target":"/entry"}]),
            json!({"file":"/host/entry"}),
        );
        desired[kind] = json!({"PRIVATE_SOURCE/name":{"file":"/host/entry"}});
        desired["services"]["app"]["volumes"] =
            json!([{"type":"bind","source":"/host/data","target":"/entry"}]);
        let report = inspect(desired, None);
        assert_eq!(report.exit_code(), 2);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].code, "CSA007");
        assert_eq!(
            report.findings[0].message,
            "Invalid secret or config declaration identity."
        );
        assert!(!serde_json::to_string(&report).unwrap().contains("PRIVATE_"));
        report.validate_snapshot().unwrap();
    }
}

#[test]
fn declared_files_still_compare_source_type_mode_missing_and_extra_mounts() {
    for kind in ["secrets", "configs"] {
        let desired = compose(
            kind,
            json!([{"source":"entry","target":"/entry"}]),
            json!({"file":"/host/entry"}),
        );
        for (field, replacement, exit) in [
            ("Source", json!("/wrong"), 1),
            ("Type", json!("tmpfs"), 1),
            ("RW", json!(true), 1),
            ("RW", Value::Null, 2),
            ("Destination", json!("/elsewhere"), 2),
        ] {
            let mut mounts = actual("/entry");
            mounts[0][field] = replacement;
            let report = inspect(desired.clone(), Some(mounts));
            assert_eq!(report.exit_code(), exit, "{kind} {field}");
            assert!(report.findings.iter().any(|finding| finding.code
                == if field == "RW" && exit == 2 {
                    "CSA006"
                } else {
                    "CSA005"
                }));
        }
        let report = inspect(desired.clone(), Some(json!([])));
        assert_eq!(report.exit_code(), 1);
        assert_eq!(report.findings[0].code, "CSA005");
        for mount in [
            json!({"Type":"bind","Source":"/private","Destination":"/run/secrets/undeclared","RW":false}),
            json!({"Type":"tmpfs","Destination":"/run/secrets/undeclared","RW":false}),
        ] {
            let mut mounts = actual("/entry");
            mounts.as_array_mut().unwrap().push(mount);
            assert_eq!(inspect(desired.clone(), Some(mounts)).exit_code(), 2);
        }
    }
}

#[test]
fn unsupported_definitions_remain_unknown_without_exposing_values() {
    for kind in ["secrets", "configs"] {
        for definition in [
            json!({}),
            json!({"external":true}),
            json!({"environment":""}),
            json!({"environment":"PRIVATE_ENV_NAME","content":"PRIVATE_FILE_CONTENT"}),
            json!({"file":"/host/entry","content":"PRIVATE_FILE_CONTENT"}),
            json!({"file":"/host/entry","driver":"PRIVATE_DRIVER"}),
            json!({"file":"/host/entry","template_driver":"PRIVATE_TEMPLATE"}),
        ] {
            let mut desired = compose(kind, json!(["entry"]), definition);
            desired["services"]["app"]["environment"] = json!({"PRIVATE_ENV":"PRIVATE_ENV_VALUE"});
            let report = inspect(desired, None);
            assert_eq!(report.exit_code(), 2);
            assert!(report.services[0].configured_mounts.is_empty());
            assert_eq!(report.findings[0].code, "CSA006");
            assert!(!serde_json::to_string(&report).unwrap().contains("PRIVATE_"));
        }
        let report = inspect(
            compose(kind, json!(["missing"]), json!({"file":"/host/entry"})),
            None,
        );
        assert_eq!(report.exit_code(), 2);
        for target in ["../entry", "C:\\entry"] {
            assert_eq!(
                inspect(
                    compose(
                        kind,
                        json!([{"source":"entry","target":target}]),
                        json!({"file":"/host/entry"})
                    ),
                    None
                )
                .exit_code(),
                2
            );
        }
    }
}

#[test]
fn invalid_logical_file_keys_keep_bind_evidence_without_invalid_declarations() {
    for (kind, declaration) in [("secrets", "secret"), ("configs", "config")] {
        for (source, valid) in [
            ("entry.name-1", true),
            ("bad/name", false),
            ("", false),
            ("déclaration", false),
            ("PRIVATE_SOURCE/name", false),
        ] {
            let mut desired = compose(
                kind,
                json!([{"source":source,"target":"/entry"}]),
                json!({"file":"/host/entry"}),
            );
            desired[kind] = json!({(source):{"file":"/host/entry"}});
            desired["services"]["app"]["environment"] = json!({"PRIVATE_ENV":"PRIVATE_VALUE"});
            let report = inspect(desired, Some(actual("/entry")));
            assert_eq!(report.exit_code(), if valid { 0 } else { 2 });
            assert_eq!(report.complete, valid);
            let value = serde_json::to_value(&report).unwrap();
            let mut expected =
                json!({"type":"bind","source":"/host/entry","target":"/entry","read_only":true});
            if valid {
                expected["declaration"] = json!({"kind":declaration,"source":source});
                assert!(report.findings.is_empty());
            } else {
                assert_eq!(report.findings.len(), 1);
                assert_eq!(report.findings[0].code, "CSA007");
                assert_eq!(report.findings[0].level, "unknown");
                assert!(Baseline::from_report(&report).is_err());
            }
            assert_eq!(value["services"][0]["configured_mounts"], json!([expected]));
            assert!(!serde_json::to_string(&value).unwrap().contains("PRIVATE_"));
            let saved: Report = serde_json::from_value(value).unwrap();
            saved.validate_snapshot().unwrap();
            assert_eq!(saved.complete, valid);
            assert_eq!(
                compare(&report, &saved).unwrap().exit_code(),
                if valid { 0 } else { 2 }
            );
        }
    }
}

#[test]
fn unrelated_declaration_identity_changes_preserve_review_and_appear_in_diff() {
    let mut desired = compose("secrets", json!(["entry"]), json!({"file":"/host/entry"}));
    desired["services"]["app"]["volumes"] = json!([{"type":"volume","target":"/data"}]);
    let original = inspect(desired, None);
    assert_eq!(original.exit_code(), 1);
    let baseline = Baseline::from_report(&original).unwrap();
    let saved = serde_json::to_value(&baseline).unwrap();
    assert_eq!(
        saved["services"][0]["context"]["configured_mounts"][0]["declaration"],
        json!({"kind":"secret","source":"entry"})
    );
    assert_eq!(baseline.apply(&original).unwrap().existing_warnings, 1);
    let reloaded: Baseline = serde_json::from_value(saved).unwrap();
    assert_eq!(reloaded.apply(&original).unwrap().existing_warnings, 1);
    for declaration in [
        json!({"kind":"config","source":"entry"}),
        json!({"kind":"secret","source":"renamed"}),
        Value::Null,
    ] {
        let mut changed = serde_json::to_value(&original).unwrap();
        changed["services"][0]["configured_mounts"][1]["declaration"] = declaration;
        let changed: Report = serde_json::from_value(changed).unwrap();
        assert_eq!(baseline.apply(&changed).unwrap().new_warnings, 0);
        assert_eq!(baseline.apply(&changed).unwrap().existing_warnings, 1);
        let comparison = compare(&original, &changed).unwrap();
        assert_eq!(comparison.exit_code(), 1);
        assert_eq!(comparison.changes.len(), 1);
        assert_eq!(comparison.changes[0].area, "configured_mount");
        assert!(
            comparison.changes[0]
                .before
                .as_ref()
                .unwrap()
                .get("declaration")
                .is_some()
        );
    }
}

#[test]
fn declaration_identity_changes_reopen_drift_at_the_declared_target() {
    let mut observed = actual("/run/secrets/entry");
    observed[0]["Source"] = json!("/host/drift");
    let original = inspect(
        compose("secrets", json!(["entry"]), json!({"file":"/host/entry"})),
        Some(observed),
    );
    assert_eq!(original.exit_code(), 1);
    assert_eq!(original.findings.len(), 1);
    assert_eq!(original.findings[0].code, "CSA005");
    let baseline = Baseline::from_report(&original).unwrap();
    for declaration in [
        json!({"kind":"config","source":"entry"}),
        json!({"kind":"secret","source":"renamed"}),
        Value::Null,
    ] {
        let mut changed = serde_json::to_value(&original).unwrap();
        changed["services"][0]["configured_mounts"][0]["declaration"] = declaration;
        let changed: Report = serde_json::from_value(changed).unwrap();
        assert_eq!(baseline.apply(&changed).unwrap().new_warnings, 1);
        assert_eq!(baseline.apply(&changed).unwrap().existing_warnings, 0);
    }
}

#[test]
fn invalid_saved_declaration_identity_or_kind_is_rejected() {
    let report = inspect(
        compose("secrets", json!(["entry"]), json!({"file":"/host/entry"})),
        None,
    );
    for (field, replacement) in [
        ("declaration", json!({"kind":"volume","source":"entry"})),
        ("declaration", json!({"kind":"secret","source":"../entry"})),
        ("type", json!("tmpfs")),
        ("read_only", json!(false)),
        ("read_only", Value::Null),
    ] {
        let mut value = serde_json::to_value(&report).unwrap();
        value["services"][0]["configured_mounts"][0][field] = replacement;
        let saved: Report = serde_json::from_value(value).unwrap();
        assert!(saved.validate_snapshot().is_err());
        assert!(Baseline::from_report(&saved).is_err());
    }
}

#[test]
fn shared_declared_file_paths_are_bounded_before_expansion() {
    let desired = json!({"services":(0..1_000).map(|i| (format!("s{i}"),json!({"image":"fixture:1","secrets":["entry"]}))).collect::<serde_json::Map<_,_>>(),
        "secrets":{"entry":{"file":format!("/{}", "x".repeat(1024 * 1024))}}});
    let report = inspect(desired, None);
    assert_eq!(report.exit_code(), 2);
    assert!(report.services.len() < 50);
    assert!(
        report
            .findings
            .last()
            .unwrap()
            .message
            .contains("resource limit")
    );
    assert!(report.validate_snapshot().is_ok());
}
