use serde_json::{Value, json};
use std::fs;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::{Child, Stdio};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::time::{Duration, Instant};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "storage-audit-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn command() -> Command {
    Command::new(env!("CARGO_BIN_EXE_volhint"))
}
fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}
fn offline() -> Command {
    let mut command = command();
    command
        .arg("--compose")
        .arg(fixture("shadowed-compose.json"))
        .arg("--images")
        .arg(fixture("images.json"))
        .arg("--containers")
        .arg(fixture("shadowed-containers.json"));
    command
}

#[test]
fn offline_cli_json_and_human_reports_warn_without_environment_secrets() {
    let output = offline().arg("--json").output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["findings"][0]["code"], "VH002");
    assert_eq!(json["complete"], true);
    assert_eq!(json["schema_version"], 5);
    assert_eq!(json["tool_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(json["project_name"], "fixture");
    assert!(json["daemon_id"].is_null());
    assert!(
        json["services"][0]["containers"][0]["mounts"][0]
            .get("type")
            .is_some()
    );
    assert!(
        json["services"][0]["containers"][0]["mounts"][0]
            .get("kind")
            .is_none()
    );
    let output = offline().output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("anonymous_volume"));
    assert!(text.contains("Compose project: fixture"));
    assert!(!text.contains("never-print-this"));
}

#[test]
fn foreign_container_human_identity_is_bounded_while_json_keeps_the_name() {
    let dir = Temp::new();
    let path = dir.0.join("foreign.json");
    let name = format!("/foreign\n\u{202e}{}private-name-tail", "資料".repeat(4000));
    let id = format!("foreign\u{1b}{}private-id-tail", "y".repeat(4000));
    fs::write(&path, serde_json::to_vec(&json!([{
        "Id":id,"Name":name,"Image":"sha256:fixture",
        "Config":{"Labels":{"com.docker.compose.project":"other","com.docker.compose.service":"db"}},
        "HostConfig":{},"Mounts":[]
    }])).unwrap()).unwrap();
    for json_output in [false, true] {
        let mut cmd = command();
        cmd.arg("--compose")
            .arg(fixture("shadowed-compose.json"))
            .arg("--images")
            .arg(fixture("images.json"))
            .arg("--containers")
            .arg(&path);
        if json_output {
            cmd.arg("--json");
        }
        let output = cmd.output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stderr.is_empty());
        if json_output {
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert!(
                report["findings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|finding| finding["container"] == name)
            );
        } else {
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.len() < 6000, "{}", text.len());
            assert!(text.contains("could not be associated"));
            assert!(text.contains(r"/foreign\\n"));
            assert!(!text.contains("private-name-tail"));
            assert!(!text.contains("private-id-tail"));
            assert!(!text.contains('\u{202e}'));
            assert!(!text.contains('\u{1b}'));
        }
    }
}

#[test]
fn human_report_names_the_selected_project_and_explains_unmatched_services() {
    let dir = Temp::new();
    let containers = dir.0.join("containers.json");
    fs::write(&containers, "[]").unwrap();
    let output = command()
        .arg("--compose")
        .arg(fixture("shadowed-compose.json"))
        .arg("--images")
        .arg(fixture("images.json"))
        .arg("--containers")
        .arg(containers)
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Compose project: fixture"));
    assert!(text.contains("no deployed container matched this service"));
    assert!(text.contains("selected project, profiles and Docker context"));
}

#[test]
fn replica_findings_escape_names_in_text_and_preserve_raw_json_identity() {
    let dir = Temp::new();
    let compose_path = dir.0.join("compose.json");
    let containers_path = dir.0.join("containers.json");
    fs::write(
        &compose_path,
        serde_json::to_vec(&json!({
            "name":"fixture", "services":{"db":{"image":"audit-fixture:1", "volumes":[
                {"type":"volume","source":"db","target":"/data/db"}]}},
            "volumes":{"db":{"name":"fixture_db"}}
        }))
        .unwrap(),
    )
    .unwrap();
    let name = "/fixture-db-2\x1b[31m\n\r\t\u{202e}";
    let replica = |id: &str, name: &str, source: &str| {
        json!({
            "Id":id, "Name":name, "Image":"sha256:fixture",
            "Config":{"Labels":{"com.docker.compose.service":"db", "com.docker.compose.project":"fixture"}},
            "HostConfig":{"Mounts":[{"Type":"volume","Source":source,"Target":"/data/db"}]},
            "Mounts":[{"Type":"volume","Name":source,"Destination":"/data/db","RW":true}]
        })
    };
    fs::write(
        &containers_path,
        serde_json::to_vec(&json!([
            replica("replica-1", "/fixture-db-1", "fixture_db"),
            replica("replica-2", name, "other")
        ]))
        .unwrap(),
    )
    .unwrap();
    for json_output in [false, true] {
        let mut cmd = command();
        cmd.arg("--compose")
            .arg(&compose_path)
            .arg("--images")
            .arg(fixture("images.json"))
            .arg("--containers")
            .arg(&containers_path);
        if json_output {
            cmd.arg("--json");
        }
        let output = cmd.output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stderr.is_empty());
        if json_output {
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["findings"].as_array().unwrap().len(), 1);
            assert_eq!(report["findings"][0]["container"], name);
            assert_eq!(report["findings"][0]["target"], "/data/db");
        } else {
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains(&format!(
                "[warning VH005] db container {} /data/db:",
                name.escape_debug()
            )));
            assert!(!text.contains('\x1b'));
            assert!(!text.contains('\r'));
            assert!(!text.contains('\t'));
            assert!(!text.contains('\u{202e}'));
        }
    }
}

#[test]
fn empty_deployed_inventory_explains_project_and_profile_selection() {
    let dir = Temp::new();
    let containers = dir.0.join("containers.json");
    fs::write(&containers, b"[]").unwrap();
    let make_command = || {
        let mut cmd = command();
        cmd.arg("--compose")
            .arg(fixture("shadowed-compose.json"))
            .arg("--images")
            .arg(fixture("images.json"));
        cmd
    };
    let output = make_command()
        .arg("--containers")
        .arg(&containers)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains(
        "No deployed containers were reported. Check the Compose project and profile options"
    ));
    let output = make_command().output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        !String::from_utf8(output.stdout)
            .unwrap()
            .contains("No deployed containers were reported")
    );
    let output = make_command()
        .arg("--containers")
        .arg(&containers)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["complete"], true);
    assert_eq!(report["actual_mounts_requested"], true);
    assert_eq!(report["services"][0]["containers"], json!([]));
}

#[test]
fn configured_mount_text_shows_paths_modes_and_absent_sources_safely() {
    let dir = Temp::new();
    let path = dir.0.join("compose.json");
    let control = "\u{202e}\u{2066}\u{2069}\x1b[31m\r\n\t\u{85}";
    let compose = json!({"name":format!("selected{control}"),"services":{"db":{
        "image":"audit-fixture:1",
        "environment":{"PASSWORD":"never-print-this"},
        "volumes":[
            {"type":"bind","source":"/h/data","target":"/data"},
            {"type":"bind","source":"/h/資料-é","target":"/資料-é","read_only":true},
            {"type":"volume","source":"data","target":"/named"},
            {"type":"volume","target":"/anonymous"},
            {"type":"volume","source":"","target":"/empty"},
            {"type":"tmpfs","target":"/tmp","read_only":true},
            {"type":"bind","target":"/missing"},
            {"type":format!("other{control}"),"source":format!("source{control}"),
                "target":format!("/target{control}")}
        ]
    }}});
    fs::write(&path, serde_json::to_vec(&compose).unwrap()).unwrap();
    let output = command()
        .arg("--compose")
        .arg(&path)
        .arg("--images")
        .arg(fixture("images.json"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stderr.is_empty());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains(&format!(
        "Compose project: selected{}",
        control.escape_debug()
    )));
    for expected in [
        "configured bind: /h/data -> /data (rw)",
        "configured bind: /h/資料-é -> /資料-é (ro)",
        "configured volume: data -> /named (rw)",
        "configured volume: <anonymous> -> /anonymous (rw)",
        "configured volume: <anonymous> -> /empty (rw)",
        "configured tmpfs: <memory> -> /tmp (ro)",
        "configured bind: <missing> -> /missing (rw)",
    ] {
        assert!(text.contains(expected), "{expected}");
    }
    assert!(text.contains(&format!(
        "configured other{}: source{} -> /target{} (rw)",
        control.escape_debug(),
        control.escape_debug(),
        control.escape_debug()
    )));
    for character in control.chars().filter(|c| *c != '\n') {
        if character.is_control() || matches!(character, '\u{202e}' | '\u{2066}' | '\u{2069}') {
            assert!(!text.contains(character), "{character:?}");
        }
    }
    assert!(!text.contains("never-print-this"));
}

#[test]
fn normalized_image_volume_aliases_save_compare_and_baseline() {
    let dir = Temp::new();
    let compose = dir.0.join("compose.json");
    let images = dir.0.join("images.json");
    let saved = dir.0.join("report.json");
    let reviewed = dir.0.join("reviewed.json");
    fs::write(&compose, br#"{"services":{"app":{"image":"fixture:1"}}}"#).unwrap();
    for (volumes, targets) in [
        (json!({"/data":{}}), json!(["/data"])),
        (
            json!({"/data":{}, "/data/":{}, "//data///":{}}),
            json!(["/data"]),
        ),
        (
            json!({"/data":{}, "/other":{}, "//other/":{}}),
            json!(["/data", "/other"]),
        ),
    ] {
        fs::write(
            &images,
            serde_json::to_vec(&json!([{
                "Id":"sha256:fixture", "RepoTags":["fixture:1"],
                "Config":{"Volumes":volumes}
            }]))
            .unwrap(),
        )
        .unwrap();
        let audit = || {
            let mut cmd = command();
            cmd.arg("--compose")
                .arg(&compose)
                .arg("--images")
                .arg(&images)
                .arg("--json");
            cmd
        };
        let output = audit().output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stderr.is_empty());
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let warnings = targets.as_array().unwrap().len();
        assert_eq!(report["complete"], true);
        assert_eq!(report["services"][0]["image_volumes"], targets);
        assert_eq!(report["findings"].as_array().unwrap().len(), warnings);
        fs::write(&saved, output.stdout).unwrap();
        let diff = command()
            .arg("diff")
            .arg(&saved)
            .arg(&saved)
            .arg("--json")
            .output()
            .unwrap();
        assert_eq!(diff.status.code(), Some(0));
        assert!(diff.stderr.is_empty());
        let comparison: Value = serde_json::from_slice(&diff.stdout).unwrap();
        assert_eq!(comparison["complete"], true);
        assert_eq!(comparison["changes"], json!([]));
        let baseline = command().arg("baseline").arg(&saved).output().unwrap();
        assert_eq!(baseline.status.code(), Some(0));
        assert!(baseline.stderr.is_empty());
        fs::write(&reviewed, baseline.stdout).unwrap();
        let accepted = audit().arg("--baseline").arg(&reviewed).output().unwrap();
        assert_eq!(accepted.status.code(), Some(0));
        assert!(accepted.stderr.is_empty());
        let report: Value = serde_json::from_slice(&accepted.stdout).unwrap();
        assert_eq!(report["findings"].as_array().unwrap().len(), warnings);
        assert_eq!(
            report["baseline_summary"],
            json!({"existing_warnings":warnings, "new_warnings":0, "stale_warnings":0})
        );
    }
}

#[test]
fn comparison_text_describes_values_and_escapes_controls_without_changing_json_values() {
    let dir = Temp::new();
    let left = dir.0.join("before.json");
    let right = dir.0.join("after.json");
    let control = "\u{202e}\u{2066}\u{2069}\x1b[31m\r\n\t\u{85}";
    let before_source = format!("/h/資料-é/'quoted'/{control}before");
    let after_source = format!("/h/資料-é/'quoted'/{control}after");
    let mut report = json!({
        "schema_version":1,"complete":true,"actual_mounts_requested":false,"findings":[],
        "services":[{"service":"db","image":"audit-fixture:1","image_id":"sha256:fixture",
            "image_volumes":[],"containers":[],"configured_mounts":[{
                "type":"bind","source":before_source,"target":"/data","read_only":false
            }]}]
    });
    fs::write(&left, serde_json::to_vec(&report).unwrap()).unwrap();
    report["services"][0]["configured_mounts"][0]["source"] = json!(after_source);
    fs::write(&right, serde_json::to_vec(&report).unwrap()).unwrap();
    let output = command()
        .arg("diff")
        .arg(&left)
        .arg(&right)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("before: bind /h/資料-é/\\'quoted\\'/\\u{202e}\\u{2066}\\u{2069}"));
    assert!(text.contains("\\u{1b}[31m\\r\\n\\t\\u{85}before (read-write)"));
    assert!(text.contains("\\u{1b}[31m\\r\\n\\t\\u{85}after (read-write)"));
    assert!(!text.contains("{\""));
    for character in [
        '\u{202e}', '\u{2066}', '\u{2069}', '\x1b', '\r', '\t', '\u{85}',
    ] {
        assert!(!text.contains(character), "{character:?}");
    }
    let output = command()
        .arg("diff")
        .arg(&left)
        .arg(&right)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let comparison: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(comparison["schema_version"], 1);
    assert_eq!(comparison["changes"][0]["before"]["source"], before_source);
    assert_eq!(comparison["changes"][0]["after"]["source"], after_source);
}

#[test]
fn copied_file_human_reports_and_comparisons_describe_intent_without_values() {
    let dir = Temp::new();
    let compose = dir.0.join("compose.json");
    let images = dir.0.join("images.json");
    let left = dir.0.join("before.json");
    let right = dir.0.join("after.json");
    fs::write(
        &compose,
        serde_json::to_vec(&json!({"name":"fixture","services":{
        "app":{"image":"fixture:1","configs":["entry"]}},
        "configs":{"entry":{"content":"PRIVATE_COPIED_CONTENT"}}}))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        &images,
        br#"[{"Id":"sha256:fixture","RepoTags":["fixture:1"],"Config":{}}]"#,
    )
    .unwrap();
    let output = command()
        .arg("--compose")
        .arg(&compose)
        .arg("--images")
        .arg(&images)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("copied config entry -> /entry (declaration only"));
    assert!(text.contains("presence, contents and file mode are not checked"));
    assert!(!text.contains("PRIVATE_"));
    let output = command()
        .arg("--compose")
        .arg(&compose)
        .arg("--images")
        .arg(&images)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    fs::write(&left, &output.stdout).unwrap();
    let mut report: Value = serde_json::from_slice(&output.stdout).unwrap();
    report["services"][0]["copied_files"][0]["declaration"]["source"] = json!("renamed");
    fs::write(&right, serde_json::to_vec(&report).unwrap()).unwrap();
    let output = command()
        .arg("diff")
        .arg(&left)
        .arg(&right)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("changed copied file: app /entry"));
    assert!(text.contains("before: copied config entry (declaration only)"));
    assert!(text.contains("after: copied config renamed (declaration only)"));
}

#[test]
fn comparison_text_retains_file_subpath_and_inheritance_evidence() {
    let dir = Temp::new();
    let left = dir.0.join("before.json");
    let right = dir.0.join("after.json");
    let mut report = json!({
        "schema_version":1,"complete":true,"actual_mounts_requested":false,"findings":[],
        "services":[{"service":"app","image":"fixture:1","image_id":"sha256:fixture",
            "image_volumes":[],"containers":[],"volumes_from":["source:rw"],
            "configured_mounts":[
                {"type":"bind","source":"/host/token","target":"/token","read_only":true,
                    "declaration":{"kind":"secret","source":"token"}},
                {"type":"volume","source":"data","resolved_source":"engine-data","target":"/data",
                    "read_only":false,"volume":{"subpath":"one"}}
            ]}]
    });
    fs::write(&left, serde_json::to_vec(&report).unwrap()).unwrap();
    let service = &mut report["services"][0];
    service["volumes_from"] = json!(["source:ro"]);
    service["configured_mounts"][0]["declaration"]["source"] = json!("renamed");
    service["configured_mounts"][1]["volume"]["subpath"] = json!("two");
    fs::write(&right, serde_json::to_vec(&report).unwrap()).unwrap();
    let output = command()
        .arg("diff")
        .arg(&left)
        .arg(&right)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let text = String::from_utf8(output.stdout).unwrap();
    for evidence in [
        "; secret token",
        "; secret renamed",
        "; subpath one",
        "; subpath two",
        "; volumes from source:rw",
        "; volumes from source:ro",
    ] {
        assert!(text.contains(evidence), "{text}");
    }
}

#[test]
fn malformed_inputs_and_arguments_exit_two_without_echoing_values() {
    let dir = Temp::new();
    let invalid = dir.0.join("invalid.json");
    fs::write(&invalid, r#"{"services":"secret-value"}"#).unwrap();
    let output = command()
        .arg("--compose")
        .arg(invalid)
        .arg("--images")
        .arg(fixture("images.json"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("secret-value"));
    for args in [
        vec!["--live", "--compose", "resolved.json"],
        vec!["--unexpected"],
        vec!["--compose"],
    ] {
        assert_eq!(
            command().args(args).output().unwrap().status.code(),
            Some(2)
        );
    }
    assert_eq!(
        command().arg("--help").output().unwrap().status.code(),
        Some(0)
    );
}

#[test]
fn file_options_require_a_path_before_the_next_option() {
    for option in [
        "--compose",
        "--images",
        "--containers",
        "--daemon-info",
        "--docker",
        "-f",
    ] {
        for next in [
            Some("--json"),
            Some("--help"),
            Some("-h"),
            Some("--live"),
            Some("--timeout"),
            Some("-p"),
            Some("--project-name"),
            Some("--profile"),
            Some("--env-file"),
            Some("--project-directory"),
            Some("--docker"),
            Some("--docker=selected"),
            Some("--profile=jobs"),
            Some("--version"),
            Some("--compose"),
            Some("--images"),
            Some("--containers"),
            Some("--daemon-info"),
            Some("-f"),
            None,
        ] {
            let mut cmd = command();
            if matches!(option, "-f" | "--docker") {
                cmd.arg("--live");
            } else {
                if option != "--compose" {
                    cmd.arg("--compose").arg(fixture("shadowed-compose.json"));
                }
                if option != "--images" {
                    cmd.arg("--images").arg(fixture("images.json"));
                }
            }
            cmd.arg(option);
            if let Some(next) = next {
                cmd.arg(next);
            }
            let output = cmd.output().unwrap();
            assert_eq!(output.status.code(), Some(2), "{option} {next:?}");
            assert!(output.stdout.is_empty(), "{option} {next:?}");
            assert_eq!(
                String::from_utf8(output.stderr).unwrap(),
                format!(
                    "{}: {option} requires a file path.\n",
                    env!("CARGO_PKG_NAME")
                ),
                "{option} {next:?}"
            );
        }
    }
}

#[test]
fn offline_file_options_accept_unusual_filenames() {
    let dir = Temp::new();
    let inputs = [
        ("--compose", fixture("shadowed-compose.json")),
        ("--images", fixture("images.json")),
        ("--containers", fixture("shadowed-containers.json")),
    ];
    let names = [
        std::ffi::OsString::from("file with spaces.json"),
        "file=with=equals.json".into(),
        "non-ascii-é.json".into(),
        "-input.json".into(),
        "./--json".into(),
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStringExt;
            std::ffi::OsString::from_vec(b"non-utf8-\xff.json".to_vec())
        },
    ];
    for (selected, source) in &inputs {
        for name in &names {
            fs::copy(source, dir.0.join(name)).unwrap();
            for equals in [false, true] {
                let mut cmd = command();
                cmd.current_dir(&dir.0).arg("--json");
                for (option, source) in &inputs {
                    let path = if option == selected {
                        Path::new(name)
                    } else {
                        source
                    };
                    if equals {
                        let mut argument = std::ffi::OsString::from(format!("{option}="));
                        argument.push(path);
                        cmd.arg(argument);
                    } else {
                        cmd.arg(option).arg(path);
                    }
                }
                let output = cmd.output().unwrap();
                assert_eq!(
                    output.status.code(),
                    Some(1),
                    "{selected} {name:?} {equals}"
                );
                let report: Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(report["findings"][0]["code"], "VH002");
                assert!(output.stderr.is_empty());
            }
        }
    }
}

#[test]
fn version_and_bare_invocation_exit_successfully() {
    let expected = concat!(env!("CARGO_PKG_NAME"), " ", env!("CARGO_PKG_VERSION"), "\n");
    for prefix in [vec![], vec!["diff"], vec!["baseline"]] {
        let output = command().args(prefix).arg("--version").output().unwrap();
        assert_eq!(output.status.code(), Some(0));
        assert_eq!(output.stdout, expected.as_bytes());
        assert!(output.stderr.is_empty());
    }
    let bare = command().output().unwrap();
    let help = command().arg("--help").output().unwrap();
    assert_eq!(bare.status.code(), Some(0));
    assert_eq!(bare.stdout, help.stdout);
    assert!(bare.stderr.is_empty());
}

#[test]
fn unknown_option_names_are_escaped_and_omit_attached_values() {
    for prefix in [vec![], vec!["diff"], vec!["baseline"]] {
        let output = command()
            .args(prefix)
            .arg("--unknown\n\u{1b}[31m\u{202e}=private-value")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains(r"--unknown\n\u{1b}[31m\u{202e}"));
        assert!(!error.contains("private-value"));
        assert!(!error.contains('\u{1b}'));
        assert!(!error.contains('\u{202e}'));
        assert_eq!(error.lines().count(), 1);
    }
}

#[test]
fn equals_options_preserve_validation_and_baseline_behavior() {
    for option in [
        "--compose",
        "--images",
        "--containers",
        "--daemon-info",
        "--baseline",
        "--timeout",
        "--project-name",
        "--profile",
        "--env-file",
        "--project-directory",
        "--docker",
    ] {
        let output = command().arg(format!("{option}=")).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{option}");
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("requires"));
    }
    for option in ["--help", "--version", "--live", "--json"] {
        let output = command().arg(format!("{option}=true")).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{option}");
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains(&format!("Unknown option \"{option}\""))
        );
    }
    for repeated in [
        vec!["--timeout=1", "--timeout", "2"],
        vec!["--project-name=one", "-p", "two"],
        vec!["--project-directory=one", "--project-directory", "two"],
        vec!["--docker=one", "--docker", "two"],
    ] {
        let output = command().arg("--live").args(repeated).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("can only be supplied once"));
    }
    let dir = Temp::new();
    let report_path = dir.0.join("report.json");
    let baseline_path = dir.0.join("reviewed=warnings.json");
    let report = offline().arg("--json").output().unwrap();
    assert_eq!(report.status.code(), Some(1));
    fs::write(&report_path, &report.stdout).unwrap();
    let baseline = command()
        .arg("baseline")
        .arg(&report_path)
        .output()
        .unwrap();
    assert_eq!(baseline.status.code(), Some(0));
    fs::write(&baseline_path, baseline.stdout).unwrap();
    let mut argument = std::ffi::OsString::from("--baseline=");
    argument.push(baseline_path);
    let reviewed = offline()
        .arg(argument)
        .arg("--timeout=1")
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(reviewed.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&reviewed.stdout).unwrap();
    assert_eq!(report["baseline_summary"]["new_warnings"], 0);
    assert!(!report["findings"].as_array().unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn live_equals_options_are_forwarded_literally() {
    let values = [
        "--project-name=custom-project",
        "--profile=a=b",
        "--env-file=--json",
        "--project-directory=dir with spaces",
    ];
    let (output, log) = fake_docker(
        "#!/bin/sh\nprintf '[%s]\\n' \"$@\" >> \"$AUDIT_TEST_LOG\"\nexit 3\n",
        |command, _| {
            command
                .arg("--live")
                .args(values)
                .arg("--timeout=2")
                .output()
                .unwrap()
        },
    );
    assert_eq!(output.status.code(), Some(2));
    let mut expected = String::from("[compose]\n");
    for value in values {
        expected.push_str(&format!("[{value}]\n"));
    }
    expected.push_str("[config]\n[--format]\n[json]\n");
    assert_eq!(log, expected);
}

#[cfg(target_os = "linux")]
#[test]
fn live_equals_file_values_preserve_non_utf8_bytes() {
    use std::os::unix::ffi::OsStringExt;
    let mut raw = Vec::new();
    let (output, _) = fake_docker(
        "#!/bin/sh\nprintf '%s\\0' \"$@\" > \"$AUDIT_TEST_RAW_LOG\"\nexit 3\n",
        |command, compose| {
            let path = compose.with_extension("raw-log");
            let output = command
                .env("AUDIT_TEST_RAW_LOG", &path)
                .arg("--live")
                .arg(std::ffi::OsString::from_vec(
                    b"--env-file=non-utf8-\xff=env".to_vec(),
                ))
                .output()
                .unwrap();
            raw = fs::read(path).unwrap();
            output
        },
    );
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        raw,
        b"compose\0--env-file=non-utf8-\xff=env\0config\0--format\0json\0"
    );
}

#[cfg(unix)]
#[test]
fn closed_diagnostic_stream_keeps_error_exit_status() {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::process::Stdio;

    for case in ["help", "usage", "report"] {
        let mut cmd = if case == "report" {
            offline()
        } else {
            command()
        };
        if case == "help" {
            cmd.arg("--help");
        } else if case == "usage" {
            cmd.arg("--unexpected");
        }
        let (reader, writer) = UnixStream::pair().unwrap();
        drop(reader);
        let status = cmd
            .stdout(Stdio::from(OwnedFd::from(writer.try_clone().unwrap())))
            .stderr(Stdio::from(OwnedFd::from(writer)))
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(2));
    }
}

#[cfg(unix)]
fn fixture_interpreter_available(interpreter: &Path) -> bool {
    match fs::symlink_metadata(interpreter) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!(
                "skipping test: fixture interpreter {} is not installed",
                interpreter.display()
            );
            false
        }
        Err(error) => panic!("could not check fixture interpreter: {error}"),
    }
}

#[cfg(unix)]
#[test]
fn fixture_interpreter_guard_only_skips_missing_paths() {
    let dir = Temp::new();
    let interpreter = dir.0.join("interpreter");
    assert!(!fixture_interpreter_available(&interpreter));
    fs::write(&interpreter, "unusable interpreter").unwrap();
    assert!(fixture_interpreter_available(&interpreter));
    assert_eq!(
        Command::new(&interpreter).status().unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    fs::remove_file(&interpreter).unwrap();
    std::os::unix::fs::symlink(dir.0.join("missing"), &interpreter).unwrap();
    assert!(fixture_interpreter_available(&interpreter));
    assert_eq!(
        Command::new(&interpreter).status().unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
}

#[cfg(unix)]
fn fake_docker(script: &str, test: impl FnOnce(&mut Command, &Path) -> Output) -> (Output, String) {
    use std::os::unix::fs::PermissionsExt;
    let dir = Temp::new();
    let docker = dir.0.join("docker");
    fs::write(&docker, script).unwrap();
    fs::set_permissions(&docker, fs::Permissions::from_mode(0o700)).unwrap();
    let compose = dir.0.join("compose.yaml");
    fs::write(&compose, "services: {}\n").unwrap();
    let log = dir.0.join("commands");
    let mut command = command();
    command
        .env("PATH", format!("{}:/usr/bin:/bin", dir.0.display()))
        .env("AUDIT_TEST_LOG", &log)
        .env_remove("DOCKER_CONTEXT")
        .env("AUDIT_TEST_COMPOSE", fixture("shadowed-compose.json"))
        .env("AUDIT_TEST_IMAGES", fixture("images.json"))
        .env("AUDIT_TEST_CONTAINERS", fixture("shadowed-containers.json"));
    let output = test(&mut command, &compose);
    let log = fs::read_to_string(log).unwrap_or_default();
    (output, log)
}

#[cfg(unix)]
#[test]
fn live_file_option_accepts_unusual_filenames() {
    for name in ["file with spaces.yaml", "-input.yaml", "./--json"] {
        let (output, log) = fake_docker(
            "#!/bin/sh\nprintf '[%s]\\n' \"$@\" >> \"$AUDIT_TEST_LOG\"\nexit 3\n",
            |command, compose| {
                let dir = compose.parent().unwrap();
                fs::copy(compose, dir.join(name)).unwrap();
                command
                    .current_dir(dir)
                    .args(["--live", "-f", name])
                    .output()
                    .unwrap()
            },
        );
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("Docker failed"));
        assert_eq!(
            log,
            format!("[compose]\n[-f]\n[{name}]\n[config]\n[--format]\n[json]\n")
        );
    }
}

#[cfg(unix)]
#[test]
fn live_compose_context_is_shared_by_config_image_resolution_and_ps() {
    if !fixture_interpreter_available(Path::new("/usr/bin/python3")) {
        return;
    }
    let script = r#"#!/usr/bin/python3
import json, os, pathlib, sys
args = sys.argv[1:]
with open(os.environ['AUDIT_TEST_LOG'], 'a') as log:
    log.write(json.dumps({'args': args, 'cwd': os.getcwd(), 'pwd': os.environ['PWD']}) + '\n')
if args[0] == 'compose':
    if 'config' in args:
        if '--images' in args:
            print('custom-project-app')
        else:
            print(pathlib.Path(os.environ['AUDIT_TEST_COMPOSE']).read_text())
    elif 'ps' in args:
        print('aaaaaaaaaaaa')
    else:
        sys.exit(99)
elif args[:2] == ['info', '--format']:
    print('fixture-daemon')
elif args[:2] == ['image', 'inspect']:
    print('[{"Id":"sha256:build","RepoTags":["custom-project-app"],"Config":{"Volumes":{}}}]')
elif args[:2] == ['container', 'inspect']:
    print(pathlib.Path(os.environ['AUDIT_TEST_CONTAINERS']).read_text())
else:
    sys.exit(99)
"#;
    for project_option in ["-p", "--project-name"] {
        for case in ["selected", "foreign-project", "empty-profile"] {
            let mut expected = Vec::new();
            let mut cwd = PathBuf::new();
            let mut canonical_cwd = PathBuf::new();
            let (output, log) = fake_docker(script, |command, compose| {
                cwd = compose.parent().unwrap().to_owned();
                canonical_cwd = cwd.canonicalize().unwrap();
                let config = cwd.join("resolved.json");
                fs::write(&config, serde_json::to_vec(&json!({
                    "name":"custom-project",
                    "services": if case == "empty-profile" { json!({}) } else { json!({"app":{"build":{}}}) }
                })).unwrap()).unwrap();
                let containers = cwd.join("containers.json");
                fs::write(&containers, serde_json::to_vec(&json!([{
                    "Id":"aaaaaaaaaaaa", "Name":"/custom-project-app-1", "Image":"sha256:build",
                    "Config":{"Labels":{"com.docker.compose.project": if case == "foreign-project" { "other" } else { "custom-project" }, "com.docker.compose.service":"app"},"Volumes":{}},
                    "HostConfig":{"Mounts":[]}, "Mounts":[]
                }])).unwrap()).unwrap();
                if project_option == "--project-name" {
                    let executable = cwd.join("selected docker");
                    fs::rename(cwd.join("docker"), &executable).unwrap();
                    command.arg("--docker").arg(executable);
                }
                expected = [
                    "compose",
                    "--env-file",
                    "first env",
                    "-f",
                    "compose.yaml",
                    project_option,
                    "custom-project",
                    "--profile",
                    "database",
                    "--env-file",
                    "second env",
                    "--project-directory",
                    "project dir",
                    "--profile",
                    "jobs",
                ]
                .map(str::to_owned)
                .to_vec();
                command
                    .current_dir(&cwd)
                    .env("PWD", &cwd)
                    .env("AUDIT_TEST_COMPOSE", config)
                    .env("AUDIT_TEST_CONTAINERS", containers)
                    .arg("--live")
                    .args(&expected[1..])
                    .arg("--json")
                    .output()
                    .unwrap()
            });
            assert_eq!(
                output.status.code(),
                Some(if case == "selected" { 0 } else { 2 }),
                "{project_option} {case}"
            );
            assert!(output.stderr.is_empty());
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["complete"], case == "selected");
            if case == "selected" {
                assert_eq!(
                    report["services"][0]["containers"]
                        .as_array()
                        .unwrap()
                        .len(),
                    1
                );
            } else {
                assert!(
                    report["findings"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|finding| finding["code"] == "VH006")
                );
            }
            let calls: Vec<Value> = log
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            for call in &calls {
                assert_eq!(call["cwd"], canonical_cwd.to_str().unwrap());
                assert_eq!(call["pwd"], cwd.to_str().unwrap());
            }
            let compose_calls: Vec<_> = calls
                .iter()
                .filter(|call| call["args"][0] == "compose")
                .collect();
            let mut suffixes = vec![vec!["config", "--format", "json"]];
            if case != "empty-profile" {
                suffixes.push(vec!["config", "--images", "--", "app"]);
            }
            suffixes.push(vec!["ps", "--all", "--quiet"]);
            assert_eq!(compose_calls.len(), suffixes.len());
            for (call, suffix) in compose_calls.iter().zip(suffixes) {
                let mut full = expected.clone();
                full.extend(suffix.into_iter().map(str::to_owned));
                assert_eq!(call["args"], json!(full));
            }
        }
    }
}

#[test]
fn compose_context_options_validate_values_and_live_mode() {
    for option in [
        "-p",
        "--project-name",
        "--profile",
        "--env-file",
        "--project-directory",
    ] {
        for next in [
            None,
            Some("--json"),
            Some("--profile"),
            Some("--profile=jobs"),
            Some(""),
        ] {
            let mut cmd = command();
            cmd.args(["--live", "-f", "compose.yaml", option]);
            if let Some(next) = next {
                cmd.arg(next);
            }
            let output = cmd.output().unwrap();
            assert_eq!(output.status.code(), Some(2));
            assert!(output.stdout.is_empty());
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains(&format!("{option} requires a value."))
            );
        }
        let output = offline().args([option, "private-value"]).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("private-value"));
    }
    for args in [
        vec!["-p", "one", "--project-name", "two"],
        vec!["--project-directory", "one", "--project-directory", "two"],
    ] {
        let output = command()
            .args(["--live", "-f", "compose.yaml"])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("can only be supplied once"));
    }
}

#[cfg(unix)]
#[test]
fn live_without_file_options_delegates_discovery_to_compose() {
    if !fixture_interpreter_available(Path::new("/usr/bin/python3")) {
        return;
    }
    let script = r#"#!/usr/bin/python3
import json, os, pathlib, sys
args = sys.argv[1:]
with open(os.environ['AUDIT_TEST_LOG'], 'a') as log:
    log.write(json.dumps({'args': args, 'compose_file': os.environ.get('COMPOSE_FILE')}) + '\n')
if args[0] == 'compose':
    if 'config' in args:
        print(pathlib.Path(os.environ['AUDIT_TEST_COMPOSE']).read_text())
    elif 'ps' not in args:
        sys.exit(99)
elif args[:2] == ['info', '--format']:
    print('fixture-daemon')
elif args[:2] == ['image', 'inspect']:
    print(pathlib.Path(os.environ['AUDIT_TEST_IMAGES']).read_text())
else:
    sys.exit(99)
"#;
    for selection in ["default", "environment", "explicit"] {
        let (output, log) = fake_docker(script, |command, compose| {
            command
                .current_dir(compose.parent().unwrap())
                .env_remove("COMPOSE_FILE")
                .arg("--live");
            if selection != "default" {
                command.env("COMPOSE_FILE", "env-first.yaml:env-second.yaml");
            }
            if selection == "explicit" {
                command.args(["-f", "compose.yaml"]);
            }
            command.arg("--json").output().unwrap()
        });
        assert_eq!(output.status.code(), Some(1), "{selection}");
        assert!(output.stderr.is_empty());
        let calls: Vec<Value> = log
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let prefix = if selection == "explicit" {
            vec!["compose", "-f", "compose.yaml"]
        } else {
            vec!["compose"]
        };
        for (call, suffix) in [
            (calls.first().unwrap(), vec!["config", "--format", "json"]),
            (&calls[calls.len() - 2], vec!["ps", "--all", "--quiet"]),
        ] {
            let mut expected = prefix.clone();
            expected.extend(suffix);
            assert_eq!(call["args"], json!(expected));
            assert_eq!(
                call["compose_file"],
                if selection == "default" {
                    Value::Null
                } else {
                    json!("env-first.yaml:env-second.yaml")
                }
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn failed_explicit_compose_files_are_named_after_compose_runs() {
    let (output, log) = fake_docker(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$AUDIT_TEST_LOG\"\nprintf 'expanded-secret-value' >&2\nexit 3\n",
        |command, compose| {
            command
                .current_dir(compose.parent().unwrap())
                .args([
                    "--live",
                    "-f",
                    "missing\n\u{1b}[31m\u{202e}.yaml",
                    "-f",
                    "override.yaml",
                ])
                .output()
                .unwrap()
        },
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(
        log,
        "compose -f missing\n\u{1b}[31m\u{202e}.yaml -f override.yaml config --format json\n"
    );
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("Could not load Compose files"));
    assert!(error.contains("override.yaml"));
    assert!(error.contains("check -f paths, syntax and project options"));
    assert!(!error.contains("does not exist"));
    assert!(!error.contains("expanded-secret-value"));
    assert!(error.contains(r"missing\n\u{1b}[31m\u{202e}.yaml"));
    assert!(!error.contains('\u{1b}'));
    assert!(!error.contains('\u{202e}'));
}

#[cfg(unix)]
#[test]
fn discovery_failures_suggest_compose_selection_without_echoing_stderr() {
    let (output, log) = fake_docker(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$AUDIT_TEST_LOG\"\nprintf 'expanded-secret-value' >&2\nexit 3\n",
        |command, compose| {
            command
                .current_dir(compose.parent().unwrap())
                .arg("--live")
                .output()
                .unwrap()
        },
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(log, "compose config --format json\n");
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("file discovery, COMPOSE_FILE and project options"));
    assert!(!error.contains("expanded-secret-value"));
}

#[cfg(unix)]
#[test]
fn failed_compose_configuration_checks_a_selected_context_without_exposing_it() {
    if !fixture_interpreter_available(Path::new("/usr/bin/python3")) {
        return;
    }
    let script = r#"#!/usr/bin/python3
import json, os, sys
args = sys.argv[1:]
with open(os.environ['AUDIT_TEST_LOG'], 'a') as log:
    log.write(json.dumps(args) + '\n')
print('private-output-canary')
print('private-stderr-canary', file=sys.stderr)
if args[0] == 'compose':
    sys.exit(3)
if args[:2] == ['context', 'inspect']:
    sys.exit(0 if os.environ['AUDIT_TEST_VALID_CONTEXT'] == 'yes' else 1)
sys.exit(99)
"#;
    for (context, valid) in [
        ("", false),
        ("--private-context\n\u{1b}[31m", false),
        ("default", true),
    ] {
        let (output, log) = fake_docker(script, |command, compose| {
            command
                .env("DOCKER_CONTEXT", context)
                .env("AUDIT_TEST_VALID_CONTEXT", if valid { "yes" } else { "no" })
                .args(["--live", "-f"])
                .arg(compose)
                .arg("--json")
                .output()
                .unwrap()
        });
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let error = String::from_utf8(output.stderr).unwrap();
        for private in [
            "--private-context",
            "private-output-canary",
            "private-stderr-canary",
        ] {
            assert!(!error.contains(private));
        }
        assert!(!error.contains('\u{1b}'));
        let calls: Vec<Value> = log
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(calls.len(), if context.is_empty() { 1 } else { 2 });
        assert_eq!(calls[0][0], "compose");
        if !context.is_empty() {
            assert_eq!(
                calls[1],
                json!(["context", "inspect", "--format", "{{.Name}}", "--", context])
            );
        }
        if valid || context.is_empty() {
            assert!(error.contains("Could not load Compose files"));
            assert!(error.contains("check -f paths, syntax and project options"));
        } else {
            assert!(error.contains("Docker context validation"));
            assert!(error.contains("check DOCKER_CONTEXT and Docker configuration"));
            assert!(!error.contains("Could not load Compose files"));
            assert!(!error.contains("syntax"));
        }
    }
}

#[cfg(unix)]
#[test]
fn docker_override_is_one_executable_for_all_read_only_commands() {
    let script = r#"#!/bin/sh
if read -r value; then exit 98; fi
printf '%s\n' "$*" >> "$AUDIT_TEST_LOG"
case "$1 $2" in
  'compose -f')
    case "$4" in
      config) cat "$AUDIT_TEST_COMPOSE" ;;
      ps) printf 'aaaaaaaaaaaa\n' ;;
      *) exit 99 ;;
    esac ;;
  'info --format') printf 'fixture-daemon\n' ;;
  'image inspect') cat "$AUDIT_TEST_IMAGES" ;;
  'container inspect') cat "$AUDIT_TEST_CONTAINERS" ;;
  *) exit 99 ;;
esac
"#;
    let names = [
        std::ffi::OsString::from("docker tools;literal"),
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStringExt;
            std::ffi::OsString::from_vec(b"docker-\xff".to_vec())
        },
    ];
    for name in names {
        let (output, log) = fake_docker(script, |command, compose| {
            let dir = compose.parent().unwrap();
            let selected = dir.join(&name);
            fs::rename(dir.join("docker"), &selected).unwrap();
            let stdin = dir.join("stdin");
            fs::write(&stdin, "parent-input-must-not-reach-docker\n").unwrap();
            command
                .stdin(fs::File::open(stdin).unwrap())
                .args(["--live", "-f"])
                .arg(compose)
                .arg("--docker")
                .arg(selected)
                .arg("--json")
                .output()
                .unwrap()
        });
        assert_eq!(output.status.code(), Some(1), "{name:?}");
        assert!(output.stderr.is_empty());
        let calls: Vec<_> = log.lines().collect();
        assert_eq!(calls.len(), 6);
        assert!(calls[0].ends_with("config --format json"));
        assert_eq!(calls[1], "info --format {{.ID}}");
        assert_eq!(calls[2], "image inspect -- audit-fixture:1");
        assert!(calls[3].ends_with("ps --all --quiet"));
        assert_eq!(calls[4], "container inspect -- aaaaaaaaaaaa");
        assert_eq!(calls[5], "info --format {{.ID}}");
    }
}

#[cfg(unix)]
#[test]
fn missing_docker_override_is_redacted_and_never_interpreted_as_shell_text() {
    let (output, log) = fake_docker(
        "#!/bin/sh\nprintf 'unexpected default' >> \"$AUDIT_TEST_LOG\"\nexit 99\n",
        |command, compose| {
            let selected = compose
                .parent()
                .unwrap()
                .join("missing executable; touch unexpected-marker");
            let mut argument = std::ffi::OsString::from("--docker=");
            argument.push(selected);
            let output = command
                .current_dir(compose.parent().unwrap())
                .arg("--live")
                .arg(argument)
                .output()
                .unwrap();
            assert!(!compose.parent().unwrap().join("unexpected-marker").exists());
            output
        },
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(log.is_empty());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("check --docker or PATH"));
    assert!(!error.contains("missing executable"));
    assert!(!error.contains("Could not load Compose files"));
    assert!(!error.contains("syntax"));
    assert!(!error.contains("file discovery"));
    let offline = offline()
        .args(["--docker", "private-executable"])
        .output()
        .unwrap();
    assert_eq!(offline.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&offline.stderr).contains("private-executable"));
}

#[cfg(unix)]
fn wait_until(mut ready: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ready() {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "test process stalled"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(unix)]
struct TestProcess {
    child: Option<Child>,
    #[cfg(target_os = "linux")]
    pids: Option<PathBuf>,
}

#[cfg(target_os = "linux")]
fn pidfd(pid: i32) -> Option<OwnedFd> {
    // pidfd_open takes scalar arguments and pins the process identity across PID reuse.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        None
    } else {
        // A successful pidfd_open returns a new descriptor owned by this guard.
        Some(unsafe { OwnedFd::from_raw_fd(fd as i32) })
    }
}

#[cfg(target_os = "linux")]
fn pidfd_signal(fd: &OwnedFd, signal: i32) -> bool {
    // The descriptor remains open for this call, and a null siginfo requests a normal signal.
    unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        ) == 0
    }
}

#[cfg(target_os = "linux")]
fn require_pidfds() {
    let fd = pidfd(std::process::id() as i32)
        .expect("process cleanup tests require Linux 5.3+ with pidfd_open available");
    assert!(
        pidfd_signal(&fd, 0),
        "process cleanup tests require pidfd_send_signal permission"
    );
    eprintln!("pidfd cleanup available: pidfd_open and pidfd_send_signal preflight passed");
}

#[cfg(target_os = "linux")]
fn signal_owned_process(pid: i32, pids: &Path, signal: i32) -> bool {
    let Some(fd) = pidfd(pid) else {
        return false;
    };
    let mut marker = b"AUDIT_TEST_PIDS=".to_vec();
    marker.extend_from_slice(pids.as_os_str().as_encoded_bytes());
    if fs::read(format!("/proc/{pid}/environ"))
        .is_ok_and(|env| env.split(|byte| *byte == 0).any(|value| value == marker))
    {
        pidfd_signal(&fd, signal)
    } else {
        false
    }
}

#[cfg(unix)]
impl TestProcess {
    fn spawn(command: &mut Command, pids: Option<&Path>) -> Self {
        if let Some(pids) = pids {
            command.env("AUDIT_TEST_PIDS", pids);
        }
        Self {
            child: Some(
                command
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap(),
            ),
            #[cfg(target_os = "linux")]
            pids: pids.map(Path::to_path_buf),
        }
    }

    #[cfg(target_os = "linux")]
    fn pids(&self) -> Vec<i32> {
        self.pids
            .as_ref()
            .and_then(|path| fs::read_to_string(path).ok())
            .unwrap_or_default()
            .split_whitespace()
            .filter_map(|pid| pid.parse().ok())
            .filter(|pid| *pid > 1)
            .collect()
    }

    fn output(&mut self) -> Output {
        wait_until(|| self.child.as_mut().unwrap().try_wait().unwrap().is_some());
        self.child.take().unwrap().wait_with_output().unwrap()
    }
}

#[cfg(unix)]
impl Drop for TestProcess {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            drop(child.stdin.take());
            let _ = child.kill();
            let _ = child.wait();
        }
        #[cfg(target_os = "linux")]
        if let Some(pids) = self.pids.as_ref() {
            for pid in self.pids() {
                signal_owned_process(pid, pids, libc::SIGKILL);
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn live_wrapper_uses_only_read_only_docker_commands() {
    let script = r#"#!/bin/sh
printf '%s\n' "$*" >> "$AUDIT_TEST_LOG"
case "$1 $2" in
  'compose -f')
    case "$4" in
      config) cat "$AUDIT_TEST_COMPOSE" ;;
      ps) printf 'aaaaaaaaaaaa\n' ;;
      *) exit 99 ;;
    esac ;;
  'info --format') printf 'fixture-daemon\n' ;;
  'image inspect') cat "$AUDIT_TEST_IMAGES" ;;
  'container inspect') cat "$AUDIT_TEST_CONTAINERS" ;;
  *) exit 99 ;;
esac
"#;
    let (output, log) = fake_docker(script, |command, compose| {
        command
            .arg("--live")
            .arg("-f")
            .arg(compose)
            .arg("--json")
            .output()
            .unwrap()
    });
    assert_eq!(output.status.code(), Some(1));
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["findings"][0]["code"], "VH002");
    assert_eq!(json["daemon_id"], "fixture-daemon");
    assert_eq!(json["project_name"], "fixture");
    assert_eq!(json["tool_version"], env!("CARGO_PKG_VERSION"));
    let calls: Vec<_> = log.lines().collect();
    assert_eq!(calls.len(), 6);
    assert!(calls[0].ends_with("config --format json"));
    assert_eq!(calls[1], "info --format {{.ID}}");
    assert_eq!(calls[2], "image inspect -- audit-fixture:1");
    assert!(calls[3].ends_with("ps --all --quiet"));
    assert_eq!(calls[4], "container inspect -- aaaaaaaaaaaa");
    assert_eq!(calls[5], "info --format {{.ID}}");
}

#[cfg(unix)]
#[test]
fn live_daemon_failure_is_distinct_from_missing_images_and_redacted() {
    let script = r#"#!/bin/sh
printf '%s\n' "$*" >> "$AUDIT_TEST_LOG"
case "$1 $2" in
  'compose -f') cat "$AUDIT_TEST_COMPOSE" ;;
  'info --format')
    printf 'untrusted-partial-output\n'
    printf 'expanded-secret-value\n' >&2
    exit 1 ;;
  *) exit 99 ;;
esac
"#;
    let (output, log) = fake_docker(script, |command, compose| {
        command
            .args(["--live", "-f"])
            .arg(compose)
            .output()
            .unwrap()
    });
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("Docker daemon access"));
    assert!(!error.contains("images must already exist"));
    assert!(!error.contains("untrusted-partial-output"));
    assert!(!error.contains("expanded-secret-value"));
    let calls: Vec<_> = log.lines().collect();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1], "info --format {{.ID}}");
}

#[cfg(unix)]
#[test]
fn live_failure_does_not_echo_docker_stderr() {
    let (output, _) = fake_docker(
        "#!/bin/sh\necho expanded-secret-value >&2\nexit 3\n",
        |command, compose| {
            command
                .arg("--live")
                .arg("-f")
                .arg(compose)
                .output()
                .unwrap()
        },
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("expanded-secret-value"));
}

#[cfg(unix)]
#[test]
fn live_file_paths_preserve_compose_resolution_from_symlinked_working_directories() {
    use std::os::unix::fs::symlink;
    let script = r#"#!/bin/sh
printf '%s\n' "$*" >> "$AUDIT_TEST_LOG"
case "$1 $2" in
  'compose -f')
    case "$4" in
      config) cat "$AUDIT_TEST_COMPOSE" ;;
      ps) printf 'aaaaaaaaaaaa\n' ;;
      *) exit 99 ;;
    esac ;;
  'info --format') printf 'fixture-daemon\n' ;;
  'image inspect') cat "$AUDIT_TEST_IMAGES" ;;
  'container inspect') cat "$AUDIT_TEST_CONTAINERS" ;;
  *) exit 99 ;;
esac
"#;
    for logical_cwd in [true, false] {
        for case in [
            "relative",
            "dot-relative",
            "symlink",
            "absolute",
            "physical",
        ] {
            let mut expected = PathBuf::new();
            let (output, log) = fake_docker(script, |command, compose| {
                let physical = compose.parent().unwrap().join("physical");
                fs::create_dir(&physical).unwrap();
                fs::copy(compose, physical.join("compose.yaml")).unwrap();
                symlink("compose.yaml", physical.join("alias.yaml")).unwrap();
                let logical = compose.parent().unwrap().join("logical");
                symlink(&physical, &logical).unwrap();
                let cwd = if logical_cwd { &logical } else { &physical };
                expected = match case {
                    "relative" => "compose.yaml".into(),
                    "dot-relative" => "./compose.yaml".into(),
                    "symlink" => "alias.yaml".into(),
                    "absolute" => logical.join("alias.yaml"),
                    _ => physical.join("compose.yaml"),
                };
                command
                    .current_dir(cwd)
                    .env("PWD", cwd)
                    .args(["--live", "-f"])
                    .arg(&expected)
                    .arg("--json")
                    .output()
                    .unwrap()
            });
            assert_eq!(output.status.code(), Some(1), "{logical_cwd} {case}");
            assert!(output.stderr.is_empty());
            let calls: Vec<_> = log.lines().collect();
            assert_eq!(calls.len(), 6);
            assert_eq!(
                calls[0],
                format!("compose -f {} config --format json", expected.display())
            );
            assert_eq!(
                calls[3],
                format!("compose -f {} ps --all --quiet", expected.display())
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn live_parent_relative_paths_are_resolved_by_compose_from_logical_pwd() {
    use std::os::unix::fs::symlink;
    let script = r#"#!/bin/sh
printf '%s\n' "$*" >> "$AUDIT_TEST_LOG"
case "$1 $2" in
  'compose -f')
    test "$PWD" = "$AUDIT_TEST_LOGICAL_CWD" || exit 98
    case "$4" in
      config) cat "$AUDIT_TEST_COMPOSE" ;;
      ps) ;;
      *) exit 99 ;;
    esac ;;
  'info --format') printf '28.0.0\n' ;;
  'image inspect') cat "$AUDIT_TEST_IMAGES" ;;
  *) exit 99 ;;
esac
"#;
    for mode in ["--json", "--sarif"] {
        for (valid_pwd, physical_source) in [(true, false), (true, true), (false, true)] {
            let (output, log) = fake_docker(script, |command, compose| {
                let dir = compose.parent().unwrap();
                let physical = dir.join("physical/deep");
                fs::create_dir_all(&physical).unwrap();
                let logical_parent = dir.join("logical");
                fs::create_dir(&logical_parent).unwrap();
                fs::copy(compose, logical_parent.join("compose.yaml")).unwrap();
                let logical_cwd = logical_parent.join("link");
                symlink(&physical, &logical_cwd).unwrap();
                if physical_source {
                    fs::copy(compose, physical.parent().unwrap().join("compose.yaml")).unwrap();
                }
                let pwd = if valid_pwd {
                    &logical_cwd
                } else {
                    &logical_parent
                };
                let docker_pwd = if valid_pwd {
                    logical_cwd.clone()
                } else {
                    physical.canonicalize().unwrap()
                };
                assert!(logical_parent.join("compose.yaml").is_file());
                command
                    .current_dir(&logical_cwd)
                    .env("PWD", pwd)
                    .env("AUDIT_TEST_LOGICAL_CWD", docker_pwd)
                    .args(["--live", "-f", "../compose.yaml", mode])
                    .output()
                    .unwrap()
            });
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stderr.is_empty());
            let calls: Vec<_> = log.lines().collect();
            assert_eq!(calls[0], "compose -f ../compose.yaml config --format json");
            assert_eq!(calls[3], "compose -f ../compose.yaml ps --all --quiet");
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            if mode == "--sarif" {
                assert_eq!(report["runs"][0]["properties"]["complete"], true);
                let location = &report["runs"][0]["results"][0]["locations"][0];
                let uri = location["physicalLocation"]["artifactLocation"]["uri"]
                    .as_str()
                    .unwrap();
                assert!(
                    uri.ends_with(if valid_pwd {
                        "/logical/compose.yaml"
                    } else {
                        "/physical/compose.yaml"
                    }),
                    "{uri}"
                );
            } else {
                assert_eq!(report["complete"], true);
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn live_build_only_images_use_compose_resolved_references() {
    let script = r#"#!/bin/sh
printf '%s\n' "$*" >> "$AUDIT_TEST_LOG"
case "$1 $2" in
  'compose -f')
    case "$4 $5" in
      'config --format') cat "$AUDIT_TEST_COMPOSE" ;;
      'config --images')
        test "$6" = -- && test "$7" = app && test "$#" = 7 || exit 99
        printf '%s\n' "$AUDIT_TEST_REFERENCE" ;;
      'ps --all') if test "$AUDIT_TEST_STALE" = yes; then printf 'aaaaaaaaaaaa\n'; fi ;;
      *) exit 99 ;;
    esac ;;
  'info --format') printf 'fixture-daemon\n' ;;
  'image inspect')
    test "$3" = -- && test "$4" = "$AUDIT_TEST_REFERENCE" && test "$#" = 4 || exit 99
    if test "$AUDIT_TEST_MISSING" = yes; then printf 'untrusted-partial-output\n'; exit 1; fi
    printf '[{"Id":"sha256:built","RepoTags":["%s"],"Os":"linux","Config":{"Volumes":{"/built":{}}}}]' "$4" ;;
  'container inspect')
    printf '[{"Id":"aaaaaaaaaaaa","Name":"/fixture-app-1","Image":"sha256:old-build","Config":{"Labels":{"com.docker.compose.project":"fixture","com.docker.compose.service":"app"},"Volumes":{}},"HostConfig":{"Mounts":[]},"Mounts":[]}]' ;;
  *) exit 99 ;;
esac
"#;
    for (case, project, reference) in [
        ("default", "fixture", "fixture-app"),
        ("custom", "custom-project", "custom-project-app"),
        ("compatibility", "fixture", "fixture_app"),
        ("explicit", "fixture", "explicit:1"),
        ("missing", "fixture", "fixture-app"),
        ("stale", "fixture", "fixture-app"),
    ] {
        let (output, log) = fake_docker(script, |command, compose| {
            let config = compose.with_extension("json");
            let mut service = json!({"build":{"context":"expanded-build-secret"}});
            if case == "explicit" {
                service["image"] = json!(reference);
            }
            fs::write(
                &config,
                serde_json::to_vec(&json!({"name":project,"services":{"app":service}})).unwrap(),
            )
            .unwrap();
            command
                .env("AUDIT_TEST_COMPOSE", config)
                .env("AUDIT_TEST_REFERENCE", reference)
                .env(
                    "AUDIT_TEST_STALE",
                    if case == "stale" { "yes" } else { "no" },
                )
                .env(
                    "AUDIT_TEST_MISSING",
                    if case == "missing" { "yes" } else { "no" },
                )
                .env(
                    "COMPOSE_COMPATIBILITY",
                    if case == "compatibility" {
                        "true"
                    } else {
                        "false"
                    },
                )
                .args(["--live", "-f"])
                .arg(compose)
                .arg("--json")
                .output()
                .unwrap()
        });
        assert_eq!(
            output.status.code(),
            Some(if case == "missing" { 2 } else { 1 }),
            "{case}"
        );
        assert!(output.stderr.is_empty(), "{case}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["services"][0]["image"], reference, "{case}");
        if case == "missing" {
            assert_eq!(report["complete"], false);
            assert!(report["services"][0]["image_id"].is_null());
            assert_eq!(report["findings"][0]["code"], "VH004");
            assert!(
                report["findings"][0]["message"]
                    .as_str()
                    .unwrap()
                    .contains(reference)
            );
        } else {
            assert_eq!(report["complete"], true);
            assert_eq!(report["services"][0]["image_id"], "sha256:built");
            assert_eq!(report["services"][0]["image_volumes"], json!(["/built"]));
            assert_eq!(report["findings"][0]["code"], "VH001");
        }
        if case == "stale" {
            assert_eq!(
                report["services"][0]["containers"][0]["image"],
                "sha256:old-build"
            );
            assert!(report["findings"].as_array().unwrap().iter().any(|f| {
                f["code"] == "VH005"
                    && f["message"]
                        .as_str()
                        .unwrap()
                        .contains("different image ID")
            }));
        }
        assert_eq!(
            log.lines()
                .filter(|line| line.ends_with("config --images -- app"))
                .count(),
            usize::from(case != "explicit")
        );
        assert!(
            log.lines()
                .any(|line| line == format!("image inspect -- {reference}"))
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains("expanded-build-secret"));
        assert!(!String::from_utf8_lossy(&output.stdout).contains("untrusted-partial-output"));
    }
}

#[cfg(unix)]
#[test]
fn live_build_image_resolution_requires_unambiguous_successful_output() {
    let script = r#"#!/bin/sh
printf '%s\n' "$*" >> "$AUDIT_TEST_LOG"
case "$1 $2" in
  'compose -f')
    case "$4 $5" in
      'config --format') cat "$AUDIT_TEST_COMPOSE" ;;
      'config --images') printf '%s' "$AUDIT_TEST_REPLY"; exit "$AUDIT_TEST_EXIT" ;;
      *) exit 99 ;;
    esac ;;
  'info --format') printf 'fixture-daemon\n' ;;
  *) exit 99 ;;
esac
"#;
    for (reply, status) in [
        ("", "0"),
        ("expanded-secret-value another", "0"),
        ("expanded-secret-value\nanother\n", "0"),
        ("expanded-secret-value", "1"),
    ] {
        let (output, log) = fake_docker(script, |command, compose| {
            let config = compose.with_extension("json");
            fs::write(
                &config,
                br#"{"name":"fixture","services":{"app":{"build":{"context":"."}}}}"#,
            )
            .unwrap();
            command
                .env("AUDIT_TEST_COMPOSE", config)
                .env("AUDIT_TEST_REPLY", reply)
                .env("AUDIT_TEST_EXIT", status)
                .args(["--live", "-f"])
                .arg(compose)
                .arg("--json")
                .output()
                .unwrap()
        });
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("expanded-secret-value"));
        assert!(!log.contains("image inspect"));
    }
}

#[test]
fn offline_build_only_image_names_are_not_inferred() {
    let dir = Temp::new();
    let compose = dir.0.join("compose.json");
    let images = dir.0.join("images.json");
    fs::write(
        &compose,
        br#"{"name":"fixture","services":{"app":{"build":{"context":"."}}}}"#,
    )
    .unwrap();
    fs::write(
        &images,
        br#"[{"Id":"sha256:built","RepoTags":["fixture-app"],"Config":{"Volumes":{"/built":{}}}}]"#,
    )
    .unwrap();
    let output = command()
        .arg("--compose")
        .arg(compose)
        .arg("--images")
        .arg(images)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(report["services"][0]["image"].is_null());
    assert!(report["services"][0]["image_id"].is_null());
    assert!(report["services"][0]["image_volumes"].is_null());
    assert_eq!(report["findings"][0]["code"], "VH004");
}

#[cfg(unix)]
#[test]
fn live_missing_image_keeps_available_image_evidence() {
    let script = r#"#!/bin/sh
printf '%s\n' "$*" >> "$AUDIT_TEST_LOG"
case "$1 $2" in
  'compose -f')
    case "$4" in
      config) cat "$AUDIT_TEST_COMPOSE" ;;
      ps) exit 0 ;;
      *) exit 99 ;;
    esac ;;
  'info --format') printf 'fixture-daemon\n' ;;
  'image inspect')
    case "$4" in
      audit-fixture:1) cat "$AUDIT_TEST_IMAGES" ;;
      *) printf 'untrusted-partial-output\n'; printf 'expanded-secret-value\n' >&2; exit 1 ;;
    esac ;;
  *) exit 99 ;;
esac
"#;
    for missing_reference in [
        None,
        Some("missing-local-image:1"),
        Some("missing\n\u{1b}[31m\u{202e}:1"),
    ] {
        let missing = missing_reference.is_some();
        let reference = missing_reference.unwrap_or("audit-fixture:1");
        let (output, log) = fake_docker(script, |command, compose| {
            let config = compose.with_extension("json");
            fs::write(
                &config,
                serde_json::to_vec(&json!({"name":"fixture", "services":{
                    "db":{"image":"audit-fixture:1"}, "other":{"image":reference}
                }}))
                .unwrap(),
            )
            .unwrap();
            command
                .env("AUDIT_TEST_COMPOSE", config)
                .args(["--live", "-f"])
                .arg(compose)
                .arg("--json")
                .output()
                .unwrap()
        });
        assert_eq!(output.status.code(), Some(if missing { 2 } else { 1 }));
        assert!(output.stderr.is_empty());
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["complete"], !missing);
        assert_eq!(report["services"][0]["image_id"], "sha256:fixture");
        assert_eq!(report["services"][0]["image_volumes"], json!(["/data/db"]));
        assert!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "VH001" && f["service"] == "db")
        );
        let unknowns: Vec<_> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["code"] == "VH004")
            .collect();
        assert_eq!(unknowns.len(), usize::from(missing));
        if missing {
            assert_eq!(unknowns[0]["service"], "other");
            assert!(
                unknowns[0]["message"]
                    .as_str()
                    .unwrap()
                    .contains(&reference.escape_debug().to_string())
            );
            assert!(report["services"][1]["image_volumes"].is_null());
        }
        assert!(!String::from_utf8_lossy(&output.stdout).contains("untrusted-partial-output"));
        assert!(!String::from_utf8_lossy(&output.stdout).contains("expanded-secret-value"));
        assert_eq!(
            log.lines()
                .filter(|line| *line == "image inspect -- audit-fixture:1")
                .count(),
            1
        );
        assert_eq!(
            log.lines()
                .filter(|line| line.starts_with("image inspect -- "))
                .count(),
            if missing { 2 } else { 1 }
        );
    }
}

#[cfg(unix)]
#[test]
fn failed_image_inspection_is_not_accepted_even_with_valid_partial_json() {
    let script = r#"#!/bin/sh
case "$1 $2" in
  'compose -f')
    case "$4" in
      config) cat "$AUDIT_TEST_COMPOSE" ;;
      ps) exit 0 ;;
      *) exit 99 ;;
    esac ;;
  'info --format') printf 'fixture-daemon\n' ;;
  'image inspect') cat "$AUDIT_TEST_IMAGES"; exit 1 ;;
  *) exit 99 ;;
esac
"#;
    let (output, _) = fake_docker(script, |command, compose| {
        command
            .args(["--live", "-f"])
            .arg(compose)
            .arg("--json")
            .output()
            .unwrap()
    });
    assert_eq!(output.status.code(), Some(2));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["complete"], false);
    assert!(report["services"][0]["image_id"].is_null());
    assert!(report["services"][0]["image_volumes"].is_null());
    assert_eq!(report["findings"][0]["code"], "VH004");
    assert!(
        !report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["level"] == "warning")
    );
}

#[cfg(unix)]
#[test]
fn live_daemon_loss_during_image_collection_stays_an_error() {
    let script = r#"#!/bin/sh
case "$1 $2" in
  'compose -f') cat "$AUDIT_TEST_COMPOSE" ;;
  'info --format')
    if test -e "$AUDIT_TEST_LOG"; then printf 'expanded-secret-value\n' >&2; exit 1; fi
    touch "$AUDIT_TEST_LOG"
    printf 'fixture-daemon\n' ;;
  'image inspect') cat "$AUDIT_TEST_IMAGES"; exit 1 ;;
  *) exit 99 ;;
esac
"#;
    let (output, _) = fake_docker(script, |command, compose| {
        command
            .args(["--live", "-f"])
            .arg(compose)
            .arg("--json")
            .output()
            .unwrap()
    });
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("Docker daemon access"));
    assert!(!error.contains("expanded-secret-value"));
}

#[cfg(unix)]
#[test]
fn invalid_image_collection_stays_an_error() {
    let script = r#"#!/bin/sh
case "$1 $2" in
  'compose -f') cat "$AUDIT_TEST_COMPOSE" ;;
  'info --format') printf 'fixture-daemon\n' ;;
  'image inspect') printf '%s' "$AUDIT_TEST_REPLY"; exit "$AUDIT_TEST_EXIT" ;;
  *) exit 99 ;;
esac
"#;
    for (reply, status) in [
        ("not-json-expanded-secret-value", "0"),
        ("[]", "0"),
        ("[{},{}]", "0"),
        ("untrusted-partial-output", "7"),
    ] {
        let (output, _) = fake_docker(script, |command, compose| {
            command
                .env("AUDIT_TEST_REPLY", reply)
                .env("AUDIT_TEST_EXIT", status)
                .args(["--live", "-f"])
                .arg(compose)
                .arg("--json")
                .output()
                .unwrap()
        });
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("expanded-secret-value"));
    }
}

#[cfg(unix)]
#[test]
fn live_image_fanout_keeps_the_shared_deadline() {
    let script = r#"#!/bin/sh
printf '%s\n' "$*" >> "$AUDIT_TEST_LOG"
case "$1 $2" in
  'compose -f') cat "$AUDIT_TEST_COMPOSE" ;;
  'info --format') printf 'fixture-daemon\n' ;;
  'image inspect') sleep 0.4; cat "$AUDIT_TEST_IMAGES" ;;
  *) exit 99 ;;
esac
"#;
    let start = Instant::now();
    let (output, log) = fake_docker(script, |command, compose| {
        let config = compose.with_extension("json");
        fs::write(
            &config,
            br#"{"services":{"a":{"image":"a"},"b":{"image":"b"},"c":{"image":"c"}}}"#,
        )
        .unwrap();
        command
            .env("AUDIT_TEST_COMPOSE", config)
            .args(["--live", "-f"])
            .arg(compose)
            .args(["--json", "--timeout", "1"])
            .output()
            .unwrap()
    });
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("timed out"));
    assert!(start.elapsed() < Duration::from_secs(5));
    assert!(
        log.lines()
            .filter(|line| line.starts_with("image inspect -- "))
            .count()
            >= 2
    );
}

#[cfg(unix)]
#[test]
fn combined_image_output_is_bounded() {
    let script = r#"#!/bin/sh
case "$1 $2" in
  'compose -f') cat "$AUDIT_TEST_COMPOSE" ;;
  'info --format') printf 'fixture-daemon\n' ;;
  'image inspect')
    printf '[ '
    cat "$AUDIT_TEST_PADDING"
    printf '{"Config":{}}]'
    ;;
  *) exit 99 ;;
esac
"#;
    let (output, _) = fake_docker(script, |command, compose| {
        let config = compose.with_extension("json");
        fs::write(
            &config,
            br#"{"services":{"a":{"image":"a"},"b":{"image":"b"}}}"#,
        )
        .unwrap();
        // Generating the padding in the fake command could outlast the live deadline on a busy host.
        let padding = compose.with_extension("padding");
        fs::write(&padding, vec![b' '; 32 * 1024 * 1024]).unwrap();
        command
            .env("AUDIT_TEST_COMPOSE", config)
            .env("AUDIT_TEST_PADDING", padding)
            .args(["--live", "-f"])
            .arg(compose)
            .arg("--json")
            .output()
            .unwrap()
    });
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("Combined image inspection output exceeds the 64 MiB limit")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn discarded_docker_stderr_does_not_exhaust_the_address_space() {
    let script = "#!/bin/sh\nhead -c 67108864 /dev/zero >&2\nexit 7\n";
    let (output, _) = fake_docker(script, |command, compose| {
        Command::new("sh")
            .args(["-c", "ulimit -c 0; ulimit -v 65536; exec \"$@\"", "sh"])
            .arg(command.get_program())
            .args(["--live", "-f"])
            .arg(compose)
            .envs(
                command
                    .get_envs()
                    .filter_map(|(key, value)| value.map(|v| (key, v))),
            )
            .output()
            .unwrap()
    });
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Docker failed"));
}

#[cfg(unix)]
#[test]
fn live_timeout_covers_stalled_processes_and_inherited_output_pipes() {
    for script in [
        "#!/bin/sh\nexec sleep 10\n",
        "#!/bin/sh\nsleep 10 &\nexit 0\n",
        "#!/bin/sh\nexec 1>&-\nexec sleep 10\n",
    ] {
        let start = std::time::Instant::now();
        let (output, _) = fake_docker(script, |command, compose| {
            let executable = compose.with_file_name("docker with spaces");
            fs::rename(compose.with_file_name("docker"), &executable).unwrap();
            command
                .arg("--docker")
                .arg(executable)
                .args(["--live", "-f"])
                .arg(compose)
                .args(["--timeout", "1"])
                .output()
                .unwrap()
        });
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("timed out during Compose configuration"));
        assert!(!error.contains("Could not load Compose files"));
        assert!(!error.contains("syntax"));
        assert!(!error.contains("file discovery"));
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn live_timeout_is_shared_across_docker_commands() {
    require_pidfds();
    let script = r#"#!/bin/sh
printf '%s\n' "$*" >> "$AUDIT_TEST_LOG"
printf '%s\n' "$$" >> "$AUDIT_TEST_PIDS"
sleep 0.6 &
printf '%s\n' "$!" >> "$AUDIT_TEST_PIDS"
wait
case "$1 $2" in
  'compose -f')
    case "$4" in
      config) cat "$AUDIT_TEST_COMPOSE" ;;
      ps) printf 'aaaaaaaaaaaa\n' ;;
    esac ;;
  'info --format') printf 'fixture-daemon\n' ;;
  'image inspect') cat "$AUDIT_TEST_IMAGES" ;;
  'container inspect') cat "$AUDIT_TEST_CONTAINERS" ;;
esac
"#;
    let (output, log) = fake_docker(script, |command, compose| {
        let pids = compose.with_file_name("pids");
        command
            .args(["--live", "-f"])
            .arg(compose)
            .args(["--timeout", "1"]);
        TestProcess::spawn(command, Some(&pids)).output()
    });
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("timed out"));
    assert_eq!(log.lines().count(), 2);
}

#[cfg(target_os = "linux")]
#[test]
fn docker_stdin_is_closed_while_auditor_stdin_remains_open() {
    require_pidfds();
    let script = r#"#!/bin/sh
printf '%s\n' "$$" >> "$AUDIT_TEST_PIDS"
if read -r unexpected; then exit 99; fi
case "$1 $2" in
  'compose -f')
    case "$4" in
      config) cat "$AUDIT_TEST_COMPOSE" ;;
      ps) printf 'aaaaaaaaaaaa\n' ;;
    esac ;;
  'info --format') printf 'fixture-daemon\n' ;;
  'image inspect') cat "$AUDIT_TEST_IMAGES" ;;
  'container inspect') cat "$AUDIT_TEST_CONTAINERS" ;;
esac
"#;
    let (output, _) = fake_docker(script, |command, compose| {
        let pids = compose.with_file_name("pids");
        command
            .args(["--live", "-f"])
            .arg(compose)
            .args(["--timeout", "1"])
            .stdin(Stdio::piped());
        TestProcess::spawn(command, Some(&pids)).output()
    });
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stdout).contains("VH002"));
}

#[cfg(target_os = "linux")]
#[test]
fn sigterm_to_auditor_cleans_up_docker_and_its_grandchild() {
    require_pidfds();
    let script = r#"#!/bin/sh
printf '%s\n' "$$" > "$AUDIT_TEST_PIDS"
sleep 10 &
printf '%s\n' "$!" >> "$AUDIT_TEST_PIDS"
wait
"#;
    let (output, _) = fake_docker(script, |command, compose| {
        let pids = compose.with_file_name("pids");
        command.args(["--live", "-f"]).arg(compose);
        let mut process = TestProcess::spawn(command, Some(&pids));
        wait_until(|| process.pids().len() == 2);
        assert!(!signal_owned_process(
            process.child.as_ref().unwrap().id() as i32,
            &compose.with_file_name("unowned-pids"),
            libc::SIGTERM,
        ));
        assert!(signal_owned_process(
            process.child.as_ref().unwrap().id() as i32,
            &pids,
            libc::SIGTERM,
        ));
        let output = process.output();
        assert_eq!(output.status.code(), Some(130));
        assert!(output.stdout.is_empty());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("Interrupted during Compose configuration"));
        assert!(!error.contains("Could not load Compose files"));
        assert!(!error.contains("syntax"));
        assert!(!error.contains("file discovery"));
        wait_until(|| {
            process.pids().iter().all(
                |pid| match fs::read_to_string(format!("/proc/{pid}/stat")) {
                    Ok(stat) => {
                        matches!(stat.rsplit_once(") ").unwrap().1.as_bytes()[0], b'Z' | b'X')
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
                    Err(error) => panic!("Could not inspect test descendant: {error}"),
                },
            )
        });
        output
    });
    assert_eq!(output.status.code(), Some(130));
}

#[cfg(unix)]
#[test]
fn oversized_docker_output_is_rejected_without_a_partial_report() {
    let (output, _) = fake_docker(
        "#!/bin/sh\nhead -c 67108865 /dev/zero\n",
        |command, compose| {
            command
                .args(["--live", "-f"])
                .arg(compose)
                .output()
                .unwrap()
        },
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("64 MiB limit"));
}

#[test]
fn oversized_json_files_and_invalid_timeouts_are_rejected() {
    let dir = Temp::new();
    let large = dir.0.join("large.json");
    fs::File::create(&large)
        .unwrap()
        .set_len(64 * 1024 * 1024 + 1)
        .unwrap();
    let output = command()
        .arg("--compose")
        .arg(large)
        .arg("--images")
        .arg(fixture("images.json"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("64 MiB limit"));
    for value in ["0", "3601", "-1", "no", "1.5"] {
        assert_eq!(
            command()
                .args(["--live", "-f", "compose.yaml", "--timeout", value])
                .output()
                .unwrap()
                .status
                .code(),
            Some(2)
        );
    }
    assert_eq!(
        offline()
            .args(["--timeout", "1"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
}

#[cfg(unix)]
#[test]
fn pipes_without_a_writer_wait_until_the_read_deadline() {
    let dir = Temp::new();
    let fifo = dir.0.join("input.json");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let output = TestProcess::spawn(
        command()
            .arg("--compose")
            .arg(fifo)
            .args(["--timeout", "1"])
            .arg("--images")
            .arg(fixture("images.json")),
        None,
    )
    .output();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("Timed out reading Compose JSON input")
    );
}

#[cfg(unix)]
#[test]
fn named_pipe_inputs_accept_a_delayed_writer_and_bound_an_empty_writer() {
    use std::os::unix::fs::OpenOptionsExt;
    for empty in [false, true] {
        let dir = Temp::new();
        let fifo = dir.0.join("input.json");
        assert!(
            Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let mut process = TestProcess::spawn(
            command()
                .arg("--compose")
                .arg(&fifo)
                .arg("--images")
                .arg(fixture("images.json"))
                .args(["--json", "--timeout", "3"]),
            None,
        );
        std::thread::sleep(Duration::from_millis(100));
        let writer_deadline = Instant::now() + Duration::from_secs(3);
        let mut writer = loop {
            assert!(
                Instant::now() < writer_deadline,
                "test pipe consumer did not open"
            );
            match fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&fifo)
            {
                Ok(writer) => break writer,
                Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("Could not open test pipe writer: {error}"),
            }
        };
        if !empty {
            std::io::Write::write_all(
                &mut writer,
                &fs::read(fixture("shadowed-compose.json")).unwrap(),
            )
            .unwrap();
        }
        drop(writer);
        let output = process.output();
        assert_eq!(output.status.code(), Some(if empty { 2 } else { 1 }));
        if empty {
            assert!(output.stdout.is_empty());
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains("Timed out reading Compose JSON input")
            );
        } else {
            assert!(output.stderr.is_empty());
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["complete"], true);
            assert_eq!(report["project_name"], "fixture");
        }
    }
}

fn baseline_scope_inputs() -> (Value, Value) {
    (
        json!({"name":"project-a","services":{
            "db":{"image":"test/db:1","volumes":[
                {"type":"bind","source":"/host/db","target":"/data"},
                {"type":"bind","source":"/host/logs-a","target":"/logs"},
                {"type":"tmpfs","target":"/scratch"}]},
            "aux":{"image":"test/aux:1"}}}),
        json!([
            {"Id":"sha256:db","RepoTags":["test/db:1"],"Os":"linux","Config":{"Volumes":{"/data/db":{}}}},
            {"Id":"sha256:aux","RepoTags":["test/aux:1"],"Os":"linux","Config":{"Volumes":{}}}
        ]),
    )
}

fn baseline_cli_audit(
    directory: &Temp,
    compose: &Value,
    images: &Value,
    containers: Option<&Value>,
    baseline: Option<&Path>,
) -> Command {
    let mut audit = command();
    for (option, name, value) in [
        ("--compose", "compose.json", Some(compose)),
        ("--images", "images.json", Some(images)),
        ("--containers", "containers.json", containers),
    ] {
        if let Some(value) = value {
            let path = directory.0.join(name);
            fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();
            audit.arg(option).arg(path);
        }
    }
    if let Some(baseline) = baseline {
        audit.arg("--baseline").arg(baseline);
    }
    audit.arg("--json");
    audit
}

fn baseline_cli_result(command: &mut Command, expected: i32) -> Value {
    let output = command.output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(expected),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    serde_json::from_slice(&output.stdout).unwrap()
}

fn baseline_cli_file(directory: &Temp, report: &Value) -> PathBuf {
    let report_path = directory.0.join("report.json");
    fs::write(&report_path, serde_json::to_vec(report).unwrap()).unwrap();
    let baseline = baseline_cli_result(command().arg("baseline").arg(report_path), 0);
    let path = directory.0.join("baseline.json");
    fs::write(&path, serde_json::to_vec(&baseline).unwrap()).unwrap();
    path
}

fn baseline_warning_statuses(report: &Value) -> Vec<(&str, &str)> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|finding| {
            if finding["level"] == "warning" {
                Some((
                    finding["code"].as_str().unwrap(),
                    finding["baseline_status"].as_str().unwrap(),
                ))
            } else {
                assert!(finding.get("baseline_status").is_none());
                None
            }
        })
        .collect()
}

#[test]
fn baseline_json_preserves_reviewed_warnings_when_unrelated_evidence_changes() {
    let directory = Temp::new();
    let (compose, images) = baseline_scope_inputs();
    let original = baseline_cli_result(
        &mut baseline_cli_audit(&directory, &compose, &images, None, None),
        1,
    );
    assert!(
        original["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|finding| finding.get("baseline_status").is_none())
    );
    assert!(
        original["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["level"] == "info")
    );
    let baseline = baseline_cli_file(&directory, &original);
    for (field, value) in [
        ("source", json!("/host/logs-b")),
        ("read_only", json!(true)),
    ] {
        let mut changed = compose.clone();
        changed["services"]["db"]["volumes"][1][field] = value;
        let report = baseline_cli_result(
            &mut baseline_cli_audit(&directory, &changed, &images, None, Some(&baseline)),
            0,
        );
        assert_eq!(baseline_warning_statuses(&report), [("VH002", "reviewed")]);
        assert_eq!(
            report["baseline_summary"],
            json!({"existing_warnings":1,"new_warnings":0,"stale_warnings":0})
        );
    }
    for (field, value) in [
        ("source", json!("/host/replaced-db")),
        ("read_only", json!(true)),
    ] {
        let mut changed = compose.clone();
        changed["services"]["db"]["volumes"][0][field] = value;
        let report = baseline_cli_result(
            &mut baseline_cli_audit(&directory, &changed, &images, None, Some(&baseline)),
            1,
        );
        assert_eq!(baseline_warning_statuses(&report), [("VH002", "new")]);
        assert_eq!(
            report["baseline_summary"],
            json!({"existing_warnings":0,"new_warnings":1,"stale_warnings":1})
        );
    }
    let mut partial_images = json!([images[0].clone()]);
    partial_images[0]["Config"]["Volumes"]["/extra"] = json!({});
    let report = baseline_cli_result(
        &mut baseline_cli_audit(&directory, &compose, &partial_images, None, Some(&baseline)),
        2,
    );
    assert_eq!(report["complete"], false);
    assert_eq!(
        report["baseline_summary"],
        json!({"existing_warnings":1,"new_warnings":1,"stale_warnings":0})
    );
    assert!(baseline_warning_statuses(&report).contains(&("VH002", "reviewed")));
    assert!(baseline_warning_statuses(&report).contains(&("VH001", "new")));
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["code"] == "VH004" && finding["service"] == "aux")
    );
}

fn baseline_anonymous_inputs() -> (Value, Value, Value) {
    (
        json!({"name":"project-a","services":{"db":{"image":"test/db:1","volumes":[
            {"type":"volume","source":"db-data","target":"/data/db"}]}},
            "volumes":{"db-data":{"name":"retained-db"}}}),
        json!([{"Id":"sha256:db","RepoTags":["test/db:1"],"Os":"linux","Config":{"Volumes":{"/data/db":{}}}}]),
        json!([{"Id":"container-1","Name":"/project-a-db-1","Image":"sha256:db",
            "Config":{"Labels":{"com.docker.compose.service":"db","com.docker.compose.project":"project-a"}},
            "HostConfig":{"Mounts":[{"Type":"volume","Target":"/data/db"}]},
            "Mounts":[{"Type":"volume","Name":"anonymous-one","Destination":"/data/db","RW":true}]}]),
    )
}

#[test]
fn baseline_json_caps_identical_warning_occurrences_and_ignores_saved_statuses() {
    let directory = Temp::new();
    let (compose, images, containers) = baseline_anonymous_inputs();
    let mut original = baseline_cli_result(
        &mut baseline_cli_audit(&directory, &compose, &images, Some(&containers), None),
        1,
    );
    let baseline = baseline_cli_file(&directory, &original);
    let untagged = fs::read(&baseline).unwrap();
    for finding in original["findings"].as_array_mut().unwrap() {
        finding["baseline_status"] = json!("new");
    }
    assert_eq!(
        fs::read(baseline_cli_file(&directory, &original)).unwrap(),
        untagged
    );
    let mut replicas = containers.clone();
    let mut replica = containers[0].clone();
    replica["Id"] = json!("container-2");
    replica["Name"] = json!("/project-a-db-2");
    replicas.as_array_mut().unwrap().push(replica);
    let report = baseline_cli_result(
        &mut baseline_cli_audit(
            &directory,
            &compose,
            &images,
            Some(&replicas),
            Some(&baseline),
        ),
        1,
    );
    assert_eq!(
        report["baseline_summary"],
        json!({"existing_warnings":2,"new_warnings":1,"stale_warnings":0})
    );
    assert_eq!(
        baseline_warning_statuses(&report),
        [
            ("VH003", "reviewed"),
            ("VH005", "reviewed"),
            ("VH005", "new")
        ]
    );
    let duplicate: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["code"] == "VH005")
        .collect();
    assert_eq!(duplicate.len(), 2);
    let mut reviewed = (*duplicate[0]).clone();
    let mut new = (*duplicate[1]).clone();
    assert_eq!(
        reviewed.as_object_mut().unwrap().remove("container"),
        Some(json!("/project-a-db-1"))
    );
    assert_eq!(
        new.as_object_mut().unwrap().remove("container"),
        Some(json!("/project-a-db-2"))
    );
    reviewed.as_object_mut().unwrap().remove("baseline_status");
    new.as_object_mut().unwrap().remove("baseline_status");
    assert_eq!(reviewed, new);
}

#[test]
fn baseline_json_distinguishes_anonymous_renewal_from_source_and_mode_changes() {
    let directory = Temp::new();
    let (compose, images, containers) = baseline_anonymous_inputs();
    let original = baseline_cli_result(
        &mut baseline_cli_audit(&directory, &compose, &images, Some(&containers), None),
        1,
    );
    let baseline = baseline_cli_file(&directory, &original);
    let mut renewed = containers.clone();
    renewed[0]["Mounts"][0]["Name"] = json!("anonymous-two");
    renewed[0]["Id"] = json!("recreated");
    renewed[0]["Name"] = json!("/project-a-db-recreated");
    let report = baseline_cli_result(
        &mut baseline_cli_audit(
            &directory,
            &compose,
            &images,
            Some(&renewed),
            Some(&baseline),
        ),
        0,
    );
    assert_eq!(
        baseline_warning_statuses(&report),
        [("VH003", "reviewed"), ("VH005", "reviewed")]
    );
    assert_eq!(
        report["baseline_summary"],
        json!({"existing_warnings":2,"new_warnings":0,"stale_warnings":0})
    );
    for change in ["mode", "named-intent", "explicit-source"] {
        let mut desired = compose.clone();
        let mut actual = containers.clone();
        match change {
            "mode" => actual[0]["Mounts"][0]["RW"] = json!(false),
            "named-intent" => desired["volumes"]["db-data"]["name"] = json!("replacement-db"),
            _ => {
                actual[0]["HostConfig"]["Mounts"][0]["Source"] = json!("explicit-replacement");
                actual[0]["Mounts"][0]["Name"] = json!("explicit-replacement");
            }
        }
        let report = baseline_cli_result(
            &mut baseline_cli_audit(
                &directory,
                &desired,
                &images,
                Some(&actual),
                Some(&baseline),
            ),
            1,
        );
        let expected = if change == "explicit-source" {
            vec![("VH005", "new")]
        } else {
            vec![("VH003", "new"), ("VH005", "new")]
        };
        assert_eq!(baseline_warning_statuses(&report), expected, "{change}");
        assert_eq!(
            report["baseline_summary"],
            json!({"existing_warnings":0,"new_warnings":expected.len(),"stale_warnings":2})
        );
    }
    let mut unassessed = containers.clone();
    unassessed[0]["Mounts"].as_array_mut().unwrap().push(json!({
        "Type":"bind","Source":"/secret","Destination":"/run/secrets/config","RW":false
    }));
    let report = baseline_cli_result(
        &mut baseline_cli_audit(
            &directory,
            &compose,
            &images,
            Some(&unassessed),
            Some(&baseline),
        ),
        2,
    );
    assert_eq!(report["complete"], false);
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["code"] == "VH006"
                && finding["target"] == "/run/secrets/config"
                && finding["level"] == "unknown")
    );
    baseline_warning_statuses(&report);
}

#[test]
fn baseline_json_scopes_new_reviews_to_the_project_and_accepts_legacy_reviews() {
    let directory = Temp::new();
    let (mut compose, images) = baseline_scope_inputs();
    let original = baseline_cli_result(
        &mut baseline_cli_audit(&directory, &compose, &images, None, None),
        1,
    );
    assert_eq!(original["project_name"], "project-a");
    let baseline = baseline_cli_file(&directory, &original);
    let mut reviewed: Value = serde_json::from_slice(&fs::read(&baseline).unwrap()).unwrap();
    assert_eq!(reviewed["project_name"], "project-a");
    let same = baseline_cli_result(
        &mut baseline_cli_audit(&directory, &compose, &images, None, Some(&baseline)),
        0,
    );
    assert_eq!(baseline_warning_statuses(&same), [("VH002", "reviewed")]);
    compose["name"] = json!("project-b");
    let changed = baseline_cli_result(
        &mut baseline_cli_audit(&directory, &compose, &images, None, Some(&baseline)),
        1,
    );
    assert_eq!(baseline_warning_statuses(&changed), [("VH002", "new")]);
    assert_eq!(
        changed["baseline_summary"],
        json!({"existing_warnings":0,"new_warnings":1,"stale_warnings":1})
    );
    reviewed.as_object_mut().unwrap().remove("project_name");
    fs::write(&baseline, serde_json::to_vec(&reviewed).unwrap()).unwrap();
    let legacy = baseline_cli_result(
        &mut baseline_cli_audit(&directory, &compose, &images, None, Some(&baseline)),
        0,
    );
    assert_eq!(baseline_warning_statuses(&legacy), [("VH002", "reviewed")]);
}

fn baseline_partial_mount_inputs() -> (Value, Value, Value) {
    let (mut compose, images) = baseline_scope_inputs();
    compose["services"]["db"]["volumes"]
        .as_array_mut()
        .unwrap()
        .pop();
    let containers = json!([{
        "Id":"container","Name":"/project-a-db-1","Image":"sha256:db",
        "Config":{"Labels":{"com.docker.compose.service":"db","com.docker.compose.project":"project-a"},"Volumes":{"/data/db":{}}},
        "HostConfig":{"Binds":["/host/db:/data:rw","/host/logs-a:/logs:rw"]},
        "Mounts":[{"Type":"bind","Source":"/host/db","Destination":"/data","RW":true},
            {"Type":"bind","Source":"/host/logs-a","Destination":"/logs","RW":true},
            {"Type":"volume","Name":"anonymous-child","Destination":"/data/db","RW":true}]
    }]);
    (compose, images, containers)
}

#[test]
fn baseline_json_partial_mount_evidence_keeps_disjoint_reviews_and_incomplete_exit() {
    let directory = Temp::new();
    let (compose, images, containers) = baseline_partial_mount_inputs();
    let original = baseline_cli_result(
        &mut baseline_cli_audit(&directory, &compose, &images, Some(&containers), None),
        1,
    );
    let baseline = baseline_cli_file(&directory, &original);
    for (index, field) in [
        (1, "RW"),
        (1, "Source"),
        (0, "RW"),
        (0, "Source"),
        (2, "RW"),
        (2, "Name"),
    ] {
        let mut partial = containers.clone();
        partial[0]["Mounts"][index]
            .as_object_mut()
            .unwrap()
            .remove(field);
        let report = baseline_cli_result(
            &mut baseline_cli_audit(
                &directory,
                &compose,
                &images,
                Some(&partial),
                Some(&baseline),
            ),
            2,
        );
        let warning = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|finding| finding["code"] == "VH002")
            .unwrap();
        assert_eq!(warning["target"], "/data/db");
        assert_eq!(
            warning["baseline_status"],
            if index == 1 { "reviewed" } else { "new" },
            "{index}/{field}"
        );
        assert_eq!(
            report["baseline_summary"]["existing_warnings"],
            usize::from(index == 1)
        );
        assert_eq!(
            report["baseline_summary"]["stale_warnings"],
            usize::from(index != 1)
        );
        baseline_warning_statuses(&report);
    }
}

#[cfg(unix)]
#[test]
fn a_live_streamed_baseline_responds_to_sigterm_before_its_read_deadline() {
    let script = r#"#!/bin/sh
case "$1 $2" in
  'compose -f') case "$4" in
    config) cat "$AUDIT_TEST_COMPOSE" ;;
    ps) printf 'aaaaaaaaaaaa\n' ;;
    *) exit 99 ;;
    esac ;;
  'info --format') printf 'daemon-test\n' ;;
  'image inspect') cat "$AUDIT_TEST_IMAGES" ;;
  'container inspect') cat "$AUDIT_TEST_CONTAINERS"; touch "$AUDIT_TEST_READY" ;;
  *) exit 99 ;;
esac
"#;
    let (output, _) = fake_docker(script, |command, compose| {
        let ready = compose.with_file_name("stream-ready");
        command
            .args(["--live", "-f"])
            .arg(compose)
            .args(["--baseline", "-", "--timeout", "60"])
            .env("AUDIT_TEST_READY", &ready)
            .stdin(Stdio::piped());
        let mut process = TestProcess::spawn(command, None);
        wait_until(|| ready.exists());
        std::thread::sleep(Duration::from_millis(100));
        let child = process.child.as_mut().unwrap();
        assert!(child.try_wait().unwrap().is_none());
        let started = Instant::now();
        // This unreaped child still owns its PID until the guard waits for it.
        assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);
        let output = process.output();
        assert!(started.elapsed() < Duration::from_secs(2));
        output
    });
    assert_eq!(output.status.code(), Some(130));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Interrupted"));
}

#[cfg(unix)]
#[test]
fn daemon_identity_is_bounded_single_line_and_private() {
    if !fixture_interpreter_available(Path::new("/usr/bin/python3")) {
        return;
    }
    let script = r#"#!/usr/bin/python3
import os, pathlib, sys
args = sys.argv[1:]
if args[:1] == ['compose']:
    print(pathlib.Path(os.environ['AUDIT_TEST_COMPOSE']).read_text())
elif args[:2] == ['info', '--format']:
    sys.stdout.write(os.environ['AUDIT_TEST_ID'])
else:
    sys.exit(99)
"#;
    for id in [
        "",
        "  \n",
        "private-canary\nsecond",
        "private canary",
        &"x".repeat(257),
    ] {
        let (output, _) = fake_docker(script, |command, compose| {
            command
                .env("AUDIT_TEST_ID", id)
                .args(["--live", "-f"])
                .arg(compose)
                .arg("--json")
                .output()
                .unwrap()
        });
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains(if id.trim().is_empty() {
            "Docker daemon access failed"
        } else {
            "Invalid Docker daemon identity"
        }));
        assert!(!error.contains("private"));
        assert!(!error.contains("canary"));
    }
}

#[cfg(unix)]
#[test]
fn daemon_changes_during_image_recheck_or_final_collection_discard_evidence() {
    if !fixture_interpreter_available(Path::new("/usr/bin/python3")) {
        return;
    }
    let script = r#"#!/usr/bin/python3
import os, pathlib, sys
args = sys.argv[1:]
if args[:2] == ['info', '--format']:
    marker = pathlib.Path(os.environ['AUDIT_TEST_LOG'])
    print('private-canary-daemon' if marker.exists() else 'fixture-daemon')
    marker.touch()
elif args[:2] == ['compose', '-f']:
    if args[3] == 'config':
        print(pathlib.Path(os.environ['AUDIT_TEST_COMPOSE']).read_text())
    elif args[3] == 'ps':
        print('aaaaaaaaaaaa')
    else:
        sys.exit(99)
elif args[:2] == ['image', 'inspect']:
    print(pathlib.Path(os.environ['AUDIT_TEST_IMAGES']).read_text())
    sys.exit(int(os.environ['AUDIT_TEST_INSPECT_EXIT']))
elif args[:2] == ['container', 'inspect']:
    print(pathlib.Path(os.environ['AUDIT_TEST_CONTAINERS']).read_text())
else:
    sys.exit(99)
"#;
    for exit in ["0", "1"] {
        let (output, _) = fake_docker(script, |command, compose| {
            command
                .env("AUDIT_TEST_INSPECT_EXIT", exit)
                .args(["--live", "-f"])
                .arg(compose)
                .arg("--json")
                .output()
                .unwrap()
        });
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains("Docker daemon identity changed"));
        assert!(!error.contains("private-canary"));
    }
}

#[cfg(unix)]
#[test]
fn timeout_stops_a_ready_descendant_from_writing_after_return() {
    for (ending, timeout) in [("wait", 5), ("wait", 1), ("exit 0", 1)] {
        let script = format!(
            "#!/bin/sh\n(printf ready > \"$AUDIT_TEST_READY\"; sleep 2; printf survived > \"$AUDIT_TEST_LATE\") &\n{ending}\n"
        );
        fake_docker(&script, |command, compose| {
            let ready = compose.with_file_name("child-ready");
            let late = compose.with_file_name("child-late");
            let output = command
                .env("AUDIT_TEST_READY", &ready)
                .env("AUDIT_TEST_LATE", &late)
                .args(["--live", "-f"])
                .arg(compose)
                .args(["--timeout", &timeout.to_string()])
                .output()
                .unwrap();
            assert!(
                ready.is_file(),
                "the owned child must start before cleanup can be assessed"
            );
            let error = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(2));
            assert!(output.stdout.is_empty());
            if timeout == 1 {
                assert!(error.contains("timed out"), "{error}");
                // The child is bounded even if process-group cleanup regresses.
                std::thread::sleep(Duration::from_millis(2200));
                assert!(!late.exists(), "a timed-out descendant remained alive");
            } else {
                assert!(!error.contains("timed out"), "{error}");
                assert_eq!(fs::read_to_string(late).unwrap(), "survived");
            }
            output
        });
    }
}

#[test]
fn baseline_incomplete_distinct_exit_keeps_per_warning_markers() {
    let directory = Temp::new();
    let (compose, images) = baseline_scope_inputs();
    let original = baseline_cli_result(
        &mut baseline_cli_audit(&directory, &compose, &images, None, None),
        1,
    );
    let baseline = baseline_cli_file(&directory, &original);
    let mut partial_images = json!([images[0].clone()]);
    partial_images[0]["Config"]["Volumes"]["/extra"] = json!({});
    let report = baseline_cli_result(
        baseline_cli_audit(&directory, &compose, &partial_images, None, Some(&baseline))
            .arg("--distinct-exit-codes"),
        3,
    );
    assert_eq!(report["complete"], false);
    assert_eq!(
        report["baseline_summary"],
        json!({"existing_warnings":1,"new_warnings":1,"stale_warnings":0})
    );
    let statuses = baseline_warning_statuses(&report);
    assert!(statuses.contains(&("VH002", "reviewed")));
    assert!(statuses.contains(&("VH001", "new")));
}

#[test]
fn baseline_json_partial_mount_distinct_exit_keeps_scoped_markers() {
    let directory = Temp::new();
    let (compose, images, containers) = baseline_partial_mount_inputs();
    let original = baseline_cli_result(
        &mut baseline_cli_audit(&directory, &compose, &images, Some(&containers), None),
        1,
    );
    let baseline = baseline_cli_file(&directory, &original);
    for index in [1, 0, 2] {
        let mut partial = containers.clone();
        partial[0]["Mounts"][index]
            .as_object_mut()
            .unwrap()
            .remove("RW");
        let report = baseline_cli_result(
            baseline_cli_audit(
                &directory,
                &compose,
                &images,
                Some(&partial),
                Some(&baseline),
            )
            .arg("--distinct-exit-codes"),
            3,
        );
        assert_eq!(report["complete"], false);
        let warning = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|finding| finding["code"] == "VH002")
            .unwrap();
        assert_eq!(
            warning["baseline_status"],
            if index == 1 { "reviewed" } else { "new" }
        );
        baseline_warning_statuses(&report);
    }
}

#[test]
fn windows_bind_replay_keeps_json_and_text_outputs_private() {
    let dir = Temp::new();
    let compose = dir.0.join("compose.json");
    let containers = dir.0.join("containers.json");
    let source = r"c:\private-data\db";
    fs::write(
        &compose,
        serde_json::to_vec(&json!({"name":"fixture", "services":{"db":{
        "image":"audit-fixture:1", "environment":{"PASSWORD":"never-print-this"},
        "volumes":[{"type":"bind", "source":source, "target":"/data/db"}]}}}))
        .unwrap(),
    )
    .unwrap();
    fs::write(&containers, serde_json::to_vec(&json!([{
        "Id":"container-1", "Name":"/fixture-db-1", "Image":"sha256:fixture",
        "Config":{"Env":["PASSWORD=never-print-this"], "Labels":{
            "com.docker.compose.service":"db", "com.docker.compose.project":"fixture"}},
        "Mounts":[{"Type":"bind", "Source":"C:/private-data/db/", "Destination":"/data/db", "RW":true}]
    }])).unwrap()).unwrap();
    for json_output in [false, true] {
        let mut command = command();
        command
            .arg("--compose")
            .arg(&compose)
            .arg("--images")
            .arg(fixture("images.json"))
            .arg("--containers")
            .arg(&containers);
        if json_output {
            command.arg("--json");
        }
        let output = command.output().unwrap();
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stderr.is_empty());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(!text.contains("never-print-this"));
        assert!(text.contains("C:/private-data/db"));
        if json_output {
            let report: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(report["complete"], true);
            assert_eq!(
                report["services"][0]["containers"][0]["mounts"][0]["source"],
                "C:/private-data/db"
            );
        }
    }
}

#[cfg(unix)]
fn orphan_snapshot() -> Value {
    json!({"schema_version":2,"tool_version":env!("CARGO_PKG_VERSION"),
    "project_name":"fixture","daemon_id":"fixture-daemon", "complete":true,
    "actual_mounts_requested":true,"findings":[],"services":[{
        "service":"db","image":"fixture:1","image_id":"sha256:fixture","image_volumes":["/data"],
        "configured_mounts":[],"containers":[{
            "id":"old-container","name":"/fixture-db-1","image":"sha256:fixture",
            "mounts":[{"type":"volume","source":"anonymous-captured","target":"/data",
                "classification":"anonymous_volume","read_only":false}]
        }]
    }]})
}

#[cfg(unix)]
const ORPHAN_DOCKER: &str = r#"#!/usr/bin/python3
import json, os, pathlib, sys
args = sys.argv[1:]
log = pathlib.Path(os.environ['AUDIT_TEST_LOG'])
previous = log.read_text().splitlines() if log.exists() else []
with log.open('a') as output:
    output.write(json.dumps(args) + '\n')
mode = os.environ.get('AUDIT_TEST_ORPHAN_MODE', 'orphan')
if args == ['info', '--format', '{{.ID}}']:
    print('private-daemon-canary' if mode == 'different-daemon' or (mode == 'daemon-switch' and previous) else 'fixture-daemon')
elif args == ['volume', 'ls', '--quiet', '--filter', 'name=anonymous-captured']:
    if mode == 'deleted':
        pass
    elif mode == 'deleted-list-error':
        print('private-value-canary')
        sys.exit(1)
    elif mode == 'deleted-invalid-list':
        print('/private-value-canary')
    elif mode == 'deleted-excessive-list':
        print('other-volume\n' * 100001)
    elif mode == 'transient-inspect-error':
        print('anonymous-captured')
    else:
        sys.exit(99)
elif args == ['volume', 'inspect', '--', 'anonymous-captured']:
    if mode == 'missing' or mode.startswith('deleted') or mode == 'transient-inspect-error':
        print('untrusted-partial-output')
        print('private-value-canary', file=sys.stderr)
        sys.exit(1)
    if mode == 'malformed-inspect':
        print('private-value-canary')
    elif mode == 'wrong-name':
        print('[{"Name":"private-value-canary"}]')
    elif mode == 'extra-volumes':
        print('[{"Name":"anonymous-captured"},{"Name":"extra-volume"}]')
    else:
        print('[{"Name":"anonymous-captured","Options":{"PASSWORD":"private-value-canary"}}]')
elif args == ['ps', '--all', '--quiet', '--filter', 'volume=anonymous-captured']:
    if mode in ['stopped-attachment', 'foreign-attachment']:
        print('aaaaaaaaaaaa')
    elif mode == 'listing-error':
        print('private-value-canary')
        sys.exit(1)
    elif mode == 'invalid-attachment':
        print('private-value-canary')
    elif mode == 'timeout':
        import time
        time.sleep(60)
    elif mode == 'oversized':
        sys.stdout.write('a' * (64 * 1024 * 1024 + 1))
else:
    sys.exit(99)
"#;

#[cfg(unix)]
fn run_orphans(value: &Value, mode: &str, json: bool) -> (Output, String) {
    fake_docker(ORPHAN_DOCKER, |command, compose| {
        let report = compose.with_extension("report.json");
        fs::write(&report, serde_json::to_vec(value).unwrap()).unwrap();
        command
            .arg("orphans")
            .arg(report)
            .env("AUDIT_TEST_ORPHAN_MODE", mode);
        if mode == "timeout" {
            command.args(["--timeout", "1"]);
        }
        if json {
            command.arg("--json");
        }
        command.output().unwrap()
    })
}

#[cfg(unix)]
#[test]
fn orphan_checks_only_captured_anonymous_names_and_deduplicates_replicas() {
    if !fixture_interpreter_available(Path::new("/usr/bin/python3")) {
        return;
    }
    let mut saved = orphan_snapshot();
    let mut replica = saved["services"][0]["containers"][0].clone();
    replica["id"] = json!("replica");
    replica["name"] = json!("/fixture-db-2");
    saved["services"][0]["containers"]
        .as_array_mut()
        .unwrap()
        .push(replica);
    for (index, classification) in ["named_volume", "explicit_or_reused_volume"]
        .into_iter()
        .enumerate()
    {
        saved["services"][0]["containers"][0]["mounts"].as_array_mut().unwrap().push(json!({
            "type":"volume","source":format!("uncaptured-name-{index}"),"target":format!("/other-{index}"),
            "classification":classification,"read_only":false
        }));
    }
    let (output, log) = run_orphans(&saved, "orphan", true);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report,
        json!({"schema_version":1,"complete":true,"project_name":"fixture",
        "daemon_id":"fixture-daemon","candidate_count":1,"orphans":["anonymous-captured"],"uncertainties":[]})
    );
    let calls: Vec<Value> = log
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        calls,
        vec![
            json!(["info", "--format", "{{.ID}}"]),
            json!(["volume", "inspect", "--", "anonymous-captured"]),
            json!([
                "ps",
                "--all",
                "--quiet",
                "--filter",
                "volume=anonymous-captured"
            ]),
            json!(["info", "--format", "{{.ID}}"])
        ]
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains("private-value-canary"));
    let (output, _) = run_orphans(&saved, "orphan", false);
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("Unattached captured volume: anonymous-captured")
    );
}

#[cfg(unix)]
#[test]
fn orphan_checks_include_stopped_and_other_project_attachments() {
    if !fixture_interpreter_available(Path::new("/usr/bin/python3")) {
        return;
    }
    for mode in ["stopped-attachment", "foreign-attachment"] {
        let (output, _) = run_orphans(&orphan_snapshot(), mode, true);
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stderr.is_empty());
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["complete"], true);
        assert_eq!(report["candidate_count"], 1);
        assert_eq!(report["orphans"], json!([]));
    }
    let mut saved = orphan_snapshot();
    saved["services"][0]["containers"] = json!([]);
    let (output, log) = run_orphans(&saved, "orphan", true);
    assert_eq!(output.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["candidate_count"], 0);
    assert_eq!(report["orphans"], json!([]));
    assert_eq!(log.lines().count(), 2);
}

#[cfg(unix)]
#[test]
fn orphan_missing_or_failed_evidence_stays_unknown_and_private() {
    if !fixture_interpreter_available(Path::new("/usr/bin/python3")) {
        return;
    }
    for mode in [
        "missing",
        "malformed-inspect",
        "wrong-name",
        "extra-volumes",
        "listing-error",
        "invalid-attachment",
        "deleted-list-error",
        "deleted-invalid-list",
        "deleted-excessive-list",
        "transient-inspect-error",
    ] {
        let (output, _) = run_orphans(&orphan_snapshot(), mode, true);
        assert_eq!(output.status.code(), Some(2), "{mode}");
        assert!(output.stderr.is_empty());
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["complete"], false);
        assert_eq!(report["orphans"], json!([]));
        assert!(!report["uncertainties"].as_array().unwrap().is_empty());
        assert!(!String::from_utf8_lossy(&output.stdout).contains("private-value-canary"));
    }
    let mut saved = orphan_snapshot();
    saved["complete"] = json!(false);
    saved["services"][0]["containers"][0]["mounts"][0]["classification"] =
        json!("volume_origin_unknown");
    let (output, log) = run_orphans(&saved, "orphan", true);
    assert_eq!(output.status.code(), Some(2));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["candidate_count"], 0);
    assert_eq!(report["orphans"], json!([]));
    assert_eq!(log.lines().count(), 2);
    saved["services"][0]["containers"][0]["mounts"][0]["classification"] =
        json!("anonymous_volume");
    let (output, _) = run_orphans(&saved, "orphan", true);
    assert_eq!(output.status.code(), Some(2));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["orphans"], json!(["anonymous-captured"]));
    assert_eq!(report["complete"], false);
}

#[cfg(unix)]
#[test]
fn orphan_deleted_volume_is_clear_only_after_successful_absence_check() {
    if !fixture_interpreter_available(Path::new("/usr/bin/python3")) {
        return;
    }
    let (output, log) = run_orphans(&orphan_snapshot(), "deleted", true);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["candidate_count"], 1);
    assert_eq!(report["complete"], true);
    assert_eq!(report["orphans"], json!([]));
    assert_eq!(report["uncertainties"], json!([]));
    assert!(log.contains(r#"["volume", "ls", "--quiet", "--filter", "name=anonymous-captured"]"#));
    assert!(!log.contains(r#"["ps""#));
    let (output, _) = run_orphans(&orphan_snapshot(), "deleted", false);
    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).contains("No unattached volumes found"));
}

#[cfg(unix)]
#[test]
fn orphan_checks_require_known_identity_and_discard_cross_daemon_evidence() {
    for field in ["project_name", "daemon_id"] {
        let mut saved = orphan_snapshot();
        saved.as_object_mut().unwrap().remove(field);
        let (output, log) = run_orphans(&saved, "orphan", true);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(log.is_empty());
    }
    if !fixture_interpreter_available(Path::new("/usr/bin/python3")) {
        return;
    }
    for source in [
        Value::Null,
        json!(""),
        json!("--private-value-canary"),
        json!("private-value-canary\n"),
    ] {
        let mut saved = orphan_snapshot();
        saved["services"][0]["containers"][0]["mounts"][0]["source"] = source;
        let (output, log) = run_orphans(&saved, "orphan", true);
        assert_eq!(output.status.code(), Some(2));
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["candidate_count"], 0);
        assert_eq!(log.lines().count(), 2);
        assert!(!String::from_utf8_lossy(&output.stdout).contains("private-value-canary"));
    }
    for mode in ["different-daemon", "daemon-switch"] {
        let (output, _) = run_orphans(&orphan_snapshot(), mode, true);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("private-daemon-canary"));
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(if mode == "different-daemon" {
                "saved report belongs to a different Docker daemon"
            } else {
                "identity changed during collection"
            })
        );
    }
}

#[cfg(unix)]
#[test]
fn orphan_checks_reuse_override_equals_stdin_and_deadline_boundaries() {
    if !fixture_interpreter_available(Path::new("/usr/bin/python3")) {
        return;
    }
    let saved = orphan_snapshot();
    let (output, log) = fake_docker(ORPHAN_DOCKER, |command, compose| {
        let dir = compose.parent().unwrap();
        let executable = dir.join("selected docker;literal");
        fs::rename(dir.join("docker"), &executable).unwrap();
        let report = dir.join("stdin.json");
        fs::write(&report, serde_json::to_vec(&saved).unwrap()).unwrap();
        command
            .arg("orphans")
            .arg("-")
            .arg(format!("--docker={}", executable.display()))
            // Four interpreter starts can exceed a short deadline on a busy host.
            .args(["--timeout=60", "--json"])
            .stdin(fs::File::open(report).unwrap())
            .output()
            .unwrap()
    });
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(log.lines().count(), 4);
    for mode in ["timeout", "oversized"] {
        let (output, _) = run_orphans(&saved, mode, true);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn orphan_argument_validation_is_private_and_does_not_collect() {
    for arguments in [
        vec!["orphans"],
        vec!["orphans", "one", "two"],
        vec!["orphans", "one", "--timeout=0"],
        vec!["orphans", "one", "--timeout=private-value-canary"],
        vec!["orphans", "one", "--timeout=1", "--timeout=2"],
        vec!["orphans", "one", "--docker=first", "--docker=second"],
        vec!["orphans", "one", "--json=private-value-canary"],
    ] {
        let output = command().args(arguments).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("private-value-canary"));
    }
}

#[test]
fn saved_report_commands_follow_the_audit_option_rules() {
    let dir = Temp::new();
    let report = dir.0.join("report.json");
    fs::write(&report, offline().arg("--json").output().unwrap().stdout).unwrap();
    let run = |arguments: &[&str]| {
        let output = command()
            .arg(arguments[0])
            .arg(&report)
            .args(&arguments[1..])
            .output()
            .unwrap();
        (
            output.status.code().unwrap(),
            String::from_utf8(output.stderr).unwrap(),
        )
    };
    let same = report.to_str().unwrap();
    // A repeated output flag is accepted, as the audit command accepts it.
    assert_eq!(run(&["diff", same, "--json", "--json"]), (0, String::new()));
    assert_eq!(
        run(&["diff", same, "--sarif", "--sarif"]),
        (0, String::new())
    );
    assert_eq!(
        run(&["diff", same, "--json", "--sarif"]).1,
        "volhint: --json and --sarif cannot be combined.\n"
    );
    for arguments in [vec!["diff", same], vec!["orphans"]] {
        let repeated = [arguments, vec!["--distinct-exit-codes"; 2]].concat();
        assert_eq!(
            run(&repeated),
            (
                2,
                "volhint: --distinct-exit-codes can only be supplied once.\n".into()
            ),
            "{repeated:?}"
        );
    }
    // Both commands that only read reports take the read deadline.
    assert_eq!(run(&["diff", same, "--timeout", "5"]), (0, String::new()));
    assert_eq!(run(&["baseline", "--timeout=5"]), (0, String::new()));
    for command in ["diff", "baseline"] {
        for (arguments, message) in [
            (
                vec!["--timeout=0"],
                "--timeout requires an integer from 1 to 3600 seconds.",
            ),
            (
                vec!["--timeout", "1", "--timeout", "2"],
                "--timeout can only be supplied once.",
            ),
        ] {
            let arguments = [vec![command], arguments].concat();
            assert_eq!(
                run(&arguments),
                (2, format!("volhint: {message}\n")),
                "{command}"
            );
        }
    }
    // A report stream that never ends is abandoned at that deadline, not after 30 seconds.
    for arguments in [
        vec!["baseline", "-"],
        vec!["diff", "-", same],
        vec!["diff", same, "-"],
    ] {
        let started = std::time::Instant::now();
        let mut stalled = crate::command()
            .args(&arguments)
            .args(["--timeout", "1"])
            .stdin(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let stdin = stalled.stdin.take();
        let output = stalled.wait_with_output().unwrap();
        drop(stdin);
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "volhint: Timed out reading saved audit report JSON input.\n"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "{arguments:?}"
        );
    }
    // A repeated output flag on orphans gets as far as reading the report.
    for format in ["--json", "--sarif"] {
        let output = crate::command()
            .args(["orphans", "missing.json", format, format])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "volhint: Could not read saved audit report JSON file.\n"
        );
    }
    // Options a command does not have are still refused.
    for arguments in [
        ["baseline", "--json"],
        ["baseline", "--distinct-exit-codes"],
    ] {
        assert!(run(&arguments).1.starts_with("volhint: Unknown option "));
    }
}

#[cfg(unix)]
#[test]
fn orphans_can_tell_an_incomplete_report_from_an_error() {
    if !fixture_interpreter_available(Path::new("/usr/bin/python3")) {
        return;
    }
    for (mode, format, expected) in [
        ("missing", "--json", 3),
        ("missing", "--sarif", 3),
        ("orphan", "--json", 1),
    ] {
        let (output, _) = fake_docker(ORPHAN_DOCKER, |command, compose| {
            let report = compose.with_extension("report.json");
            fs::write(&report, serde_json::to_vec(&orphan_snapshot()).unwrap()).unwrap();
            command
                .arg("orphans")
                .arg(report)
                // A repeated output flag is accepted here too.
                .args(["--distinct-exit-codes", format, format])
                .env("AUDIT_TEST_ORPHAN_MODE", mode)
                .output()
                .unwrap()
        });
        assert_eq!(output.status.code(), Some(expected), "{mode} {format}");
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        if format == "--sarif" {
            assert_eq!(value["runs"][0]["invocations"][0]["exitCode"], expected);
        } else {
            assert_eq!(value["complete"], expected == 1);
        }
    }
    // An error that emits no report stays 2.
    let output = command()
        .args(["orphans", "missing.json", "--distinct-exit-codes"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "volhint: Could not read saved audit report JSON file.\n"
    );
}

#[cfg(unix)]
#[test]
fn live_file_is_forwarded_like_the_short_option() {
    for spelling in [vec!["--file", "compose.yaml"], vec!["--file=compose.yaml"]] {
        let (output, log) = fake_docker(
            "#!/bin/sh\nprintf '[%s]' \"$@\" >> \"$AUDIT_TEST_LOG\"\nexit 3\n",
            |command, compose| {
                command
                    .current_dir(compose.parent().unwrap())
                    .arg("--live")
                    .args(&spelling)
                    .output()
                    .unwrap()
            },
        );
        assert_eq!(output.status.code(), Some(2));
        assert!(
            log.starts_with("[compose][--file][compose.yaml][config]"),
            "{spelling:?}: {log}"
        );
    }
    let output = command()
        .args(["--live", "--file", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "volhint: --file requires a file path.\n"
    );
}

#[test]
fn offline_desktop_metadata_is_optional_bounded_and_redacted() {
    let directory = Temp::new();
    let containers = directory.0.join("containers.json");
    let metadata = directory.0.join("daemon.json");
    let mut actual: Value =
        serde_json::from_slice(&fs::read(fixture("shadowed-containers.json")).unwrap()).unwrap();
    actual[0]["HostConfig"]["Binds"] = json!(["/host_mnt/host/data:/data:rw"]);
    actual[0]["Mounts"][0]["Source"] = json!("/host_mnt/host/data");
    fs::write(&containers, serde_json::to_vec(&actual).unwrap()).unwrap();
    for (os, expected_findings) in [("Docker Desktop", 1), ("Ubuntu 24.04", 2)] {
        fs::write(
            &metadata,
            serde_json::to_vec(&json!({"OperatingSystem":os,"Ignored":"private-info"})).unwrap(),
        )
        .unwrap();
        let output = command()
            .arg("--compose")
            .arg(fixture("shadowed-compose.json"))
            .arg("--images")
            .arg(fixture("images.json"))
            .arg("--containers")
            .arg(&containers)
            .arg(format!("--daemon-info={}", metadata.display()))
            .arg("--json")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stderr.is_empty());
        assert!(!String::from_utf8_lossy(&output.stdout).contains("private-info"));
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            report["findings"].as_array().unwrap().len(),
            expected_findings
        );
        assert!(report["daemon_id"].is_null());
    }
    fs::write(
        &metadata,
        br#"{"OperatingSystem":{"private-info":"secret"}}"#,
    )
    .unwrap();
    let output = offline()
        .arg("--daemon-info")
        .arg(&metadata)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("private-info"));
    let output = command()
        .arg("--live")
        .arg("--daemon-info")
        .arg(&metadata)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("Live mode does not accept offline JSON inputs")
    );
    let output = offline()
        .arg("--daemon-info")
        .arg(&metadata)
        .arg("--daemon-info")
        .arg(&metadata)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("can only be supplied once"));
}

#[cfg(unix)]
#[test]
fn live_desktop_metadata_query_is_minimal_and_precedes_daemon_recheck() {
    if !fixture_interpreter_available(Path::new("/usr/bin/python3")) {
        return;
    }
    let script = r#"#!/usr/bin/python3
import json, os, pathlib, sys
args = sys.argv[1:]
with open(os.environ['AUDIT_TEST_LOG'], 'a') as log:
    log.write(json.dumps(args) + '\n')
if args[:2] == ['compose', '-f']:
    if args[3] == 'config':
        print(pathlib.Path(os.environ['AUDIT_TEST_COMPOSE']).read_text())
    elif args[3] == 'ps':
        print('aaaaaaaaaaaa')
    else:
        sys.exit(99)
elif args == ['info', '--format', '{{.ID}}']:
    print('fixture-daemon')
elif args == ['info', '--format', '{"OperatingSystem":{{json .OperatingSystem}}}']:
    if os.environ['AUDIT_TEST_OS'] == 'failure':
        print('private-daemon-error', file=sys.stderr)
        sys.exit(9)
    print(json.dumps({'OperatingSystem': os.environ['AUDIT_TEST_OS']}))
elif args[:2] == ['image', 'inspect']:
    print(pathlib.Path(os.environ['AUDIT_TEST_IMAGES']).read_text())
elif args[:2] == ['container', 'inspect']:
    actual = json.loads(pathlib.Path(os.environ['AUDIT_TEST_CONTAINERS']).read_text())
    actual[0]['HostConfig']['Binds'] = ['/host_mnt/host/data:/data:rw']
    actual[0]['Mounts'][0]['Source'] = '/host_mnt/host/data'
    print(json.dumps(actual))
else:
    sys.exit(99)
"#;
    for (os, expected_findings) in [("Docker Desktop", 1), ("Ubuntu 24.04", 2), ("failure", 0)] {
        let (output, log) = fake_docker(script, |command, compose| {
            command
                .env("AUDIT_TEST_OS", os)
                .args(["--live", "-f"])
                .arg(compose)
                .arg("--json")
                .output()
                .unwrap()
        });
        let calls: Vec<Value> = log
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(
            calls[5],
            json!([
                "info",
                "--format",
                r#"{"OperatingSystem":{{json .OperatingSystem}}}"#
            ])
        );
        if os == "failure" {
            assert_eq!(output.status.code(), Some(2));
            assert!(output.stdout.is_empty());
            assert!(!String::from_utf8_lossy(&output.stderr).contains("private-daemon-error"));
            assert_eq!(calls.len(), 6);
        } else {
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stderr.is_empty());
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(
                report["findings"].as_array().unwrap().len(),
                expected_findings
            );
            assert_eq!(calls.len(), 7);
            assert_eq!(calls[6], json!(["info", "--format", "{{.ID}}"]));
        }
    }
}

#[test]
fn sarif_preserves_warning_context_with_whole_input_file_locations() {
    let output = offline().arg("--sarif").output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let log: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(log["version"], "2.1.0");
    let run = &log["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "volhint");
    assert_eq!(run["tool"]["driver"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(
        run["tool"]["driver"]["informationUri"],
        "https://github.com/theinfosecguy/volhint"
    );
    assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), 8);
    assert_eq!(run["results"][0]["ruleId"], "VH002");
    assert_eq!(run["results"][0]["level"], "warning");
    assert_eq!(run["results"][0]["properties"]["service"], "db");
    assert_eq!(run["results"][0]["properties"]["target"], "/data/db");
    assert_eq!(run["properties"]["project_name"], "fixture");
    assert_eq!(run["invocations"][0]["executionSuccessful"], true);
    assert_eq!(run["invocations"][0]["exitCode"], 1);
    let location = &run["results"][0]["locations"][0]["physicalLocation"];
    assert!(
        location["artifactLocation"]["uri"]
            .as_str()
            .unwrap()
            .ends_with("tests/fixtures/shadowed-compose.json")
    );
    assert!(
        !location["artifactLocation"]["uri"]
            .as_str()
            .unwrap()
            .starts_with("file:")
    );
    assert_eq!(
        run["results"][0]["locations"][0]["logicalLocations"][0]["fullyQualifiedName"],
        "services/db"
    );
    assert!(run["results"][0].get("suppressions").is_none());
    assert!(location.get("region").is_none());
    assert_eq!(run["artifacts"].as_array().unwrap().len(), 1);
    assert!(
        run["invocations"][0]["workingDirectory"]["uri"]
            .as_str()
            .unwrap()
            .starts_with("file:")
    );
    assert!(
        run["invocations"][0]["toolExecutionNotifications"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let text = String::from_utf8(output.stdout).unwrap();
    for absent in ["never-print-this", "PASSWORD", "Env", "commandLine"] {
        assert!(!text.contains(absent), "{absent}");
    }
    let incompatible = offline().args(["--sarif", "--json"]).output().unwrap();
    assert!(incompatible.stdout.is_empty());
    assert_eq!(incompatible.status.code(), Some(2));
}

#[test]
fn sarif_retains_unknown_evidence_info_levels_and_replica_context() {
    let dir = Temp::new();
    let compose_path = dir.0.join("compose.json");
    fs::write(&compose_path, serde_json::to_vec(&json!({
        "name":"fixture", "services":{
            "db":{"image":"audit-fixture:1","volumes":[{"type":"volume","source":"db","target":"/data/db"}]},
            "missing":{"image":"missing:1","tmpfs":["/cache"]}
        }, "volumes":{"db":{"name":"fixture_db"}}
    })).unwrap()).unwrap();
    let output = command()
        .arg("--compose")
        .arg(compose_path)
        .arg("--images")
        .arg(fixture("images.json"))
        .arg("--containers")
        .arg(fixture("shadowed-containers.json"))
        .arg("--sarif")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let log: Value = serde_json::from_slice(&output.stdout).unwrap();
    let run = &log["runs"][0];
    assert_eq!(run["properties"]["complete"], false);
    assert_eq!(run["invocations"][0]["executionSuccessful"], false);
    assert_eq!(run["invocations"][0]["exitCode"], 2);
    assert_eq!(
        run["invocations"][0]["toolExecutionNotifications"][0]["level"],
        "warning"
    );
    let results = run["results"].as_array().unwrap();
    assert!(results.iter().any(|result| result["ruleId"] == "VH004"
        && result["level"] == "warning"
        && result["properties"]["evidence_level"] == "unknown"));
    assert!(
        results
            .iter()
            .any(|result| result["ruleId"] == "VH100" && result["level"] == "note")
    );
    assert!(results.iter().any(|result| result["ruleId"] == "VH005"
        && result["properties"]["container"] == "/fixture-db-1"));
    for rule in run["tool"]["driver"]["rules"].as_array().unwrap() {
        let expected = if rule["id"] == "VH100" {
            "note"
        } else {
            "warning"
        };
        assert_eq!(rule["defaultConfiguration"]["level"], expected);
        assert!(!rule["fullDescription"]["text"].as_str().unwrap().is_empty());
    }
}

#[test]
fn sarif_baselines_keep_reviewed_and_new_warnings_visible() {
    let dir = Temp::new();
    let report_path = dir.0.join("report.json");
    fs::write(
        &report_path,
        offline().arg("--json").output().unwrap().stdout,
    )
    .unwrap();
    let baseline = command().arg("baseline").arg(report_path).output().unwrap();
    assert!(baseline.status.success());
    let baseline_path = dir.0.join("reviewed.json");
    fs::write(&baseline_path, baseline.stdout).unwrap();
    let reviewed = offline()
        .arg("--baseline")
        .arg(&baseline_path)
        .arg("--sarif")
        .output()
        .unwrap();
    assert!(reviewed.status.success());
    let log: Value = serde_json::from_slice(&reviewed.stdout).unwrap();
    let run = &log["runs"][0];
    assert_eq!(
        run["properties"]["baseline_summary"]["existing_warnings"],
        1
    );
    assert_eq!(
        run["results"][0]["properties"]["baseline_status"],
        "reviewed"
    );
    assert_eq!(run["results"][0]["level"], "warning");
    assert_eq!(
        run["results"][0]["suppressions"],
        json!([{"kind":"external","status":"accepted"}])
    );
    assert_eq!(run["invocations"][0]["exitCode"], 0);
    let mut compose: Value =
        serde_json::from_slice(&fs::read(fixture("shadowed-compose.json")).unwrap()).unwrap();
    compose["services"]["db"]["volumes"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"volume","target":"/extra"}));
    let compose_path = dir.0.join("changed.json");
    fs::write(&compose_path, serde_json::to_vec(&compose).unwrap()).unwrap();
    let changed = command()
        .arg("--compose")
        .arg(compose_path)
        .arg("--images")
        .arg(fixture("images.json"))
        .arg("--containers")
        .arg(fixture("shadowed-containers.json"))
        .arg("--baseline")
        .arg(baseline_path)
        .arg("--sarif")
        .output()
        .unwrap();
    assert_eq!(changed.status.code(), Some(1));
    let log: Value = serde_json::from_slice(&changed.stdout).unwrap();
    let results = log["runs"][0]["results"].as_array().unwrap();
    assert!(
        results
            .iter()
            .any(|result| result["properties"]["baseline_status"] == "reviewed")
    );
    assert!(
        results
            .iter()
            .any(|result| result["properties"]["baseline_status"] == "new")
    );
    for result in results {
        assert_eq!(
            result.get("suppressions").is_some(),
            result["properties"]["baseline_status"] == "reviewed"
        );
    }
    assert_eq!(
        log["runs"][0]["properties"]["baseline_summary"]["existing_warnings"],
        1
    );
    assert!(
        log["runs"][0]["properties"]["baseline_summary"]["new_warnings"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert!(
        log["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|result| result["ruleId"] == "VH003")
    );
}

#[test]
fn explain_accepts_public_and_legacy_codes_without_docker_or_inputs() {
    let dir = Temp::new();
    for metadata in volhint::findings::FINDING_CODES {
        let public = command()
            .args(["--explain", metadata.code])
            .env("PATH", &dir.0)
            .output()
            .unwrap();
        assert!(public.status.success());
        let legacy = command()
            .arg(format!(
                "--explain={}",
                metadata.code.replacen("VH", "CSA", 1)
            ))
            .env("PATH", &dir.0)
            .output()
            .unwrap();
        assert!(legacy.status.success());
        assert_eq!(legacy.stdout, public.stdout);
        for code in [
            metadata.code.to_ascii_lowercase(),
            metadata.code.replacen("VH", "vH", 1),
            metadata.code.replacen("VH", "cSa", 1),
        ] {
            let mixed = command()
                .args(["--explain", &code])
                .env("PATH", &dir.0)
                .output()
                .unwrap();
            assert!(mixed.status.success());
            assert_eq!(mixed.stdout, public.stdout);
        }
        let text = String::from_utf8(public.stdout).unwrap();
        assert!(text.contains(metadata.code));
        assert!(text.contains(metadata.level));
        assert!(text.contains(metadata.explanation));
    }
    for args in [
        vec!["--explain", "private-canary"],
        vec!["--explain"],
        vec!["--explain="],
        vec!["--explain", "VH001", "--live"],
        vec!["--explain", "VH001", "--sarif"],
        vec!["--explain", "VH001", "--distinct-exit-codes"],
        vec![
            "--explain",
            "VH001",
            "--daemon-info",
            "private-metadata.json",
        ],
    ] {
        let output = command().args(args).env("PATH", &dir.0).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("private-canary"));
    }
    let unknown = command().args(["--explain", "VH999"]).output().unwrap();
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("Unknown finding code"));
}

#[test]
fn sarif_invocation_exit_code_matches_distinct_policy_and_preserves_baseline_errors() {
    let dir = Temp::new();
    let compose_path = dir.0.join("mixed.json");
    let mut compose: Value =
        serde_json::from_slice(&fs::read(fixture("shadowed-compose.json")).unwrap()).unwrap();
    compose["services"]["unknown"] = json!({"image":"missing:1"});
    fs::write(&compose_path, serde_json::to_vec(&compose).unwrap()).unwrap();
    for (compose, expected) in [
        (fixture("shadowed-compose.json"), 1),
        (compose_path.clone(), 2),
    ] {
        for distinct in [false, true] {
            let mut run = command();
            run.arg("--compose")
                .arg(&compose)
                .arg("--images")
                .arg(fixture("images.json"))
                .arg("--sarif");
            if distinct {
                run.arg("--distinct-exit-codes");
            }
            let output = run.output().unwrap();
            let exit = if distinct && expected == 2 {
                3
            } else {
                expected
            };
            assert_eq!(output.status.code(), Some(exit));
            let log: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(log["runs"][0]["invocations"][0]["exitCode"], exit);
            assert_eq!(
                log["runs"][0]["invocations"][0]["executionSuccessful"],
                expected != 2
            );
            assert!(
                log["runs"][0]["results"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|finding| finding["level"] == "warning")
            );
        }
    }
    let report_path = dir.0.join("report.json");
    fs::write(
        &report_path,
        offline().arg("--json").output().unwrap().stdout,
    )
    .unwrap();
    let reviewed = command()
        .arg("baseline")
        .arg(&report_path)
        .output()
        .unwrap();
    assert!(reviewed.status.success());
    let baseline_path = dir.0.join("reviewed.json");
    fs::write(&baseline_path, reviewed.stdout).unwrap();
    let accepted = offline()
        .arg("--baseline")
        .arg(&baseline_path)
        .args(["--sarif", "--distinct-exit-codes"])
        .output()
        .unwrap();
    assert!(accepted.status.success());
    let log: Value = serde_json::from_slice(&accepted.stdout).unwrap();
    assert_eq!(log["runs"][0]["invocations"][0]["exitCode"], 0);
    assert_eq!(
        log["runs"][0]["properties"]["baseline_summary"]["existing_warnings"],
        1
    );
    let incomplete = command()
        .arg("--compose")
        .arg(&compose_path)
        .arg("--images")
        .arg(fixture("images.json"))
        .arg("--baseline")
        .arg(&baseline_path)
        .args(["--sarif", "--distinct-exit-codes"])
        .output()
        .unwrap();
    assert_eq!(incomplete.status.code(), Some(3));
    assert!(incomplete.stderr.is_empty());
    let log: Value = serde_json::from_slice(&incomplete.stdout).unwrap();
    let run = &log["runs"][0];
    assert_eq!(run["invocations"][0]["exitCode"], 3);
    assert_eq!(run["invocations"][0]["executionSuccessful"], false);
    assert_eq!(
        run["properties"]["baseline_summary"]["existing_warnings"],
        1
    );
    assert_eq!(run["properties"]["baseline_summary"]["new_warnings"], 0);
    assert!(
        run["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["ruleId"] == "VH002"
                && finding["properties"]["evidence_level"] == "warning"
                && finding["properties"]["baseline_status"] == "reviewed")
    );
    assert!(
        run["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["properties"]["evidence_level"] == "unknown")
    );

    fs::write(&baseline_path, "{}").unwrap();
    let malformed = offline()
        .arg("--baseline")
        .arg(&baseline_path)
        .args(["--sarif", "--distinct-exit-codes"])
        .output()
        .unwrap();
    assert_eq!(malformed.status.code(), Some(2));
    assert!(malformed.stdout.is_empty());
    assert!(String::from_utf8_lossy(&malformed.stderr).contains("reviewed baseline"));
}

#[test]
fn sarif_input_locations_encode_paths_and_support_stdin_logical_context() {
    let dir = Temp::new();
    let source = dir.0.join("compose ü #%.json");
    fs::copy(fixture("shadowed-compose.json"), &source).unwrap();
    let output = command()
        .arg("--compose")
        .arg(&source)
        .arg("--images")
        .arg(fixture("images.json"))
        .arg("--sarif")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let log: Value = serde_json::from_slice(&output.stdout).unwrap();
    let location = &log["runs"][0]["results"][0]["locations"][0]["physicalLocation"];
    assert!(
        location["artifactLocation"]["uri"]
            .as_str()
            .unwrap()
            .ends_with("/compose%20%C3%BC%20%23%25.json")
    );
    assert!(location.get("region").is_none());
    let output = command()
        .args(["--compose", "-"])
        .arg("--images")
        .arg(fixture("images.json"))
        .arg("--sarif")
        .stdin(fs::File::open(&source).unwrap())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let log: Value = serde_json::from_slice(&output.stdout).unwrap();
    let run = &log["runs"][0];
    assert!(run["artifacts"].as_array().unwrap().is_empty());
    for result in run["results"].as_array().unwrap() {
        let location = &result["locations"][0];
        assert!(location.get("physicalLocation").is_none());
        assert_eq!(
            location["logicalLocations"][0]["fullyQualifiedName"],
            "services/db"
        );
    }
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains("never-print-this"));
    assert!(!text.contains("PASSWORD"));
}

#[test]
fn sarif_source_associates_stdin_without_reading_or_inventing_source_lines() {
    let dir = Temp::new();
    let source = dir.0.join("source ü #.yaml");
    fs::write(&source, "services: {} # private-source-payload\n").unwrap();
    for attached in [false, true] {
        let mut cmd = command();
        cmd.current_dir(&dir.0)
            .args(["--compose", "-"])
            .arg("--images")
            .arg(fixture("images.json"))
            .arg("--sarif")
            .stdin(fs::File::open(fixture("shadowed-compose.json")).unwrap());
        if attached {
            cmd.arg(format!("--sarif-source={}", source.display()));
        } else {
            cmd.arg("--sarif-source").arg(&source);
        }
        let output = cmd.output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stderr.is_empty());
        let log: Value = serde_json::from_slice(&output.stdout).unwrap();
        let run = &log["runs"][0];
        assert_eq!(run["artifacts"].as_array().unwrap().len(), 1);
        let location = &run["results"][0]["locations"][0];
        assert_eq!(
            location["physicalLocation"]["artifactLocation"]["uri"],
            "source%20%C3%BC%20%23.yaml"
        );
        assert!(location["physicalLocation"].get("region").is_none());
        assert_eq!(location["logicalLocations"][0]["name"], "db");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("private-source-payload"));
    }
    for args in [
        vec!["--sarif-source"],
        vec!["--sarif", "--sarif-source", "-"],
        vec!["--sarif", "--sarif-source="],
        vec!["--sarif", "--sarif-source", "private-missing.yaml"],
        vec!["--sarif", "--sarif-source", "--json"],
        vec!["--sarif", "--sarif-source", dir.0.to_str().unwrap()],
        vec!["--sarif-source", source.to_str().unwrap()],
        vec![
            "--sarif",
            "--sarif-source",
            source.to_str().unwrap(),
            "--sarif-source",
            source.to_str().unwrap(),
        ],
    ] {
        let output = offline().args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("private-missing"));
    }
}

#[cfg(unix)]
#[test]
fn sarif_rejects_non_unicode_source_paths_without_echoing_them() {
    use std::os::unix::ffi::OsStringExt;
    let dir = Temp::new();
    let source = dir.0.join(std::ffi::OsString::from_vec(
        b"private-source-\xff.json".to_vec(),
    ));
    // Some Unix filesystems reject non-UTF-8 names before the CLI can read them.
    let source_exists = match fs::copy(fixture("shadowed-compose.json"), &source) {
        Ok(_) => true,
        Err(error) if error.raw_os_error() == Some(libc::EILSEQ) => false,
        Err(error) => panic!("Could not prepare the input fixture: {error}"),
    };
    let output = command()
        .arg("--compose")
        .arg(source)
        .arg("--images")
        .arg(fixture("images.json"))
        .arg("--sarif")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains(if source_exists {
        "valid Unicode"
    } else {
        "Could not read Compose JSON file."
    }));
    assert!(!error.contains("private-source"));
}

#[cfg(unix)]
#[test]
fn live_sarif_records_all_explicit_input_files_without_declaration_lines() {
    let script = r#"#!/usr/bin/python3
import json, os, pathlib, sys
args = sys.argv[1:]
with pathlib.Path(os.environ['AUDIT_TEST_LOG']).open('a') as log:
    log.write(json.dumps(args) + '\n')
if args[0] == 'compose' and 'config' in args:
    print(pathlib.Path(os.environ['AUDIT_TEST_COMPOSE']).read_text())
elif args[0] == 'compose' and 'ps' in args:
    print('aaaaaaaaaaaa')
elif args[:2] == ['image', 'inspect']:
    print(pathlib.Path(os.environ['AUDIT_TEST_IMAGES']).read_text())
elif args[:2] == ['container', 'inspect']:
    print(pathlib.Path(os.environ['AUDIT_TEST_CONTAINERS']).read_text())
elif args[:2] == ['info', '--format']:
    print('fixture-daemon')
else:
    sys.exit(99)
"#;
    if !fixture_interpreter_available(Path::new("/usr/bin/python3")) {
        return;
    }
    let (output, calls) = fake_docker(script, |command, compose| {
        let override_file = compose.with_file_name("override #.yaml");
        fs::write(&override_file, "services: {}\n").unwrap();
        command
            .arg("--live")
            .arg("-f")
            .arg(compose)
            .arg("-f")
            .arg(override_file)
            .arg("--sarif")
            .output()
            .unwrap()
    });
    assert_eq!(output.status.code(), Some(1));
    assert!(!calls.is_empty());
    let log: Value = serde_json::from_slice(&output.stdout).unwrap();
    let run = &log["runs"][0];
    assert_eq!(run["artifacts"].as_array().unwrap().len(), 2);
    assert!(
        run["artifacts"][1]["location"]["uri"]
            .as_str()
            .unwrap()
            .ends_with("/override%20%23.yaml")
    );
    for result in run["results"].as_array().unwrap() {
        assert_eq!(result["locations"].as_array().unwrap().len(), 1);
        assert!(result["locations"][0].get("physicalLocation").is_none());
        assert_eq!(result["locations"][0]["logicalLocations"][0]["name"], "db");
        assert_eq!(result["relatedLocations"].as_array().unwrap().len(), 2);
        for location in result["relatedLocations"].as_array().unwrap() {
            assert!(location["physicalLocation"].get("region").is_none());
            assert!(
                location["message"]["text"]
                    .as_str()
                    .unwrap()
                    .contains("Whole analysis input")
            );
        }
    }
    let (output, calls) = fake_docker(script, |command, _| {
        command.args(["--live", "--sarif"]).output().unwrap()
    });
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    assert!(!calls.is_empty());
    let log: Value = serde_json::from_slice(&output.stdout).unwrap();
    let run = &log["runs"][0];
    assert!(run["artifacts"].as_array().unwrap().is_empty());
    assert!(
        run["results"][0]["locations"][0]
            .get("physicalLocation")
            .is_none()
    );
    assert_eq!(
        run["results"][0]["locations"][0]["logicalLocations"][0]["name"],
        "db"
    );
}

#[test]
fn diff_sarif_deduplicates_identical_and_aliased_operand_artifacts() {
    let dir = Temp::new();
    let report = dir.0.join("report.json");
    fs::write(&report, offline().arg("--json").output().unwrap().stdout).unwrap();
    let nested = dir.0.join("nested");
    fs::create_dir(&nested).unwrap();
    for operand in [&report, &nested.join("../report.json")] {
        let output = command()
            .arg("diff")
            .arg(&report)
            .arg(operand)
            .arg("--sarif")
            .output()
            .unwrap();
        assert!(output.status.success());
        let log: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(log["runs"][0]["artifacts"].as_array().unwrap().len(), 1);
        assert!(log["runs"][0]["results"].as_array().unwrap().is_empty());
    }
}

#[test]
fn diff_sarif_preserves_changes_exit_policy_and_operand_locations() {
    let dir = Temp::new();
    let before: Value =
        serde_json::from_slice(&offline().arg("--json").output().unwrap().stdout).unwrap();
    let before_path = dir.0.join("before.json");
    let after_path = dir.0.join("after.json");
    fs::write(&before_path, serde_json::to_vec(&before).unwrap()).unwrap();
    for removed in [false, true] {
        let mut after = before.clone();
        if removed {
            after["services"][0]["configured_mounts"] = json!([]);
        } else {
            after["services"][0]["configured_mounts"][0]["source"] = json!("/host/new");
        }
        fs::write(&after_path, serde_json::to_vec(&after).unwrap()).unwrap();
        let output = command()
            .arg("diff")
            .arg(&before_path)
            .arg(&after_path)
            .arg("--sarif")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stderr.is_empty());
        let log: Value = serde_json::from_slice(&output.stdout).unwrap();
        let run = &log["runs"][0];
        let result = &run["results"][0];
        assert_eq!(run["invocations"][0]["exitCode"], 1);
        assert_eq!(run["properties"]["complete"], true);
        assert_eq!(result["ruleId"], "volhint/diff");
        assert_eq!(
            result["properties"]["change"]["kind"],
            if removed { "removed" } else { "changed" }
        );
        assert_eq!(result["properties"]["change"]["area"], "configured_mount");
        assert!(
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
                .ends_with(if removed {
                    "/before.json"
                } else {
                    "/after.json"
                })
        );
        assert!(
            result["locations"][0]["physicalLocation"]
                .get("region")
                .is_none()
        );
        let associated = command()
            .arg("diff")
            .arg(&before_path)
            .arg(&after_path)
            .arg("--sarif")
            .arg("--sarif-source")
            .arg(fixture("shadowed-compose.json"))
            .output()
            .unwrap();
        assert_eq!(associated.status.code(), Some(1));
        let log: Value = serde_json::from_slice(&associated.stdout).unwrap();
        let result = &log["runs"][0]["results"][0];
        assert!(
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
                .ends_with("tests/fixtures/shadowed-compose.json")
        );
        assert_eq!(result["relatedLocations"].as_array().unwrap().len(), 1);
    }
    let mut incomplete = before.clone();
    incomplete["complete"] = json!(false);
    fs::write(&after_path, serde_json::to_vec(&incomplete).unwrap()).unwrap();
    let output = command()
        .arg("diff")
        .arg(&before_path)
        .arg(&after_path)
        .args(["--sarif", "--distinct-exit-codes"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    let log: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        log["runs"][0]["invocations"][0]["executionSuccessful"],
        false
    );
    assert_eq!(log["runs"][0]["invocations"][0]["exitCode"], 3);
    assert!(
        !log["runs"][0]["properties"]["uncertainties"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let output = command()
        .arg("diff")
        .arg(&before_path)
        .arg(&after_path)
        .args(["--sarif", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}

#[cfg(unix)]
#[test]
fn orphan_sarif_preserves_volume_context_and_incomplete_status() {
    if !fixture_interpreter_available(Path::new("/usr/bin/python3")) {
        return;
    }
    for (mode, expected) in [("orphan", 1), ("missing", 2)] {
        let (output, _) = fake_docker(ORPHAN_DOCKER, |command, compose| {
            let report = compose.with_file_name("captured.json");
            fs::write(&report, serde_json::to_vec(&orphan_snapshot()).unwrap()).unwrap();
            command
                .arg("orphans")
                .arg(report)
                .arg("--sarif")
                .env("AUDIT_TEST_ORPHAN_MODE", mode)
                .output()
                .unwrap()
        });
        assert_eq!(output.status.code(), Some(expected));
        assert!(output.stderr.is_empty());
        let log: Value = serde_json::from_slice(&output.stdout).unwrap();
        let run = &log["runs"][0];
        assert_eq!(run["invocations"][0]["exitCode"], expected);
        assert_eq!(run["properties"]["complete"], expected == 1);
        assert_eq!(run["properties"]["candidate_count"], 1);
        if expected == 1 {
            assert_eq!(run["results"][0]["ruleId"], "volhint/orphan");
            assert_eq!(
                run["results"][0]["properties"]["volume"],
                "anonymous-captured"
            );
            assert!(
                run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                    .as_str()
                    .unwrap()
                    .ends_with("/captured.json")
            );
        } else {
            assert!(run["results"].as_array().unwrap().is_empty());
            assert!(
                !run["properties"]["uncertainties"]
                    .as_array()
                    .unwrap()
                    .is_empty()
            );
        }
        assert!(!String::from_utf8_lossy(&output.stdout).contains("private-value-canary"));
    }
}

#[cfg(unix)]
#[test]
fn orphan_sarif_source_retains_the_saved_report_as_related_context() {
    if !fixture_interpreter_available(Path::new("/usr/bin/python3")) {
        return;
    }
    let (output, _) = fake_docker(ORPHAN_DOCKER, |command, compose| {
        let report = compose.with_file_name("captured.json");
        fs::write(&report, serde_json::to_vec(&orphan_snapshot()).unwrap()).unwrap();
        command
            .arg("orphans")
            .arg(report)
            .arg("--sarif")
            .arg("--sarif-source")
            .arg(compose)
            .env("AUDIT_TEST_ORPHAN_MODE", "orphan")
            .output()
            .unwrap()
    });
    assert_eq!(output.status.code(), Some(1));
    let log: Value = serde_json::from_slice(&output.stdout).unwrap();
    let result = &log["runs"][0]["results"][0];
    assert!(
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap()
            .ends_with("/compose.yaml")
    );
    assert!(
        result["relatedLocations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap()
            .ends_with("/captured.json")
    );
}
