use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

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
    Command::new(env!("CARGO_BIN_EXE_compose-storage-audit"))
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
    assert_eq!(json["findings"][0]["code"], "CSA002");
    assert_eq!(json["complete"], true);
    let output = offline().output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("anonymous_volume"));
    assert!(!text.contains("never-print-this"));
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
        vec![],
        vec!["--live"],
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
        .env("AUDIT_TEST_COMPOSE", fixture("shadowed-compose.json"))
        .env("AUDIT_TEST_IMAGES", fixture("images.json"))
        .env("AUDIT_TEST_CONTAINERS", fixture("shadowed-containers.json"));
    let output = test(&mut command, &compose);
    let log = fs::read_to_string(log).unwrap_or_default();
    (output, log)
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
    assert_eq!(json["findings"][0]["code"], "CSA002");
    let calls: Vec<_> = log.lines().collect();
    assert_eq!(calls.len(), 4);
    assert!(calls[0].ends_with("config --format json"));
    assert_eq!(calls[1], "image inspect -- audit-fixture:1");
    assert!(calls[2].ends_with("ps --all --quiet"));
    assert_eq!(calls[3], "container inspect -- aaaaaaaaaaaa");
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
fn live_file_path_preserves_symlinks_and_compose_project_resolution() {
    use std::os::unix::fs::symlink;
    let (output, log) = fake_docker(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$AUDIT_TEST_LOG\"\nexit 3\n",
        |command, compose| {
            let alias = compose.parent().unwrap().join("alias.yaml");
            symlink(compose, &alias).unwrap();
            command.arg("--live").arg("-f").arg(alias).output().unwrap()
        },
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(log.contains("alias.yaml config --format json"));
    assert!(!log.contains("compose.yaml config --format json"));
}

#[cfg(unix)]
#[test]
fn failed_image_inspection_is_not_accepted_even_with_valid_partial_json() {
    let script = r#"#!/bin/sh
case "$1 $2" in
  'compose -f') cat "$AUDIT_TEST_COMPOSE" ;;
  'image inspect') cat "$AUDIT_TEST_IMAGES"; exit 1 ;;
  *) exit 99 ;;
esac
"#;
    let (output, _) = fake_docker(script, |command, compose| {
        command
            .arg("--live")
            .arg("-f")
            .arg(compose)
            .output()
            .unwrap()
    });
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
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
