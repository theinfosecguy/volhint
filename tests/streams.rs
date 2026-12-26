use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

struct Process(Option<Child>);
impl Process {
    fn finish(mut self) -> Output {
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.0.as_mut().unwrap().try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "stream consumer did not finish");
            std::thread::sleep(Duration::from_millis(10));
        }
        self.0.take().unwrap().wait_with_output().unwrap()
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn consumer(compose: &Path, images: &Path) -> Process {
    Process(Some(
        Command::new(env!("CARGO_BIN_EXE_volhint"))
            .arg("--compose")
            .arg(compose)
            .arg("--images")
            .arg(images)
            .args(["--json", "--timeout", "1"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    ))
}

#[test]
fn one_stdin_input_matches_a_regular_file_and_never_echoes_bad_json() {
    let control = Command::new(env!("CARGO_BIN_EXE_volhint"))
        .arg("--compose")
        .arg(fixture("shadowed-compose.json"))
        .arg("--images")
        .arg(fixture("images.json"))
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(control.status.code(), Some(1));
    let expected: Value = serde_json::from_slice(&control.stdout).unwrap();
    for field in ["compose", "images"] {
        let compose = fixture("shadowed-compose.json");
        let images = fixture("images.json");
        let mut process = consumer(
            if field == "compose" {
                Path::new("-")
            } else {
                &compose
            },
            if field == "images" {
                Path::new("-")
            } else {
                &images
            },
        );
        process
            .0
            .as_mut()
            .unwrap()
            .stdin
            .take()
            .unwrap()
            .write_all(&fs::read(if field == "compose" { compose } else { images }).unwrap())
            .unwrap();
        let output = process.finish();
        assert_eq!(output.status.code(), Some(1));
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value, expected);
        assert_eq!(value["complete"], true);
        assert_eq!(value["findings"][0]["code"], "VH002");
        assert!(output.stderr.is_empty());
    }
    let mut process = consumer(Path::new("-"), &fixture("images.json"));
    process
        .0
        .as_mut()
        .unwrap()
        .stdin
        .take()
        .unwrap()
        .write_all(b"private-password-invalid-json")
        .unwrap();
    let output = process.finish();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("private-password"));
}

#[test]
fn stalled_stdin_has_a_deadline_and_can_only_be_consumed_once() {
    let process = consumer(Path::new("-"), &fixture("images.json"));
    let started = Instant::now();
    let output = process.finish();
    assert_eq!(output.status.code(), Some(2));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Timed out"));
    let mut process = consumer(Path::new("-"), Path::new("-"));
    process
        .0
        .as_mut()
        .unwrap()
        .stdin
        .take()
        .unwrap()
        .write_all(&fs::read(fixture("shadowed-compose.json")).unwrap())
        .unwrap();
    let output = process.finish();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("only supply one"));
}

#[test]
fn oversized_stdin_is_rejected_before_a_report_is_written() {
    let mut process = consumer(Path::new("-"), &fixture("images.json"));
    let mut input = process.0.as_mut().unwrap().stdin.take().unwrap();
    let producer = std::thread::spawn(move || {
        let block = vec![b' '; 1024 * 1024];
        for _ in 0..65 {
            if input.write_all(&block).is_err() {
                break;
            }
        }
    });
    let output = process.finish();
    producer.join().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("64 MiB"));
}

#[cfg(unix)]
fn bash_is_absent(path: Option<&std::ffi::OsStr>) -> bool {
    let Some(path) = path else {
        return false;
    };
    std::env::split_paths(path).all(|directory| {
        match fs::symlink_metadata(directory.join("bash")) {
            Ok(_) => false,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
            Err(error) => panic!("could not check bash on PATH: {error}"),
        }
    })
}

#[cfg(unix)]
#[test]
fn bash_guard_only_skips_absent_path_candidates() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let directory =
        Temp(std::env::temp_dir().join(format!("storage-audit-bash-{}", std::process::id())));
    fs::create_dir(&directory.0).unwrap();
    let path = std::env::join_paths([directory.0.join("missing"), directory.0.clone()]).unwrap();
    let bash = directory.0.join("bash");
    assert!(!bash_is_absent(None));
    assert!(bash_is_absent(Some(&path)));

    fs::write(&bash, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&bash, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(!bash_is_absent(Some(&path)));
    fs::set_permissions(&bash, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(!bash_is_absent(Some(&path)));

    let missing_interpreter = directory.0.join("missing-interpreter");
    fs::write(&bash, format!("#!{}\n", missing_interpreter.display())).unwrap();
    fs::set_permissions(&bash, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(!bash_is_absent(Some(&path)));
    fs::remove_file(&bash).unwrap();
    symlink(missing_interpreter, &bash).unwrap();
    assert!(!bash_is_absent(Some(&path)));

    let loop_path = directory.0.join("loop");
    symlink(&loop_path, &loop_path).unwrap();
    assert!(std::panic::catch_unwind(|| bash_is_absent(Some(loop_path.as_os_str()))).is_err());
}

#[cfg(unix)]
#[test]
fn process_substitution_supplies_both_inputs_without_capture_files() {
    let path = std::env::var_os("PATH");
    let output = match Command::new("bash")
        .arg("-c")
        .arg("\"$1\" --compose <(cat \"$2\") --images <(cat \"$3\") --json --timeout 2")
        .arg("bash")
        .arg(env!("CARGO_BIN_EXE_volhint"))
        .arg(fixture("shadowed-compose.json"))
        .arg(fixture("images.json"))
        .output()
    {
        Ok(output) => output,
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound && bash_is_absent(path.as_deref()) =>
        {
            eprintln!("skipping process substitution test: bash is absent from PATH");
            return;
        }
        Err(error) => panic!("could not run bash for process substitution: {error}"),
    };
    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["complete"], true);
    assert!(output.stderr.is_empty());
}

#[cfg(unix)]
#[test]
fn a_descriptor_pipe_that_ends_without_input_fails_at_once() {
    // This test holds the write end of `/dev/fd/0`, as a shell's `<(...)` producer would.
    let images = fixture("images.json");
    let audit = [
        "--compose",
        "/dev/fd/0",
        "--images",
        images.to_str().unwrap(),
    ];
    for (arguments, label) in [
        (&audit[..], "Compose"),
        (
            &["diff", "/dev/fd/0", "/dev/fd/0"][..],
            "saved audit report",
        ),
    ] {
        for held in [Duration::ZERO, Duration::from_millis(300)] {
            let started = Instant::now();
            let mut child = Command::new(env!("CARGO_BIN_EXE_volhint"))
                .args(arguments)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            std::thread::sleep(held);
            drop(child.stdin.take());
            let output = child.wait_with_output().unwrap();
            assert_eq!(output.status.code(), Some(2));
            assert!(output.stdout.is_empty());
            assert_eq!(
                String::from_utf8_lossy(&output.stderr),
                format!(
                    "volhint: The {label} JSON input is empty; the command producing it may have failed.\n"
                )
            );
            // It used to wait for the whole 30-second default deadline.
            assert!(started.elapsed() < Duration::from_secs(15), "{held:?}");
        }
    }
}

#[test]
fn saved_commands_accept_stdin_and_reject_reading_it_twice() {
    let report = Command::new(env!("CARGO_BIN_EXE_volhint"))
        .arg("--compose")
        .arg(fixture("shadowed-compose.json"))
        .arg("--images")
        .arg(fixture("images.json"))
        .arg("--json")
        .output()
        .unwrap();
    for arguments in [vec!["baseline", "-"], vec!["diff", "-", "-", "--json"]] {
        let duplicate = arguments[0] == "diff";
        let mut process = Process(Some(
            Command::new(env!("CARGO_BIN_EXE_volhint"))
                .args(arguments)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        ));
        process
            .0
            .as_mut()
            .unwrap()
            .stdin
            .take()
            .unwrap()
            .write_all(&report.stdout)
            .unwrap();
        let output = process.finish();
        assert_eq!(output.status.code(), Some(if duplicate { 2 } else { 0 }));
        if duplicate {
            assert!(output.stdout.is_empty());
            assert!(String::from_utf8_lossy(&output.stderr).contains("only supply one"));
        } else {
            let value: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(value["schema_version"], 3);
            assert!(output.stderr.is_empty());
        }
    }
}
