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
#[test]
fn process_substitution_supplies_both_inputs_without_capture_files() {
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
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipping process substitution test: bash is not installed");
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
