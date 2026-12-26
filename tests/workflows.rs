use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "volhint-workflow-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn save(&self, name: &str, value: &Value) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();
        path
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
fn audit(containers: Option<&Path>, baseline: Option<&Path>) -> Output {
    let mut cmd = command();
    cmd.arg("--compose")
        .arg(fixture("shadowed-compose.json"))
        .arg("--images")
        .arg(fixture("images.json"))
        .arg("--containers")
        .arg(containers.unwrap_or(&fixture("shadowed-containers.json")))
        .arg("--json");
    if let Some(path) = baseline {
        cmd.arg("--baseline").arg(path);
    }
    cmd.output().unwrap()
}
fn original() -> Value {
    let output = audit(None, None);
    assert_eq!(output.status.code(), Some(1));
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn reports_compare_through_the_real_cli_without_docker() {
    let temp = Temp::new();
    let before = original();
    let left = temp.save("before.json", &before);
    let output = command()
        .arg("diff")
        .arg(&left)
        .arg(&left)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["changes"], json!([]));
    assert_eq!(result["complete"], true);
    let mut after = before.clone();
    after["services"][0]["containers"][0]["mounts"][1]["source"] = json!("replacement-volume");
    let right = temp.save("after.json", &after);
    let output = command()
        .arg("diff")
        .arg(&left)
        .arg(&right)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        result["changes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["area"] == "observed_mount"
                && c["target"] == "/data/db"
                && c["after"]["source"] == "replacement-volume")
    );
    after["actual_mounts_requested"] = json!(false);
    after["services"][0]["containers"] = json!([]);
    let right = temp.save("preflight.json", &after);
    let output = command()
        .arg("diff")
        .arg(left)
        .arg(right)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["complete"], false);
    assert!(
        !result["changes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["area"] == "observed_mount")
    );
}

#[test]
fn baseline_changes_exit_status_without_hiding_findings_or_changed_storage() {
    let temp = Temp::new();
    let mut report = original();
    report["findings"][0]["message"] = json!("private-message-canary");
    let path = temp.save("report.json", &report);
    let output = command().arg("baseline").arg(path).output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("private-message-canary"));
    let baseline = temp.save(
        "reviewed.json",
        &serde_json::from_slice(&output.stdout).unwrap(),
    );
    let output = audit(None, Some(&baseline));
    assert_eq!(output.status.code(), Some(0));
    let assessed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(assessed["findings"][0]["code"], "VH002");
    assert_eq!(assessed["baseline_summary"]["existing_warnings"], 1);
    assert_eq!(assessed["baseline_summary"]["new_warnings"], 0);
    let mut containers: Value =
        serde_json::from_slice(&fs::read(fixture("shadowed-containers.json")).unwrap()).unwrap();
    containers[0]["Mounts"][1]["Name"] = json!("replacement-volume");
    let changed = temp.save("containers.json", &containers);
    let output = audit(Some(&changed), Some(&baseline));
    assert_eq!(output.status.code(), Some(0));
    let assessed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(assessed["baseline_summary"]["existing_warnings"], 1);
    containers[0]["Mounts"][1]["RW"] = json!(false);
    let changed = temp.save("containers-mode.json", &containers);
    let output = audit(Some(&changed), Some(&baseline));
    assert_eq!(output.status.code(), Some(1));
    let assessed: Value = serde_json::from_slice(&output.stdout).unwrap();
    // The reviewed child warning reopens and the read-only child volume is reported as drift.
    assert_eq!(assessed["baseline_summary"]["new_warnings"], 2);
    assert_eq!(assessed["findings"][0]["code"], "VH002");
}

#[test]
fn saved_report_errors_and_incomplete_baselines_fail_privately() {
    let temp = Temp::new();
    let invalid = temp.save("invalid.json", &json!({"schema_version":"private-canary"}));
    let output = command()
        .arg("diff")
        .arg(&invalid)
        .arg(&invalid)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("private-canary"));
    let mut report = original();
    report["complete"] = json!(false);
    let incomplete = temp.save("incomplete.json", &report);
    let output = command().arg("baseline").arg(incomplete).output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let bad_baseline = temp.save("baseline.json", &json!({"schema_version":999}));
    let output = audit(None, Some(&bad_baseline));
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    for args in [
        vec!["diff"],
        vec!["baseline"],
        vec!["diff", "--live"],
        vec!["--live", "-f", "--baseline"],
    ] {
        assert_eq!(
            command().args(args).output().unwrap().status.code(),
            Some(2)
        );
    }
}

#[test]
fn saved_reports_use_the_existing_bounded_regular_file_reader() {
    let temp = Temp::new();
    let oversized = temp.0.join("oversized.json");
    fs::File::create(&oversized)
        .unwrap()
        .set_len(64 * 1024 * 1024 + 1)
        .unwrap();
    for operation in ["diff", "baseline"] {
        let mut cmd = command();
        cmd.arg(operation).arg(&oversized);
        if operation == "diff" {
            cmd.arg(&oversized);
        }
        let output = cmd.output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("64 MiB"));
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn incomplete_baseline_audits_retain_the_full_report_and_unknown_exit() {
    let temp = Temp::new();
    let report = temp.save("report.json", &original());
    let output = command().arg("baseline").arg(report).output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    let baseline = temp.save(
        "reviewed.json",
        &serde_json::from_slice(&output.stdout).unwrap(),
    );
    let mut containers: Value =
        serde_json::from_slice(&fs::read(fixture("shadowed-containers.json")).unwrap()).unwrap();
    containers[0]["Mounts"][1]
        .as_object_mut()
        .unwrap()
        .remove("RW");
    let incomplete = temp.save("incomplete.json", &containers);
    let output = audit(Some(&incomplete), Some(&baseline));
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stderr.is_empty());
    let assessed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(assessed["complete"], false);
    assert_eq!(assessed["baseline_summary"]["existing_warnings"], 0);
    assert!(
        assessed["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["level"] == "unknown")
    );
    let output = command()
        .args(["--compose"])
        .arg(fixture("shadowed-compose.json"))
        .arg("--images")
        .arg(fixture("images.json"))
        .arg("--containers")
        .arg(incomplete)
        .arg("--baseline")
        .arg(baseline)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("[warning VH002 new]"));
    assert!(text.contains("[unknown VH006]"));
}

#[test]
fn human_baseline_audits_mark_each_reviewed_warning() {
    let temp = Temp::new();
    let report = temp.save("report.json", &original());
    let output = command().arg("baseline").arg(report).output().unwrap();
    let baseline = temp.save(
        "reviewed.json",
        &serde_json::from_slice(&output.stdout).unwrap(),
    );
    let output = command()
        .arg("--compose")
        .arg(fixture("shadowed-compose.json"))
        .arg("--images")
        .arg(fixture("images.json"))
        .arg("--containers")
        .arg(fixture("shadowed-containers.json"))
        .arg("--baseline")
        .arg(baseline)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("[warning VH002 reviewed]")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn baseline_replica_matching_does_not_multiply_long_image_references() {
    let temp = Temp::new();
    let image = format!("cache:{}", "x".repeat(1024 * 1024));
    let image_id = format!("sha256:{:064x}", 1);
    let compose = temp.save(
        "compose.json",
        &json!({"name":"fixture","services":{
            "cache":{"image":image}
        }}),
    );
    let images = temp.save(
        "images.json",
        &json!([{
            "Id":image_id,"RepoTags":[image],"Os":"linux","Config":{"Volumes":{"/cache":{}}}
        }]),
    );
    let containers = temp.save("containers.json", &json!((0..300).map(|index| json!({
        "Id":format!("{index:064x}"),"Name":format!("/fixture-cache-{index}"),
        "Image":format!("sha256:{:064x}", index + 2),
        "Config":{"Labels":{"com.docker.compose.project":"fixture","com.docker.compose.service":"cache"}},
        "HostConfig":{},"Mounts":[]
    })).collect::<Vec<_>>()));
    let mut audit = command();
    audit
        .arg("--compose")
        .arg(compose)
        .arg("--images")
        .arg(images)
        .arg("--containers")
        .arg(containers)
        .arg("--json");
    let output = audit.output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["complete"], true);
    let report = temp.save("report.json", &report);
    let output = command().arg("baseline").arg(report).output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    let baseline = temp.save(
        "baseline.json",
        &serde_json::from_slice(&output.stdout).unwrap(),
    );
    let output = Command::new("sh")
        .args(["-c", "ulimit -c 0; ulimit -v 262144; exec \"$@\"", "sh"])
        .arg(audit.get_program())
        .args(audit.get_args())
        .arg("--baseline")
        .arg(baseline)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["baseline_summary"]["existing_warnings"], 301);
    assert_eq!(report["baseline_summary"]["new_warnings"], 0);
}
