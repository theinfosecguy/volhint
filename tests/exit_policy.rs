use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn run(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_volhint"))
        .args(arguments)
        .output()
        .unwrap()
}

#[test]
fn opt_in_distinguishes_emitted_incomplete_reports_without_changing_output() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compose = root.join("tests/fixtures/shadowed-compose.json");
    let images = root.join("tests/fixtures/images.json");
    let compose = compose.to_str().unwrap();
    let images = images.to_str().unwrap();
    let dir = std::env::temp_dir().join(format!("volhint-exit-policy-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let missing = dir.join("mixed-compose.json");
    let mut mixed: Value = serde_json::from_slice(&fs::read(compose).unwrap()).unwrap();
    mixed["services"]["unknown"] = json!({"image":"missing:1"});
    fs::write(&missing, serde_json::to_vec(&mixed).unwrap()).unwrap();
    let missing = missing.to_str().unwrap();
    for (compose_path, expected, distinct) in [(compose, 1, 1), (missing, 2, 3)] {
        let arguments = ["--compose", compose_path, "--images", images, "--json"];
        let original = run(&arguments);
        let changed = run(&[&arguments[..], &["--distinct-exit-codes"]].concat());
        assert_eq!(original.status.code(), Some(expected));
        assert_eq!(changed.status.code(), Some(distinct));
        assert_eq!(original.stdout, changed.stdout);
        assert!(changed.stderr.is_empty());
        let report: Value = serde_json::from_slice(&changed.stdout).unwrap();
        assert!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["level"] == "warning")
        );
        assert_eq!(report["complete"], expected != 2);
        let path = dir.join(format!("report-{expected}.json"));
        fs::write(&path, changed.stdout).unwrap();
        let path = path.to_str().unwrap();
        let comparison = run(&["diff", path, path, "--json", "--distinct-exit-codes"]);
        assert_eq!(
            comparison.status.code(),
            Some(if expected == 2 { 3 } else { 0 })
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&comparison.stdout).unwrap()["complete"],
            expected != 2
        );
        if expected == 1 {
            let reviewed = run(&["baseline", path]);
            assert_eq!(reviewed.status.code(), Some(0));
            let baseline = dir.join("reviewed.json");
            fs::write(&baseline, reviewed.stdout).unwrap();
            let changed = run(&[
                "--compose",
                compose,
                "--images",
                images,
                "--json",
                "--baseline",
                baseline.to_str().unwrap(),
                "--distinct-exit-codes",
            ]);
            assert_eq!(changed.status.code(), Some(0));
            let report: Value = serde_json::from_slice(&changed.stdout).unwrap();
            assert_eq!(report["baseline_summary"]["new_warnings"], json!(0));
            assert!(!report["findings"].as_array().unwrap().is_empty());
            let mixed = run(&[
                "--compose",
                missing,
                "--images",
                images,
                "--json",
                "--baseline",
                baseline.to_str().unwrap(),
                "--distinct-exit-codes",
            ]);
            assert_eq!(mixed.status.code(), Some(3));
            assert!(mixed.stderr.is_empty());
            let report: Value = serde_json::from_slice(&mixed.stdout).unwrap();
            assert_eq!(report["complete"], false);
            assert_eq!(report["baseline_summary"]["existing_warnings"], 1);
            assert_eq!(report["baseline_summary"]["new_warnings"], 0);
            assert!(
                report["findings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|finding| {
                        finding["level"] == "warning" && finding["baseline_status"] == "reviewed"
                    })
            );
            assert!(
                report["findings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|f| f["level"] == "unknown")
            );
            let default = run(&[
                "--compose",
                missing,
                "--images",
                images,
                "--json",
                "--baseline",
                baseline.to_str().unwrap(),
            ]);
            assert_eq!(default.status.code(), Some(2));
            assert_eq!(default.stdout, mixed.stdout);
            assert!(default.stderr.is_empty());
        }
    }
    for arguments in [
        vec![
            "--compose",
            compose,
            "--images",
            "nonexistent.json",
            "--distinct-exit-codes",
        ],
        vec!["--distinct-exit-codes", "--distinct-exit-codes"],
        vec![
            "diff",
            "nonexistent.json",
            "nonexistent.json",
            "--distinct-exit-codes",
        ],
        vec!["baseline", "-", "--distinct-exit-codes"],
    ] {
        let output = run(&arguments);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
    }
    fs::remove_dir_all(dir).unwrap();
}
