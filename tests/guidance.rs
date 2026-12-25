use std::path::Path;
use std::process::Command;

#[test]
fn storage_warning_names_the_exact_fix_and_preserves_the_machine_report() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let run = |json| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_volhint"));
        command
            .arg("--compose")
            .arg(root.join("tests/fixtures/shadowed-compose.json"))
            .arg("--images")
            .arg(root.join("tests/fixtures/images.json"))
            .arg("--containers")
            .arg(root.join("tests/fixtures/shadowed-containers.json"));
        if json {
            command.arg("--json");
        }
        command.output().unwrap()
    };
    let human = run(false);
    assert_eq!(human.status.code(), Some(1));
    let text = String::from_utf8(human.stdout).unwrap();
    assert!(text.contains("mount \"/data/db\" explicitly"));
    assert!(text.contains("Back up and migrate"));
    let machine = run(true);
    assert_eq!(machine.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&machine.stdout).unwrap();
    assert_eq!(report["findings"][0]["code"], "CSA002");
    assert_eq!(report["findings"][0]["target"], "/data/db");
    assert!(report["findings"][0].get("hint").is_none());
}
