use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_telegnosis"))
}

fn tmp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "telegnosis-link-test-{}-{}",
        tag,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn cfg(dir: &Path) -> String {
    dir.join("telegnosis-link.config.json")
        .to_string_lossy()
        .to_string()
}

#[test]
fn seed_inspect_round_trip() {
    let out = bin().args(["seed-generate"]).output().unwrap();
    assert!(
        out.status.success(),
        "seed-generate: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .find(|l| l.trim().starts_with("seed:"))
        .expect("seed line");
    let seed = line.trim().trim_start_matches("seed:").trim().to_string();
    let out = bin().args(["seed-inspect", &seed]).output().unwrap();
    assert!(
        out.status.success(),
        "seed-inspect: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn config_validate_loopback_example() {
    let dir = tmp_dir("validate");
    let cfg = cfg(&dir);
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/loopback.json");
    let mut s = std::fs::read_to_string(&src).unwrap();
    let mut v: serde_json::Value = serde_json::from_str(&s).unwrap();
    v["dir"] = serde_json::json!(dir.to_string_lossy().to_string());
    s = serde_json::to_string_pretty(&v).unwrap();
    std::fs::write(&cfg, s).unwrap();
    let out = bin().args(["config-validate", &cfg]).output().unwrap();
    assert!(
        out.status.success(),
        "config-validate: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn self_test_passes() {
    let out = bin().args(["self-test"]).output().unwrap();
    assert!(
        out.status.success(),
        "self-test stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("7 passed"), "self-test: {}", stdout);
}

#[test]
fn simulate_demo_passes_without_network() {
    let out = bin().args(["simulate-demo"]).output().unwrap();
    assert!(
        out.status.success(),
        "simulate-demo stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("demo PASS"), "simulate-demo: {}", stdout);
    assert!(
        stdout.contains("digest A=") && stdout.contains("digest B="),
        "digest agreement missing: {}",
        stdout
    );
}
