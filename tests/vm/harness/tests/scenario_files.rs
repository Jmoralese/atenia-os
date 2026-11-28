//! Every scenario and fixture in the repository loads: a scenario that does
//! not parse fails `cargo test`, before anyone boots a VM with it.

use std::path::{Path, PathBuf};

use atenia_vmtest::scenario::{Scenario, StepKind};

fn toml_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "toml"))
        .collect();
    files.sort();
    files
}

fn vm_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

#[test]
fn every_scenario_and_fixture_loads() {
    let mut count = 0;
    for dir in ["scenarios", "fixtures"] {
        for file in toml_files(&vm_dir().join(dir)) {
            Scenario::load(&file).unwrap_or_else(|e| panic!("{e}"));
            count += 1;
        }
    }
    assert!(count >= 3, "found only {count} scenario files");
}

#[test]
fn boot_smoke_checks_what_t007_asks() {
    let s = Scenario::load(&vm_dir().join("scenarios/boot-smoke.toml")).unwrap();
    assert_eq!(s.vm.image, "out/atenia-*.iso");
    let runs: Vec<&str> = s
        .steps
        .iter()
        .filter_map(|step| match &step.kind {
            StepKind::Run { command, .. } => Some(command.as_str()),
            _ => None,
        })
        .collect();
    assert!(runs.iter().any(|c| c.contains("is-system-running --wait")));
    assert!(runs.iter().any(|c| c.contains("multi-user.target")));
    assert!(runs.iter().any(|c| c.contains("--failed")));
    assert!(runs.iter().any(|c| c.contains("/etc/os-release")));
}
