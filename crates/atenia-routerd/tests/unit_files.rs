//! The systemd unit and the D-Bus activation file routerd ships.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::path::Path;

fn data(path: &str) -> String {
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../data")
        .join(path);
    std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()))
}

fn lines(text: &str) -> Vec<&str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

#[test]
fn the_unit_forbids_core_dumps_and_names_the_bus() {
    let unit = data("systemd/user/atenia-routerd.service");
    let lines = lines(&unit);
    // Threat model C49.
    for required in [
        "LimitCORE=0",
        "UMask=0077",
        "NoNewPrivileges=yes",
        "Type=notify",
        "BusName=org.atenia.Router1",
        "ExecStart=/usr/bin/atenia-routerd",
    ] {
        assert!(lines.contains(&required), "{required} missing");
    }
}

#[test]
fn activation_starts_the_unit() {
    let file = data("dbus-1/services/org.atenia.Router1.service");
    let lines = lines(&file);
    assert_eq!(lines[0], "[D-BUS Service]");
    assert!(lines.contains(&"Name=org.atenia.Router1"));
    assert!(lines.contains(&"SystemdService=atenia-routerd.service"));
}
