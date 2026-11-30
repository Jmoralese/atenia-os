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
        "NotifyAccess=main",
        "BusName=org.atenia.Router1",
        "ExecStart=/usr/bin/atenia-routerd",
        // capd's caller identity (ADR-0005).
        "Slice=app.slice",
    ] {
        assert!(lines.contains(&required), "{required} missing");
    }
}

#[test]
fn activation_starts_the_unit() {
    let file = data("dbus/services/org.atenia.Router1.service");
    let lines = lines(&file);
    assert_eq!(
        lines,
        [
            "[D-BUS Service]",
            "Name=org.atenia.Router1",
            "Exec=/bin/false",
            "SystemdService=atenia-routerd.service",
        ]
    );
}
