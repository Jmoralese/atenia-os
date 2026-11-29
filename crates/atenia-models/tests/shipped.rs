//! The files atenia-llm ships (catalog, configuration, units) and the
//! command line the service runs, checked against the controls of the
//! threat model (C53, C54, C55).

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::path::Path;

use atenia_models::catalog::Catalog;
use atenia_models::config::LlmConfig;
use atenia_models::launch::{self, FORBIDDEN_OPTIONS, LaunchError, NO_CONFIG_HOME};
use atenia_models::pull::Store;
use atenia_proto::routing::HardwareTier;

const CATALOG: &str = include_str!("../../../data/models/catalog.toml");
const SERVICE: &str = include_str!("../../../data/systemd/system/atenia-llm.service");
const PULL: &str = include_str!("../../../data/systemd/system/atenia-llm-pull@.service");
const SYSUSERS: &str = include_str!("../../../data/sysusers.d/atenia-llm.conf");
const POLKIT: &str = include_str!("../../../data/polkit/50-atenia-llm-pull.rules");
const GPU_DROP_IN: &str = include_str!("../../../packaging/arch/llama-cpp/atenia-llm-gpu.conf");
const VM_SCENARIO: &str = include_str!("../../../tests/vm/scenarios/llm.toml");

/// The `key=value` settings of a unit file, comments dropped.
fn settings(unit: &str) -> Vec<(String, String)> {
    unit.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#') && !l.starts_with('['))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect()
}

fn values<'a>(s: &'a [(String, String)], key: &str) -> Vec<&'a str> {
    s.iter()
        .filter(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .collect()
}

fn assert_set(unit: &str, name: &str, pairs: &[(&str, &str)]) {
    let s = settings(unit);
    for (key, value) in pairs {
        assert_eq!(values(&s, key), vec![*value], "{name}: {key}");
    }
}

#[test]
fn the_shipped_catalog_is_valid() {
    let catalog = Catalog::parse(CATALOG).unwrap();
    assert_eq!(catalog.models().count(), 8);
    for tier in HardwareTier::ALL {
        assert!(
            catalog.candidates(*tier).count() >= 2,
            "{tier}: at least two candidates"
        );
        assert!(
            catalog.default_for(*tier).is_none(),
            "{tier}: defaults come from T018"
        );
    }
    for m in catalog.models() {
        assert_eq!(m.licence, "Apache-2.0", "{}", m.id);
        assert!(m.url.starts_with("https://huggingface.co/"), "{}", m.id);
        assert!(
            m.url.ends_with(&format!("/{}", m.file)),
            "{}: the URL names the file",
            m.id
        );
        // Pinned to a commit, not a branch.
        let rev = m
            .url
            .split("/resolve/")
            .nth(1)
            .and_then(|r| r.split('/').next())
            .unwrap();
        assert!(
            rev.len() == 40 && rev.bytes().all(|b| b.is_ascii_hexdigit()),
            "{}: {rev}",
            m.id
        );
        assert!(
            m.licence_url.contains(rev),
            "{}: the licence is read at the same commit",
            m.id
        );
    }
}

#[test]
fn the_vm_scenario_serves_the_smallest_catalog_model_with_its_catalog_digest() {
    let catalog = Catalog::parse(CATALOG).unwrap();
    let smallest = catalog.models().min_by_key(|m| m.size).unwrap();
    assert_eq!(smallest.id.as_str(), "smollm2-360m-instruct-q8_0");
    let scenario: toml::Value = toml::from_str(VM_SCENARIO).unwrap();
    let serve = scenario["vm"]["serve"].as_array().unwrap();
    let entry = serve
        .iter()
        .find(|s| s["name"].as_str() == Some(&smallest.file))
        .expect("the scenario serves the smallest model");
    assert_eq!(entry["url"].as_str(), Some(smallest.url.as_str()));
    assert_eq!(
        entry["sha256"].as_str(),
        Some(smallest.sha256.to_hex().as_str())
    );
    assert!(VM_SCENARIO.contains(&format!(
        "atenia-llm-pull@{}:{}.service",
        smallest.id, smallest.licence
    )));
}

#[test]
fn the_vendor_configuration_loads() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data/config/llm.toml"),
        dir.path().join("llm.toml"),
    )
    .unwrap();
    let layers =
        atenia_common::config::ConfigLayers::with_dirs(dir.path(), dir.path().join("none"), None);
    assert_eq!(LlmConfig::load_from(&layers).unwrap(), LlmConfig::default());
}

#[test]
fn the_service_is_confined_as_c53_says() {
    assert_set(
        SERVICE,
        "atenia-llm.service",
        &[
            ("ExecStart", "/usr/lib/atenia/atenia-llm-helper launch"),
            ("User", "atenia-llm"),
            ("Group", "atenia-llm"),
            ("RuntimeDirectory", "atenia-llm"),
            ("RuntimeDirectoryMode", "0750"),
            ("StateDirectory", "atenia-llm"),
            ("StateDirectoryMode", "0700"),
            ("UMask", "0117"),
            ("PrivateNetwork", "yes"),
            ("IPAddressDeny", "any"),
            ("RestrictAddressFamilies", "AF_UNIX"),
            ("PrivateDevices", "yes"),
            ("ProtectSystem", "strict"),
            ("ProtectHome", "yes"),
            ("NoNewPrivileges", "yes"),
            ("CapabilityBoundingSet", ""),
            ("MemoryDenyWriteExecute", "yes"),
            ("InaccessiblePaths", "-/etc/llama.cpp"),
            ("LimitCORE", "0"),
        ],
    );
    assert_set(
        PULL,
        "atenia-llm-pull@.service",
        &[
            ("ExecStart", "/usr/lib/atenia/atenia-llm-helper pull %i"),
            ("User", "atenia-llm"),
            ("Group", "atenia-llm"),
            ("StateDirectory", "atenia-llm"),
            ("StateDirectoryMode", "0700"),
            ("UMask", "0077"),
            ("Type", "oneshot"),
            ("CapabilityBoundingSet", ""),
            ("NoNewPrivileges", "yes"),
        ],
    );
    assert!(SYSUSERS.lines().any(|l| l.starts_with("u atenia-llm - ")));
    assert!(POLKIT.contains("\"start\"") && POLKIT.contains("isInGroup(\"atenia-llm\")"));
    // The GPU drop-in opens devices, never the network.
    let gpu = settings(GPU_DROP_IN);
    for (key, _) in &gpu {
        assert!(
            [
                "PrivateDevices",
                "DevicePolicy",
                "DeviceAllow",
                "SupplementaryGroups",
                "MemoryDenyWriteExecute"
            ]
            .contains(&key.as_str()),
            "the GPU drop-in sets {key}"
        );
    }
}

fn test_catalog() -> Catalog {
    Catalog::parse(CATALOG).unwrap()
}

#[test]
fn the_server_command_keeps_every_endpoint_c54_closes_closed() {
    let catalog = test_catalog();
    let entry = catalog.model("smollm2-360m-instruct-q8_0").unwrap();
    let config = LlmConfig {
        parallel: 2,
        threads: 4,
        ..LlmConfig::default()
    };
    let cmd = launch::server_command(
        entry,
        Path::new("/var/lib/atenia-llm/models/smollm2-360m-instruct-q8_0.gguf"),
        &config,
        Path::new(launch::SOCKET),
        Path::new("/var/lib/atenia-llm"),
    );
    let args: Vec<String> = cmd
        .args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let joined = args.join(" ");
    for required in [
        "--host /run/atenia-llm/llm.sock",
        "--alias smollm2-360m-instruct-q8_0",
        "--ctx-size 8192",
        "--parallel 2",
        "--threads 4",
        "--no-slots",
        "--no-ui",
        "--no-cache-prompt",
        "--cache-ram 0",
        "--slot-prompt-similarity 0",
        "--sleep-idle-seconds -1",
        "--offline",
    ] {
        assert!(joined.contains(required), "{required} in {joined}");
    }
    for arg in &args {
        assert!(
            !FORBIDDEN_OPTIONS.contains(&arg.as_str()),
            "{arg} is passed"
        );
    }
    assert_eq!(cmd.program, Path::new("/usr/lib/atenia/llama-server"));
    let keys: Vec<&str> = cmd.env.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        ["PATH", "LANG", "HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"]
    );
    assert!(cmd.env.iter().all(|(k, _)| !k.starts_with("LLAMA")));
    assert!(
        cmd.env
            .contains(&("XDG_CONFIG_HOME".to_owned(), NO_CONFIG_HOME.to_owned()))
    );
}

#[test]
fn the_model_is_the_configured_one_or_none() {
    let catalog = test_catalog();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let config = LlmConfig {
        model: Some("qwen3-1.7b-q8_0".into()),
        ..LlmConfig::default()
    };
    let m = launch::select_model(&catalog, &config, Some(HardwareTier::Minimum), &store).unwrap();
    assert_eq!(m.id.as_str(), "qwen3-1.7b-q8_0");
    let unknown = LlmConfig {
        model: Some("nope".into()),
        ..LlmConfig::default()
    };
    assert!(matches!(
        launch::select_model(&catalog, &unknown, None, &store),
        Err(LaunchError::Catalog(_))
    ));
    let error = launch::select_model(
        &catalog,
        &LlmConfig::default(),
        Some(HardwareTier::Minimum),
        &store,
    )
    .unwrap_err();
    assert!(matches!(error, LaunchError::NoModel { .. }));
    assert!(error.to_string().contains("pulled: none"), "{error}");
}

#[test]
fn only_a_regular_file_of_the_catalog_size_owned_by_the_service_is_served() {
    use std::os::unix::fs::MetadataExt as _;
    let mut catalog_text = CATALOG.to_owned();
    // A small stand-in for the model: the catalog's size, set to 4 bytes.
    catalog_text = catalog_text.replace("size = 386404992", "size = 4");
    let catalog = Catalog::parse(&catalog_text).unwrap();
    let entry = catalog.model("smollm2-360m-instruct-q8_0").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let models = dir.path().join("models");
    std::fs::create_dir_all(&models).unwrap();
    let path = models.join(&entry.file);
    let uid = std::fs::metadata(dir.path()).unwrap().uid();

    assert!(matches!(
        launch::check_model_file(entry, &store, uid),
        Err(LaunchError::ModelFile { .. })
    ));
    std::fs::write(&path, b"abc").unwrap();
    let e = launch::check_model_file(entry, &store, uid)
        .unwrap_err()
        .to_string();
    assert!(e.contains("3 bytes"), "{e}");
    std::fs::write(&path, b"abcd").unwrap();
    assert_eq!(launch::check_model_file(entry, &store, uid).unwrap(), path);
    let e = launch::check_model_file(entry, &store, uid + 1)
        .unwrap_err()
        .to_string();
    assert!(e.contains("owned by uid"), "{e}");

    std::fs::remove_file(&path).unwrap();
    let elsewhere = dir.path().join("elsewhere.gguf");
    std::fs::write(&elsewhere, b"abcd").unwrap();
    std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
    let e = launch::check_model_file(entry, &store, uid)
        .unwrap_err()
        .to_string();
    assert!(e.contains("not a regular file"), "{e}");
}
