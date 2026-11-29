//! `atenia-ctl provider` against a fake routerd: the key goes from standard
//! input into a pipe, never into a D-Bus message or an argument (threat
//! model C48).

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

mod common;

use std::path::PathBuf;

use common::{Bus, Run, Scripted, serve, snapshot, world};

const CONFIG: &str = r#"schema = "atenia.provider/1"
adapter = "openai-compatible"
base_url = "https://api.bücher.example"
models = ["small-1"]

[prices]
date = "2026-11-28"
currency = "USD"
models = [
  { model = "small-1", input_micros_per_mtok = 150000, output_micros_per_mtok = 600000 },
]
"#;

fn config_file(dir: &tempfile::TempDir, text: &str) -> PathBuf {
    let path = dir.path().join("provider.toml");
    std::fs::write(&path, text).unwrap();
    path
}

fn piped(key: &[u8]) -> Scripted {
    Scripted {
        all: key.to_vec(),
        ..Scripted::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn add_hands_the_key_over_a_pipe() {
    let bus = Bus::start();
    let w = world();
    let _s = serve(&bus, &w, false, true).await;
    let dir = tempfile::tempdir().unwrap();
    let config = config_file(&dir, CONFIG);
    let conn = bus.connect().await;

    let mut run = Run::new(Some(conn.clone()), piped(b"sk-test-good\n"));
    let status = run
        .run(&[
            "provider",
            "add",
            "example",
            "--config",
            config.to_str().unwrap(),
        ])
        .await;
    assert_eq!(status, 0, "{}", run.err.text());
    snapshot("provider/add.out.txt", &run.out.text());
    {
        let w = w.lock().unwrap();
        assert_eq!(w.providers[0].key, b"sk-test-good");
        assert_eq!(w.providers[0].config, CONFIG);
    }

    // Typed at a terminal: read hidden, the prompt on standard error.
    let typed = Scripted {
        terminal: true,
        secret: Some(b"sk-test-bad".to_vec()),
        ..Scripted::default()
    };
    let mut run = Run::new(Some(conn.clone()), typed);
    let status = run
        .run(&[
            "provider",
            "add",
            "other",
            "--config",
            config.to_str().unwrap(),
        ])
        .await;
    assert_eq!(status, 0, "{}", run.err.text());
    snapshot("provider/add-typed.err.txt", &run.err.text());
    assert!(!run.err.text().contains("sk-test"));
    assert!(!run.out.text().contains("sk-test"));

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["provider", "list"]).await, 0);
    snapshot("provider/list.txt", &run.out.text());

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["--json", "provider", "list"]).await, 0);
    snapshot("provider/list.json", &run.out.text());

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["provider", "test", "example"]).await, 0);
    snapshot("provider/test-ok.out.txt", &run.out.text());

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["provider", "test", "other"]).await, 1);
    snapshot("provider/test-bad.out.txt", &run.out.text());

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["provider", "remove", "other"]).await, 0);
    assert_eq!(w.lock().unwrap().providers.len(), 1);

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["provider", "remove", "other"]).await, 1);
    snapshot("provider/remove-missing.err.txt", &run.err.text());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_keys_and_definitions_are_refused_before_routerd() {
    let bus = Bus::start();
    let w = world();
    let _s = serve(&bus, &w, false, true).await;
    let dir = tempfile::tempdir().unwrap();
    let config = config_file(&dir, CONFIG);
    let config = config.to_str().unwrap();
    let conn = bus.connect().await;

    for (name, key) in [
        ("empty", &b"\n"[..]),
        ("space", &b"sk test"[..]),
        ("control", &b"sk-\x1b[2J"[..]),
        ("two-lines", &b"sk-a\nsk-b\n"[..]),
    ] {
        let mut run = Run::new(Some(conn.clone()), piped(key));
        let status = run
            .run(&["provider", "add", "example", "--config", config])
            .await;
        assert_eq!(status, 2, "{name}");
        snapshot(&format!("provider/key-{name}.err.txt"), &run.err.text());
    }
    let long = vec![b'k'; 16 * 1024 + 1];
    let mut run = Run::new(Some(conn.clone()), piped(&long));
    let status = run
        .run(&["provider", "add", "example", "--config", config])
        .await;
    assert_eq!(status, 2);
    snapshot("provider/key-long.err.txt", &run.err.text());

    // Ctrl-C while typing.
    let typed = Scripted {
        terminal: true,
        secret: None,
        ..Scripted::default()
    };
    let mut run = Run::new(Some(conn.clone()), typed);
    let status = run
        .run(&["provider", "add", "example", "--config", config])
        .await;
    assert_eq!(status, 1);

    let bad = config_file(&dir, &CONFIG.replace("[\"small-1\"]", "[]"));
    let mut run = Run::new(Some(conn.clone()), piped(b"sk-test-good"));
    let status = run
        .run(&[
            "provider",
            "add",
            "example",
            "--config",
            bad.to_str().unwrap(),
        ])
        .await;
    assert_eq!(status, 2);
    assert!(
        run.err.text().contains("a provider has at least one model"),
        "{}",
        run.err.text()
    );

    let mut run = Run::new(Some(conn.clone()), piped(b"sk-test-good"));
    let status = run
        .run(&["provider", "add", "Not An Id", "--config", config])
        .await;
    assert_eq!(status, 2);

    assert!(w.lock().unwrap().providers.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_routerd_the_exit_status_is_3() {
    let bus = Bus::start();
    let mut run = Run::new(Some(bus.connect().await), Scripted::default());
    assert_eq!(run.run(&["provider", "list"]).await, 3);
    snapshot("provider/unreachable.err.txt", &run.err.text());
}
