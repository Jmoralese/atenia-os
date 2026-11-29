//! Threat model C48: a provider key is read from standard input only, is
//! never in an argument, a D-Bus message or the output, and reaches
//! routerd through a pipe.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

mod common;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use atenia_ctl::cli::Cli;
use clap::CommandFactory as _;
use common::{Bus, Run, Scripted, serve, world};
use futures_util::StreamExt as _;

const CONFIG: &str = r#"schema = "atenia.provider/1"
adapter = "openai-compatible"
base_url = "https://api.example.org"
models = ["small-1"]

[prices]
date = "2026-11-28"
currency = "USD"
models = [
  { model = "small-1", input_micros_per_mtok = 150000, output_micros_per_mtok = 600000 },
]
"#;

/// A made-up key that looks like nothing real (CLAUDE.md, hard limit 3).
const KEY: &[u8] = b"fake-key-for-tests-0123456789-NOT-A-SECRET";

fn config_file(dir: &tempfile::TempDir) -> PathBuf {
    let path = dir.path().join("provider.toml");
    std::fs::write(&path, CONFIG).unwrap();
    path
}

fn piped(key: &[u8]) -> Scripted {
    Scripted {
        all: key.to_vec(),
        ..Scripted::default()
    }
}

/// A message routerd received: its member, its descriptor count, its bytes.
type Seen = (Option<String>, Option<u32>, Vec<u8>);

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn no_argument_of_provider_add_takes_a_key() {
    let mut command = Cli::command();
    // Propagates the global options (--json) and adds --help.
    command.build();
    let add = command
        .find_subcommand("provider")
        .and_then(|p| p.find_subcommand("add"))
        .unwrap();
    let mut ids: Vec<String> = add
        .get_arguments()
        .map(|a| a.get_id().as_str().to_owned())
        .collect();
    ids.sort();
    assert_eq!(ids, ["config", "help", "id", "json", "version"]);
    // No command anywhere has an option that sounds like a secret.
    let mut stack = vec![command];
    while let Some(c) = stack.pop() {
        for a in c.get_arguments() {
            let name = a.get_long().unwrap_or_default().to_lowercase();
            for word in ["key", "secret", "token", "password", "credential"] {
                assert!(!name.contains(word), "{} has --{name}", c.get_name());
            }
        }
        stack.extend(c.get_subcommands().cloned());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_on_the_command_line_is_refused_and_nothing_is_added() {
    let bus = Bus::start();
    let w = world();
    let _s = serve(&bus, &w, false, true).await;
    let dir = tempfile::tempdir().unwrap();
    let config = config_file(&dir);
    let config = config.to_str().unwrap();
    let key = std::str::from_utf8(KEY).unwrap();
    for args in [
        vec![
            "provider", "add", "example", "--config", config, "--key", key,
        ],
        vec!["provider", "add", "example", key, "--config", config],
        vec!["provider", "add", "example", "--config", config, "--", key],
    ] {
        let mut run = Run::new(Some(bus.connect().await), piped(b""));
        assert_eq!(run.run(&args).await, 2, "{args:?}");
    }
    assert!(w.lock().unwrap().providers.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn line_ends_and_the_length_limit() {
    let bus = Bus::start();
    let w = world();
    let _s = serve(&bus, &w, false, true).await;
    let dir = tempfile::tempdir().unwrap();
    let config = config_file(&dir);
    let config = config.to_str().unwrap();
    let conn = bus.connect().await;
    let max = vec![b'k'; 16 * 1024];

    let accepted = |input: Vec<u8>, stored: Vec<u8>| {
        let conn = conn.clone();
        let w = w.clone();
        async move {
            let mut run = Run::new(Some(conn), piped(&input));
            let status = run
                .run(&["provider", "add", "example", "--config", config])
                .await;
            assert_eq!(status, 0, "{}", run.err.text());
            assert_eq!(w.lock().unwrap().providers[0].key, stored);
        }
    };
    let mut crlf = KEY.to_vec();
    crlf.extend_from_slice(b"\r\n");
    accepted(crlf, KEY.to_vec()).await;
    accepted(max.clone(), max.clone()).await;
    let mut max_lf = max.clone();
    max_lf.push(b'\n');
    accepted(max_lf, max.clone()).await;
    let mut max_crlf = max.clone();
    max_crlf.extend_from_slice(b"\r\n");
    accepted(max_crlf, max.clone()).await;

    w.lock().unwrap().providers.clear();
    for (name, key) in [
        ("only a line end", b"\r\n".to_vec()),
        ("a lone carriage return inside", b"abc\rdef".to_vec()),
        ("a tab", b"abc\tdef".to_vec()),
        ("DEL", b"abc\x7fdef".to_vec()),
        ("non-ASCII", "clé-secrète".as_bytes().to_vec()),
        ("two line ends", b"abcdef\n\n".to_vec()),
        ("max and one", vec![b'k'; 16 * 1024 + 1]),
    ] {
        let mut run = Run::new(Some(conn.clone()), piped(&key));
        let status = run
            .run(&["provider", "add", "example", "--config", config])
            .await;
        assert_eq!(status, 2, "{name}: {}", run.err.text());
        assert!(
            run.err.text().contains("nothing was added"),
            "{name}: {}",
            run.err.text()
        );
    }
    assert!(w.lock().unwrap().providers.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_key_is_never_printed() {
    let bus = Bus::start();
    let w = world();
    let _s = serve(&bus, &w, false, true).await;
    let dir = tempfile::tempdir().unwrap();
    let config = config_file(&dir);
    let config = config.to_str().unwrap();
    let conn = bus.connect().await;

    let mut with_space = KEY.to_vec();
    with_space.insert(8, b' ');
    let typed = Scripted {
        terminal: true,
        secret: Some(KEY.to_vec()),
        ..Scripted::default()
    };
    for (name, input, json) in [
        ("piped", piped(KEY), false),
        ("piped --json", piped(KEY), true),
        ("typed", typed, false),
        ("refused", piped(&with_space), false),
        ("refused --json", piped(&with_space), true),
    ] {
        let mut run = Run::new(Some(conn.clone()), input);
        let mut args = vec!["provider", "add", "example", "--config", config];
        if json {
            args.insert(0, "--json");
        }
        run.run(&args).await;
        for (stream, text) in [("stdout", run.out.text()), ("stderr", run.err.text())] {
            // Neither the key nor a long piece of it.
            assert!(
                !contains(text.as_bytes(), &KEY[..12]),
                "{name}: the key is on {stream}:\n{text}"
            );
            assert!(
                !contains(text.as_bytes(), &KEY[12..24]),
                "{name}: the key is on {stream}:\n{text}"
            );
        }
    }
    for args in [
        vec!["provider", "list"],
        vec!["--json", "provider", "list"],
        vec!["provider", "test", "example"],
    ] {
        let mut run = Run::new(Some(conn.clone()), Scripted::default());
        run.run(&args).await;
        assert!(!contains(run.out.text().as_bytes(), &KEY[..12]), "{args:?}");
    }
}

/// Every message routerd receives while the key is added: the key is in
/// none of them, and `AddProvider` carries exactly one file descriptor.
/// (Eavesdropping on the whole bus would be stronger, but dbus-daemon
/// refuses `eavesdrop=true` to the ANONYMOUS connections the dev container
/// must use. Besides routerd, atenia-ctl only talks to the bus itself, and
/// none of its calls there is made with the key in reach.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_dbus_message_carries_the_key() {
    let bus = Bus::start();
    let w = world();
    let routerd = serve(&bus, &w, false, true).await;
    let dir = tempfile::tempdir().unwrap();
    let config = config_file(&dir);

    let mut stream = zbus::MessageStream::from(&routerd);
    let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let collector = {
        let seen = seen.clone();
        tokio::spawn(async move {
            while let Some(Ok(msg)) = stream.next().await {
                let header = msg.header();
                seen.lock().unwrap().push((
                    header.member().map(ToString::to_string),
                    header.unix_fds(),
                    msg.data().to_vec(),
                ));
            }
        })
    };

    let mut run = Run::new(Some(bus.connect().await), piped(KEY));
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
    assert_eq!(w.lock().unwrap().providers[0].key, KEY);
    // Let the collector take every message.
    tokio::time::sleep(Duration::from_millis(200)).await;
    collector.abort();

    let seen = seen.lock().unwrap();
    let add: Vec<_> = seen
        .iter()
        .filter(|(member, ..)| member.as_deref() == Some("AddProvider"))
        .collect();
    assert_eq!(add.len(), 1, "the collector did not see AddProvider");
    assert_eq!(
        add[0].1,
        Some(1),
        "AddProvider does not carry one descriptor"
    );
    assert!(
        contains(&add[0].2, b"atenia.provider/1"),
        "the collector sees message bodies"
    );
    for (member, _, bytes) in seen.iter() {
        assert!(
            !contains(bytes, &KEY[..12]) && !contains(bytes, &KEY[12..24]),
            "the key is in a {member:?} message"
        );
    }
}
