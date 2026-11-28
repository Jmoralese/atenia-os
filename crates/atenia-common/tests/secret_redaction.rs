//! Acceptance check of T011: "Secrets are never printed by Debug impls
//! (test)."
//!
//! Black-box tests through `atenia_common::credentials`. A secret must not
//! appear, whole or in part, in any `Debug` output: its own, a container's, a
//! derived `Debug` of a struct holding it, an error about it, or a log line
//! that records it with `?`. Its length must not show either, and no other
//! trait (`Display`, `Clone`, `Serialize`) may offer a way around `Debug`.

// A panic is how a test reports failure. clippy's `allow-unwrap-in-tests`
// covers `#[test]` functions but not the helpers of an integration test.
#![allow(
    clippy::unwrap_used,
    reason = "test helpers report failure by panicking"
)]

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use atenia_common::credentials::{CredentialError, Credentials, MAX_SIZE, Secret};

const REDACTED: &str = "Secret(<redacted>)";

/// Obviously fake values made of characters that never occur together in
/// Rust's `Debug` output, so any six consecutive bytes of one found in the
/// output mean it leaked.
const FAKE: [&str; 4] = [
    "ZQ9X7W4V8K2J5M3N-not-a-real-key",
    "QQ7Z3X9W1V5K8J2M-not-a-real-key",
    "XW4K9Z2Q7V1M8J3N-not-a-real-key",
    "VK8J2M5N3Z9Q7X4W-not-a-real-key",
];

/// Fails if any six consecutive bytes of the random-looking prefix of
/// `secret` appear in `text`.
fn assert_no_fragment(text: &str, secret: &str) {
    let prefix = &secret.as_bytes()[..16];
    for window in prefix.windows(6) {
        let window = std::str::from_utf8(window).unwrap();
        assert!(
            !text.contains(window),
            "fragment {window:?} of a secret leaked into: {text}"
        );
    }
}

fn secret(index: usize) -> Secret {
    Secret::from(FAKE[index].to_owned())
}

#[test]
fn debug_is_the_same_constant_for_every_secret_whatever_its_contents_or_length() {
    let mut samples: Vec<Vec<u8>> = (0..=300).map(|length| vec![b'k'; length]).collect();
    samples.push((0..=255).collect());
    samples.push(b"{}{:?}%s\n\0\x1b[31m".to_vec());
    samples.push(REDACTED.as_bytes().to_vec());
    samples.push("clé-ñ-\u{1f511}".as_bytes().to_vec());
    samples.push(b"\xff\xfe not utf-8".to_vec());
    samples.push(vec![b'x'; 4096]);
    samples.push(vec![b'y'; MAX_SIZE]);
    for bytes in samples {
        let length = bytes.len();
        let secret = Secret::new(bytes);
        for text in [
            format!("{secret:?}"),
            format!("{secret:#?}"),
            format!("{secret:>80?}"),
            format!("{secret:.3?}"),
        ] {
            assert_eq!(text.trim_start(), REDACTED, "secret of {length} bytes");
        }
    }
}

#[test]
fn redaction_hides_the_value_without_losing_it() {
    let secret = secret(0);
    assert_eq!(secret.expose(), FAKE[0].as_bytes());
    assert_eq!(secret.expose_str().unwrap(), FAKE[0]);
    assert_eq!(secret.len(), FAKE[0].len());
    assert_no_fragment(&format!("{secret:?}"), FAKE[0]);
}

#[test]
fn std_containers_of_secrets_never_print_them() {
    let mut map = HashMap::new();
    map.insert("primary", secret(0));
    let mut tree = BTreeMap::new();
    tree.insert(1_u8, secret(1));
    let failed: Result<(), Secret> = Err(secret(2));
    let values: [String; 9] = [
        format!("{map:?}"),
        format!("{tree:#?}"),
        format!("{failed:?}"),
        format!("{:?}", Some(Box::new(secret(3)))),
        format!("{:?}", Rc::new(secret(0))),
        format!("{:?}", Arc::new(secret(1))),
        format!("{:?}", Mutex::new(secret(2))),
        format!("{:#?}", RefCell::new(secret(3))),
        format!("{:?}", (secret(0), [secret(1), secret(2)], vec![secret(3)])),
    ];
    for text in &values {
        for fake in FAKE {
            assert_no_fragment(text, fake);
        }
        assert!(text.contains(REDACTED), "{text}");
    }
    assert_eq!(values[8].matches(REDACTED).count(), 4, "{}", values[8]);
}

#[test]
fn derived_debug_of_types_holding_secrets_never_prints_them() {
    #[derive(Debug)]
    #[allow(
        dead_code,
        reason = "the fields exist to be printed by the derived Debug"
    )]
    enum Auth {
        None,
        Bearer(Secret),
        Basic { user: String, password: Secret },
    }

    #[derive(Debug)]
    #[allow(
        dead_code,
        reason = "the fields exist to be printed by the derived Debug"
    )]
    struct Provider {
        name: &'static str,
        auth: Auth,
        fallback: Option<Box<Provider>>,
    }

    let provider = Provider {
        name: "example",
        auth: Auth::Bearer(secret(0)),
        fallback: Some(Box::new(Provider {
            name: "backup",
            auth: Auth::Basic {
                user: "service".into(),
                password: secret(1),
            },
            fallback: Some(Box::new(Provider {
                name: "none",
                auth: Auth::None,
                fallback: None,
            })),
        })),
    };
    for text in [format!("{provider:?}"), format!("{provider:#?}")] {
        for fake in FAKE {
            assert_no_fragment(&text, fake);
        }
        assert_eq!(text.matches(REDACTED).count(), 2, "{text}");
        assert!(
            text.contains("example") && text.contains("service"),
            "{text}"
        );
    }
}

#[test]
fn secrets_read_from_the_credentials_directory_are_redacted() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("text"), FAKE[0]).unwrap();
    fs::write(dir.path().join("line"), format!("{}\n", FAKE[1])).unwrap();
    let mut binary = FAKE[2].as_bytes().to_vec();
    binary.extend_from_slice(b"\0\xff\xfe");
    fs::write(dir.path().join("binary"), &binary).unwrap();

    let credentials = Credentials::new(dir.path());
    let read: Vec<Result<Secret, CredentialError>> = ["text", "line", "binary"]
        .into_iter()
        .map(|name| credentials.read(name))
        .collect();
    assert_eq!(read[0].as_ref().unwrap().expose(), FAKE[0].as_bytes());
    assert_eq!(read[2].as_ref().unwrap().expose(), binary.as_slice());
    for text in [
        format!("{read:?}"),
        format!("{read:#?}"),
        format!("{credentials:?}"),
    ] {
        for fake in FAKE {
            assert_no_fragment(&text, fake);
        }
    }
}

#[test]
fn credential_errors_never_print_the_contents() {
    let dir = tempfile::tempdir().unwrap();
    let oversized = FAKE[0].repeat(MAX_SIZE / FAKE[0].len() + 1);
    assert!(oversized.len() > MAX_SIZE);
    fs::write(dir.path().join("oversized"), &oversized).unwrap();
    let one_over = vec![b'k'; MAX_SIZE + 1];
    fs::write(dir.path().join("one-over"), &one_over).unwrap();
    fs::create_dir(dir.path().join("directory")).unwrap();
    fs::write(dir.path().join("decoy"), FAKE[1]).unwrap();

    let credentials = Credentials::new(dir.path());
    let errors: Vec<CredentialError> = ["oversized", "one-over", "directory", "absent"]
        .into_iter()
        .map(|name| credentials.read(name).unwrap_err())
        .collect();
    assert!(matches!(errors[0], CredentialError::TooLarge { .. }));
    assert!(matches!(errors[1], CredentialError::TooLarge { .. }));
    assert!(matches!(errors[2], CredentialError::NotAFile { .. }));
    assert!(matches!(errors[3], CredentialError::NotFound { .. }));
    for error in &errors {
        for text in [
            error.to_string(),
            format!("{error:?}"),
            format!("{error:#?}"),
        ] {
            for fake in FAKE {
                assert_no_fragment(&text, fake);
            }
            // The size of the oversized file is not revealed either.
            assert!(!text.contains(&oversized.len().to_string()), "{text}");
        }
    }
}

/// A `MakeWriter` that keeps everything written to it.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Capture {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

fn log_secrets() {
    let key = secret(0);
    let spare = Some(secret(1));
    let span = tracing::info_span!("provider", key = ?key, name = "example");
    let _entered = span.enter();
    tracing::info!(key = ?key, spare = ?spare, "provider configured");
    tracing::warn!("calling with {:?} and {:#?}", key, spare);
    tracing::error!(auth = ?(&key, &spare), "request failed");
}

#[test]
fn log_lines_in_every_text_format_never_print_secrets() {
    for format in ["full", "compact", "pretty"] {
        let capture = Capture::default();
        let writer = capture.clone();
        let builder = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false);
        match format {
            "full" => tracing::subscriber::with_default(builder.finish(), log_secrets),
            "compact" => tracing::subscriber::with_default(builder.compact().finish(), log_secrets),
            _ => tracing::subscriber::with_default(builder.pretty().finish(), log_secrets),
        }
        let text = capture.text();
        assert!(text.contains("provider configured"), "{format}: {text}");
        assert!(text.contains("<redacted>"), "{format}: {text}");
        for fake in FAKE {
            assert_no_fragment(&text, fake);
        }
    }
}

/// Whether `$ty` implements the trait bound, decided at compile time without
/// failing to compile when it does not: an inherent method that exists only
/// under the bound wins over the trait's fallback method.
macro_rules! implements {
    ($ty:ty: $($bound:tt)+) => {{
        struct Probe<T: ?Sized>(std::marker::PhantomData<T>);
        #[allow(dead_code, reason = "only one of the two methods is called for a given type")]
        trait Fallback {
            fn implements(&self) -> bool {
                false
            }
        }
        impl<T: ?Sized> Fallback for Probe<T> {}
        #[allow(dead_code, reason = "only one of the two methods is called for a given type")]
        impl<T: ?Sized + $($bound)+> Probe<T> {
            fn implements(&self) -> bool {
                true
            }
        }
        Probe::<$ty>(std::marker::PhantomData).implements()
    }};
}

#[test]
fn secret_offers_no_other_way_to_print_or_copy_it() {
    // The probe itself works.
    assert!(implements!(String: Clone));
    assert!(implements!(String: std::fmt::Display));
    assert!(implements!(Secret: std::fmt::Debug));

    assert!(!implements!(Secret: std::fmt::Display));
    assert!(!implements!(Secret: ToString));
    assert!(!implements!(Secret: Clone));
    assert!(!implements!(Secret: Copy));
    assert!(!implements!(Secret: serde::Serialize));
    assert!(!implements!(Secret: std::fmt::LowerHex));
    assert!(!implements!(Secret: std::fmt::UpperHex));
}
