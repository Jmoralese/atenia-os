//! Pulls against a local HTTP server: a model is in place only when its
//! size and SHA-256 are the catalog's, and a failed or interrupted pull
//! leaves no file behind (threat model C55).

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::path::Path;
use std::sync::{Arc, Mutex};

use atenia_models::catalog::Catalog;
use atenia_models::config::{LlmConfig, PullConfig};
use atenia_models::http::{Client, HttpError};
use atenia_models::pull::{self, PullError, PullOutcome, PullRequest, Store};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// The body the model "file" has.
fn body() -> Vec<u8> {
    (0..200_000_u32)
        .flat_map(|i| (i % 251).to_le_bytes())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::new(), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        })
}

const TIERS: &str = r#"
schema = 1
[tier.minimum]
min_cores = 4
min_ram_mib = 7372
min_vram_mib = 0
cpu_flags = ["avx2"]
[tier.recommended]
min_cores = 6
min_ram_mib = 14745
min_vram_mib = 7372
cpu_flags = ["avx2"]
[tier.comfortable]
min_cores = 8
min_ram_mib = 29491
min_vram_mib = 11059
cpu_flags = ["avx2"]
"#;

/// A catalog with model `tiny` of `size` bytes and SHA-256 `sha256`.
fn catalog(size: usize, sha256: &str) -> Catalog {
    Catalog::parse(&format!(
        r#"{TIERS}
[model.tiny]
name = "Tiny"
publisher = "Tests"
tiers = ["minimum"]
licence = "Apache-2.0"
licence_url = "https://models.example.org/LICENSE"
url = "https://models.example.org/tiny.gguf"
file = "tiny.gguf"
size = {size}
sha256 = "{sha256}"
"#
    ))
    .unwrap()
}

/// What the server answers to every request: the raw head and body.
#[derive(Clone)]
enum Reply {
    /// `200` with `Content-Length` (or none, closing the connection).
    Ok {
        body: Vec<u8>,
        length: Option<usize>,
    },
    /// Any status with headers and no body.
    Head(String),
    /// `200`, the first `n` bytes of `body`, then silence.
    Stall { body: Vec<u8>, n: usize },
}

struct Server {
    base: String,
    requests: Arc<Mutex<Vec<String>>>,
}

async fn serve(reply: Reply) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let reply = reply.clone();
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0_u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if socket.read(&mut byte).await.unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(byte[0]);
                }
                let line = String::from_utf8_lossy(&head)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_owned();
                seen.lock().unwrap().push(line);
                match reply {
                    Reply::Ok { body, length } => {
                        let header = match length {
                            Some(n) => format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n"),
                            None => "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_owned(),
                        };
                        let _ = socket.write_all(header.as_bytes()).await;
                        let _ = socket.write_all(&body).await;
                        let _ = socket.shutdown().await;
                    }
                    Reply::Head(head) => {
                        let _ = socket.write_all(head.as_bytes()).await;
                        let _ = socket.shutdown().await;
                    }
                    Reply::Stall { body, n } => {
                        let header =
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                        let _ = socket.write_all(header.as_bytes()).await;
                        let _ = socket.write_all(&body[..n]).await;
                        let _ = socket.flush().await;
                        tokio::time::sleep(std::time::Duration::from_secs(600)).await;
                    }
                }
            });
        }
    });
    Server { base, requests }
}

fn config(server: &Server) -> LlmConfig {
    LlmConfig {
        pull: PullConfig {
            mirror: Some(format!("{}/mirror", server.base)),
        },
        ..LlmConfig::default()
    }
}

fn request() -> PullRequest {
    PullRequest::from_instance("tiny:Apache-2.0").unwrap()
}

/// Every file under `dir`, relative, sorted.
fn files(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for sub in ["models", "downloads"] {
        if let Ok(entries) = std::fs::read_dir(dir.join(sub)) {
            for e in entries {
                out.push(format!(
                    "{sub}/{}",
                    e.unwrap().file_name().to_string_lossy()
                ));
            }
        }
    }
    out.sort();
    out
}

#[tokio::test]
async fn a_verified_download_is_moved_into_place() {
    let body = body();
    let server = serve(Reply::Ok {
        body: body.clone(),
        length: Some(body.len()),
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let catalog = catalog(body.len(), &hex(&body));
    let outcome = pull::pull(
        &catalog,
        &config(&server),
        &request(),
        &store,
        &Client::plain_only(),
    )
    .await
    .unwrap();
    let path = dir.path().join("models/tiny.gguf");
    assert_eq!(
        outcome,
        PullOutcome::Downloaded {
            path: path.clone(),
            from: format!("{}/mirror/tiny.gguf", server.base)
        }
    );
    assert_eq!(std::fs::read(&path).unwrap(), body);
    assert_eq!(
        files(dir.path()),
        ["downloads/tiny.lock", "models/tiny.gguf"]
    );
    assert_eq!(
        *server.requests.lock().unwrap(),
        ["GET /mirror/tiny.gguf HTTP/1.1"]
    );
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let mode = std::fs::metadata(dir.path().join("models"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
    }

    // A second pull finds it in place and verified, and downloads nothing.
    let again = pull::pull(
        &catalog,
        &config(&server),
        &request(),
        &store,
        &Client::plain_only(),
    )
    .await
    .unwrap();
    assert_eq!(again, PullOutcome::AlreadyPresent { path });
    assert_eq!(server.requests.lock().unwrap().len(), 1);
    assert_eq!(store.installed(&catalog).len(), 1);
}

#[tokio::test]
async fn a_wrong_checksum_aborts_and_leaves_no_partial_model() {
    let body = body();
    let server = serve(Reply::Ok {
        body: body.clone(),
        length: Some(body.len()),
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    // The catalog's SHA-256 is that of other bytes of the same length.
    let mut other = body.clone();
    other[0] ^= 1;
    let catalog = catalog(body.len(), &hex(&other));
    let error = pull::pull(
        &catalog,
        &config(&server),
        &request(),
        &store,
        &Client::plain_only(),
    )
    .await
    .unwrap_err();
    match &error {
        PullError::Checksum { expected, got, .. } => {
            assert_eq!(expected.to_hex(), hex(&other));
            assert_eq!(got.to_hex(), hex(&body));
        }
        other => panic!("expected a checksum error, got {other:?}"),
    }
    assert_eq!(
        files(dir.path()),
        ["downloads/tiny.lock"],
        "no model and no partial file"
    );
    assert_eq!(store.installed(&catalog).len(), 0);
}

#[tokio::test]
async fn a_wrong_file_already_in_place_is_replaced_only_by_a_verified_one() {
    let body = body();
    let server = serve(Reply::Ok {
        body: body.clone(),
        length: Some(body.len()),
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    std::fs::create_dir_all(dir.path().join("models")).unwrap();
    let mut tampered = body.clone();
    tampered[10] ^= 0xff;
    std::fs::write(dir.path().join("models/tiny.gguf"), &tampered).unwrap();
    let catalog = catalog(body.len(), &hex(&body));
    let outcome = pull::pull(
        &catalog,
        &config(&server),
        &request(),
        &store,
        &Client::plain_only(),
    )
    .await
    .unwrap();
    assert!(matches!(outcome, PullOutcome::Downloaded { .. }));
    assert_eq!(
        std::fs::read(dir.path().join("models/tiny.gguf")).unwrap(),
        body
    );
}

#[tokio::test]
async fn sizes_other_than_the_catalogs_are_refused() {
    let body = body();
    let catalog = catalog(body.len(), &hex(&body));
    // Announced too long; sent without a length and too long; sent short.
    let mut longer = body.clone();
    longer.push(0);
    for reply in [
        Reply::Ok {
            body: longer.clone(),
            length: Some(longer.len()),
        },
        Reply::Ok {
            body: longer.clone(),
            length: None,
        },
        Reply::Ok {
            body: body[..1000].to_vec(),
            length: None,
        },
    ] {
        let server = serve(reply).await;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let error = pull::pull(
            &catalog,
            &config(&server),
            &request(),
            &store,
            &Client::plain_only(),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, PullError::Size { .. }), "{error:?}");
        assert_eq!(files(dir.path()), ["downloads/tiny.lock"]);
    }
}

#[tokio::test]
async fn errors_and_plain_http_redirects_are_refused() {
    let body = body();
    let catalog = catalog(body.len(), &hex(&body));
    for (head, check) in [
        (
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_owned(),
            Box::new(|e: &PullError| {
                matches!(e, PullError::Http(HttpError::Status { status: 404, .. }))
            }) as Box<dyn Fn(&PullError) -> bool>,
        ),
        (
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/x\r\nContent-Length: 0\r\n\r\n"
                .to_owned(),
            Box::new(|e: &PullError| matches!(e, PullError::Http(HttpError::Redirect(_)))),
        ),
        (
            "HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n".to_owned(),
            Box::new(|e: &PullError| matches!(e, PullError::Http(HttpError::Redirect(_)))),
        ),
    ] {
        let server = serve(Reply::Head(head.clone())).await;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let error = pull::pull(
            &catalog,
            &config(&server),
            &request(),
            &store,
            &Client::plain_only(),
        )
        .await
        .unwrap_err();
        assert!(check(&error), "{head}: {error:?}");
        assert_eq!(files(dir.path()), ["downloads/tiny.lock"]);
    }
}

#[tokio::test]
async fn nothing_is_downloaded_without_the_models_licence() {
    let body = body();
    let server = serve(Reply::Ok {
        body: body.clone(),
        length: Some(body.len()),
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let catalog = catalog(body.len(), &hex(&body));
    for instance in ["tiny:MIT", "tiny:apache-2.0", "tiny:Apache-2.0 "] {
        let request = PullRequest::from_instance(instance).unwrap();
        let error = pull::pull(
            &catalog,
            &config(&server),
            &request,
            &store,
            &Client::plain_only(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, PullError::LicenceNotAccepted { .. }),
            "{instance}: {error:?}"
        );
        assert!(
            error
                .to_string()
                .contains("atenia-llm-pull@tiny:Apache-2.0.service")
        );
    }
    let unknown = PullRequest::from_instance("other:Apache-2.0").unwrap();
    assert!(matches!(
        pull::pull(
            &catalog,
            &config(&server),
            &unknown,
            &store,
            &Client::plain_only()
        )
        .await,
        Err(PullError::Catalog(_))
    ));
    assert_eq!(server.requests.lock().unwrap().len(), 0);
    assert_eq!(files(dir.path()).len(), 0);
}

#[tokio::test]
async fn the_catalog_url_must_be_https_without_a_mirror() {
    let body = body();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let catalog = catalog(body.len(), &hex(&body));
    // The plain-only client cannot fetch the catalog's https:// URL.
    let error = pull::pull(
        &catalog,
        &LlmConfig::default(),
        &request(),
        &store,
        &Client::plain_only(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(error, PullError::Http(HttpError::Tls(_))),
        "{error:?}"
    );
    assert_eq!(files(dir.path()), ["downloads/tiny.lock"]);
}

#[tokio::test]
async fn an_interrupted_pull_removes_its_partial_file() {
    let body = body();
    let server = serve(Reply::Stall {
        body: body.clone(),
        n: 4096,
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let catalog = catalog(body.len(), &hex(&body));
    let config = config(&server);
    let partial = dir.path().join("downloads/tiny.gguf.partial");
    let task = {
        let (catalog, store, partial) = (catalog.clone(), store.clone(), partial.clone());
        tokio::spawn(async move {
            let (request, client) = (request(), Client::plain_only());
            let pulling = pull::pull(&catalog, &config, &request, &store, &client);
            tokio::pin!(pulling);
            // Stop the pull, as SIGTERM does in the helper, once it has
            // written part of the file.
            loop {
                tokio::select! {
                    result = &mut pulling => panic!("the pull ended: {result:?}"),
                    () = tokio::time::sleep(std::time::Duration::from_millis(20)) => {
                        if std::fs::metadata(&partial).is_ok_and(|m| m.len() == 4096) {
                            return;
                        }
                    }
                }
            }
        })
    };
    tokio::time::timeout(std::time::Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    assert!(!partial.exists(), "the partial file is removed");
    assert_eq!(files(dir.path()), ["downloads/tiny.lock"]);
}

#[tokio::test]
async fn a_partial_file_left_by_a_killed_pull_is_removed() {
    let body = body();
    let server = serve(Reply::Ok {
        body: body.clone(),
        length: Some(body.len()),
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("downloads")).unwrap();
    std::fs::write(dir.path().join("downloads/tiny.gguf.partial"), b"left over").unwrap();
    let store = Store::new(dir.path());
    let catalog = catalog(body.len(), &hex(&body));
    pull::pull(
        &catalog,
        &config(&server),
        &request(),
        &store,
        &Client::plain_only(),
    )
    .await
    .unwrap();
    assert_eq!(
        files(dir.path()),
        ["downloads/tiny.lock", "models/tiny.gguf"]
    );
}

#[tokio::test]
async fn one_pull_per_model_at_a_time() {
    let body = body();
    let server = serve(Reply::Ok {
        body: body.clone(),
        length: Some(body.len()),
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("downloads")).unwrap();
    let lock = std::fs::File::create(dir.path().join("downloads/tiny.lock")).unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    let store = Store::new(dir.path());
    let catalog = catalog(body.len(), &hex(&body));
    let error = pull::pull(
        &catalog,
        &config(&server),
        &request(),
        &store,
        &Client::plain_only(),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, PullError::Busy(_)), "{error:?}");
    assert_eq!(server.requests.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn a_symbolic_link_in_place_of_the_models_directory_is_refused() {
    let body = body();
    let server = serve(Reply::Ok {
        body: body.clone(),
        length: Some(body.len()),
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(elsewhere.path(), dir.path().join("models")).unwrap();
    let store = Store::new(dir.path());
    let catalog = catalog(body.len(), &hex(&body));
    let error = pull::pull(
        &catalog,
        &config(&server),
        &request(),
        &store,
        &Client::plain_only(),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, PullError::Io { .. }), "{error:?}");
    assert!(
        std::fs::read_dir(elsewhere.path())
            .unwrap()
            .next()
            .is_none()
    );
}
