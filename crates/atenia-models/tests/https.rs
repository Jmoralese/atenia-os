//! Pulls over HTTPS against local TLS servers whose certificates come from a
//! CA made when the test runs (no key is in the repository): the client
//! checks the chain, the name and the validity period, sends SNI and ALPN
//! `http/1.1`, follows a redirect to another host and a relative one, and
//! refuses a redirect to `http://` (threat model C55).
//!
//! The helper's client trusts the system CA store
//! ([`Client::with_system_roots`]); these tests trust only their own CA
//! ([`Client::with_roots`]), with the same TLS settings otherwise. Neither
//! Hugging Face nor its CDN is reached: the VM scenario `llm.toml` covers
//! the system store inside the pull unit.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use atenia_models::catalog::Catalog;
use atenia_models::config::LlmConfig;
use atenia_models::http::{Client, HttpError};
use atenia_models::pull::{self, PullError, PullOutcome, PullRequest, Store};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// The body the model "file" has.
fn body() -> Vec<u8> {
    (0..50_000_u32)
        .flat_map(|i| (i % 241).to_le_bytes())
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

/// A catalog whose model `tiny` is fetched from `url`.
fn catalog(url: &str, body: &[u8]) -> Catalog {
    Catalog::parse(&format!(
        r#"schema = 1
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

[model.tiny]
name = "Tiny"
publisher = "Tests"
tiers = ["minimum"]
licence = "Apache-2.0"
licence_url = "https://models.example.org/LICENSE"
url = "{url}"
file = "tiny.gguf"
size = {}
sha256 = "{}"
"#,
        body.len(),
        hex(body)
    ))
    .unwrap()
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

/// A CA made for one test.
struct Ca {
    issuer: Issuer<'static, KeyPair>,
    der: CertificateDer<'static>,
}

/// A server certificate and its key.
struct ServerCert {
    der: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
}

/// Which certificate a [`Ca`] issues.
struct Leaf<'a> {
    dns: &'a [&'a str],
    ips: &'a [IpAddr],
    expired: bool,
}

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

impl Ca {
    fn new(name: &str) -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, name);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = params.self_signed(&key).unwrap();
        Self {
            der: cert.der().clone(),
            issuer: Issuer::new(params, key),
        }
    }

    /// A root store holding only this CA.
    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.der.clone()).unwrap();
        roots
    }

    fn issue(&self, leaf: &Leaf<'_>) -> ServerCert {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, "test server");
        for name in leaf.dns {
            params
                .subject_alt_names
                .push(SanType::DnsName((*name).try_into().unwrap()));
        }
        for ip in leaf.ips {
            params.subject_alt_names.push(SanType::IpAddress(*ip));
        }
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        if leaf.expired {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        }
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        ServerCert {
            der: cert.der().clone(),
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        }
    }
}

/// One request a [`TlsServer`] received.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    /// The server name the client sent (SNI), if any.
    sni: Option<String>,
    /// The protocol ALPN agreed on, if any.
    alpn: Option<String>,
    /// The request line.
    line: String,
    /// The `Host` header.
    host: String,
}

/// What the server sends for a request target (path and query): the raw
/// response, head and body.
type Route = Arc<dyn Fn(&str) -> Vec<u8> + Send + Sync>;

struct TlsServer {
    port: u16,
    /// TCP connections accepted, handshake or not.
    connections: Arc<AtomicUsize>,
    /// Requests read after a completed handshake.
    seen: Arc<Mutex<Vec<Seen>>>,
}

async fn serve_tls(cert: ServerCert, route: Route) -> TlsServer {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der], cert.key)
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (count, log) = (Arc::clone(&connections), Arc::clone(&seen));
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            count.fetch_add(1, Ordering::SeqCst);
            let (acceptor, route, log) = (acceptor.clone(), Arc::clone(&route), Arc::clone(&log));
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(socket).await else {
                    return;
                };
                let mut head = Vec::new();
                let mut byte = [0_u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if tls.read(&mut byte).await.unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let line = head.lines().next().unwrap_or("").to_owned();
                let host = head
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("host: ")
                            .or_else(|| l.strip_prefix("Host: "))
                    })
                    .unwrap_or("")
                    .to_owned();
                let target = line.split(' ').nth(1).unwrap_or("").to_owned();
                let (_, conn) = tls.get_ref();
                log.lock().unwrap().push(Seen {
                    sni: conn.server_name().map(str::to_owned),
                    alpn: conn
                        .alpn_protocol()
                        .map(|p| String::from_utf8_lossy(p).into_owned()),
                    line,
                    host,
                });
                let _ = tls.write_all(&route(&target)).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    TlsServer {
        port,
        connections,
        seen,
    }
}

fn redirect(status: &str, location: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status}\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n").into_bytes()
}

fn ok(body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    out.extend_from_slice(body);
    out
}

fn not_found() -> Vec<u8> {
    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec()
}

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

/// Like Hugging Face: the catalog URL on one host answers 302 to a CDN on
/// another, where a relative redirect leads to a URL with a signed query.
#[tokio::test]
async fn a_pull_over_https_follows_redirects_to_another_host_and_is_verified() {
    let body = body();
    let ca = Ca::new("AtenIA test CA");

    let cdn_body = body.clone();
    let cdn = serve_tls(
        ca.issue(&Leaf {
            dns: &[],
            ips: &[LOOPBACK],
            expired: false,
        }),
        Arc::new(move |target: &str| match target {
            "/resolve-cache/tiny.gguf" => redirect(
                "307 Temporary Redirect",
                "/cdn/tiny.gguf?X-Amz-Signature=secret",
            ),
            "/cdn/tiny.gguf?X-Amz-Signature=secret" => ok(&cdn_body),
            _ => not_found(),
        }),
    )
    .await;
    let cdn_url = format!("https://127.0.0.1:{}/resolve-cache/tiny.gguf", cdn.port);
    let origin_path = format!("/org/repo/resolve/{COMMIT}/tiny.gguf");
    let (expected, location) = (origin_path.clone(), cdn_url.clone());
    let origin = serve_tls(
        ca.issue(&Leaf {
            dns: &["localhost"],
            ips: &[],
            expired: false,
        }),
        Arc::new(move |target: &str| {
            if target == expected {
                redirect("302 Found", &location)
            } else {
                not_found()
            }
        }),
    )
    .await;

    let url = format!("https://localhost:{}{origin_path}", origin.port);
    let catalog = catalog(&url, &body);
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let client = Client::with_roots(ca.roots()).unwrap();
    let outcome = pull::pull(&catalog, &LlmConfig::default(), &request(), &store, &client)
        .await
        .unwrap();

    let path = dir.path().join("models/tiny.gguf");
    assert_eq!(
        outcome,
        PullOutcome::Downloaded {
            path: path.clone(),
            from: format!("https://127.0.0.1:{}/cdn/tiny.gguf", cdn.port),
        }
    );
    assert_eq!(std::fs::read(&path).unwrap(), body);
    assert_eq!(
        files(dir.path()),
        ["downloads/tiny.lock", "models/tiny.gguf"]
    );

    let http11 = Some("http/1.1".to_owned());
    assert_eq!(
        *origin.seen.lock().unwrap(),
        [Seen {
            sni: Some("localhost".to_owned()),
            alpn: http11.clone(),
            line: format!("GET {origin_path} HTTP/1.1"),
            host: format!("localhost:{}", origin.port),
        }]
    );
    // An IP address is never sent as SNI (RFC 6066); the certificate is
    // checked against the address instead.
    let cdn_host = format!("127.0.0.1:{}", cdn.port);
    assert_eq!(
        *cdn.seen.lock().unwrap(),
        [
            Seen {
                sni: None,
                alpn: http11.clone(),
                line: "GET /resolve-cache/tiny.gguf HTTP/1.1".to_owned(),
                host: cdn_host.clone(),
            },
            Seen {
                sni: None,
                alpn: http11,
                line: "GET /cdn/tiny.gguf?X-Amz-Signature=secret HTTP/1.1".to_owned(),
                host: cdn_host,
            },
        ]
    );
}

/// A certificate from a CA the client does not trust, for another name, or
/// out of its validity period ends the pull at the handshake: no request is
/// sent and nothing is left but the lock.
#[tokio::test]
async fn a_certificate_the_client_must_not_accept_ends_the_pull_at_the_handshake() {
    let body = body();
    let trusted = Ca::new("AtenIA test CA");
    let other = Ca::new("Some other CA");
    let localhost: &[&str] = &["localhost"];
    for (what, cert, reason) in [
        (
            "another CA",
            other.issue(&Leaf {
                dns: localhost,
                ips: &[],
                expired: false,
            }),
            "UnknownIssuer",
        ),
        (
            "another name",
            trusted.issue(&Leaf {
                dns: &["models.example.org"],
                ips: &[],
                expired: false,
            }),
            "not valid for name",
        ),
        (
            "expired",
            trusted.issue(&Leaf {
                dns: localhost,
                ips: &[],
                expired: true,
            }),
            "expired",
        ),
    ] {
        let file = body.clone();
        let server = serve_tls(cert, Arc::new(move |_: &str| ok(&file))).await;
        let url = format!("https://localhost:{}/tiny.gguf", server.port);
        let catalog = catalog(&url, &body);
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let client = Client::with_roots(trusted.roots()).unwrap();
        let error = pull::pull(&catalog, &LlmConfig::default(), &request(), &store, &client)
            .await
            .unwrap_err();
        let PullError::Http(HttpError::Tls(message)) = &error else {
            panic!("{what}: {error:?}");
        };
        assert!(message.contains(reason), "{what}: {message}");
        assert!(server.connections.load(Ordering::SeqCst) >= 1, "{what}");
        assert!(server.seen.lock().unwrap().is_empty(), "{what}");
        assert_eq!(files(dir.path()), ["downloads/tiny.lock"], "{what}");
    }
}

#[tokio::test]
async fn an_https_redirect_to_plain_http_is_refused_without_connecting() {
    let body = body();
    let ca = Ca::new("AtenIA test CA");
    let plain = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
    let plain_port = plain.local_addr().unwrap().port();
    let plain_connections = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&plain_connections);
    tokio::spawn(async move {
        while plain.accept().await.is_ok() {
            count.fetch_add(1, Ordering::SeqCst);
        }
    });
    let location = format!("http://127.0.0.1:{plain_port}/tiny.gguf");
    let origin = serve_tls(
        ca.issue(&Leaf {
            dns: &["localhost"],
            ips: &[],
            expired: false,
        }),
        Arc::new(move |_: &str| redirect("302 Found", &location)),
    )
    .await;
    let url = format!("https://localhost:{}/tiny.gguf", origin.port);
    let catalog = catalog(&url, &body);
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let error = pull::pull(
        &catalog,
        &LlmConfig::default(),
        &request(),
        &store,
        &Client::with_roots(ca.roots()).unwrap(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&error, PullError::Http(HttpError::Redirect(m)) if m.contains("not https")),
        "{error:?}"
    );
    assert_eq!(origin.seen.lock().unwrap().len(), 1);
    assert_eq!(plain_connections.load(Ordering::SeqCst), 0);
    assert_eq!(files(dir.path()), ["downloads/tiny.lock"]);
}

#[test]
fn a_client_trusting_nothing_is_refused() {
    assert!(matches!(
        Client::with_roots(RootCertStore::empty()),
        Err(HttpError::Tls(_))
    ));
}
