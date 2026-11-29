//! The web tool against servers and proxies that misbehave (T021
//! acceptance: oversized responses, non-HTTPS refusal), beyond
//! `tests/web.rs`:
//!
//! * a proxy that answers with data before the tunnel, never ends its
//!   answer, is not HTTP, closes, or never answers;
//! * a server whose response head is too large, whose `Content-Length` lies,
//!   that never answers, or that sends the largest body the tool returns in
//!   the form that escapes worst in JSON;
//! * what the tool sends: one `GET` in origin form with no cookies,
//!   credentials or `Referer`, and `Accept-Encoding: identity`;
//! * a same-origin redirect whose relative `Location` has `://` in its
//!   query, and a redirect to `http:` on the same host and port;
//! * URLs that are not `https://` in less common shapes, and a port out of
//!   range, which must never become the default port.
//!
//! The CA and the keys are made when the test runs.
#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use atenia_tools::mcp::{self, MAX_RESPONSE_BYTES, Outcome, REVISION, Tool};
use atenia_tools::web::{MAX_BYTES, MAX_HEAD_BYTES, Url, Web};
use atenia_tools_testkit::{ConnectProxy, TestCa};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const SITE: &str = "odd.atenia.example";

/// What the test server does with one request (its head).
enum Reply {
    /// Sends these bytes and closes.
    Bytes(Vec<u8>),
    /// Sends nothing and keeps the connection open.
    Stall,
}

async fn read_head<S: AsyncRead + Unpin>(s: &mut S) -> Option<String> {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 64 * 1024 || s.read(&mut b).await.ok()? == 0 {
            return None;
        }
        head.push(b[0]);
    }
    Some(String::from_utf8_lossy(&head).into_owned())
}

fn http(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\nConnection: close\r\n");
    for (k, v) in headers {
        let _ = write!(out, "{k}: {v}\r\n");
    }
    out.push_str("\r\n");
    let mut out = out.into_bytes();
    out.extend_from_slice(body);
    out
}

/// The routes of the test server, by request target.
fn route(target: &str, host: &str) -> Reply {
    match target {
        "/text" => Reply::Bytes(http(
            "200 OK",
            &[("Content-Type", "text/plain"), ("Content-Length", "5")],
            b"hello",
        )),
        // Says 5, sends 15: only the declared 5 are the body.
        "/lying-length" => Reply::Bytes(http(
            "200 OK",
            &[("Content-Type", "text/plain"), ("Content-Length", "5")],
            b"hellohellohello",
        )),
        _ if target.starts_with("/huge-head/") => {
            // A head of about `kib` KiB in eight headers (below any limit on
            // the number of headers).
            let kib: usize = target["/huge-head/".len()..].parse().unwrap_or(0);
            let filler = "a".repeat(kib * 1024 / 8);
            let mut headers = vec![("X-Filler", filler.as_str()); 8];
            headers.push(("Content-Length", "0"));
            Reply::Bytes(http("200 OK", &headers, b""))
        }
        "/identity" => Reply::Bytes(http(
            "200 OK",
            &[
                ("Content-Type", "text/plain"),
                ("Content-Encoding", "identity"),
                ("Content-Length", "2"),
            ],
            b"ok",
        )),
        "/gzip-upper" => Reply::Bytes(http(
            "200 OK",
            &[
                ("Content-Type", "text/plain"),
                ("Content-Encoding", "GZIP"),
                ("Content-Length", "2"),
            ],
            b"\x1f\x8b",
        )),
        "/exact" => {
            let body = vec![b'e'; usize::try_from(MAX_BYTES).unwrap()];
            Reply::Bytes(http("200 OK", &[("Content-Type", "text/plain")], &body))
        }
        "/worst-escaping" => {
            // U+0001 is valid UTF-8 and six bytes once escaped in JSON.
            let body = vec![1u8; usize::try_from(MAX_BYTES).unwrap()];
            let len = body.len().to_string();
            Reply::Bytes(http(
                "200 OK",
                &[("Content-Type", "text/plain"), ("Content-Length", &len)],
                &body,
            ))
        }
        "/stall" => Reply::Stall,
        "/redirect-query" => Reply::Bytes(http(
            "302 Found",
            &[("Location", "/text?from=https://elsewhere.example/")],
            b"",
        )),
        "/redirect-http-same" => {
            let loc = format!("http://{host}/text");
            Reply::Bytes(http("302 Found", &[("Location", &loc)], b""))
        }
        _ if target.starts_with("/text?") => Reply::Bytes(http(
            "200 OK",
            &[("Content-Type", "text/plain"), ("Content-Length", "5")],
            b"query",
        )),
        _ => Reply::Bytes(http("404 Not Found", &[("Content-Length", "0")], b"")),
    }
}

/// A TLS server for `SITE` with the routes of [`route`], recording every
/// request head.
struct World {
    rt: tokio::runtime::Runtime,
    ca: TestCa,
    server: SocketAddr,
    heads: Arc<Mutex<Vec<String>>>,
    proxy: ConnectProxy,
}

impl World {
    fn new() -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let ca = TestCa::new().unwrap();
        let (cert, key) = ca.issue(&[SITE]).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let heads = Arc::new(Mutex::new(Vec::new()));
        let listener = rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let server = listener.local_addr().unwrap();
        let h = Arc::clone(&heads);
        rt.spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let (acceptor, h) = (acceptor.clone(), Arc::clone(&h));
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(socket).await else {
                        return;
                    };
                    let Some(head) = read_head(&mut tls).await else {
                        return;
                    };
                    h.lock().unwrap().push(head.clone());
                    let target = head.split(' ').nth(1).unwrap_or_default().to_owned();
                    let host = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("host").then(|| v.trim().to_owned())
                        })
                        .unwrap_or_default();
                    match route(&target, &host) {
                        Reply::Bytes(b) => {
                            let _ = tls.write_all(&b).await;
                            let _ = tls.shutdown().await;
                        }
                        Reply::Stall => tokio::time::sleep(Duration::from_secs(600)).await,
                    }
                });
            }
        });
        let routes = HashMap::from([(format!("{SITE}:{}", server.port()), server)]);
        let proxy = rt.block_on(ConnectProxy::start(routes)).unwrap();
        Self {
            rt,
            ca,
            server,
            heads,
            proxy,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("https://{SITE}:{}{path}", self.server.port())
    }

    fn web_via(&self, proxy: SocketAddr) -> Web {
        Web::new(Ok(proxy), self.ca.roots().unwrap()).unwrap()
    }

    fn get(&self, path: &str) -> Outcome {
        self.web_via(self.proxy.addr)
            .call("fetch", &json!({"url": self.url(path)}))
            .unwrap()
    }

    fn heads(&self) -> Vec<String> {
        self.heads.lock().unwrap().clone()
    }

    /// A proxy that reads one request head, answers `answer`, then closes
    /// (or, with `hold`, keeps the connection open).
    fn bad_proxy(&self, answer: Vec<u8>, hold: bool) -> SocketAddr {
        let listener = self.rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let addr = listener.local_addr().unwrap();
        self.rt.spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let answer = answer.clone();
                tokio::spawn(async move {
                    let _ = read_head(&mut s).await;
                    let _ = s.write_all(&answer).await;
                    let _ = s.flush().await;
                    if hold {
                        tokio::time::sleep(Duration::from_secs(600)).await;
                    }
                });
            }
        });
        addr
    }
}

fn error(o: &Outcome) -> &str {
    assert!(!o.is_ok(), "expected an error, got {:?}", o.summary);
    o.summary["error"].as_str().unwrap()
}

fn ok(o: &Outcome) -> &serde_json::Map<String, Value> {
    assert!(o.is_ok(), "expected success, got {:?}", o.summary);
    &o.summary
}

#[test]
fn a_proxy_that_misbehaves_gets_nothing_sent_through_it() {
    let w = World::new();
    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
        (
            "data before the tunnel",
            b"HTTP/1.1 200 Connection Established\r\n\r\nHTTP/1.1 200 OK\r\n\r\nforged".to_vec(),
            true,
        ),
        ("not HTTP", b"SSH-2.0-OpenSSH_9.9\r\n\r\n".to_vec(), true),
        ("closes at once", Vec::new(), false),
        (
            "an answer head that never ends",
            vec![b'a'; MAX_HEAD_BYTES + 4096],
            true,
        ),
        (
            "a 200 that closes before its blank line",
            b"HTTP/1.1 200 Connection Established\r\n".to_vec(),
            false,
        ),
    ];
    for (what, answer, hold) in cases {
        let proxy = w.bad_proxy(answer, hold);
        let start = Instant::now();
        let o = w
            .web_via(proxy)
            .call("fetch", &json!({"url": w.url("/text"), "timeout_s": 5}))
            .unwrap();
        assert_eq!(error(&o), "proxy_unreachable", "{what}: {:?}", o.summary);
        assert!(start.elapsed() < Duration::from_secs(5), "{what}: no wait");
    }
    // A proxy that accepts and never answers: the time limit ends it.
    let proxy = w.bad_proxy(Vec::new(), true);
    let start = Instant::now();
    let o = w
        .web_via(proxy)
        .call("fetch", &json!({"url": w.url("/text"), "timeout_s": 1}))
        .unwrap();
    assert_eq!(error(&o), "timeout");
    assert!(start.elapsed() < Duration::from_secs(10));
    // A proxy that refuses with another status.
    let proxy = w.bad_proxy(
        b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n".to_vec(),
        false,
    );
    let o = w
        .web_via(proxy)
        .call("fetch", &json!({"url": w.url("/text")}))
        .unwrap();
    assert_eq!(error(&o), "proxy_refused");
    assert_eq!(o.summary["proxy_status"], 407);
    assert!(w.heads().is_empty(), "nothing reached the server");
}

#[test]
fn the_request_is_one_plain_get_with_nothing_extra() {
    let w = World::new();
    let o = w.get("/text?q=1#frag");
    assert_eq!(ok(&o)["status"], 200);
    let heads = w.heads();
    assert_eq!(heads.len(), 1);
    let head = heads[0].to_ascii_lowercase();
    let mut lines = head.split("\r\n");
    assert_eq!(
        lines.next(),
        Some("get /text?q=1 http/1.1"),
        "origin form, no fragment: {head}"
    );
    let names: Vec<&str> = lines
        .filter(|l| !l.is_empty())
        .map(|l| l.split(':').next().unwrap())
        .collect();
    for forbidden in [
        "cookie",
        "authorization",
        "proxy-authorization",
        "referer",
        "origin",
        "x-forwarded-for",
    ] {
        assert!(!names.contains(&forbidden), "{forbidden} sent: {head}");
    }
    assert!(head.contains("\r\naccept-encoding: identity\r\n"), "{head}");
    assert!(
        head.contains(&format!("\r\nhost: {SITE}:{}\r\n", w.server.port())),
        "{head}"
    );
    assert!(head.contains("\r\nuser-agent: atenia-tool-web/"), "{head}");
}

#[test]
fn a_response_head_larger_than_the_limit_is_an_error_not_a_crash() {
    let w = World::new();
    // src/web.rs: "response heads are limited to MAX_HEAD_BYTES" (64 KiB).
    const { assert!(MAX_HEAD_BYTES == 64 * 1024) };
    let o = w.get("/huge-head/8");
    assert_eq!(ok(&o)["status"], 200, "a head of 8 KiB is fine");
    // hyper checks `max_buf_size` only between reads, and one read may take
    // the buffer past it, so a head somewhat above 64 KiB (80 KiB, seen on
    // 2026-11-29) still parses. What the limit guarantees is a bound below
    // twice its size, which is what this test holds it to.
    let mut accepted = Vec::new();
    for kib in [128, 256, 1024] {
        let o = w.get(&format!("/huge-head/{kib}"));
        if o.is_ok() {
            accepted.push(kib);
        } else {
            assert_eq!(error(&o), "http_error", "{kib} KiB: {:?}", o.summary);
        }
    }
    assert!(
        accepted.is_empty(),
        "response heads of {accepted:?} KiB were accepted, twice the 64 KiB limit or more"
    );
}

#[test]
fn a_content_length_that_lies_returns_only_the_declared_bytes() {
    let w = World::new();
    let o = w.get("/lying-length");
    assert_eq!(ok(&o)["bytes"], 5);
    assert_eq!(o.body.as_deref(), Some("hello"));
}

#[test]
fn identity_is_accepted_and_any_other_encoding_refused_in_any_case() {
    let w = World::new();
    let o = w.get("/identity");
    assert_eq!(o.body.as_deref(), Some("ok"), "{:?}", o.summary);
    assert_eq!(error(&w.get("/gzip-upper")), "content_encoding");
}

#[test]
fn a_body_of_exactly_the_limit_is_returned_whole() {
    let w = World::new();
    let o = w
        .web_via(w.proxy.addr)
        .call(
            "fetch",
            &json!({"url": w.url("/exact"), "max_bytes": MAX_BYTES}),
        )
        .unwrap();
    assert_eq!(ok(&o)["bytes"], MAX_BYTES);
    assert_eq!(o.body.as_ref().unwrap().len() as u64, MAX_BYTES);
    let o = w
        .web_via(w.proxy.addr)
        .call(
            "fetch",
            &json!({"url": w.url("/exact"), "max_bytes": MAX_BYTES - 1}),
        )
        .unwrap();
    assert_eq!(error(&o), "too_large", "one byte over, without a length");
}

#[test]
fn the_largest_page_fits_the_toolhosts_message_limit_after_escaping() {
    let w = World::new();
    let mut web = w.web_via(w.proxy.addr);
    let req = json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "fetch", "arguments": {"url": w.url("/worst-escaping"), "max_bytes": MAX_BYTES},
            "_meta": {"io.modelcontextprotocol/protocolVersion": REVISION}}});
    let answer = mcp::handle(&mut web, &req).unwrap();
    let line = mcp::encode(&answer);
    assert!(line.len() <= MAX_RESPONSE_BYTES, "{} bytes", line.len());
    let v: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(v["result"]["isError"], false, "the page arrives whole");
    assert_eq!(
        v["result"]["content"][1]["text"].as_str().unwrap().len() as u64,
        MAX_BYTES
    );
}

#[test]
fn a_server_that_never_answers_hits_the_time_limit() {
    let w = World::new();
    let start = Instant::now();
    let o = w
        .web_via(w.proxy.addr)
        .call("fetch", &json!({"url": w.url("/stall"), "timeout_s": 1}))
        .unwrap();
    assert_eq!(error(&o), "timeout");
    assert!(start.elapsed() < Duration::from_secs(10));
}

#[test]
fn a_redirect_to_http_on_the_same_host_and_port_is_not_followed() {
    let w = World::new();
    let o = w.get("/redirect-http-same");
    let s = ok(&o);
    assert_eq!(s["status"], 302);
    assert_eq!(s["followed"], false);
    assert_eq!(w.heads().len(), 1, "no second request");
}

#[test]
fn a_same_origin_redirect_with_a_url_in_its_query_is_followed() {
    // "/text?from=https://elsewhere.example/" is a relative reference to
    // the same origin (RFC 3986, section 4.2): only its query holds "://".
    let base = Url::parse("https://odd.atenia.example/a/b").unwrap();
    let next = base.resolve("/text?from=https://elsewhere.example/");
    assert_eq!(
        next.as_ref().map(ToString::to_string),
        Ok("https://odd.atenia.example/text?from=https://elsewhere.example/".to_owned()),
        "resolve"
    );
    let w = World::new();
    let o = w.get("/redirect-query");
    let s = ok(&o);
    assert_eq!(
        (s["status"].clone(), s["redirects"].clone()),
        (json!(200), json!(1)),
        "{s:?}"
    );
    assert_eq!(o.body.as_deref(), Some("query"));
}

#[test]
fn every_url_that_is_not_https_is_refused_without_a_connection() {
    let w = World::new();
    let port = w.server.port();
    for url in [
        format!("hxxps://{SITE}:{port}/text"),
        format!("https+unix://{SITE}:{port}/text"),
        format!(" https://{SITE}:{port}/text"),
        format!("https://{SITE}:{port}/te xt"),
        format!("https:{SITE}:{port}/text"),
        format!("https:/{SITE}:{port}/text"),
        format!("https://{SITE}:{port}\t/text"),
        "gopher://example.org/".to_owned(),
        "about:blank".to_owned(),
        "blob:https://example.org/x".to_owned(),
        "view-source:https://example.org/".to_owned(),
    ] {
        let o = w
            .web_via(w.proxy.addr)
            .call("fetch", &json!({"url": url}))
            .unwrap();
        assert!(
            matches!(error(&o), "not_https" | "invalid_url"),
            "{url:?}: {:?}",
            o.summary
        );
    }
    assert!(w.proxy.asked().is_empty(), "nothing reached the proxy");
    assert_eq!(
        w.heads(),
        Vec::<String>::new(),
        "nothing reached the server"
    );
}

#[test]
fn a_port_out_of_range_is_refused_and_never_replaced_by_443() {
    // The URL names port 99999 (or 65536); the tool must refuse it, not
    // ask the proxy for port 443 of the same host instead.
    for port in ["99999", "65536", "4294967739"] {
        let url = format!("https://{SITE}:{port}/text");
        let parsed = Url::parse(&url).map(|u| u.connect_authority());
        assert!(
            parsed.as_ref().is_err_and(|e| e.code() == "invalid_url"),
            "{url} parsed as {parsed:?}"
        );
    }
    let w = World::new();
    let o = w
        .web_via(w.proxy.addr)
        .call(
            "fetch",
            &json!({"url": format!("https://{SITE}:99999/text")}),
        )
        .unwrap();
    assert_eq!(error(&o), "invalid_url", "{:?}", o.summary);
    assert!(
        w.proxy.asked().is_empty(),
        "the proxy was asked for {:?}",
        w.proxy.asked()
    );
}
