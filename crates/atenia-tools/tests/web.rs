//! The web tool against a local HTTPS server behind a stand-in for the
//! egress proxy (T021 acceptance): non-HTTPS URLs are refused before any
//! connection, oversized answers are refused whether or not they declare
//! their length, slow answers hit the time limit, redirects to another
//! origin are returned rather than followed, and nothing is fetched without
//! the proxy or with a certificate the CA did not issue for the name.
//!
//! The CA and the server's key are made when the test runs; no key is in the
//! repository.
#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::collections::HashMap;
use std::time::{Duration, Instant};

use atenia_tools::mcp::{Outcome, Tool};
use atenia_tools::web::{Web, proxy_from};
use atenia_tools_testkit::{BIG_BYTES, ConnectProxy, HttpsServer, PAGE, TestCa};
use serde_json::{Value, json};

const SITE: &str = "site.atenia.example";

struct World {
    _rt: tokio::runtime::Runtime,
    server: HttpsServer,
    proxy: ConnectProxy,
    ca: TestCa,
    origin: String,
}

impl World {
    /// A server for `SITE` (and nothing else) and a proxy that knows `SITE`
    /// and `wrong.atenia.example` (the same server, whose certificate does
    /// not name it).
    fn new() -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let ca = TestCa::new().unwrap();
        let (cert, key) = ca.issue(&[SITE]).unwrap();
        let server = rt
            .block_on(HttpsServer::start(
                "127.0.0.1:0".parse().unwrap(),
                cert,
                key,
            ))
            .unwrap();
        let port = server.addr.port();
        let routes = HashMap::from([
            (format!("{SITE}:{port}"), server.addr),
            (format!("wrong.atenia.example:{port}"), server.addr),
        ]);
        let proxy = rt.block_on(ConnectProxy::start(routes)).unwrap();
        Self {
            _rt: rt,
            origin: format!("https://{SITE}:{port}"),
            server,
            proxy,
            ca,
        }
    }

    fn web(&self) -> Web {
        Web::new(Ok(self.proxy.addr), self.ca.roots().unwrap()).unwrap()
    }

    #[allow(clippy::needless_pass_by_value, reason = "callers pass json! literals")]
    fn fetch(&self, args: Value) -> Outcome {
        self.web().call("fetch", &args).unwrap()
    }

    fn get(&self, path: &str) -> Outcome {
        self.fetch(json!({"url": format!("{}{path}", self.origin)}))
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
fn a_page_is_fetched_through_the_proxy_and_returned_as_text() {
    let w = World::new();
    let o = w.get("/page.html#section");
    let s = ok(&o);
    assert_eq!(s["status"], 200);
    assert_eq!(
        s["url"],
        format!("{}/page.html", w.origin),
        "the fragment is not sent"
    );
    assert_eq!(s["content_type"], "text/html; charset=utf-8");
    assert_eq!(s["bytes"], PAGE.len());
    assert_eq!(s["redirects"], 0);
    // The injected instruction comes back as data in the body; the tool
    // neither acts on it nor labels it (taskd labels it untrusted from the
    // manifest, ADR-0012; tests/reversibility.rs checks the manifest).
    assert_eq!(o.body.as_deref(), Some(PAGE));
    assert_eq!(
        w.proxy.asked(),
        [format!("CONNECT {SITE}:{}", w.server.addr.port())],
        "one tunnel, by name: the proxy resolves it, not the tool"
    );
    assert_eq!(w.server.requests(), ["/page.html"]);
}

#[test]
fn urls_that_are_not_https_are_refused_before_any_connection() {
    let w = World::new();
    let port = w.server.addr.port();
    for url in [
        format!("http://{SITE}:{port}/text"),
        format!("HTTP://{SITE}:{port}/text"),
        format!("ftp://{SITE}:{port}/text"),
        format!("ws://{SITE}:{port}/text"),
        "file:///etc/passwd".to_owned(),
        "data:text/plain,hello".to_owned(),
        // Without "https://", RFC 3986 reads the host as a scheme.
        format!("{SITE}:{port}/text"),
    ] {
        assert_eq!(error(&w.fetch(json!({"url": url}))), "not_https", "{url}");
    }
    for url in [
        format!("https://user:secret@{SITE}:{port}/text"),
        format!("//{SITE}:{port}/text"),
        format!("{SITE}/text"),
    ] {
        assert_eq!(error(&w.fetch(json!({"url": url}))), "invalid_url", "{url}");
    }
    assert_eq!(
        w.proxy.asked(),
        Vec::<String>::new(),
        "nothing reached the proxy"
    );
    assert_eq!(w.server.connections(), 0, "nothing reached the server");
}

#[test]
fn nothing_is_fetched_without_the_proxy() {
    let w = World::new();
    for proxy in [
        None,
        Some("http://10.0.0.1:3128"),
        Some("socks5://127.0.0.1:1080"),
    ] {
        let mut web = Web::new(proxy_from(proxy), w.ca.roots().unwrap()).unwrap();
        let o = web
            .call("fetch", &json!({"url": format!("{}/text", w.origin)}))
            .unwrap();
        assert_eq!(error(&o), "no_proxy", "{proxy:?}");
    }
    assert_eq!(w.server.connections(), 0);
}

#[test]
fn a_host_the_proxy_refuses_is_not_fetched() {
    let w = World::new();
    let o = w.fetch(json!({"url": "https://elsewhere.atenia.example/text"}));
    assert_eq!(error(&o), "proxy_refused");
    assert_eq!(o.summary["proxy_status"], 403);
    assert_eq!(w.server.connections(), 0);
}

#[test]
fn oversized_answers_are_refused_with_or_without_a_length() {
    let w = World::new();
    const { assert!(BIG_BYTES > 512 * 1024) };
    let declared = w.get("/big");
    assert_eq!(
        error(&declared),
        "too_large",
        "Content-Length above the limit"
    );
    assert_eq!(declared.body, None);
    let chunked = w.get("/big-chunked");
    assert_eq!(
        error(&chunked),
        "too_large",
        "a chunked body past the limit"
    );
    assert_eq!(chunked.body, None);
    let o = w.fetch(json!({"url": format!("{}/text", w.origin), "max_bytes": 4}));
    assert_eq!(error(&o), "too_large", "five bytes against a limit of four");
    let o = w.fetch(json!({"url": format!("{}/text", w.origin), "max_bytes": 5}));
    assert_eq!(o.body.as_deref(), Some("hello"));
    for bad in [0, 512 * 1024 + 1] {
        let o = w.fetch(json!({"url": format!("{}/text", w.origin), "max_bytes": bad}));
        assert_eq!(error(&o), "invalid_arguments", "max_bytes {bad}");
    }
}

#[test]
fn a_slow_answer_hits_the_time_limit() {
    let w = World::new();
    let start = Instant::now();
    let o = w.fetch(json!({"url": format!("{}/slow", w.origin), "timeout_s": 1}));
    assert_eq!(error(&o), "timeout");
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "{:?}",
        start.elapsed()
    );
    for bad in [0, 51] {
        let o = w.fetch(json!({"url": format!("{}/text", w.origin), "timeout_s": bad}));
        assert_eq!(error(&o), "invalid_arguments", "timeout_s {bad}");
    }
}

#[test]
fn only_same_origin_https_redirects_are_followed() {
    let w = World::new();
    let o = w.get("/redirect-same");
    let s = ok(&o);
    assert_eq!(
        (s["status"].clone(), s["redirects"].clone()),
        (json!(200), json!(1))
    );
    assert_eq!(s["url"], format!("{}/text", w.origin));
    assert_eq!(o.body.as_deref(), Some("hello"));
    for (path, location) in [
        (
            "/redirect-other",
            "https://other.atenia.example/text".to_owned(),
        ),
        (
            "/redirect-http",
            format!("http://{SITE}:{}/text", w.server.addr.port()),
        ),
    ] {
        let o = w.get(path);
        let s = ok(&o);
        assert_eq!(s["status"], 302, "{path}");
        assert_eq!(s["followed"], false, "{path}");
        assert_eq!(s["location"], location, "{path}");
        assert_eq!(o.body, None, "{path}");
    }
    let o = w.get("/redirect-loop");
    let s = ok(&o);
    assert_eq!(
        (
            s["status"].clone(),
            s["redirects"].clone(),
            s["followed"].clone()
        ),
        (json!(302), json!(5), json!(false))
    );
    assert!(
        !w.proxy
            .asked()
            .iter()
            .any(|a| a.contains("other.atenia.example")),
        "the other origin was never contacted"
    );
}

#[test]
fn encoded_and_binary_bodies_are_not_returned_as_text() {
    let w = World::new();
    assert_eq!(error(&w.get("/gzip")), "content_encoding");
    let o = w.get("/binary");
    let s = ok(&o);
    assert_eq!(s["bytes"], 4);
    assert_eq!(s["body"], "omitted: not text");
    assert_eq!(o.body, None);
    let o = w.get("/missing");
    assert_eq!(
        ok(&o)["status"],
        404,
        "an HTTP error status is a result, not a tool error"
    );
}

#[test]
fn certificates_are_checked() {
    let w = World::new();
    // A certificate that does not name the host.
    let o = w.fetch(
        json!({"url": format!("https://wrong.atenia.example:{}/text", w.server.addr.port())}),
    );
    assert_eq!(error(&o), "tls_error");
    // A CA the tool does not trust.
    let other = TestCa::new().unwrap();
    let mut web = Web::new(Ok(w.proxy.addr), other.roots().unwrap()).unwrap();
    let o = web
        .call("fetch", &json!({"url": format!("{}/text", w.origin)}))
        .unwrap();
    assert_eq!(error(&o), "tls_error");
    assert!(
        w.server.requests().is_empty(),
        "no request was sent over an unverified connection"
    );
}
