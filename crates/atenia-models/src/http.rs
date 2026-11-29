//! A small HTTP/1.1 GET client for model downloads: HTTPS with rustls and
//! the system CA store, plain HTTP only for a configured mirror, redirects
//! only to HTTPS, no proxy settings from the environment, a timeout on
//! connecting and on every read.
//!
//! The body is streamed in chunks; [`crate::pull`] bounds it by the size the
//! catalog states and checks its SHA-256, which is what makes a download
//! trustworthy whatever the server or the network did.
//!
//! What the tests show: `tests/https.rs` runs TLS servers on the host with
//! a CA made for each test ([`Client::with_roots`]): server-name checking,
//! SNI, ALPN, an untrusted, expired or wrongly named certificate, a redirect
//! to another host and a relative one, and a redirect to `http://`. The VM
//! scenario `tests/vm/scenarios/llm.toml` pulls through the real unit over
//! HTTPS from a local server, with the system CA store and names resolved
//! by the system resolver from `/etc/hosts`. No test fetches from Hugging
//! Face itself, follows its real redirect to its CDN, or queries a DNS
//! server on a network.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};

/// How long connecting (TCP and TLS) may take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the server may stay silent: before the response head, and
/// between two chunks of the body.
pub const READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Most redirects followed for one download.
pub const MAX_REDIRECTS: usize = 8;

/// The `User-Agent` of every request.
pub const USER_AGENT: &str = concat!("atenia-llm-pull/", env!("CARGO_PKG_VERSION"));

/// Why a request failed. Messages name hosts and causes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HttpError {
    /// The URL is not one this client fetches.
    #[error("not a usable URL: {0}")]
    Url(String),
    /// No connection could be made.
    #[error("cannot connect to {0}")]
    Connect(String),
    /// TLS failed.
    #[error("TLS: {0}")]
    Tls(String),
    /// The exchange failed or timed out.
    #[error("HTTP: {0}")]
    Http(String),
    /// The server answered with a status other than 200.
    #[error("{url} answered HTTP {status}")]
    Status {
        /// The URL asked (without its query).
        url: String,
        /// The status code.
        status: u16,
    },
    /// A redirect was refused.
    #[error("redirect refused: {0}")]
    Redirect(String),
}

/// A URL this client fetches: `http://` or `https://`, a host, an optional
/// port, a path and an optional query; no user information, no fragment.
#[derive(Clone, PartialEq, Eq)]
pub struct Url {
    tls: bool,
    host: String,
    port: u16,
    path_and_query: String,
}

impl Url {
    /// Parses `text`.
    ///
    /// # Errors
    ///
    /// [`HttpError::Url`] for anything else.
    pub fn parse(text: &str) -> Result<Self, HttpError> {
        let bad = || HttpError::Url(text.to_owned());
        if text.contains('#') || text.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(bad());
        }
        let uri: http::Uri = text.parse().map_err(|_| bad())?;
        let tls = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => return Err(bad()),
        };
        let authority = uri.authority().ok_or_else(bad)?;
        if authority.as_str().contains('@') || authority.host().is_empty() {
            return Err(bad());
        }
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        let port = authority.port_u16().unwrap_or(if tls { 443 } else { 80 });
        let path_and_query = uri
            .path_and_query()
            .map_or_else(|| "/".to_owned(), |p| p.as_str().to_owned());
        if !path_and_query.starts_with('/') {
            return Err(bad());
        }
        Ok(Self {
            tls,
            host,
            port,
            path_and_query,
        })
    }

    /// Whether it is `https://`.
    #[must_use]
    pub fn is_https(&self) -> bool {
        self.tls
    }

    /// The host.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// `<base>/<file>`: the URL of `file` on a mirror whose base URL this
    /// is. `file` is a catalog file name (no `/`, no `%`).
    #[must_use]
    pub fn join_file(&self, file: &str) -> Self {
        let base = self
            .path_and_query
            .split('?')
            .next()
            .unwrap_or("/")
            .trim_end_matches('/');
        Self {
            path_and_query: format!("{base}/{file}"),
            ..self.clone()
        }
    }

    fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default = if self.tls { 443 } else { 80 };
        if self.port == default {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// The URL without its query, for messages (a query can carry a
    /// signed token of the CDN).
    #[must_use]
    pub fn without_query(&self) -> String {
        let path = self.path_and_query.split('?').next().unwrap_or("/");
        format!(
            "{}://{}{path}",
            if self.tls { "https" } else { "http" },
            self.authority()
        )
    }

    /// Resolves a `Location` header against this URL.
    fn resolve(&self, location: &str) -> Result<Self, HttpError> {
        if location.starts_with("http://") || location.starts_with("https://") {
            return Self::parse(location);
        }
        if location.starts_with("//") {
            return Self::parse(&format!(
                "{}:{location}",
                if self.tls { "https" } else { "http" }
            ));
        }
        if location.starts_with('/') {
            return Self::parse(&format!(
                "{}://{}{location}",
                if self.tls { "https" } else { "http" },
                self.authority()
            ));
        }
        Err(HttpError::Redirect(format!(
            "relative Location '{location}'"
        )))
    }
}

impl fmt::Debug for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.without_query())
    }
}

impl fmt::Display for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.without_query())
    }
}

/// A response whose status was 200, with its body still to read.
pub struct Response {
    /// The URL that answered, after redirects.
    pub url: Url,
    /// `Content-Length`, when the server sent one.
    pub content_length: Option<u64>,
    body: Incoming,
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("url", &self.url)
            .field("content_length", &self.content_length)
            .finish_non_exhaustive()
    }
}

impl Response {
    /// The next chunk of the body; `None` at its end.
    ///
    /// # Errors
    ///
    /// [`HttpError::Http`] when reading fails or the server is silent for
    /// [`READ_TIMEOUT`].
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, HttpError> {
        loop {
            let frame = tokio::time::timeout(READ_TIMEOUT, self.body.frame())
                .await
                .map_err(|_| {
                    HttpError::Http(format!("{}: no data for {READ_TIMEOUT:?}", self.url))
                })?;
            match frame {
                None => return Ok(None),
                Some(Err(e)) => return Err(HttpError::Http(format!("{}: {e}", self.url))),
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        return Ok(Some(data));
                    }
                    // Trailers carry no body.
                }
            }
        }
    }
}

/// The client.
#[derive(Clone)]
pub struct Client {
    tls: Option<tokio_rustls::TlsConnector>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("https", &self.tls.is_some())
            .finish()
    }
}

impl Client {
    /// A client that trusts the certificates of the system CA store.
    ///
    /// # Errors
    ///
    /// [`HttpError::Tls`] when the store has no usable certificate.
    pub fn with_system_roots() -> Result<Self, HttpError> {
        let loaded = rustls_native_certs::load_native_certs();
        let mut roots = rustls::RootCertStore::empty();
        let (added, _ignored) = roots.add_parsable_certificates(loaded.certs);
        if added == 0 {
            return Err(HttpError::Tls(
                "no usable certificate in the system CA store".into(),
            ));
        }
        Self::with_roots(roots)
    }

    /// A client that trusts exactly the certificates of `roots`, with the
    /// same TLS settings as [`Client::with_system_roots`]: the ring
    /// provider, rustls's safe default protocol versions, ALPN `http/1.1`
    /// and server-name checking. The helper always uses the system store;
    /// this is for tests that run a TLS server with a certificate made for
    /// the test.
    ///
    /// # Errors
    ///
    /// [`HttpError::Tls`] when `roots` is empty or rustls refuses the
    /// configuration.
    pub fn with_roots(roots: rustls::RootCertStore) -> Result<Self, HttpError> {
        if roots.is_empty() {
            return Err(HttpError::Tls("no trusted certificate".into()));
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| HttpError::Tls(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            tls: Some(tokio_rustls::TlsConnector::from(Arc::new(config))),
        })
    }

    /// A client that refuses every `https://` URL, for tests.
    #[must_use]
    pub fn plain_only() -> Self {
        Self { tls: None }
    }

    /// `GET url`, following redirects to `https://` URLs only, up to
    /// [`MAX_REDIRECTS`]; any final status other than 200 is an error.
    ///
    /// # Errors
    ///
    /// [`HttpError`].
    pub async fn get(&self, url: &Url) -> Result<Response, HttpError> {
        let mut url = url.clone();
        for _ in 0..=MAX_REDIRECTS {
            let response = self.once(&url).await?;
            let status = response.status().as_u16();
            match status {
                200 => {
                    let content_length = response
                        .headers()
                        .get(http::header::CONTENT_LENGTH)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.parse().ok());
                    return Ok(Response {
                        url,
                        content_length,
                        body: response.into_body(),
                    });
                }
                301 | 302 | 303 | 307 | 308 => {
                    let location = response
                        .headers()
                        .get(http::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .ok_or_else(|| {
                            HttpError::Redirect(format!("{url}: {status} without Location"))
                        })?;
                    let next = url.resolve(location)?;
                    if !next.is_https() {
                        return Err(HttpError::Redirect(format!(
                            "{url} redirects to {next}, which is not https"
                        )));
                    }
                    url = next;
                }
                _ => {
                    return Err(HttpError::Status {
                        url: url.without_query(),
                        status,
                    });
                }
            }
        }
        Err(HttpError::Redirect(format!(
            "more than {MAX_REDIRECTS} redirects"
        )))
    }

    async fn once(&self, url: &Url) -> Result<http::Response<Incoming>, HttpError> {
        if url.tls && self.tls.is_none() {
            return Err(HttpError::Tls(format!("{url}: this client has no TLS")));
        }
        let connect = async {
            let tcp = tokio::net::TcpStream::connect((url.host.as_str(), url.port))
                .await
                .map_err(|e| HttpError::Connect(format!("{}: {e}", url.authority())))?;
            Ok::<_, HttpError>(tcp)
        };
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, connect)
            .await
            .map_err(|_| HttpError::Connect(format!("{}: timed out", url.authority())))??;
        if url.tls {
            let tls = self
                .tls
                .as_ref()
                .ok_or_else(|| HttpError::Tls("this client has no TLS".into()))?;
            let name = rustls::pki_types::ServerName::try_from(url.host.clone())
                .map_err(|e| HttpError::Tls(e.to_string()))?;
            let stream = tokio::time::timeout(CONNECT_TIMEOUT, tls.connect(name, tcp))
                .await
                .map_err(|_| HttpError::Tls(format!("{}: handshake timed out", url.authority())))?
                .map_err(|e| HttpError::Tls(format!("{}: {e}", url.authority())))?;
            exchange(stream, url).await
        } else {
            exchange(tcp, url).await
        }
    }
}

async fn exchange<S>(stream: S, url: &Url) -> Result<http::Response<Incoming>, HttpError>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (mut sender, connection) = http1::handshake::<_, Empty<Bytes>>(TokioIo::new(stream))
        .await
        .map_err(|e| HttpError::Http(e.to_string()))?;
    // The connection task ends when the response body is read or dropped.
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            tracing::debug!(error = %e, "HTTP connection ended with an error");
        }
    });
    let request = http::Request::get(url.path_and_query.as_str())
        .header(http::header::HOST, url.authority())
        .header(http::header::USER_AGENT, USER_AGENT)
        .header(http::header::ACCEPT_ENCODING, "identity")
        .body(Empty::<Bytes>::new())
        .map_err(|e| HttpError::Http(e.to_string()))?;
    tokio::time::timeout(READ_TIMEOUT, sender.send_request(request))
        .await
        .map_err(|_| HttpError::Http(format!("{url}: no response for {READ_TIMEOUT:?}")))?
        .map_err(|e| HttpError::Http(format!("{url}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_parse_and_join() {
        let u = Url::parse("https://huggingface.co/a/resolve/abc/m.gguf").unwrap();
        assert!(u.is_https());
        assert_eq!(u.host(), "huggingface.co");
        assert_eq!(u.to_string(), "https://huggingface.co/a/resolve/abc/m.gguf");
        let m = Url::parse("http://10.0.2.100:8080/models/").unwrap();
        assert_eq!(
            m.join_file("m.gguf").to_string(),
            "http://10.0.2.100:8080/models/m.gguf"
        );
        let m = Url::parse("http://10.0.2.100").unwrap();
        assert_eq!(
            m.join_file("m.gguf").to_string(),
            "http://10.0.2.100/m.gguf"
        );
        let q = Url::parse("https://cdn.example.org/x?X-Amz-Signature=secret").unwrap();
        assert_eq!(q.to_string(), "https://cdn.example.org/x");
        assert!(!format!("{q:?}").contains("secret"));
    }

    #[test]
    fn unusable_urls_are_refused() {
        for bad in [
            "ftp://example.org/x",
            "https://user:pw@example.org/x",
            "https://example.org/x#frag",
            "https:///x",
            "example.org/x",
            "https://exa mple.org/x",
            "",
        ] {
            assert!(Url::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn locations_resolve() {
        let u = Url::parse("https://a.example/x/y").unwrap();
        assert_eq!(u.resolve("/z").unwrap().to_string(), "https://a.example/z");
        assert_eq!(
            u.resolve("//b.example/z").unwrap().to_string(),
            "https://b.example/z"
        );
        assert_eq!(
            u.resolve("https://c.example/z").unwrap().to_string(),
            "https://c.example/z"
        );
        assert!(u.resolve("z").is_err());
    }
}
