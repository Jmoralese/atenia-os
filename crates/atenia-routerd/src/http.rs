//! HTTP/1.1 for the adapters: HTTPS to remote providers, HTTP over the local
//! model's UNIX socket, and the egress check in front of every remote
//! connection.
//!
//! Adapters build an [`OutboundRequest`] and hand it to a [`Transport`]. The
//! request's `Debug` shows neither its body (prompts) nor the value of a
//! secret header (the API key), and no transport logs either. Responses are
//! bounded ([`MAX_RESPONSE_BYTES`]) and streamed as chunks of bytes. No
//! transport follows redirects, reads proxy settings from the environment or
//! pools connections: each request opens its own connection to the
//! endpoint, after [`GuardedTransport`] checked it against the
//! [`EgressGate`].
//!
//! TLS is rustls with the system's CA store (threat model assumption: "TLS
//! and the system CA store are trusted").

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::future::BoxFuture;
use futures_util::stream::{self, BoxStream, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};
use zeroize::Zeroizing;

use crate::egress::{EgressError, EgressGate, Endpoint};

/// Largest response body routerd reads from a provider or the local model:
/// 16 MiB. A model's answer is bounded by its output tokens; this bounds a
/// misbehaving server.
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// How long a TCP connection and TLS handshake may take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// The request method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// `GET`.
    Get,
    /// `POST`.
    Post,
}

/// A header value; a secret one never appears in `Debug`.
pub enum HeaderText {
    /// An ordinary value.
    Plain(String),
    /// A value that holds a key, overwritten when dropped. The copy the HTTP
    /// library makes is marked sensitive but not overwritten (see
    /// `atenia_common::credentials`).
    Secret(Zeroizing<String>),
}

impl HeaderText {
    /// The value, for the transport.
    #[must_use]
    pub fn expose(&self) -> &str {
        match self {
            Self::Plain(s) => s,
            Self::Secret(s) => s,
        }
    }

    /// Whether the value is secret.
    #[must_use]
    pub const fn is_secret(&self) -> bool {
        matches!(self, Self::Secret(_))
    }
}

impl fmt::Debug for HeaderText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(s) => fmt::Debug::fmt(s, f),
            Self::Secret(_) => f.write_str("<redacted>"),
        }
    }
}

/// One request.
pub struct OutboundRequest {
    /// The method.
    pub method: Method,
    /// Where it goes.
    pub endpoint: Endpoint,
    /// Headers besides `Host` and `Content-Length`.
    pub headers: Vec<(&'static str, HeaderText)>,
    /// The body.
    pub body: Vec<u8>,
}

impl fmt::Debug for OutboundRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundRequest")
            .field("method", &self.method)
            .field("endpoint", &self.endpoint)
            .field("headers", &self.headers)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

/// The body of a response, in chunks.
pub type BodyStream = BoxStream<'static, Result<Vec<u8>, TransportError>>;

/// A response: its status and its body.
pub struct InboundResponse {
    /// HTTP status code.
    pub status: u16,
    /// The body.
    pub body: BodyStream,
}

impl fmt::Debug for InboundResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundResponse")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// Why a request failed. Messages name hosts and causes, never headers or
/// bodies.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    /// The egress gate refused the endpoint.
    #[error(transparent)]
    Egress(#[from] EgressError),
    /// No connection could be made.
    #[error("cannot connect: {0}")]
    Connect(String),
    /// TLS failed.
    #[error("TLS: {0}")]
    Tls(String),
    /// The HTTP exchange failed.
    #[error("HTTP: {0}")]
    Http(String),
    /// The response body exceeded [`MAX_RESPONSE_BYTES`].
    #[error("response larger than {MAX_RESPONSE_BYTES} bytes")]
    TooLarge,
}

/// Something that sends one request and returns the response.
pub trait Transport: Send + Sync + fmt::Debug {
    /// Sends `request`.
    fn send(
        &self,
        request: OutboundRequest,
    ) -> BoxFuture<'static, Result<InboundResponse, TransportError>>;
}

/// Checks every request against the [`EgressGate`] before `inner` sees it.
#[derive(Debug, Clone)]
pub struct GuardedTransport {
    gate: Arc<EgressGate>,
    inner: Arc<dyn Transport>,
}

impl GuardedTransport {
    /// `inner` behind `gate`.
    #[must_use]
    pub fn new(gate: Arc<EgressGate>, inner: Arc<dyn Transport>) -> Self {
        Self { gate, inner }
    }
}

impl Transport for GuardedTransport {
    fn send(
        &self,
        request: OutboundRequest,
    ) -> BoxFuture<'static, Result<InboundResponse, TransportError>> {
        match self.gate.check(&request.endpoint) {
            Ok(()) => self.inner.send(request),
            Err(e) => {
                tracing::warn!(
                    host = %request.endpoint.authority(),
                    reason = %e,
                    "outbound connection refused"
                );
                Box::pin(async move { Err(TransportError::Egress(e)) })
            }
        }
    }
}

/// HTTPS over TCP with rustls and the system CA store.
#[derive(Clone)]
pub struct HttpsTransport {
    tls: tokio_rustls::TlsConnector,
}

impl fmt::Debug for HttpsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpsTransport").finish_non_exhaustive()
    }
}

impl HttpsTransport {
    /// A transport that trusts the certificates of the system CA store.
    ///
    /// # Errors
    ///
    /// [`TransportError::Tls`] when the store has no usable certificate.
    pub fn with_system_roots() -> Result<Self, TransportError> {
        let loaded = rustls_native_certs::load_native_certs();
        let mut roots = rustls::RootCertStore::empty();
        let (added, _ignored) = roots.add_parsable_certificates(loaded.certs);
        if added == 0 {
            return Err(TransportError::Tls(
                "no usable certificate in the system CA store".into(),
            ));
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| TransportError::Tls(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            tls: tokio_rustls::TlsConnector::from(Arc::new(config)),
        })
    }
}

impl Transport for HttpsTransport {
    fn send(
        &self,
        request: OutboundRequest,
    ) -> BoxFuture<'static, Result<InboundResponse, TransportError>> {
        let tls = self.tls.clone();
        Box::pin(async move {
            let endpoint = request.endpoint.clone();
            let connect = async {
                let tcp = tokio::net::TcpStream::connect((endpoint.host.as_str(), endpoint.port))
                    .await
                    .map_err(|e| {
                        TransportError::Connect(format!("{}: {e}", endpoint.authority()))
                    })?;
                let name = rustls::pki_types::ServerName::try_from(endpoint.host.clone())
                    .map_err(|e| TransportError::Tls(e.to_string()))?;
                tls.connect(name, tcp)
                    .await
                    .map_err(|e| TransportError::Tls(format!("{}: {e}", endpoint.authority())))
            };
            let stream = tokio::time::timeout(CONNECT_TIMEOUT, connect)
                .await
                .map_err(|_| {
                    TransportError::Connect(format!("{}: timed out", endpoint.authority()))
                })??;
            exchange(stream, request).await
        })
    }
}

/// HTTP over a UNIX socket, for the local model (`/run/atenia-llm/llm.sock`,
/// ADR-0007). The endpoint's host is only used for the `Host` header.
#[derive(Debug, Clone)]
pub struct UnixTransport {
    socket: PathBuf,
}

impl UnixTransport {
    /// A transport to the socket at `socket`.
    #[must_use]
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }
}

impl Transport for UnixTransport {
    fn send(
        &self,
        request: OutboundRequest,
    ) -> BoxFuture<'static, Result<InboundResponse, TransportError>> {
        let socket = self.socket.clone();
        Box::pin(async move {
            let stream =
                tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::UnixStream::connect(&socket))
                    .await
                    .map_err(|_| TransportError::Connect("local socket: timed out".into()))?
                    .map_err(|e| TransportError::Connect(format!("local socket: {e}")))?;
            exchange(stream, request).await
        })
    }
}

/// One HTTP/1.1 exchange on an open connection.
async fn exchange<S>(stream: S, request: OutboundRequest) -> Result<InboundResponse, TransportError>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (mut sender, connection) = http1::handshake::<_, Full<Bytes>>(TokioIo::new(stream))
        .await
        .map_err(|e| TransportError::Http(e.to_string()))?;
    // The connection task ends when the response body is dropped or read.
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            tracing::debug!(error = %e, "HTTP connection ended with an error");
        }
    });

    let mut builder = http::Request::builder()
        .method(match request.method {
            Method::Get => http::Method::GET,
            Method::Post => http::Method::POST,
        })
        .uri(request.endpoint.path.as_str())
        .header(http::header::HOST, request.endpoint.authority());
    for (name, value) in &request.headers {
        let mut v = http::HeaderValue::from_str(value.expose())
            .map_err(|_| TransportError::Http(format!("invalid value for header {name}")))?;
        v.set_sensitive(value.is_secret());
        builder = builder.header(*name, v);
    }
    let http_request = builder
        .body(Full::new(Bytes::from(request.body)))
        .map_err(|e| TransportError::Http(e.to_string()))?;
    drop(request.headers);

    let response = sender
        .send_request(http_request)
        .await
        .map_err(|e| TransportError::Http(e.to_string()))?;
    let status = response.status().as_u16();
    let body = response.into_body();

    let chunks = stream::unfold(Some((body, 0_usize)), |state| async move {
        let (mut body, total) = state?;
        loop {
            match body.frame().await {
                None => return None,
                Some(Err(e)) => return Some((Err(TransportError::Http(e.to_string())), None)),
                Some(Ok(frame)) => {
                    let Ok(data) = frame.into_data() else {
                        continue; // trailers
                    };
                    let total = total + data.len();
                    if total > MAX_RESPONSE_BYTES {
                        return Some((Err(TransportError::TooLarge), None));
                    }
                    return Some((Ok(data.to_vec()), Some((body, total))));
                }
            }
        }
    });
    Ok(InboundResponse {
        status,
        body: chunks.boxed(),
    })
}

#[cfg(test)]
mod tests {
    use super::{HeaderText, Method, OutboundRequest};
    use crate::egress::BaseUrl;
    use zeroize::Zeroizing;

    #[test]
    fn debug_hides_the_body_and_secret_headers() {
        let request = OutboundRequest {
            method: Method::Post,
            endpoint: BaseUrl::parse("https://api.example.org")
                .unwrap()
                .endpoint("/v1/messages"),
            headers: vec![
                (
                    "x-api-key",
                    HeaderText::Secret(Zeroizing::new("placeholder-not-a-key".into())),
                ),
                ("content-type", HeaderText::Plain("application/json".into())),
            ],
            body: b"the prompt".to_vec(),
        };
        let text = format!("{request:?}");
        assert!(!text.contains("placeholder-not-a-key"), "{text}");
        assert!(!text.contains("the prompt"), "{text}");
        assert!(
            text.contains("<redacted>") && text.contains("application/json"),
            "{text}"
        );
    }
}
