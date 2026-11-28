//! The local model (`atenia-llm`, ADR-0007): llama.cpp's `llama-server`
//! behind `/run/atenia-llm/llm.sock`, spoken to with the
//! `openai-compatible` adapter in its [`Flavour::Local`] form, or the mock
//! provider in its place for tests.
//!
//! Its health is asked on every call: no socket is `absent`, `GET /health`
//! answering 200 is `ready`, 503 is `loading` (llama-server answers 503
//! while it loads the model), anything else `unavailable`.

use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atenia_proto::routing::LocalStatus;
use futures_util::future::BoxFuture;

use crate::egress::BaseUrl;
use crate::http::{Method, OutboundRequest, Transport, UnixTransport};
use crate::provider::Provider;
use crate::provider::mock::MockProvider;
use crate::provider::openai::{Flavour, OpenAiCompatible};

/// How long the health probe may take.
pub const HEALTH_TIMEOUT: Duration = Duration::from_secs(3);

/// The local model as the router sees it.
pub trait LocalRuntime: Send + Sync + fmt::Debug {
    /// Its health now.
    fn status(&self) -> BoxFuture<'static, LocalStatus>;
    /// The adapter that calls it.
    fn provider(&self) -> Arc<dyn Provider>;
    /// The model name to send.
    fn model(&self) -> &str;
}

/// `llama-server` on a UNIX socket.
#[derive(Debug)]
pub struct LlamaServer {
    socket: PathBuf,
    model: String,
    transport: Arc<dyn Transport>,
    provider: Arc<dyn Provider>,
}

fn local_base() -> BaseUrl {
    // Only the Host header uses it: the transport is the socket. The value
    // is a valid base URL by construction; the fallback is unreachable.
    BaseUrl::parse("https://localhost").unwrap_or_else(|_| unreachable_base())
}

#[expect(
    clippy::panic,
    reason = "a constant that the egress tests show to be valid; never reached"
)]
fn unreachable_base() -> BaseUrl {
    panic!("https://localhost is a valid base URL")
}

impl LlamaServer {
    /// The server on `socket`, asked for `model`.
    #[must_use]
    pub fn new(socket: impl Into<PathBuf>, model: impl Into<String>) -> Self {
        let socket = socket.into();
        let transport: Arc<dyn Transport> = Arc::new(UnixTransport::new(&socket));
        let provider = Arc::new(OpenAiCompatible::new(
            local_base(),
            Flavour::Local,
            Arc::clone(&transport),
        ));
        Self {
            socket,
            model: model.into(),
            transport,
            provider,
        }
    }
}

impl LocalRuntime for LlamaServer {
    fn status(&self) -> BoxFuture<'static, LocalStatus> {
        let exists = self.socket.exists();
        let transport = Arc::clone(&self.transport);
        Box::pin(async move {
            if !exists {
                return LocalStatus::Absent;
            }
            let probe = transport.send(OutboundRequest {
                method: Method::Get,
                endpoint: local_base().endpoint("/health"),
                headers: Vec::new(),
                body: Vec::new(),
            });
            match tokio::time::timeout(HEALTH_TIMEOUT, probe).await {
                Ok(Ok(r)) if r.status == 200 => LocalStatus::Ready,
                Ok(Ok(r)) if r.status == 503 => LocalStatus::Loading,
                _ => LocalStatus::Unavailable,
            }
        })
    }

    fn provider(&self) -> Arc<dyn Provider> {
        Arc::clone(&self.provider)
    }

    fn model(&self) -> &str {
        &self.model
    }
}

/// The mock provider as the local model, with a status a test can set.
#[derive(Debug, Clone)]
pub struct MockLocal {
    mock: MockProvider,
    status: Arc<Mutex<LocalStatus>>,
    model: String,
}

impl MockLocal {
    /// `mock` as a ready local model.
    #[must_use]
    pub fn new(mock: MockProvider) -> Self {
        Self {
            mock,
            status: Arc::new(Mutex::new(LocalStatus::Ready)),
            model: "mock-local".into(),
        }
    }

    /// Sets the status the router sees.
    pub fn set_status(&self, status: LocalStatus) {
        *self.status.lock().unwrap_or_else(PoisonError::into_inner) = status;
    }

    /// The mock, to script replies and read calls.
    #[must_use]
    pub fn mock(&self) -> &MockProvider {
        &self.mock
    }
}

impl LocalRuntime for MockLocal {
    fn status(&self) -> BoxFuture<'static, LocalStatus> {
        let status = *self.status.lock().unwrap_or_else(PoisonError::into_inner);
        Box::pin(async move { status })
    }

    fn provider(&self) -> Arc<dyn Provider> {
        Arc::new(self.mock.clone())
    }

    fn model(&self) -> &str {
        &self.model
    }
}
