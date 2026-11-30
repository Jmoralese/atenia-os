//! The `mock` adapter: scripted replies, for tests (ADR-0007; T014, T015).
//!
//! Each call takes the next [`MockReply`] of the script and records the
//! model and the request it was given, so a test can check what reached the
//! "model". A script can also be read from a JSON Lines file, one reply per
//! line, which is how the test build `atenia-test-routerd` (package
//! `atenia-routerd-testkit`) runs the daemon with the mock in place of the
//! local model: no network and no key are involved. `atenia-routerd` itself
//! never runs it.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};

use atenia_common::credentials::Secret;
use atenia_proto::model::ModelRequest;
use futures_util::future::BoxFuture;
use futures_util::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};

use super::{EventStream, Provider, ProviderError, ProviderEvent};

/// One scripted reply.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MockReply {
    /// The events, in order.
    #[serde(default)]
    pub events: Vec<ProviderEvent>,
    /// When set, the call fails with this HTTP status instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_status: Option<u16>,
}

impl MockReply {
    /// A reply of `text`, then usage and `end_turn`.
    #[must_use]
    pub fn text(text: &str, input_tokens: u64, output_tokens: u64) -> Self {
        Self {
            events: vec![
                ProviderEvent::Text { text: text.into() },
                ProviderEvent::Usage {
                    input_tokens,
                    output_tokens,
                },
                ProviderEvent::Stop {
                    reason: atenia_proto::model::StopReason::EndTurn,
                },
            ],
            fail_status: None,
        }
    }

    /// A reply that fails with HTTP `status`.
    #[must_use]
    pub const fn failing(status: u16) -> Self {
        Self {
            events: Vec::new(),
            fail_status: Some(status),
        }
    }
}

/// One call the mock received.
#[derive(Debug, Clone, PartialEq)]
pub struct MockCall {
    /// The model asked for.
    pub model: String,
    /// The request.
    pub request: ModelRequest,
    /// Whether a key was passed.
    pub had_key: bool,
}

/// Why a script file cannot be read.
#[derive(Debug, thiserror::Error)]
pub enum ScriptError {
    /// The file cannot be read.
    #[error("cannot read the mock script: {0}")]
    Read(#[from] std::io::Error),
    /// A line is not a reply.
    #[error("mock script line {line}: {message}")]
    Line {
        /// Line number from 1.
        line: usize,
        /// What is wrong.
        message: String,
    },
}

/// The mock provider. Cloning shares the script and the record of calls.
#[derive(Debug, Clone, Default)]
pub struct MockProvider {
    replies: Arc<Mutex<VecDeque<MockReply>>>,
    calls: Arc<Mutex<Vec<MockCall>>>,
}

impl MockProvider {
    /// A mock that answers with `replies`, in order.
    #[must_use]
    pub fn new(replies: impl IntoIterator<Item = MockReply>) -> Self {
        Self {
            replies: Arc::new(Mutex::new(replies.into_iter().collect())),
            calls: Arc::default(),
        }
    }

    /// Reads a script: one [`MockReply`] as JSON per non-empty line.
    ///
    /// # Errors
    ///
    /// [`ScriptError`] naming the line.
    pub fn from_script(text: &str) -> Result<Self, ScriptError> {
        let mut replies = Vec::new();
        for (i, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            replies.push(serde_json::from_str(line).map_err(|e| ScriptError::Line {
                line: i + 1,
                message: e.to_string(),
            })?);
        }
        Ok(Self::new(replies))
    }

    /// Adds replies at the end of the script.
    pub fn push(&self, reply: MockReply) {
        self.replies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(reply);
    }

    /// Every call so far.
    #[must_use]
    pub fn calls(&self) -> Vec<MockCall> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Provider for MockProvider {
    fn call(
        &self,
        model: &str,
        request: &ModelRequest,
        key: Option<&Secret>,
    ) -> BoxFuture<'static, Result<EventStream, ProviderError>> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(MockCall {
                model: model.to_owned(),
                request: request.clone(),
                had_key: key.is_some(),
            });
        let reply = self
            .replies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front();
        Box::pin(async move {
            let reply = reply.ok_or(ProviderError::Protocol(
                "the mock has no scripted reply left",
            ))?;
            if let Some(status) = reply.fail_status {
                return Err(ProviderError::Status(status));
            }
            Ok(stream::iter(reply.events.into_iter().map(Ok)).boxed())
        })
    }
}
