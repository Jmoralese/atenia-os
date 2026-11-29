//! Embeddings from the local model (`atenia-llm`, ADR-0007): llama.cpp's
//! OpenAI-compatible `POST /v1/embeddings`, over the model's UNIX socket.
//!
//! memd has no other client: the socket is a path, the transport is
//! `AF_UNIX` (the unit allows no other address family), so no fact or query
//! leaves the machine through this module. Neither the text sent nor the
//! answer's body is ever logged or put in an error; errors carry the HTTP
//! status or the kind of fault only (issue #41).
//!
//! llama-server answers this endpoint only when it was started with
//! `--embeddings`, which atenia-llm's launcher does not pass today
//! (docs/reference/llm.md). Until a model serves embeddings, every request
//! fails, memd's `Status` is `degraded` and search is by keyword only.

use std::path::PathBuf;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde::Deserialize;

/// Largest answer read: 16 MiB, far more than one vector of
/// [`MAX_DIMS`] numbers in JSON.
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Most dimensions memd accepts in a vector.
pub const MAX_DIMS: usize = 8192;

/// Longest model name memd keeps.
pub const MAX_MODEL_BYTES: usize = 128;

/// One embedding and the model that made it.
#[derive(Debug, Clone, PartialEq)]
pub struct Embedding {
    /// The model's name as the server reported it.
    pub model: String,
    /// The vector: finite numbers, 1 to [`MAX_DIMS`] of them.
    pub values: Vec<f32>,
}

impl Embedding {
    /// The vector as sqlite-vec stores it: little-endian float32.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.values.iter().flat_map(|x| x.to_le_bytes()).collect()
    }
}

/// Why no embedding came back. None of the variants holds request or
/// answer text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EmbedError {
    /// The socket could not be reached.
    #[error("cannot connect to the local model: {0}")]
    Connect(String),
    /// The exchange failed or took longer than the time limit.
    #[error("the request to the local model failed: {0}")]
    Http(String),
    /// The server answered with another status (501: started without
    /// `--embeddings`).
    #[error("the local model answered HTTP {0}")]
    Status(u16),
    /// The answer is not an embeddings answer memd accepts.
    #[error("the local model's answer is not a valid embedding ({0})")]
    Invalid(&'static str),
}

/// A client of the local model's embeddings endpoint.
#[derive(Debug, Clone)]
pub struct LocalEmbedder {
    socket: PathBuf,
    model: String,
    timeout: Duration,
}

#[derive(Deserialize)]
struct Answer {
    #[serde(default)]
    model: String,
    data: Vec<Item>,
}

#[derive(Deserialize)]
struct Item {
    embedding: Vec<f32>,
}

impl LocalEmbedder {
    /// A client for the socket at `socket`, sending `model` (empty: none),
    /// with `timeout` per request.
    #[must_use]
    pub fn new(socket: impl Into<PathBuf>, model: impl Into<String>, timeout: Duration) -> Self {
        Self {
            socket: socket.into(),
            model: model.into(),
            timeout,
        }
    }

    /// The embedding of `text`.
    ///
    /// # Errors
    ///
    /// Returns [`EmbedError`] if the model cannot be reached, answers
    /// another status, or answers something that is not one finite vector.
    pub async fn embed(&self, text: &str) -> Result<Embedding, EmbedError> {
        let mut request = serde_json::json!({ "input": text, "encoding_format": "float" });
        if !self.model.is_empty() {
            request["model"] = serde_json::Value::String(self.model.clone());
        }
        let body = serde_json::to_vec(&request).map_err(|_| EmbedError::Invalid("request"))?;
        drop(request);
        match tokio::time::timeout(self.timeout, self.exchange(body)).await {
            Ok(result) => result,
            Err(_) => Err(EmbedError::Http(format!(
                "no answer within {} ms",
                self.timeout.as_millis()
            ))),
        }
    }

    async fn exchange(&self, body: Vec<u8>) -> Result<Embedding, EmbedError> {
        let stream = tokio::net::UnixStream::connect(&self.socket)
            .await
            .map_err(|e| EmbedError::Connect(e.kind().to_string()))?;
        let (mut sender, connection) = http1::handshake::<_, Full<Bytes>>(TokioIo::new(stream))
            .await
            .map_err(|e| EmbedError::Http(e.to_string()))?;
        // The connection task ends when the answer has been read or dropped.
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri("/v1/embeddings")
            .header(http::header::HOST, "localhost")
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| EmbedError::Http(e.to_string()))?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|e| EmbedError::Http(e.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(EmbedError::Status(status));
        }
        let bytes = Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|_| EmbedError::Invalid("answer too large or cut off"))?
            .to_bytes();
        parse_answer(&bytes)
    }
}

/// Reads an embeddings answer with exactly one vector.
///
/// # Errors
///
/// Returns [`EmbedError::Invalid`] naming the fault, never the content.
pub fn parse_answer(bytes: &[u8]) -> Result<Embedding, EmbedError> {
    let answer: Answer = serde_json::from_slice(bytes)
        .map_err(|_| EmbedError::Invalid("not an embeddings answer"))?;
    let [item] = <[Item; 1]>::try_from(answer.data)
        .map_err(|_| EmbedError::Invalid("not exactly one vector"))?;
    let values = item.embedding;
    if values.is_empty() || values.len() > MAX_DIMS {
        return Err(EmbedError::Invalid("dimensions out of range"));
    }
    if !values.iter().all(|x| x.is_finite()) || values.iter().all(|x| *x == 0.0) {
        return Err(EmbedError::Invalid("not a finite, non-zero vector"));
    }
    let model_ok = !answer.model.is_empty()
        && answer.model.len() <= MAX_MODEL_BYTES
        && answer.model.chars().all(|c| c.is_ascii_graphic());
    let model = if model_ok {
        answer.model
    } else if answer.model.is_empty() {
        "local".to_owned()
    } else {
        return Err(EmbedError::Invalid("model name"));
    };
    Ok(Embedding { model, values })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

    use super::*;

    #[test]
    fn a_valid_answer_is_read() {
        let e = parse_answer(br#"{"model":"m-1","data":[{"index":0,"embedding":[0.5,-1.0]}]}"#)
            .unwrap();
        assert_eq!(e.model, "m-1");
        assert_eq!(e.values, vec![0.5, -1.0]);
        assert_eq!(e.to_bytes()[..4], 0.5_f32.to_le_bytes());
        let unnamed = parse_answer(br#"{"data":[{"embedding":[1]}]}"#).unwrap();
        assert_eq!(unnamed.model, "local");
    }

    #[test]
    fn faulty_answers_are_refused_without_their_content() {
        for (bad, why) in [
            (&b"SECRET not json"[..], "not an embeddings answer"),
            (br#"{"data":[]}"#, "not exactly one vector"),
            (
                br#"{"data":[{"embedding":[1]},{"embedding":[1]}]}"#,
                "not exactly one vector",
            ),
            (br#"{"data":[{"embedding":[]}]}"#, "dimensions out of range"),
            (
                br#"{"data":[{"embedding":[0,0]}]}"#,
                "not a finite, non-zero vector",
            ),
            (
                br#"{"model":"a b","data":[{"embedding":[1]}]}"#,
                "model name",
            ),
        ] {
            let e = parse_answer(bad).unwrap_err();
            assert_eq!(
                e,
                EmbedError::Invalid(why),
                "{}",
                String::from_utf8_lossy(bad)
            );
            assert!(!e.to_string().contains("SECRET"));
        }
        // Out of float32's range: refused either by the JSON parser or as
        // infinite, depending on serde_json's features in the build.
        let huge = parse_answer(br#"{"data":[{"embedding":[1e300]}]}"#).unwrap_err();
        assert!(
            [
                EmbedError::Invalid("not an embeddings answer"),
                EmbedError::Invalid("not a finite, non-zero vector")
            ]
            .contains(&huge),
            "{huge:?}"
        );
        let many = format!(
            r#"{{"data":[{{"embedding":[{}]}}]}}"#,
            vec!["1"; MAX_DIMS + 1].join(",")
        );
        assert!(parse_answer(many.as_bytes()).is_err());
    }

    #[tokio::test]
    async fn a_missing_socket_is_a_connect_error() {
        let dir = tempfile::tempdir().unwrap();
        let e = LocalEmbedder::new(dir.path().join("none.sock"), "", Duration::from_secs(1))
            .embed("text")
            .await
            .unwrap_err();
        assert!(matches!(e, EmbedError::Connect(_)), "{e:?}");
    }
}
