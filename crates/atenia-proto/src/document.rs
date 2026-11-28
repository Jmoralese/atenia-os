//! Versioned JSON documents.
//!
//! Deeply nested data travels as JSON strings (ADR-0003): plans, grant
//! requests, grants, routing decisions and trace payloads. Each such document
//! is a JSON object with a `"schema"` member that names its type and major
//! version, for example `"atenia.plan/1"`, and is at most 1 MiB
//! (`docs/architecture/dbus/README.md`, "Types").
//!
//! [`Document::from_json`] refuses a document whose schema is missing or is
//! another one, a document over the size limit, and any member the type does
//! not define (every document type denies unknown fields), so a misspelt or
//! unexpected key is an error rather than silently ignored. An incompatible
//! change to a document creates a new schema version (`…/2`), as for D-Bus
//! interfaces.
//!
//! These documents are not the strict I-JSON that capd parses for tool
//! arguments (ADR-0005); capd's parser is its own (T019). A document that
//! embeds tool arguments holds them as a JSON value without interpreting them.

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

/// Maximum size of a document, in bytes of its JSON text: 1 MiB.
pub const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;

/// Name of the member that carries the schema.
pub const SCHEMA_KEY: &str = "schema";

/// Why a document could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum DocumentError {
    /// The text is larger than [`MAX_DOCUMENT_BYTES`].
    #[error("document is {0} bytes, more than the limit of {MAX_DOCUMENT_BYTES}")]
    TooLarge(usize),
    /// The text is not JSON, or does not match the type.
    #[error("invalid document: {0}")]
    Json(#[from] serde_json::Error),
    /// The document is not a JSON object.
    #[error("a document is a JSON object")]
    NotAnObject,
    /// The document has no `"schema"` string.
    #[error("document has no \"schema\" string, expected {expected:?}")]
    MissingSchema {
        /// The schema the reader expected.
        expected: &'static str,
    },
    /// The document has another schema.
    #[error("document has schema {found:?}, expected {expected:?}")]
    WrongSchema {
        /// The schema the document names.
        found: String,
        /// The schema the reader expected.
        expected: &'static str,
    },
}

impl From<DocumentError> for crate::catalog::Error {
    fn from(e: DocumentError) -> Self {
        Self::InvalidArgument(e.to_string())
    }
}

/// A type that travels as a versioned JSON document.
pub trait Document: Serialize + DeserializeOwned {
    /// The schema name and major version, for example `"atenia.plan/1"`.
    const SCHEMA: &'static str;

    /// The document as a JSON value, with its `"schema"` member.
    ///
    /// # Errors
    ///
    /// Returns an error if the type does not serialize to a JSON object.
    fn to_value(&self) -> Result<Value, DocumentError> {
        let Value::Object(mut map) = serde_json::to_value(self)? else {
            return Err(DocumentError::NotAnObject);
        };
        map.insert(
            SCHEMA_KEY.to_owned(),
            Value::String(Self::SCHEMA.to_owned()),
        );
        Ok(Value::Object(map))
    }

    /// The document as JSON text, with its `"schema"` member.
    ///
    /// # Errors
    ///
    /// Returns an error if the type does not serialize to a JSON object, or
    /// if the text would exceed [`MAX_DOCUMENT_BYTES`].
    fn to_json(&self) -> Result<String, DocumentError> {
        let text = serde_json::to_string(&self.to_value()?)?;
        if text.len() > MAX_DOCUMENT_BYTES {
            return Err(DocumentError::TooLarge(text.len()));
        }
        Ok(text)
    }

    /// Reads a document from a JSON value, checking its schema.
    ///
    /// # Errors
    ///
    /// Returns [`DocumentError`] for a value that is not an object, a missing
    /// or different schema, or content that does not match the type.
    fn from_value(value: Value) -> Result<Self, DocumentError> {
        let Value::Object(mut map) = value else {
            return Err(DocumentError::NotAnObject);
        };
        check_schema(&mut map, Self::SCHEMA)?;
        Ok(serde_json::from_value(Value::Object(map))?)
    }

    /// Reads a document from JSON text, checking its size and schema.
    ///
    /// # Errors
    ///
    /// As [`Document::from_value`], and [`DocumentError::TooLarge`] for text
    /// over [`MAX_DOCUMENT_BYTES`].
    fn from_json(text: &str) -> Result<Self, DocumentError> {
        if text.len() > MAX_DOCUMENT_BYTES {
            return Err(DocumentError::TooLarge(text.len()));
        }
        Self::from_value(serde_json::from_str(text)?)
    }
}

fn check_schema(map: &mut Map<String, Value>, expected: &'static str) -> Result<(), DocumentError> {
    match map.remove(SCHEMA_KEY) {
        Some(Value::String(found)) if found == expected => Ok(()),
        Some(Value::String(found)) => Err(DocumentError::WrongSchema { found, expected }),
        _ => Err(DocumentError::MissingSchema { expected }),
    }
}
