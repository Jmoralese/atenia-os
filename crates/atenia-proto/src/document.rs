//! Versioned JSON documents, and JSON held as written.
//!
//! Deeply nested data travels as JSON strings (ADR-0003): plans, grant
//! requests, grants, routing decisions and trace payloads. Each such document
//! is a JSON object with a `"schema"` member that names its type and major
//! version, for example `"atenia.plan/1"`, and is at most 1 MiB
//! (`docs/architecture/dbus/README.md`, "Types").
//!
//! [`Document::from_json`] refuses a document whose schema is missing or is
//! another one, a document over the size limit, any member the type does not
//! define (every document type denies unknown fields), and any member that
//! appears twice in the same object, so a misspelt, unexpected or repeated
//! key is an error rather than silently ignored or merged. It reads the text
//! directly into the type, never through an intermediate [`serde_json::Value`],
//! which would keep only the last of two members with the same name. An
//! incompatible change to a document creates a new schema version (`…/2`), as
//! for D-Bus interfaces.
//!
//! These documents are not the strict I-JSON that capd parses for tool
//! arguments (ADR-0005); capd's parser is its own (T019). A document that
//! embeds tool arguments holds them as [`RawJson`] (through
//! [`crate::capability::Arguments`]): the JSON text exactly as the sender
//! wrote it, checked only for JSON syntax, so duplicate member names, large
//! integers and deep nesting reach capd unchanged and capd's strict parser
//! decides about them.

use std::collections::HashSet;
use std::fmt;

use serde::de::value::MapDeserializer;
use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::value::RawValue;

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
    /// The text is not JSON, does not match the type, or repeats a member.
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
pub trait Document: Serialize + for<'de> Deserialize<'de> {
    /// The schema name and major version, for example `"atenia.plan/1"`.
    const SCHEMA: &'static str;

    /// The document as JSON text, with its `"schema"` member first.
    ///
    /// # Errors
    ///
    /// Returns an error if the type does not serialize to a JSON object, if
    /// it has a member of its own named `"schema"`, or if the text would
    /// exceed [`MAX_DOCUMENT_BYTES`].
    fn to_json(&self) -> Result<String, DocumentError> {
        let body = serde_json::to_string(self)?;
        let members = Members::parse(&body)?;
        if members.0.iter().any(|(key, _)| key == SCHEMA_KEY) {
            return Err(DocumentError::Json(de::Error::custom(
                "a document type has no member of its own named \"schema\"",
            )));
        }
        let text = serde_json::to_string(&WithSchema {
            schema: Self::SCHEMA,
            members: &members.0,
        })?;
        if text.len() > MAX_DOCUMENT_BYTES {
            return Err(DocumentError::TooLarge(text.len()));
        }
        Ok(text)
    }

    /// Reads a document from JSON text, checking its size and schema.
    ///
    /// # Errors
    ///
    /// Returns [`DocumentError::TooLarge`] for text over
    /// [`MAX_DOCUMENT_BYTES`], [`DocumentError::NotAnObject`] for anything but
    /// an object, [`DocumentError::MissingSchema`] or
    /// [`DocumentError::WrongSchema`] for a missing or different schema, and
    /// [`DocumentError::Json`] for text that is not JSON, content that does
    /// not match the type, or a member repeated in any object of the type.
    fn from_json(text: &str) -> Result<Self, DocumentError> {
        if text.len() > MAX_DOCUMENT_BYTES {
            return Err(DocumentError::TooLarge(text.len()));
        }
        let mut members = Members::parse(text)?.0;
        let schema = members
            .iter()
            .position(|(key, _)| key == SCHEMA_KEY)
            .map(|i| members.remove(i).1);
        check_schema(schema, Self::SCHEMA)?;
        // The members other than the schema, in their order, as the fields
        // of the type: each value is read from its own text, so nested
        // structs refuse repeated fields too (serde's derive does that).
        let deserializer = MapDeserializer::<_, serde_json::Error>::new(members.into_iter());
        Ok(Self::deserialize(deserializer)?)
    }
}

/// Checks the value of the `"schema"` member, if there was one.
fn check_schema(value: Option<&RawValue>, expected: &'static str) -> Result<(), DocumentError> {
    let found = value.and_then(|raw| serde_json::from_str::<String>(raw.get()).ok());
    match found {
        Some(found) if found == expected => Ok(()),
        Some(found) => Err(DocumentError::WrongSchema { found, expected }),
        None => Err(DocumentError::MissingSchema { expected }),
    }
}

/// The members of a JSON object in their order, each value as its text.
/// Reading refuses a member name that appears twice.
struct Members<'a>(Vec<(String, &'a RawValue)>);

impl<'a> Members<'a> {
    /// The members of the object `text`; [`DocumentError::NotAnObject`] if
    /// `text` is JSON but not an object.
    fn parse(text: &'a str) -> Result<Self, DocumentError> {
        let raw: &RawValue = serde_json::from_str(text)?;
        if !raw.get().starts_with('{') {
            return Err(DocumentError::NotAnObject);
        }
        Ok(serde_json::from_str(raw.get())?)
    }
}

impl<'de> Deserialize<'de> for Members<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MembersVisitor;

        impl<'de> Visitor<'de> for MembersVisitor {
            type Value = Members<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Members<'de>, A::Error> {
                let mut seen = HashSet::new();
                let mut members = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(de::Error::custom(format_args!(
                            "member {key:?} appears twice"
                        )));
                    }
                    let value: &'de RawValue = map.next_value()?;
                    members.push((key, value));
                }
                Ok(Members(members))
            }
        }

        deserializer.deserialize_map(MembersVisitor)
    }
}

/// A document's members with its `"schema"` member in front.
struct WithSchema<'a> {
    schema: &'static str,
    members: &'a [(String, &'a RawValue)],
}

impl Serialize for WithSchema<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.members.len() + 1))?;
        map.serialize_entry(SCHEMA_KEY, self.schema)?;
        for (key, value) in self.members {
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

/// A JSON value kept as the text that was received, not interpreted.
///
/// Only JSON syntax is checked (with `serde_json`'s nesting limit of 128).
/// Member names that repeat, integers of any size and numbers of any
/// precision are kept exactly as written, and the value is written out
/// again byte for byte, without the whitespace around it. Two values are
/// equal when their texts are.
///
/// It can only be read from JSON text (as [`Document::from_json`] and
/// `serde_json::from_str` do), not from an already parsed
/// [`serde_json::Value`], which would have lost what it keeps.
#[derive(Clone)]
pub struct RawJson(Box<RawValue>);

impl RawJson {
    /// Keeps `text`, which must be one JSON value.
    ///
    /// # Errors
    ///
    /// Returns the `serde_json` error if `text` is not JSON.
    pub fn from_json(text: &str) -> Result<Self, serde_json::Error> {
        Ok(Self(serde_json::from_str(text)?))
    }

    /// The text of the value.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.get()
    }

    /// Whether the value is a JSON object.
    #[must_use]
    pub fn is_object(&self) -> bool {
        self.as_str().starts_with('{')
    }

    /// Whether the value is `null`.
    #[must_use]
    pub fn is_null(&self) -> bool {
        self.as_str() == "null"
    }
}

impl PartialEq for RawJson {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for RawJson {}

impl fmt::Debug for RawJson {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RawJson").field(&self.as_str()).finish()
    }
}

impl Serialize for RawJson {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RawJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Box::<RawValue>::deserialize(deserializer).map(Self)
    }
}
