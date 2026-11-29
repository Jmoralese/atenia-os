//! The export format, `atenia.memory-export/1`: JSON Lines, one object per
//! line, each with a `type`.
//!
//! ```text
//! {"type":"header","schema":"atenia.memory-export/1","exported_at":<µs>,"embedding_model":"m"|null,"embedding_dims":N|null}
//! {"type":"entity","id":"…","kind":"person","name":"…","created_at":<µs>}
//! {"type":"fact","id":"…","kind":"…","text":"…","entity_ids":["…"],"source":"…",
//!  "created_at":<µs>,"labels":{"integrity":"user","confidentiality":"private"},
//!  "task_id":"…"|null,"embedding":"<base64>"}
//! ```
//!
//! The header comes first, then every entity, then every fact, each in the
//! order it was stored. An export holds what memd stored when it began, less
//! what was forgotten before the export reached it, so every entity a fact
//! names has its line. Times are microseconds since the Unix epoch. A
//! fact's `embedding` is present only when the export asked for embeddings
//! (`include_embeddings`) and the fact has a vector of the model and
//! dimensions the header names: the vector's exact
//! bytes, little-endian float32, in standard base64, so that it reads back
//! bit for bit. Every fact carries its provenance: `source`, `created_at`,
//! `labels` and `task_id` (null for a fact the person entered).
//!
//! [`Line`] both writes and reads the format, so an export reads back into
//! exactly what memd stored ([`parse`]).

use atenia_proto::dbus::memory::{EntityKind, FactMetadata};
use atenia_proto::id::{EntityId, FactId, TaskId};
use atenia_proto::label::Label;
use atenia_proto::time::Timestamp;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

use crate::store::{EntityRecord, FactRecord, StoredFact};

/// The `schema` of the header.
pub const SCHEMA: &str = "atenia.memory-export/1";

/// One line of an export.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Line {
    /// The first line.
    Header {
        /// [`SCHEMA`].
        schema: String,
        /// When the export started, in microseconds.
        exported_at: u64,
        /// The model of memd's vector index, if it has one: every vector in
        /// the export is of this model.
        embedding_model: Option<String>,
        /// Their dimensions.
        embedding_dims: Option<usize>,
    },
    /// An entity.
    Entity {
        /// Its identifier.
        id: EntityId,
        /// Its kind.
        kind: EntityKind,
        /// Its name.
        name: String,
        /// When it was created, in microseconds.
        created_at: u64,
    },
    /// A fact with its provenance.
    Fact {
        /// Its identifier.
        id: FactId,
        /// Its kind.
        kind: String,
        /// Its text.
        text: String,
        /// The entities it is about, in order.
        entity_ids: Vec<EntityId>,
        /// Where it came from.
        source: String,
        /// When it was stored, in microseconds.
        created_at: u64,
        /// The label of its content (ADR-0012).
        labels: Label,
        /// The task that wrote it; null if the person did.
        task_id: Option<TaskId>,
        /// Its vector, base64 of little-endian float32, when exported.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        embedding: Option<String>,
    },
}

impl Line {
    /// The header.
    #[must_use]
    pub fn header(exported_at: Timestamp, index: Option<(String, usize)>) -> Self {
        let (embedding_model, embedding_dims) =
            index.map_or((None, None), |(m, d)| (Some(m), Some(d)));
        Self::Header {
            schema: SCHEMA.to_owned(),
            exported_at: exported_at.as_micros(),
            embedding_model,
            embedding_dims,
        }
    }

    /// The line of an entity.
    #[must_use]
    pub fn entity(e: EntityRecord) -> Self {
        Self::Entity {
            id: e.id,
            kind: e.kind,
            name: e.name,
            created_at: e.created_at.as_micros(),
        }
    }

    /// The line of a fact.
    #[must_use]
    pub fn fact(f: FactRecord) -> Self {
        let FactRecord { fact, embedding } = f;
        let m = fact.metadata;
        Self::Fact {
            id: fact.id,
            kind: m.kind,
            text: fact.text,
            entity_ids: m.entity_ids,
            source: m.source,
            created_at: m.created_at.as_micros(),
            labels: m.labels,
            task_id: m.task_id,
            embedding: embedding.map(|b| STANDARD.encode(b)),
        }
    }

    /// The line as JSON text with its newline.
    ///
    /// # Errors
    ///
    /// Returns the serializer's error (not expected for these types).
    pub fn to_json_line(&self) -> Result<Vec<u8>, serde_json::Error> {
        let mut bytes = serde_json::to_vec(self)?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

/// An export read back.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Parsed {
    /// The vector model and dimensions of the header.
    pub index: Option<(String, usize)>,
    /// The entities, in order.
    pub entities: Vec<EntityRecord>,
    /// The facts, in order, with their vectors' bytes when exported.
    pub facts: Vec<FactRecord>,
}

/// Why an export does not read back.
#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    /// A line is not a line of this format.
    #[error("line {0} is not an atenia.memory-export/1 line")]
    Line(usize),
    /// The first line is not a header of this schema, or a header repeats.
    #[error("line {0}: the header must be the first line, once, with schema {SCHEMA}")]
    Header(usize),
    /// A time, an embedding or a label does not decode.
    #[error("line {0}: a value does not decode")]
    Value(usize),
}

/// Reads an export into what it holds, checking its order and schema.
///
/// # Errors
///
/// Returns [`ParseError`] naming the first line that does not read.
pub fn parse(text: &str) -> Result<Parsed, ParseError> {
    let mut parsed = Parsed::default();
    for (index, raw) in text.lines().enumerate() {
        let number = index + 1;
        let line: Line = serde_json::from_str(raw).map_err(|_| ParseError::Line(number))?;
        let time =
            |micros: u64| Timestamp::from_micros(micros).map_err(|_| ParseError::Value(number));
        match line {
            Line::Header {
                schema,
                embedding_model,
                embedding_dims,
                ..
            } => {
                if number != 1 || schema != SCHEMA {
                    return Err(ParseError::Header(number));
                }
                parsed.index = embedding_model.zip(embedding_dims);
            }
            _ if number == 1 => return Err(ParseError::Header(number)),
            Line::Entity {
                id,
                kind,
                name,
                created_at,
            } => parsed.entities.push(EntityRecord {
                id,
                kind,
                name,
                created_at: time(created_at)?,
            }),
            Line::Fact {
                id,
                kind,
                text,
                entity_ids,
                source,
                created_at,
                labels,
                task_id,
                embedding,
            } => parsed.facts.push(FactRecord {
                fact: StoredFact {
                    id,
                    text,
                    metadata: FactMetadata {
                        kind,
                        entity_ids,
                        source,
                        created_at: time(created_at)?,
                        labels,
                        task_id,
                    },
                },
                embedding: embedding
                    .map(|b| STANDARD.decode(b).map_err(|_| ParseError::Value(number)))
                    .transpose()?,
            }),
        }
    }
    if text.is_empty() {
        return Err(ParseError::Header(1));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

    use super::*;

    #[test]
    fn a_header_must_come_first_and_once() {
        let header = String::from_utf8(
            Line::header(Timestamp::from_micros(5).unwrap(), None)
                .to_json_line()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(parse(&header).unwrap(), Parsed::default());
        assert!(matches!(parse(""), Err(ParseError::Header(1))));
        assert!(matches!(
            parse(&format!("{header}{header}")),
            Err(ParseError::Header(2))
        ));
        let entity = format!(
            r#"{{"type":"entity","id":"{}a","kind":"person","name":"n","created_at":1}}"#,
            "0".repeat(25)
        );
        assert!(matches!(parse(&entity), Err(ParseError::Header(1))));
        assert!(matches!(
            parse(&header.replace(SCHEMA, "atenia.memory-export/2")),
            Err(ParseError::Header(1))
        ));
        assert!(matches!(
            parse(&format!("{header}{{\"type\":\"other\"}}")),
            Err(ParseError::Line(2))
        ));
    }
}
