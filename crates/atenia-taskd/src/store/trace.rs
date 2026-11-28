//! Traces: appending events under the per-task limit, and reading them back.

use atenia_proto::dbus::tasks::TracePage;
use atenia_proto::document::{DocumentError, MAX_DOCUMENT_BYTES};
use atenia_proto::id::TaskId;
use atenia_proto::time::Timestamp;
use atenia_proto::trace::{NoteEvent, TraceEvent, TraceKind, TracePayload, TraceSource};
use atenia_proto::{Code, TaskState};
use rusqlite::{Connection, params};
use serde::Serialize;
use serde_json::value::RawValue;

use super::tasks::{load, transition_in};
use super::{
    Store, StoreError, Transition, parse_stored, read_count, read_time, sql_count, sql_time,
};

/// Most payload bytes in one `GetTrace` page, besides its first event, so a
/// reply stays far below the bus's message size limit.
pub const MAX_TRACE_PAGE_BYTES: usize = 8 * 1024 * 1024;

/// What [`Store::append`] did with an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Appended {
    /// Stored as given, at `seq`.
    Stored {
        /// Its sequence number.
        seq: u64,
        /// Its kind.
        kind: TraceKind,
    },
    /// The payload was larger than one document may be (1 MiB); a `note`
    /// from taskd that names its kind and size was stored at `seq` instead.
    Replaced {
        /// The note's sequence number.
        seq: u64,
        /// The kind of the event that was left out.
        omitted: TraceKind,
        /// The size of its payload, in bytes.
        bytes: usize,
    },
    /// Nothing was stored: the task reached its trace limit and failed with
    /// reason `trace_limit` (ADR-0015 section 7).
    LimitReached(Transition),
}

/// An event ready to be written.
struct Encoded {
    source: TraceSource,
    kind: TraceKind,
    text: String,
    omitted: Option<(TraceKind, usize)>,
}

/// Writes `payload` as its document; one over the document limit becomes
/// taskd's note saying so (issue #43), so every stored event can be read
/// and sent back.
fn encode(source: TraceSource, payload: &TracePayload) -> Result<Encoded, StoreError> {
    match payload.to_json() {
        Ok(text) => Ok(Encoded {
            source,
            kind: payload.kind(),
            text,
            omitted: None,
        }),
        Err(DocumentError::TooLarge(bytes)) => {
            let note = TracePayload::Note(NoteEvent {
                text: format!(
                    "taskd left out a {kind} event from {source}: its payload is {bytes} bytes, \
                     over the limit of {MAX_DOCUMENT_BYTES} bytes for one trace event",
                    kind = payload.kind(),
                ),
            });
            let text = note
                .to_json()
                .map_err(|e| StoreError::corrupt("trace note", &e))?;
            Ok(Encoded {
                source: TraceSource::Taskd,
                kind: TraceKind::Note,
                text,
                omitted: Some((payload.kind(), bytes)),
            })
        }
        Err(e) => Err(StoreError::Invalid(format!(
            "a {} trace payload cannot be written: {e}",
            payload.kind()
        ))),
    }
}

/// Writes an encoded event as the task's next one and counts its bytes.
fn write(conn: &Connection, id: &TaskId, e: &Encoded, now: Timestamp) -> Result<u64, StoreError> {
    let (last_seq, stored): (i64, i64) = conn.query_row(
        "SELECT last_seq, stored_bytes FROM tasks WHERE id = ?1",
        [id.as_str()],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let seq = read_count(last_seq, "sequence number")? + 1;
    let bytes = u64::try_from(e.text.len()).map_err(|err| StoreError::corrupt("size", &err))?;
    let stored = read_count(stored, "stored bytes")?.saturating_add(bytes);
    conn.execute(
        "INSERT INTO trace (task_id, seq, at, source, kind, payload) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            id.as_str(),
            sql_count(seq, "sequence number")?,
            sql_time(now)?,
            e.source.as_str(),
            e.kind.as_str(),
            e.text,
        ],
    )?;
    conn.execute(
        "UPDATE tasks SET last_seq = ?2, stored_bytes = ?3 WHERE id = ?1",
        params![
            id.as_str(),
            sql_count(seq, "sequence number")?,
            sql_count(stored, "stored bytes")?
        ],
    )?;
    Ok(seq)
}

/// Appends one of taskd's lifecycle events (`state`, `decision`) inside a
/// transaction. These are always stored, also at the trace limit: they are
/// small, and a task's trace must say how it ended.
pub(super) fn append_lifecycle(
    conn: &Connection,
    id: &TaskId,
    payload: &TracePayload,
    now: Timestamp,
) -> Result<(u64, TraceKind), StoreError> {
    let encoded = encode(TraceSource::Taskd, payload)?;
    let seq = write(conn, id, &encoded, now)?;
    Ok((seq, encoded.kind))
}

/// One line of `ExportTrace`.
#[derive(Serialize)]
struct ExportLine<'a> {
    seq: u64,
    kind: &'a str,
    at: u64,
    source: &'a str,
    payload: &'a RawValue,
}

impl Store {
    /// Appends a trace event that taskd observed or the agent reported.
    ///
    /// * `state` and `decision` events are refused: only taskd's own
    ///   transitions and decisions write them.
    /// * The agent (`source` [`TraceSource::Agent`]) may report only `note`
    ///   and `plan` events; every other kind is something taskd observes
    ///   itself, so an agent cannot make its claims look like taskd's
    ///   records (threat model C63).
    /// * An event over the document limit is replaced by a note
    ///   ([`Appended::Replaced`]).
    /// * An event that would take the task's stored bytes over the limit is
    ///   not stored; the task fails with `trace_limit`
    ///   ([`Appended::LimitReached`]).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::TaskNotFound`], [`StoreError::Invalid`] for a
    /// refused kind, and [`StoreError::TraceLimit`] for a task that is
    /// already final and at its limit.
    pub fn append(
        &mut self,
        id: &TaskId,
        source: TraceSource,
        payload: &TracePayload,
        now: Timestamp,
    ) -> Result<Appended, StoreError> {
        let kind = payload.kind();
        if matches!(kind, TraceKind::State | TraceKind::Decision) {
            return Err(StoreError::Invalid(format!(
                "{kind} events are written by taskd's own transitions"
            )));
        }
        if source == TraceSource::Agent && !matches!(kind, TraceKind::Note | TraceKind::Plan) {
            return Err(StoreError::Invalid(format!(
                "the agent cannot report {kind} events"
            )));
        }
        let limit = self.trace_limit;
        let tx = self.conn.transaction()?;
        let record = load(&tx, id)?;
        let encoded = encode(source, payload)?;
        let bytes = u64::try_from(encoded.text.len()).unwrap_or(u64::MAX);
        if record.stored_bytes.saturating_add(bytes) > limit {
            if record.task.state.is_final() {
                return Err(StoreError::TraceLimit { limit });
            }
            let t = transition_in(&tx, id, TaskState::Failed, Some(Code::TraceLimit), now)?;
            tx.commit()?;
            return Ok(Appended::LimitReached(t));
        }
        let seq = write(&tx, id, &encoded, now)?;
        tx.commit()?;
        Ok(match encoded.omitted {
            None => Appended::Stored {
                seq,
                kind: encoded.kind,
            },
            Some((omitted, bytes)) => Appended::Replaced {
                seq,
                omitted,
                bytes,
            },
        })
    }

    /// Up to `limit` events after `after_seq`, in order; fewer when their
    /// payloads exceed [`MAX_TRACE_PAGE_BYTES`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::TaskNotFound`], or [`StoreError::Corrupt`] for a
    /// stored event that does not parse.
    pub fn trace_page(
        &self,
        id: &TaskId,
        after_seq: u64,
        limit: u32,
    ) -> Result<TracePage, StoreError> {
        load(&self.conn, id)?;
        let mut stmt = self.conn.prepare(
            "SELECT seq, at, source, kind, payload FROM trace \
             WHERE task_id = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3",
        )?;
        let rows = stmt
            .query_map(
                params![
                    id.as_str(),
                    sql_count(after_seq, "sequence number")?,
                    i64::from(limit) + 1
                ],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                },
            )?
            .collect::<Result<Vec<_>, _>>()?;
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let mut events = Vec::new();
        let mut bytes = 0_usize;
        let mut more = false;
        for (seq, at, source, kind, payload) in rows {
            if events.len() == limit
                || (!events.is_empty() && bytes + payload.len() > MAX_TRACE_PAGE_BYTES)
            {
                more = true;
                break;
            }
            bytes += payload.len();
            let kind: TraceKind = parse_stored("trace kind", &kind)?;
            events.push(TraceEvent {
                seq: read_count(seq, "sequence number")?,
                at: read_time(at)?,
                source: parse_stored("trace source", &source)?,
                payload: TracePayload::from_json(kind, &payload)
                    .map_err(|e| StoreError::corrupt("trace payload", &e))?,
            });
        }
        let next_seq = if more {
            events.last().map(|e| e.seq)
        } else {
            None
        };
        Ok(TracePage { events, next_seq })
    }

    /// The trace after `after_seq` as JSON Lines, up to about `max_bytes`
    /// (always at least one event), for `ExportTrace`. Returns the lines and
    /// the sequence number to continue after, or `None` at the end.
    ///
    /// Each line is `{"seq":…,"kind":…,"at":…,"source":…,"payload":{…}}`,
    /// where `payload` is the event's document as stored.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::TaskNotFound`], or [`StoreError::Corrupt`] for a
    /// stored payload that is not JSON.
    pub fn export_chunk(
        &self,
        id: &TaskId,
        after_seq: u64,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, Option<u64>), StoreError> {
        load(&self.conn, id)?;
        let mut stmt = self.conn.prepare(
            "SELECT seq, at, source, kind, payload FROM trace \
             WHERE task_id = ?1 AND seq > ?2 ORDER BY seq LIMIT 100",
        )?;
        let mut rows = stmt.query(params![
            id.as_str(),
            sql_count(after_seq, "sequence number")?
        ])?;
        let mut out = Vec::new();
        let mut last = None;
        let mut count = 0;
        while let Some(r) = rows.next()? {
            let seq = read_count(r.get(0)?, "sequence number")?;
            let at = read_time(r.get(1)?)?;
            let source: String = r.get(2)?;
            let kind: String = r.get(3)?;
            let payload: String = r.get(4)?;
            let raw = RawValue::from_string(payload)
                .map_err(|e| StoreError::corrupt("trace payload", &e))?;
            serde_json::to_writer(
                &mut out,
                &ExportLine {
                    seq,
                    kind: &kind,
                    at: at.as_micros(),
                    source: &source,
                    payload: &raw,
                },
            )
            .map_err(|e| StoreError::corrupt("trace payload", &e))?;
            out.push(b'\n');
            last = Some(seq);
            count += 1;
            if out.len() >= max_bytes {
                break;
            }
        }
        // A full page or a full buffer may have more after it.
        let more = count == 100 || out.len() >= max_bytes;
        Ok((out, if more { last } else { None }))
    }
}
