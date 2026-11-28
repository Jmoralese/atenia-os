//! The local self-check (ADR-0007): a local answer fails when it does not
//! parse or validate against the expected schema, when the model declines,
//! or when it names a tool it was not offered.
//!
//! The class-specific verifiers with thresholds that ADR-0007 also names
//! need the measurements of T018 and are not implemented; until then only
//! the structural checks below run, which catch malformed output and
//! explicit refusals, not wrong answers (ADR-0007, "Consequences").
//!
//! The expected schema is checked with a small validator for a documented
//! subset of JSON Schema ([`SUPPORTED_KEYWORDS`]). A schema that uses any
//! other keyword is refused when the request arrives, so a schema routerd
//! cannot check is never treated as satisfied.

use atenia_proto::model::{ModelRequest, StopReason};
use serde_json::Value;

/// The keywords the validator understands. Annotations (`title`,
/// `description`, `default`, `examples`, `$schema`, `$comment`) are
/// accepted and ignored.
pub const SUPPORTED_KEYWORDS: &[&str] = &[
    "type",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "enum",
    "const",
    "minimum",
    "maximum",
    "minLength",
    "maxLength",
    "minItems",
    "maxItems",
];

const ANNOTATIONS: &[&str] = &[
    "title",
    "description",
    "default",
    "examples",
    "$schema",
    "$comment",
];

/// Deepest schema the validator walks.
const MAX_DEPTH: usize = 32;

/// Why a schema cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("response_schema: {0}")]
pub struct SchemaError(String);

/// Checks that `schema` uses only [`SUPPORTED_KEYWORDS`], well formed.
///
/// # Errors
///
/// [`SchemaError`] naming the first problem.
pub fn check_schema(schema: &Value) -> Result<(), SchemaError> {
    check_schema_at(schema, 0)
}

fn check_schema_at(schema: &Value, depth: usize) -> Result<(), SchemaError> {
    if depth > MAX_DEPTH {
        return Err(SchemaError("nested too deeply".into()));
    }
    let Value::Object(map) = schema else {
        return match schema {
            Value::Bool(_) => Ok(()),
            _ => Err(SchemaError("a schema is an object or a boolean".into())),
        };
    };
    for (key, value) in map {
        let ok = match key.as_str() {
            "type" => match value {
                Value::String(t) => is_type(t),
                Value::Array(ts) => ts.iter().all(|t| t.as_str().is_some_and(is_type)),
                _ => false,
            },
            "properties" => match value {
                Value::Object(props) => {
                    for p in props.values() {
                        check_schema_at(p, depth + 1)?;
                    }
                    true
                }
                _ => false,
            },
            "required" => value
                .as_array()
                .is_some_and(|r| r.iter().all(Value::is_string)),
            "additionalProperties" | "items" => {
                check_schema_at(value, depth + 1)?;
                true
            }
            "enum" => value.is_array(),
            "const" => true,
            "minimum" | "maximum" => value.is_number(),
            "minLength" | "maxLength" | "minItems" | "maxItems" => value.is_u64(),
            k if ANNOTATIONS.contains(&k) => true,
            k => return Err(SchemaError(format!("unsupported keyword {k:?}"))),
        };
        if !ok {
            return Err(SchemaError(format!("malformed {key:?}")));
        }
    }
    Ok(())
}

fn is_type(t: &str) -> bool {
    matches!(
        t,
        "object" | "array" | "string" | "number" | "integer" | "boolean" | "null"
    )
}

/// Whether `value` satisfies `schema` (already accepted by [`check_schema`]).
#[must_use]
pub fn validates(schema: &Value, value: &Value) -> bool {
    validates_at(schema, value, 0)
}

fn validates_at(schema: &Value, value: &Value, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    let map = match schema {
        Value::Bool(b) => return *b,
        Value::Object(map) => map,
        _ => return false,
    };
    let n = |k: &str| map.get(k).and_then(Value::as_f64);
    let u = |k: &str| map.get(k).and_then(Value::as_u64);
    if let Some(t) = map.get("type") {
        let types: Vec<&str> = match t {
            Value::String(s) => vec![s.as_str()],
            Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
            _ => return false,
        };
        if !types.iter().any(|t| has_type(value, t)) {
            return false;
        }
    }
    if let Some(Value::Array(options)) = map.get("enum")
        && !options.contains(value)
    {
        return false;
    }
    if let Some(c) = map.get("const")
        && c != value
    {
        return false;
    }
    if let Some(x) = value.as_f64()
        && (n("minimum").is_some_and(|m| x < m) || n("maximum").is_some_and(|m| x > m))
    {
        return false;
    }
    if let Value::String(s) = value {
        let len = s.chars().count() as u64;
        if u("minLength").is_some_and(|m| len < m) || u("maxLength").is_some_and(|m| len > m) {
            return false;
        }
    }
    if let Value::Array(items) = value {
        let len = items.len() as u64;
        if u("minItems").is_some_and(|m| len < m) || u("maxItems").is_some_and(|m| len > m) {
            return false;
        }
        if let Some(item) = map.get("items")
            && !items.iter().all(|v| validates_at(item, v, depth + 1))
        {
            return false;
        }
    }
    if let Value::Object(object) = value {
        if let Some(Value::Array(required)) = map.get("required")
            && !required
                .iter()
                .filter_map(Value::as_str)
                .all(|k| object.contains_key(k))
        {
            return false;
        }
        let props = map.get("properties").and_then(Value::as_object);
        for (k, v) in object {
            let ok = match props.and_then(|p| p.get(k)) {
                Some(s) => validates_at(s, v, depth + 1),
                None => map
                    .get("additionalProperties")
                    .is_none_or(|s| validates_at(s, v, depth + 1)),
            };
            if !ok {
                return false;
            }
        }
    }
    true
}

fn has_type(value: &Value, t: &str) -> bool {
    match t {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "number" => value.is_number(),
        "integer" => value.is_i64() || value.is_u64(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        _ => false,
    }
}

/// What a local attempt produced, as the self-check sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    /// The text, concatenated.
    pub text: String,
    /// The names of the tools called.
    pub tool_names: Vec<String>,
    /// Why it stopped.
    pub stop: StopReason,
}

/// Why a local answer failed the self-check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Failure {
    /// The model declined.
    #[error("the model declined")]
    Refused,
    /// No text and no tool call.
    #[error("the answer is empty")]
    Empty,
    /// A tool the request did not offer.
    #[error("the answer calls a tool that was not offered")]
    UnknownTool,
    /// The text does not parse as JSON or does not satisfy the schema.
    #[error("the answer does not satisfy the response schema")]
    Schema,
}

/// Runs the self-check of `answer` for `request`.
///
/// # Errors
///
/// The [`Failure`] found.
pub fn check(request: &ModelRequest, answer: &Answer) -> Result<(), Failure> {
    if answer.stop == StopReason::Refusal {
        return Err(Failure::Refused);
    }
    if answer.text.trim().is_empty() && answer.tool_names.is_empty() {
        return Err(Failure::Empty);
    }
    if answer
        .tool_names
        .iter()
        .any(|n| !request.tools.iter().any(|t| &t.name == n))
    {
        return Err(Failure::UnknownTool);
    }
    if let Some(schema) = &request.response_schema
        && answer.tool_names.is_empty()
    {
        let parsed: Value =
            serde_json::from_str(answer.text.trim()).map_err(|_| Failure::Schema)?;
        if !validates(schema, &parsed) {
            return Err(Failure::Schema);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{check_schema, validates};
    use serde_json::json;

    #[test]
    fn the_subset_validates_as_json_schema_does() {
        let schema = json!({
            "type": "object",
            "properties": {
                "label": {"enum": ["spam", "ham"]},
                "score": {"type": "number", "minimum": 0, "maximum": 1},
                "tags": {"type": "array", "items": {"type": "string", "maxLength": 5}, "maxItems": 2},
                "n": {"type": "integer"}
            },
            "required": ["label"],
            "additionalProperties": false
        });
        check_schema(&schema).unwrap();
        for ok in [
            json!({"label": "spam"}),
            json!({"label": "ham", "score": 0.5, "tags": ["a"], "n": 3}),
        ] {
            assert!(validates(&schema, &ok), "{ok}");
        }
        for bad in [
            json!({}),
            json!({"label": "eggs"}),
            json!({"label": "ham", "score": 2}),
            json!({"label": "ham", "tags": ["toolong"]}),
            json!({"label": "ham", "tags": ["a", "b", "c"]}),
            json!({"label": "ham", "n": 1.5}),
            json!({"label": "ham", "other": 1}),
            json!(["label"]),
        ] {
            assert!(!validates(&schema, &bad), "{bad}");
        }
    }

    #[test]
    fn unsupported_or_malformed_schemas_are_refused() {
        for bad in [
            json!({"$ref": "#/defs/x"}),
            json!({"anyOf": []}),
            json!({"pattern": "^a"}),
            json!({"type": "date"}),
            json!({"required": "a"}),
            json!({"properties": {"a": {"oneOf": []}}}),
            json!({"minLength": -1}),
            json!(3),
        ] {
            assert!(check_schema(&bad).is_err(), "{bad}");
        }
        assert!(check_schema(&json!({"title": "x", "type": ["string", "null"]})).is_ok());
    }
}
