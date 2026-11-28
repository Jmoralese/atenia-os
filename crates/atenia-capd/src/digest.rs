//! `args_digest` (ADR-0005): SHA-256 over the RFC 8785 canonical JSON form of
//! `{grant_id, tool, action, arguments}`, computed by capd and never taken
//! from a caller.

use std::fmt::Write as _;

use atenia_proto::capability::{ActionName, Sha256Digest, ToolId};
use atenia_proto::id::GrantId;
use sha2::{Digest as _, Sha256};

use crate::ijson::Value;

/// The digest of one call of `tool`/`action` with `arguments` under
/// `grant_id`.
#[must_use]
pub fn args_digest(
    grant_id: &GrantId,
    tool: &ToolId,
    action: &ActionName,
    arguments: &Value,
) -> Sha256Digest {
    let call = Value::Object(vec![
        ("grant_id".into(), Value::String(grant_id.to_string())),
        ("tool".into(), Value::String(tool.to_string())),
        ("action".into(), Value::String(action.to_string())),
        ("arguments".into(), arguments.clone()),
    ]);
    let hash = Sha256::digest(call.canonical().as_bytes());
    let mut hex = String::with_capacity(64);
    for b in &hash {
        // Writing to a String cannot fail.
        let _ = write!(hex, "{b:02x}");
    }
    // 64 lower-case hexadecimal digits are always a valid digest.
    Sha256Digest::parse(&hex).unwrap_or_else(|_| unreachable!("SHA-256 is 64 hex digits"))
}

#[cfg(test)]
mod tests {
    use atenia_proto::capability::{ActionName, ToolId};
    use atenia_proto::id::GrantId;
    use sha2::{Digest as _, Sha256};

    use super::args_digest;
    use crate::ijson::parse;

    #[test]
    fn the_digest_covers_the_canonical_call() {
        let g = GrantId::parse("01jdq3v6m8x9k2c4t7w0yzab52").unwrap();
        let t = ToolId::parse("fs").unwrap();
        let a = ActionName::parse("write").unwrap();
        let args = parse(r#"{ "b": 1.50, "a": "x" }"#).unwrap();
        let d = args_digest(&g, &t, &a, &args);
        let canonical = r#"{"action":"write","arguments":{"a":"x","b":1.5},"grant_id":"01jdq3v6m8x9k2c4t7w0yzab52","tool":"fs"}"#;
        let want = Sha256::digest(canonical.as_bytes())
            .iter()
            .fold(String::new(), |mut s, b| {
                use std::fmt::Write as _;
                write!(s, "{b:02x}").unwrap();
                s
            });
        assert_eq!(d.as_str(), want);
        // The same call written differently has the same digest; any other
        // part of the call changes it.
        assert_eq!(
            args_digest(&g, &t, &a, &parse(r#"{"a":"x","b":15e-1}"#).unwrap()),
            d
        );
        let other = GrantId::parse("01jdq3v6m8x9k2c4t7w0yzab53").unwrap();
        assert_ne!(args_digest(&other, &t, &a, &args), d);
        assert_ne!(
            args_digest(&g, &ToolId::parse("web").unwrap(), &a, &args),
            d
        );
        assert_ne!(
            args_digest(&g, &t, &ActionName::parse("read").unwrap(), &args),
            d
        );
        assert_ne!(
            args_digest(&g, &t, &a, &parse(r#"{"a":"y","b":1.5}"#).unwrap()),
            d
        );
    }
}
