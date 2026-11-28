//! Identifiers: tasks, decisions, grants, calls, checks, facts and entities.
//!
//! Every identifier is a ULID written in lower case, 26 characters of
//! Crockford's base 32 (`0-9` and `a-z` without `i`, `l`, `o` and `u`), as the
//! D-Bus conventions fix (`docs/architecture/dbus/README.md`). Lower case keeps
//! an identifier usable unchanged in systemd unit names and object paths
//! (ADR-0004). This module only parses and validates identifiers; the services
//! that create them generate the ULIDs.
//!
//! Each kind of identifier is its own type, so a grant ID cannot be passed
//! where a task ID is expected.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Length of an identifier in characters.
pub const ID_LEN: usize = 26;

/// Why a string is not a valid identifier.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    /// The string does not have exactly [`ID_LEN`] characters.
    #[error("an identifier has {ID_LEN} characters, found {0}")]
    Length(usize),
    /// A character is outside lower-case Crockford base 32.
    #[error("character {0:?} is not lower-case Crockford base 32")]
    Character(char),
    /// The first character is above `7`, so the value does not fit in 128 bits.
    #[error("the first character must be 0-7 (128-bit ULID), found {0:?}")]
    Overflow(char),
}

/// Checks that `s` is a lower-case ULID.
///
/// # Errors
///
/// Returns the first rule `s` breaks.
pub fn validate(s: &str) -> Result<(), IdError> {
    let len = s.chars().count();
    if len != ID_LEN {
        return Err(IdError::Length(len));
    }
    for c in s.chars() {
        let valid =
            c.is_ascii_digit() || (c.is_ascii_lowercase() && !matches!(c, 'i' | 'l' | 'o' | 'u'));
        if !valid {
            return Err(IdError::Character(c));
        }
    }
    match s.chars().next() {
        Some(first @ ('8'..='9' | 'a'..='z')) => Err(IdError::Overflow(first)),
        _ => Ok(()),
    }
}

macro_rules! define_id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// Parses and validates an identifier.
            ///
            /// # Errors
            ///
            /// Returns [`IdError`] if `s` is not a lower-case ULID.
            pub fn parse(s: &str) -> Result<Self, IdError> {
                validate(s)?;
                Ok(Self(s.to_owned()))
            }

            /// The identifier as written on the wire.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = IdError;

            fn from_str(s: &str) -> Result<Self, IdError> {
                Self::parse(s)
            }
        }

        impl TryFrom<String> for $name {
            type Error = IdError;

            fn try_from(s: String) -> Result<Self, IdError> {
                validate(&s)?;
                Ok(Self(s))
            }
        }

        impl From<$name> for String {
            fn from(id: $name) -> String {
                id.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

define_id!(
    /// Identifier of a task (`org.atenia.Task1.Id`).
    TaskId
);
define_id!(
    /// Identifier of a decision (`org.atenia.Decision1.Id`).
    DecisionId
);
define_id!(
    /// Identifier of a grant, assigned by capd at `Issue` (ADR-0005).
    GrantId
);
define_id!(
    /// Identifier of one model call (`org.atenia.Router1.Complete`).
    CallId
);
define_id!(
    /// Identifier of one capd check and its audit record (`Capabilities1.Check`).
    CheckId
);
define_id!(
    /// Identifier of a memory fact (`org.atenia.Memory1`).
    FactId
);
define_id!(
    /// Identifier of a memory entity (`org.atenia.Memory1`).
    EntityId
);

#[cfg(test)]
mod tests {
    use super::{IdError, TaskId, validate};

    #[test]
    fn accepts_lower_case_ulids() {
        assert_eq!(validate("01jdq3v6m8x9k2c4t7w0yzab5e"), Ok(()));
        assert_eq!(validate("7zzzzzzzzzzzzzzzzzzzzzzzzz"), Ok(()));
    }

    #[test]
    fn rejects_malformed_ids() {
        assert_eq!(validate(""), Err(IdError::Length(0)));
        assert_eq!(
            validate("01jdq3v6m8x9k2c4t7w0yzab5"),
            Err(IdError::Length(25))
        );
        assert_eq!(
            validate("01JDQ3V6M8X9K2C4T7W0YZAB5E"),
            Err(IdError::Character('J'))
        );
        for bad in ['i', 'l', 'o', 'u', '-', '/', 'é'] {
            let s = format!("01jdq3v6m8x9k2c4t7w0yzab5{bad}");
            assert_eq!(validate(&s), Err(IdError::Character(bad)), "{s}");
        }
        assert_eq!(
            validate("8zzzzzzzzzzzzzzzzzzzzzzzzz"),
            Err(IdError::Overflow('8'))
        );
    }

    #[test]
    fn deserialization_validates() {
        let ok: TaskId = serde_json::from_str("\"01jdq3v6m8x9k2c4t7w0yzab5e\"").unwrap();
        assert_eq!(ok.as_str(), "01jdq3v6m8x9k2c4t7w0yzab5e");
        assert!(serde_json::from_str::<TaskId>("\"../../etc/passwd\"").is_err());
    }
}
