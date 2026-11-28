//! The one way this crate defines enumerations that travel as strings.
//!
//! D-Bus carries enumerations as `s` in lower-case snake case
//! (`docs/architecture/dbus/README.md`); JSON documents use the same strings.
//! Each enumeration lists its wire string next to each variant, so the
//! spelling is visible where it is defined and cannot drift through a renaming
//! rule.

/// A string naming no value of an enumeration.
///
/// Services reject unknown values with `org.atenia.Error.InvalidArgument`.
/// Clients must tolerate values added later (the D-Bus conventions), so a
/// client that meets this error shows the raw string instead of failing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{value:?} is not a known {kind}")]
pub struct UnknownValue {
    /// The enumeration, for example `"task state"`.
    pub kind: &'static str,
    /// The string that was read.
    pub value: String,
}

/// Defines an enumeration with explicit wire strings, `as_str`, `ALL`,
/// `FromStr`, `Display` and serde as that string.
macro_rules! wire_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident ($kind:literal) {
            $( $(#[$vmeta:meta])* $variant:ident = $wire:literal, )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
        $vis enum $name {
            $( $(#[$vmeta])* #[serde(rename = $wire)] $variant, )+
        }

        impl $name {
            /// Every value, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The value as written on the wire.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $wire,)+
                }
            }
        }

        impl std::str::FromStr for $name {
            type Err = $crate::enums::UnknownValue;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($wire => Ok(Self::$variant),)+
                    _ => Err($crate::enums::UnknownValue {
                        kind: $kind,
                        value: s.to_owned(),
                    }),
                }
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

pub(crate) use wire_enum;
