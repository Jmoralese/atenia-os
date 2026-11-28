//! Taint labels: integrity and confidentiality (ADR-0012).
//!
//! Every item in a task's context carries a [`Label`]. Labels are computed by
//! taskd and nothing else; this module only defines them and their order.
//!
//! * Integrity is ordered `system > user > untrusted`.
//! * Confidentiality is ordered `private > public`.
//! * The **join** of two labels takes the lower integrity and the higher
//!   confidentiality, which is how a task's context label grows (ADR-0012,
//!   "Propagation").
//!
//! Both dimensions fail closed. An item with no confidentiality is `private`,
//! as ADR-0012 states. ADR-0012 names no default for integrity; this crate
//! takes `untrusted`, the lowest, so that a missing label can never raise
//! integrity ("conservative by default", ADR-0012).

use serde::{Deserialize, Serialize};

use crate::enums::{UnknownValue, wire_enum};

wire_enum! {
    /// Who can influence an item (ADR-0012).
    ///
    /// The derived order is the integrity order: `Untrusted < User < System`.
    #[derive(PartialOrd, Ord, Default)]
    pub enum Integrity ("integrity") {
        /// Everything else, in particular every tool result whose manifest
        /// does not say otherwise. The default.
        #[default]
        Untrusted = "untrusted",
        /// What the person typed or explicitly approved.
        User = "user",
        /// AtenIA's own prompts and vendor configuration.
        System = "system",
    }
}

wire_enum! {
    /// Who may see an item (ADR-0012).
    ///
    /// The derived order is the confidentiality order: `Public < Private`.
    #[derive(PartialOrd, Ord, Default)]
    pub enum Confidentiality ("confidentiality") {
        /// Only from a root-owned manifest, a directory the person declared
        /// public, or a request the person marked public.
        Public = "public",
        /// The default, also for an item that has no label.
        #[default]
        Private = "private",
    }
}

/// The `(integrity, confidentiality)` label of one item, ADR-0012.
///
/// On D-Bus it is the struct `(ss)`; in JSON an object with the two fields,
/// each defaulting to its fail-closed value when absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Label {
    /// Integrity; `untrusted` when absent.
    #[serde(default)]
    pub integrity: Integrity,
    /// Confidentiality; `private` when absent.
    #[serde(default)]
    pub confidentiality: Confidentiality,
}

impl Label {
    /// AtenIA's own prompts and vendor configuration: `(system, public)`.
    pub const SYSTEM: Self = Self::new(Integrity::System, Confidentiality::Public);
    /// A request the person typed: `(user, private)`.
    pub const USER_PRIVATE: Self = Self::new(Integrity::User, Confidentiality::Private);
    /// A request the person marked public: `(user, public)`.
    pub const USER_PUBLIC: Self = Self::new(Integrity::User, Confidentiality::Public);
    /// A tool result with the manifest defaults: `(untrusted, private)`.
    pub const UNTRUSTED_PRIVATE: Self = Self::new(Integrity::Untrusted, Confidentiality::Private);

    /// A label from its two dimensions.
    #[must_use]
    pub const fn new(integrity: Integrity, confidentiality: Confidentiality) -> Self {
        Self {
            integrity,
            confidentiality,
        }
    }

    /// The join: the lower integrity and the higher confidentiality.
    #[must_use]
    pub fn join(self, other: Self) -> Self {
        Self {
            integrity: self.integrity.min(other.integrity),
            confidentiality: self.confidentiality.max(other.confidentiality),
        }
    }

    /// The label as D-Bus carries it, `(integrity, confidentiality)`.
    #[must_use]
    pub fn to_wire(self) -> (String, String) {
        (
            self.integrity.as_str().to_owned(),
            self.confidentiality.as_str().to_owned(),
        )
    }

    /// Reads a D-Bus `(ss)` label.
    ///
    /// # Errors
    ///
    /// Returns [`UnknownValue`] if either string is not a known value. An
    /// unknown value is an error, never a default: a label from the wire was
    /// stated, so it must be understood.
    pub fn from_wire(integrity: &str, confidentiality: &str) -> Result<Self, UnknownValue> {
        Ok(Self {
            integrity: integrity.parse()?,
            confidentiality: confidentiality.parse()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Confidentiality, Integrity, Label};

    #[test]
    fn orders_follow_adr_0012() {
        assert!(Integrity::Untrusted < Integrity::User);
        assert!(Integrity::User < Integrity::System);
        assert!(Confidentiality::Public < Confidentiality::Private);
    }

    #[test]
    fn join_is_the_least_upper_bound_of_taint() {
        for &a in Integrity::ALL {
            for &b in Confidentiality::ALL {
                for &c in Integrity::ALL {
                    for &d in Confidentiality::ALL {
                        let x = Label::new(a, b);
                        let y = Label::new(c, d);
                        let j = x.join(y);
                        assert_eq!(j, y.join(x), "join is commutative");
                        assert_eq!(j.integrity, a.min(c));
                        assert_eq!(j.confidentiality, b.max(d));
                        assert_eq!(x.join(x), x, "join is idempotent");
                    }
                }
            }
        }
    }

    #[test]
    fn missing_dimensions_fail_closed() {
        assert_eq!(Label::default(), Label::UNTRUSTED_PRIVATE);
        let l: Label = serde_json::from_str("{}").unwrap();
        assert_eq!(l, Label::UNTRUSTED_PRIVATE);
        let l: Label = serde_json::from_str(r#"{"integrity":"user"}"#).unwrap();
        assert_eq!(l.confidentiality, Confidentiality::Private);
    }

    #[test]
    fn unknown_wire_values_are_errors() {
        assert!(Label::from_wire("user", "secret").is_err());
        assert!(Label::from_wire("root", "public").is_err());
        assert!(serde_json::from_str::<Label>(r#"{"integrity":"admin"}"#).is_err());
        assert_eq!(Label::from_wire("system", "public").unwrap(), Label::SYSTEM);
    }
}
