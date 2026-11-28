//! The error catalog: stable codes for errors, refusals and state reasons.
//!
//! One catalog serves every place where AtenIA names what went wrong
//! (ADR-0003, ADR-0004):
//!
//! * D-Bus errors, named `org.atenia.Error.<Name>` ([`Error`]);
//! * the `reason` of a capd `deny` verdict (`out_of_scope`, ...);
//! * the `StateReason` of a task and the code an agent reports in `Finish`;
//! * the `error` event of a model-call stream (`cancelled`, ...);
//! * tool errors that taskd raises itself (`path_unresolvable`);
//! * the exit status of `atenia-agent` and `atenia-sandbox-exec`, which taskd
//!   reads back as `ExecMainStatus=` (ADR-0004), and of `atenia-ctl`.
//!
//! Every [`Code`] has a snake-case name and a number. **Both are stable**: a
//! code is never renumbered, renamed or reused; new codes take new numbers.
//!
//! The number is also the process exit status, so numbers stay inside the
//! range that systemd.exec(5), "Process Exit Codes", leaves to programs: it
//! assigns 0 and 1 to the C library, 2 to 7 to the LSB, 64 to 78 to the BSD
//! `sysexits.h` codes and 200 and above to systemd itself. Catalog numbers are
//! in `8..=63`; when that range is full, the next is `79..=125` (126 and above
//! are used by shells for "not executable", "not found" and signals).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::enums::UnknownValue;

/// Prefix of every AtenIA D-Bus error name.
pub const ERROR_PREFIX: &str = "org.atenia.Error";

macro_rules! catalog {
    ($( $(#[$doc:meta])* $variant:ident = ($num:literal, $name:literal, $dbus:expr), )+) => {
        /// One entry of the catalog. See the [module documentation](self).
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[non_exhaustive]
        pub enum Code {
            $( $(#[$doc])* $variant, )+
        }

        impl Code {
            /// Every code, in catalog order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The stable number, also used as the exit status.
            #[must_use]
            pub const fn number(self) -> u8 {
                match self { $(Self::$variant => $num,)+ }
            }

            /// The stable snake-case name, as written in reasons, traces and
            /// stream events.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self { $(Self::$variant => $name,)+ }
            }

            /// The last component of the D-Bus error name
            /// (`org.atenia.Error.<Name>`), for codes that are D-Bus errors.
            #[must_use]
            pub const fn dbus_name(self) -> Option<&'static str> {
                match self { $(Self::$variant => $dbus,)+ }
            }
        }
    };
}

catalog! {
    // D-Bus errors (docs/architecture/dbus/README.md, "Errors").
    /// The ID does not exist, or is not visible to the caller.
    NotFound = (8, "not_found", Some("NotFound")),
    /// The caller is not allowed to call this method on this object, or a
    /// grant does not allow this caller (`Deny(AccessDenied)`, ADR-0005).
    AccessDenied = (9, "access_denied", Some("AccessDenied")),
    /// Malformed argument, unknown option key, schema violation.
    InvalidArgument = (10, "invalid_argument", Some("InvalidArgument")),
    /// The object's state does not allow the operation.
    IllegalTransition = (11, "illegal_transition", Some("IllegalTransition")),
    /// A decision was answered for arguments other than the ones bound to it.
    BindingMismatch = (12, "binding_mismatch", Some("BindingMismatch")),
    /// Grant or decision past its expiry (also `Deny(Expired)`).
    Expired = (13, "expired", Some("Expired")),
    /// Grant revoked (also `Deny(Revoked)`).
    Revoked = (14, "revoked", Some("Revoked")),
    /// A budget dimension is used up (also `Deny(BudgetExhausted)`).
    BudgetExhausted = (15, "budget_exhausted", Some("BudgetExhausted")),
    /// A dependency (local model, provider, snapper) is not available.
    Unavailable = (16, "unavailable", Some("Unavailable")),
    /// The person's policy (for example `local-only`) forbids it.
    PolicyDenied = (17, "policy_denied", Some("PolicyDenied")),
    /// `Memory1.Forget` deleted the facts, or `Task1.Delete` the task, but
    /// the service could not yet scrub its database and write-ahead log
    /// (ADR-0015 section 8, ADR-0016): the deletion is committed, so a retry
    /// deletes nothing more, and the service repeats the scrub itself.
    ScrubPending = (18, "scrub_pending", Some("ScrubPending")),

    // Refusals of capd's check (ADR-0005, rules 2 and 3).
    /// The tool, action, path or host is not in the grant's scope.
    OutOfScope = (20, "out_of_scope", None),
    /// The path is equal to or below a protected path the grant does not name.
    ProtectedPath = (21, "protected_path", None),

    // Why capd answered `org.atenia.Error.PolicyDenied` for one uid's load
    // (ADR-0015 section 7). They are D-Bus errors, never a `deny` verdict:
    // the message of the error starts with the code's name.
    /// The uid made more calls in one second than capd allows, or has more
    /// pending approvals than capd keeps.
    RateLimited = (22, "rate_limited", None),
    /// The uid already has as many active grants as capd allows.
    TooManyGrants = (23, "too_many_grants", None),

    // Calls that taskd refuses to forward (ADR-0005 rule 5, ADR-0009).
    /// A write, create or delete path does not resolve beneath its root
    /// without links, or names a file with a second hard link.
    PathUnresolvable = (24, "path_unresolvable", None),
    /// A `ToolCall` or model call arrived while the task has a pending
    /// `action` or `escalation` decision (ADR-0015 section 6).
    DecisionPending = (25, "decision_pending", None),
    /// The person denied a call with this `args_digest` earlier in the task,
    /// so it is refused without a new decision (ADR-0015 section 6).
    DeniedByPerson = (26, "denied_by_person", None),

    // Why a task reached its state (Task1.StateReason, ADR-0004).
    /// The task's units were killed for running out of memory.
    Oom = (32, "oom", None),
    /// A model provider failed or answered with an error.
    ProviderError = (33, "provider_error", None),
    /// The person cancelled the task or the call.
    Cancelled = (34, "cancelled", None),
    /// The wall-time budget (`RuntimeMaxSec=`) was reached.
    WallTimeExceeded = (35, "wall_time_exceeded", None),
    /// The step budget is used up.
    StepsExhausted = (36, "steps_exhausted", None),
    /// The input or output token budget is used up.
    TokensExhausted = (37, "tokens_exhausted", None),
    /// The money budget is used up.
    MoneyExhausted = (38, "money_exhausted", None),
    /// taskd or the session stopped while the task ran.
    TaskdStopped = (39, "taskd_stopped", None),
    /// The person denied the task's `grant` decision.
    GrantDenied = (40, "grant_denied", None),
    /// A decision the task waited for expired.
    DecisionExpired = (41, "decision_expired", None),
    /// The two ends of an internal interface speak different protocol
    /// revisions (`TaskRuntime1.Hello`).
    ProtocolMismatch = (42, "protocol_mismatch", None),
    /// A bound grant root does not have the identity recorded in the grant
    /// (`atenia-sandbox-exec`, ADR-0004).
    RootIdentityMismatch = (43, "root_identity_mismatch", None),
    /// A protected path that must be masked in a task unit is accessible
    /// (`atenia-sandbox-exec`, ADR-0004).
    MaskNotApplied = (44, "mask_not_applied", None),
    /// The agent ended without a valid `Finish`, or exited with a status
    /// that is not in this catalog.
    AgentFailed = (45, "agent_failed", None),
    /// The plan the agent produced does not satisfy its schema.
    PlanInvalid = (46, "plan_invalid", None),
    /// A bug: an invariant of an AtenIA component did not hold.
    Internal = (47, "internal", None),
    /// The task raised more decisions than its limit allows (ADR-0015
    /// section 6).
    DecisionLimit = (48, "decision_limit", None),
    /// taskd stores no more context and trace for the task than its limit
    /// (ADR-0015 section 7).
    TraceLimit = (49, "trace_limit", None),
}

impl Code {
    /// The code with this number, if any.
    #[must_use]
    pub fn from_number(number: u8) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.number() == number)
    }

    /// The code an exit status names. `0` is success and names no code; any
    /// other status outside the catalog is [`Code::AgentFailed`], so a crash
    /// can never be read as a specific, milder reason.
    #[must_use]
    pub fn from_exit_status(status: i32) -> Option<Self> {
        if status == 0 {
            return None;
        }
        Some(
            u8::try_from(status)
                .ok()
                .and_then(Self::from_number)
                .unwrap_or(Self::AgentFailed),
        )
    }

    /// The full D-Bus error name, for codes that are D-Bus errors.
    #[must_use]
    pub fn dbus_error_name(self) -> Option<String> {
        self.dbus_name().map(|n| format!("{ERROR_PREFIX}.{n}"))
    }
}

impl FromStr for Code {
    type Err = UnknownValue;

    fn from_str(s: &str) -> Result<Self, UnknownValue> {
        Self::ALL
            .iter()
            .copied()
            .find(|c| c.name() == s)
            .ok_or_else(|| UnknownValue {
                kind: "catalog code",
                value: s.to_owned(),
            })
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl Serialize for Code {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for Code {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// The D-Bus errors of every AtenIA interface, `org.atenia.Error.<Name>`.
///
/// Each variant carries a human-readable message. Messages are for people
/// and logs; programs match the variant (or its [`Code`]). A message never
/// contains secrets or content (prompts, arguments, file contents).
///
/// The `ZBus` variant carries errors of the D-Bus layer itself, so proxies
/// return this type directly; a D-Bus error with another name (for example
/// `org.freedesktop.DBus.Error.ServiceUnknown`) arrives as `ZBus`.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.atenia.Error")]
pub enum Error {
    /// An error of the D-Bus layer, or a D-Bus error outside this catalog.
    #[zbus(error)]
    ZBus(zbus::Error),
    /// See [`Code::NotFound`].
    NotFound(String),
    /// See [`Code::AccessDenied`].
    AccessDenied(String),
    /// See [`Code::InvalidArgument`].
    InvalidArgument(String),
    /// See [`Code::IllegalTransition`].
    IllegalTransition(String),
    /// See [`Code::BindingMismatch`].
    BindingMismatch(String),
    /// See [`Code::Expired`].
    Expired(String),
    /// See [`Code::Revoked`].
    Revoked(String),
    /// See [`Code::BudgetExhausted`].
    BudgetExhausted(String),
    /// See [`Code::Unavailable`].
    Unavailable(String),
    /// See [`Code::PolicyDenied`].
    PolicyDenied(String),
    /// See [`Code::ScrubPending`].
    ScrubPending(String),
}

impl Error {
    /// The catalog code of this error; `None` for [`Error::ZBus`].
    #[must_use]
    pub fn code(&self) -> Option<Code> {
        Some(match self {
            Self::ZBus(_) => return None,
            Self::NotFound(_) => Code::NotFound,
            Self::AccessDenied(_) => Code::AccessDenied,
            Self::InvalidArgument(_) => Code::InvalidArgument,
            Self::IllegalTransition(_) => Code::IllegalTransition,
            Self::BindingMismatch(_) => Code::BindingMismatch,
            Self::Expired(_) => Code::Expired,
            Self::Revoked(_) => Code::Revoked,
            Self::BudgetExhausted(_) => Code::BudgetExhausted,
            Self::Unavailable(_) => Code::Unavailable,
            Self::PolicyDenied(_) => Code::PolicyDenied,
            Self::ScrubPending(_) => Code::ScrubPending,
        })
    }

    /// The error for a catalog code that is a D-Bus error, with `message`.
    #[must_use]
    pub fn from_code(code: Code, message: impl Into<String>) -> Option<Self> {
        let m = message.into();
        Some(match code {
            Code::NotFound => Self::NotFound(m),
            Code::AccessDenied => Self::AccessDenied(m),
            Code::InvalidArgument => Self::InvalidArgument(m),
            Code::IllegalTransition => Self::IllegalTransition(m),
            Code::BindingMismatch => Self::BindingMismatch(m),
            Code::Expired => Self::Expired(m),
            Code::Revoked => Self::Revoked(m),
            Code::BudgetExhausted => Self::BudgetExhausted(m),
            Code::Unavailable => Self::Unavailable(m),
            Code::PolicyDenied => Self::PolicyDenied(m),
            Code::ScrubPending => Self::ScrubPending(m),
            _ => return None,
        })
    }

    /// An [`Error::InvalidArgument`] from anything printable.
    pub fn invalid(message: impl fmt::Display) -> Self {
        Self::InvalidArgument(message.to_string())
    }
}

// `Display` ("<D-Bus name>: <message>") and `std::error::Error` come from the
// `DBusError` derive.

impl From<zbus::fdo::Error> for Error {
    fn from(e: zbus::fdo::Error) -> Self {
        Self::ZBus(zbus::Error::from(e))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{Code, Error};

    #[test]
    fn numbers_and_names_are_unique_and_in_range() {
        let mut numbers = HashSet::new();
        let mut names = HashSet::new();
        for &c in Code::ALL {
            assert!((8..=63).contains(&c.number()), "{c} = {}", c.number());
            assert!(
                numbers.insert(c.number()),
                "duplicate number {}",
                c.number()
            );
            assert!(names.insert(c.name()), "duplicate name {}", c.name());
            assert!(
                c.name()
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{c} is not snake case"
            );
            assert_eq!(Code::from_number(c.number()), Some(c));
            assert_eq!(c.name().parse::<Code>(), Ok(c));
        }
    }

    /// The numbers are an external contract (exit statuses, journal fields,
    /// CLI): this table is written out so that a renumbering fails here.
    #[test]
    fn numbers_are_stable() {
        let expected: &[(Code, u8)] = &[
            (Code::NotFound, 8),
            (Code::AccessDenied, 9),
            (Code::InvalidArgument, 10),
            (Code::IllegalTransition, 11),
            (Code::BindingMismatch, 12),
            (Code::Expired, 13),
            (Code::Revoked, 14),
            (Code::BudgetExhausted, 15),
            (Code::Unavailable, 16),
            (Code::PolicyDenied, 17),
            (Code::ScrubPending, 18),
            (Code::OutOfScope, 20),
            (Code::ProtectedPath, 21),
            (Code::RateLimited, 22),
            (Code::TooManyGrants, 23),
            (Code::PathUnresolvable, 24),
            (Code::DecisionPending, 25),
            (Code::DeniedByPerson, 26),
            (Code::Oom, 32),
            (Code::ProviderError, 33),
            (Code::Cancelled, 34),
            (Code::WallTimeExceeded, 35),
            (Code::StepsExhausted, 36),
            (Code::TokensExhausted, 37),
            (Code::MoneyExhausted, 38),
            (Code::TaskdStopped, 39),
            (Code::GrantDenied, 40),
            (Code::DecisionExpired, 41),
            (Code::ProtocolMismatch, 42),
            (Code::RootIdentityMismatch, 43),
            (Code::MaskNotApplied, 44),
            (Code::AgentFailed, 45),
            (Code::PlanInvalid, 46),
            (Code::Internal, 47),
            (Code::DecisionLimit, 48),
            (Code::TraceLimit, 49),
        ];
        assert_eq!(expected.len(), Code::ALL.len(), "table covers the catalog");
        for &(code, number) in expected {
            assert_eq!(code.number(), number, "{code}");
        }
    }

    #[test]
    fn exit_statuses_never_read_a_crash_as_a_mild_reason() {
        assert_eq!(Code::from_exit_status(0), None);
        assert_eq!(Code::from_exit_status(32), Some(Code::Oom));
        for status in [1, 2, 7, 64, 78, 126, 127, 139, 200, 255, 256, -1] {
            assert_eq!(
                Code::from_exit_status(status),
                Some(Code::AgentFailed),
                "{status}"
            );
        }
    }

    #[test]
    fn dbus_errors_map_both_ways() {
        let dbus: Vec<Code> = Code::ALL
            .iter()
            .copied()
            .filter(|c| c.dbus_name().is_some())
            .collect();
        assert_eq!(dbus.len(), 11, "the eleven names of the D-Bus conventions");
        for code in dbus {
            let e = Error::from_code(code, "m").unwrap();
            assert_eq!(e.code(), Some(code));
            assert_eq!(
                zbus::DBusError::name(&e).as_str(),
                code.dbus_error_name().unwrap()
            );
        }
        assert!(Error::from_code(Code::Oom, "m").is_none());
        // Memory1.md names this one for `Forget` (ADR-0015 section 8).
        assert_eq!(
            Code::ScrubPending.dbus_error_name().as_deref(),
            Some("org.atenia.Error.ScrubPending")
        );
        assert_eq!("scrub_pending".parse::<Code>(), Ok(Code::ScrubPending));
    }
}
