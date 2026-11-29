//! Grants: scope, budget, expiry and preapproved calls (ADR-0005).
//!
//! These are the types of `atenia.grant-request/1` (what taskd asks capd to
//! issue) and `atenia.grant/1` (what capd holds and returns), and of capd's
//! verdicts. The check itself is capd's (T019); this module fixes the shapes
//! and validates what can be validated without the policy: path syntax, host
//! syntax, identifier syntax, digests and expiry.
//!
//! Every collection in a scope defaults to empty, so a field that is absent
//! grants nothing (default deny, ADR-0005).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::catalog::Code;
use crate::document::{Document, RawJson};
use crate::enums::{UnknownValue, wire_enum};
use crate::id::{GrantId, TaskId};
use crate::time::Timestamp;

/// The hard cap on a grant's lifetime: 24 hours (ADR-0005).
pub const MAX_GRANT_DURATION: Duration = Duration::from_hours(24);

/// A string that breaks the syntax of one of this module's types.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid {kind} {value:?}: {why}")]
pub struct SyntaxError {
    /// What was being read, for example `"tool ID"`.
    pub kind: &'static str,
    /// The string.
    pub value: String,
    /// The rule it breaks.
    pub why: &'static str,
}

fn syntax(kind: &'static str, value: &str, why: &'static str) -> SyntaxError {
    SyntaxError {
        kind,
        value: value.to_owned(),
        why,
    }
}

/// Implements `as_str`, `FromStr`, `Display`, `TryFrom<String>`, `AsRef<str>`
/// and `From<T> for String` for a validated string newtype with a
/// `fn check(&str) -> Result<(), SyntaxError>`.
macro_rules! validated_string {
    ($name:ident) => {
        impl $name {
            /// Parses and validates the string.
            ///
            /// # Errors
            ///
            /// Returns [`SyntaxError`] naming the rule the string breaks.
            pub fn parse(s: &str) -> Result<Self, SyntaxError> {
                Self::check(s)?;
                Ok(Self(s.to_owned()))
            }

            /// The value as written on the wire.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = SyntaxError;

            fn from_str(s: &str) -> Result<Self, SyntaxError> {
                Self::parse(s)
            }
        }

        impl TryFrom<String> for $name {
            type Error = SyntaxError;

            fn try_from(s: String) -> Result<Self, SyntaxError> {
                Self::check(&s)?;
                Ok(Self(s))
            }
        }

        impl From<$name> for String {
            fn from(v: $name) -> String {
                v.0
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

/// The ID of a tool: the `id` of its manifest (ADR-0006), or one of the two
/// IDs reserved for AtenIA itself, [`ToolId::MODEL`] and [`ToolId::MEMORY`].
///
/// A tool ID is 1 to 64 characters of lower-case ASCII letters, digits, `.`,
/// `_` and `-`, starting with a letter or digit. Tool IDs name files and
/// sockets (`/run/atenia-egress/<tool>.sock`, ADR-0006), so the set is the
/// POSIX portable file name characters in lower case.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ToolId(String);

impl ToolId {
    /// The reserved tool for model calls, checked for routerd (action `call`).
    pub const MODEL: &'static str = "atenia.model";
    /// The reserved tool for memory (actions `search` and `remember`).
    pub const MEMORY: &'static str = "atenia.memory";

    fn check(s: &str) -> Result<(), SyntaxError> {
        const KIND: &str = "tool ID";
        if s.is_empty() || s.len() > 64 {
            return Err(syntax(KIND, s, "must have 1 to 64 characters"));
        }
        if !s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        }) {
            return Err(syntax(
                KIND,
                s,
                "allowed characters are a-z, 0-9, '.', '_' and '-'",
            ));
        }
        if !s.as_bytes()[0].is_ascii_alphanumeric() {
            return Err(syntax(KIND, s, "must start with a letter or digit"));
        }
        Ok(())
    }

    /// Whether this is one of the IDs reserved for AtenIA.
    #[must_use]
    pub fn is_reserved(&self) -> bool {
        self.0 == Self::MODEL || self.0 == Self::MEMORY
    }
}
validated_string!(ToolId);

/// The name of an action of a tool: the name of the MCP tool its server lists
/// (ADR-0006).
///
/// 1 to 128 characters of ASCII letters, digits, `_`, `-` and `.`, the set the
/// MCP specification recommends for tool names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ActionName(String);

impl ActionName {
    fn check(s: &str) -> Result<(), SyntaxError> {
        const KIND: &str = "action name";
        if s.is_empty() || s.len() > 128 {
            return Err(syntax(KIND, s, "must have 1 to 128 characters"));
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(syntax(
                KIND,
                s,
                "allowed characters are A-Z, a-z, 0-9, '_', '-' and '.'",
            ));
        }
        Ok(())
    }
}
validated_string!(ActionName);

/// What a grant lets a task call: one action of one tool.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capability {
    /// The tool.
    pub tool: ToolId,
    /// The action.
    pub action: ActionName,
}

/// An absolute, normalized path as capd compares it (ADR-0005, rule 3).
///
/// It starts with `/`, and has no empty components (no `//` and no trailing
/// `/` except for `/` itself), no `.` or `..` components and no NUL. Paths
/// travel in JSON documents and D-Bus strings, so they are UTF-8; a path that
/// is not valid UTF-8 cannot be granted.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct GrantPath(String);

impl GrantPath {
    fn check(s: &str) -> Result<(), SyntaxError> {
        const KIND: &str = "path";
        if !s.starts_with('/') {
            return Err(syntax(KIND, s, "must be absolute"));
        }
        if s.contains('\0') {
            return Err(syntax(KIND, s, "must not contain NUL"));
        }
        if s == "/" {
            return Ok(());
        }
        for component in s[1..].split('/') {
            match component {
                "" => return Err(syntax(KIND, s, "must not have empty components")),
                "." | ".." => return Err(syntax(KIND, s, "must not have '.' or '..' components")),
                _ => {}
            }
        }
        Ok(())
    }

    /// The components after the leading `/`; none for `/`.
    pub fn components(&self) -> impl Iterator<Item = &str> {
        self.0[1..].split('/').filter(|c| !c.is_empty())
    }

    /// Whether `self` is `other` or one of its ancestors, compared component
    /// by component (so `/home/a` is not a prefix of `/home/ab`).
    #[must_use]
    pub fn is_prefix_of(&self, other: &Self) -> bool {
        let mut theirs = other.components();
        self.components().all(|c| theirs.next() == Some(c))
    }
}
validated_string!(GrantPath);

wire_enum! {
    /// One kind of access to a path.
    #[derive(PartialOrd, Ord)]
    pub enum Access ("access") {
        /// Read the file or list the directory.
        Read = "read",
        /// Change an existing file.
        Write = "write",
        /// Create a new entry.
        Create = "create",
        /// Remove an entry.
        Delete = "delete",
    }
}

impl Access {
    /// Whether this access changes the file system (`write`, `create`,
    /// `delete`), which makes the call's class at least
    /// `reversible_if_undo` (ADR-0005 rule 5).
    #[must_use]
    pub const fn changes_files(self) -> bool {
        !matches!(self, Self::Read)
    }
}

/// A non-empty set of [`Access`]; in JSON a sorted array without duplicates,
/// for example `["read", "write"]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccessSet(u8);

/// An access list that is empty or repeats a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AccessSetError {
    /// The list is empty: an entry that grants nothing is a mistake.
    #[error("an access set must not be empty")]
    Empty,
    /// The list names an access twice.
    #[error("access {0} is listed twice")]
    Duplicate(Access),
}

impl AccessSet {
    const fn bit(a: Access) -> u8 {
        match a {
            Access::Read => 1,
            Access::Write => 2,
            Access::Create => 4,
            Access::Delete => 8,
        }
    }

    /// The set of the listed accesses.
    ///
    /// # Errors
    ///
    /// Returns [`AccessSetError`] for an empty list or a duplicate.
    pub fn new(list: &[Access]) -> Result<Self, AccessSetError> {
        let mut bits = 0;
        for &a in list {
            if bits & Self::bit(a) != 0 {
                return Err(AccessSetError::Duplicate(a));
            }
            bits |= Self::bit(a);
        }
        if bits == 0 {
            return Err(AccessSetError::Empty);
        }
        Ok(Self(bits))
    }

    /// Whether the set contains `a`.
    #[must_use]
    pub const fn contains(self, a: Access) -> bool {
        self.0 & Self::bit(a) != 0
    }

    /// The accesses in the set, in the order of [`Access::ALL`].
    pub fn iter(self) -> impl Iterator<Item = Access> {
        Access::ALL
            .iter()
            .copied()
            .filter(move |&a| self.contains(a))
    }
}

impl Serialize for AccessSet {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

impl<'de> Deserialize<'de> for AccessSet {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let list = Vec::<Access>::deserialize(d)?;
        Self::new(&list).map_err(serde::de::Error::custom)
    }
}

/// A path in a grant, with the identity taskd recorded when it resolved it
/// without following links (ADR-0005, "Grant paths are resolved without
/// following links").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathScope {
    /// The path.
    pub path: GrantPath,
    /// What the task may do there.
    pub access: AccessSet,
    /// Whether the entry also covers everything below the path.
    pub recursive: bool,
    /// `st_dev` of the resolved root.
    pub dev: u64,
    /// `st_ino` of the resolved root.
    pub ino: u64,
    /// Mount ID of the resolved root (`statx`, `STATX_MNT_ID`).
    pub mount_id: u64,
}

/// A directory the person declared public (ADR-0005 `scope.public`,
/// ADR-0012).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicDir {
    /// The directory.
    pub path: GrantPath,
    /// `st_dev` of the resolved directory.
    pub dev: u64,
    /// `st_ino` of the resolved directory.
    pub ino: u64,
}

/// A host in a grant (ADR-0005 rule 3): an exact host name, `*.` followed by
/// a host name for its subdomains only, or a literal IP address.
///
/// **Names** are lower case, at most 253 characters, made of labels of 1 to
/// 63 letters, digits and hyphens that do not start or end with a hyphen
/// (RFC 1123, section 2.1). The last label must start with a letter. RFC 1123
/// section 2.1 relies on the top-level label being alphabetic to tell names
/// from dotted-decimal addresses, and RFC 3696 section 2 forbids an
/// all-numeric top-level label; requiring a letter first also refuses
/// strings that resolvers read as numbers in other forms, which
/// `inet_aton(3)` accepts (`2130706433`, `127.1`, `0x7f.1`, `010.0.0.1` are
/// all addresses there, and `0x7f` is one too). An internationalized name is
/// written in its A-label (`xn--`) form, whose top-level label starts with
/// `x`.
///
/// **Literal addresses** exist because ADR-0006 lets a grant name an address
/// that the egress proxy would otherwise refuse ("unless the grant names that
/// address literally"). A literal is accepted only in the one form that
/// [`std::net::Ipv4Addr`] or [`std::net::Ipv6Addr`] writes it (dotted
/// decimal without leading zeros; RFC 5952 lower case for IPv6, without
/// brackets or a zone, since the port is a field of its own). A literal is
/// never the base of a `*.` pattern. [`HostPattern::address`] tells literals
/// apart, so a decision can present them as addresses. This type fixes only
/// the syntax, which is the canonical form ADR-0015 section 3 requires. That
/// section decides the rest, which capd applies at `Issue`: loopback,
/// unspecified, link-local, multicast and broadcast literals are refused,
/// other literals outside the egress proxy's global-unicast allow-list need
/// polkit and carry a fixed label in the `grant` decision, and an
/// IPv4-mapped, IPv4-compatible or NAT64 address is classified by the IPv4
/// address it embeds.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HostPattern(String);

impl HostPattern {
    fn check(s: &str) -> Result<(), SyntaxError> {
        const KIND: &str = "host";
        if let Some(name) = s.strip_prefix("*.") {
            return Self::check_name(s, name);
        }
        if s.contains(':') {
            return match s.parse::<Ipv6Addr>() {
                Ok(addr) if addr.to_string() == s => Ok(()),
                _ => Err(syntax(
                    KIND,
                    s,
                    "an IPv6 address is written in its RFC 5952 form, without brackets",
                )),
            };
        }
        // The text must be the address's canonical form. `Ipv4Addr` already
        // refuses short, octal and hexadecimal forms; the comparison keeps
        // the rule if its parser ever accepts more. Anything else that looks
        // numeric is refused as a name below.
        if let Ok(addr) = s.parse::<Ipv4Addr>()
            && addr.to_string() == s
        {
            return Ok(());
        }
        Self::check_name(s, s)
    }

    /// Checks `name`, the host name part of the pattern `s`.
    fn check_name(s: &str, name: &str) -> Result<(), SyntaxError> {
        const KIND: &str = "host";
        if name.is_empty() || name.len() > 253 {
            return Err(syntax(KIND, s, "a name has 1 to 253 characters"));
        }
        for label in name.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(syntax(KIND, s, "a label has 1 to 63 characters"));
            }
            if !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(syntax(KIND, s, "allowed characters are a-z, 0-9 and '-'"));
            }
            if label.starts_with('-') || label.ends_with('-') {
                return Err(syntax(KIND, s, "a label does not start or end with '-'"));
            }
        }
        let last = name.rsplit('.').next().unwrap_or(name);
        if !last.starts_with(|c: char| c.is_ascii_lowercase()) {
            return Err(syntax(
                KIND,
                s,
                "the last label of a name starts with a letter; an address is written in its canonical form, and never after '*.'",
            ));
        }
        Ok(())
    }

    /// Whether the pattern is `*.` followed by a name.
    #[must_use]
    pub fn is_wildcard(&self) -> bool {
        self.0.starts_with("*.")
    }

    /// The address, if the pattern is a literal IP address.
    #[must_use]
    pub fn address(&self) -> Option<IpAddr> {
        if self.is_wildcard() {
            return None;
        }
        self.0.parse().ok()
    }

    /// Whether `host` matches: equal to an exact pattern, or a proper
    /// subdomain of a `*.` pattern's name. `host` must be in the same form as
    /// patterns are: a lower-case name, or an address in its canonical form
    /// without brackets. A `host` that the pattern syntax could not contain
    /// as an exact host (an empty label, a trailing dot, a character outside
    /// `a-z`, `0-9` and `-`, a non-canonical address, a `*.` prefix) matches
    /// nothing (follow-up #47).
    #[must_use]
    pub fn matches(&self, host: &str) -> bool {
        if host.starts_with("*.") || Self::check(host).is_err() {
            return false;
        }
        match self.0.strip_prefix("*.") {
            Some(base) => host
                .strip_suffix(base)
                .is_some_and(|rest| rest.len() > 1 && rest.ends_with('.')),
            None => self.0 == host,
        }
    }
}
validated_string!(HostPattern);

wire_enum! {
    /// The scheme of a host entry. Only HTTPS is allowed (ADR-0005).
    #[derive(Default)]
    pub enum Scheme ("scheme") {
        /// HTTPS.
        #[default]
        Https = "https",
    }
}

const fn default_port() -> u16 {
    443
}

/// A host a task's network tools may reach through the egress proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostScope {
    /// The host or `*.` pattern.
    pub host: HostPattern,
    /// The port; 443 when absent.
    #[serde(default = "default_port")]
    pub port: u16,
    /// The scheme; always `https`.
    #[serde(default)]
    pub scheme: Scheme,
    /// The tools that may reach it; absent means every tool in scope whose
    /// manifest has `network = "proxy"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<Vec<ToolId>>,
}

/// The actions of one tool that a grant allows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolScope {
    /// The tool.
    pub tool: ToolId,
    /// Its allowed actions.
    pub actions: Vec<ActionName>,
}

wire_enum! {
    /// Whether model calls may go to a remote provider.
    #[derive(Default)]
    pub enum RemotePolicy ("remote policy") {
        /// Local model only. The default.
        #[default]
        Deny = "deny",
        /// Remote providers allowed, subject to the privacy mode (ADR-0007).
        Allow = "allow",
    }
}

/// The model part of a scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelScope {
    /// Whether remote providers are allowed.
    #[serde(default)]
    pub remote: RemotePolicy,
}

/// The memory part of a scope (`atenia.memory`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryScope {
    /// Action `search` allowed.
    #[serde(default)]
    pub read: bool,
    /// Action `remember` allowed.
    #[serde(default)]
    pub write: bool,
}

/// What a grant allows. Absent fields grant nothing.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    /// Paths with their access.
    #[serde(default)]
    pub paths: Vec<PathScope>,
    /// Directories the person declared public that overlap the paths.
    #[serde(default)]
    pub public: Vec<PublicDir>,
    /// Hosts for the egress proxy.
    #[serde(default)]
    pub hosts: Vec<HostScope>,
    /// Tools and their actions.
    #[serde(default)]
    pub tools: Vec<ToolScope>,
    /// Model calls.
    #[serde(default)]
    pub model: ModelScope,
    /// Memory.
    #[serde(default)]
    pub memory: MemoryScope,
    /// polkit action IDs of privileged scopes.
    #[serde(default)]
    pub privileged: Vec<String>,
}

impl Scope {
    /// Whether `tool` and `action` are in scope (ADR-0005 rule 2). The two
    /// reserved tools are answered from `model` and `memory`.
    #[must_use]
    pub fn allows(&self, capability: &Capability) -> bool {
        match capability.tool.as_str() {
            ToolId::MODEL => capability.action.as_str() == "call",
            ToolId::MEMORY => match capability.action.as_str() {
                "search" => self.memory.read,
                "remember" => self.memory.write,
                _ => false,
            },
            _ => self
                .tools
                .iter()
                .any(|t| t.tool == capability.tool && t.actions.contains(&capability.action)),
        }
    }
}

/// An ISO 4217 currency code: three upper-case ASCII letters. Whether the
/// code is assigned is not checked.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Currency(String);

impl Currency {
    fn check(s: &str) -> Result<(), SyntaxError> {
        if s.len() == 3 && s.bytes().all(|b| b.is_ascii_uppercase()) {
            Ok(())
        } else {
            Err(syntax(
                "currency",
                s,
                "an ISO 4217 code is three letters A-Z",
            ))
        }
    }
}
validated_string!(Currency);

/// An amount of money in micro-units of a currency.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Money {
    /// Millionths of one unit of the currency.
    pub micros: u64,
    /// The currency.
    pub currency: Currency,
}

/// The limits of a grant (ADR-0005). Every dimension is stated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Budget {
    /// Tool calls.
    pub steps: u32,
    /// Model input tokens.
    pub input_tokens: u64,
    /// Model output tokens.
    pub output_tokens: u64,
    /// Money for remote model calls.
    pub money: Money,
    /// Wall time, summed over active periods (ADR-0004).
    pub wall_seconds: u32,
    /// `MemoryMax=` of the task slice.
    pub memory_max_bytes: u64,
    /// `CPUQuota=` of the task slice, in percent of one CPU.
    pub cpu_quota_percent: u32,
    /// `TasksMax=` of the task slice.
    pub tasks_max: u32,
}

/// What a task has used of the dimensions a budget counts. The systemd
/// limits (memory, CPU, tasks) are enforced by the kernel, not counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    /// Tool calls allowed so far.
    #[serde(default)]
    pub steps: u32,
    /// Model input tokens.
    #[serde(default)]
    pub input_tokens: u64,
    /// Model output tokens.
    #[serde(default)]
    pub output_tokens: u64,
    /// Money spent, in micro-units of the budget's currency.
    #[serde(default)]
    pub money_micros: u64,
    /// Wall time of active periods.
    #[serde(default)]
    pub wall_seconds: u32,
}

impl Budget {
    /// The first dimension `usage` has used up, as the catalog code of the
    /// task's state reason: steps, then tokens, then money, then wall time.
    #[must_use]
    pub fn exhausted(&self, usage: &Usage) -> Option<Code> {
        if usage.steps >= self.steps {
            Some(Code::StepsExhausted)
        } else if usage.input_tokens >= self.input_tokens
            || usage.output_tokens >= self.output_tokens
        {
            Some(Code::TokensExhausted)
        } else if usage.money_micros >= self.money.micros {
            Some(Code::MoneyExhausted)
        } else if usage.wall_seconds >= self.wall_seconds {
            Some(Code::WallTimeExceeded)
        } else {
            None
        }
    }
}

/// When a requested grant ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Expiry {
    /// At the end of the task, when taskd revokes it, and at the latest after
    /// the cap.
    TaskEnd,
    /// At this time, and at the latest after the cap.
    At(Timestamp),
}

/// A requested expiry that is not after the issue time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a grant must expire after it is issued")]
pub struct ExpiryInPast;

impl Expiry {
    /// The absolute expiry capd stores: the requested time or `issued_at +
    /// cap`, whichever is earlier, where `cap` is never above
    /// [`MAX_GRANT_DURATION`] (the administrator may lower it).
    ///
    /// # Errors
    ///
    /// Returns [`ExpiryInPast`] if the requested time is not after
    /// `issued_at`.
    pub fn resolve(self, issued_at: Timestamp, cap: Duration) -> Result<Timestamp, ExpiryInPast> {
        let cap = cap.min(MAX_GRANT_DURATION);
        let latest = issued_at.checked_add(cap).ok_or(ExpiryInPast)?;
        match self {
            Self::TaskEnd => Ok(latest),
            Self::At(t) if t <= issued_at => Err(ExpiryInPast),
            Self::At(t) => Ok(t.min(latest)),
        }
    }
}

wire_enum! {
    /// The state of a grant.
    pub enum GrantState ("grant state") {
        /// Usable.
        Active = "active",
        /// Revoked by its owner or by taskd. Final.
        Revoked = "revoked",
        /// Past `expires_at`. Final.
        Expired = "expired",
        /// A budget dimension is used up. Final.
        Exhausted = "exhausted",
    }
}

impl GrantState {
    /// Whether the state is final. Only `active` is not: a grant never
    /// becomes usable again (grants only shrink, ADR-0005).
    #[must_use]
    pub const fn is_final(self) -> bool {
        !matches!(self, Self::Active)
    }

    /// Whether `self` may become `to`: only from `active` to a final state.
    #[must_use]
    pub const fn can_transition_to(self, to: Self) -> bool {
        matches!(self, Self::Active) && to.is_final()
    }
}

/// A SHA-256 digest, written as 64 lower-case hexadecimal digits.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Sha256Digest(String);

impl Sha256Digest {
    fn check(s: &str) -> Result<(), SyntaxError> {
        if s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            Ok(())
        } else {
            Err(syntax(
                "SHA-256 digest",
                s,
                "64 lower-case hexadecimal digits",
            ))
        }
    }
}
validated_string!(Sha256Digest);

/// The arguments of a call: a JSON object, held as the text that was sent.
///
/// Only JSON syntax and that the value is an object are checked. Repeated
/// member names, integers beyond ±(2⁵³−1) and deep nesting are kept as
/// written, so capd's strict I-JSON parser sees exactly these bytes and
/// refuses them (`Capabilities1.md`, `Check` and `Issue`); nothing between
/// the sender and capd merges or rounds them. See [`RawJson`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Arguments(RawJson);

/// Text that cannot be [`Arguments`]. The message never quotes the text,
/// which may hold the person's data.
#[derive(Debug, thiserror::Error)]
pub enum ArgumentsError {
    /// The text is not JSON.
    #[error("tool arguments are not JSON: {0}")]
    NotJson(#[from] serde_json::Error),
    /// The text is JSON but not an object.
    #[error("tool arguments must be a JSON object")]
    NotAnObject,
}

impl Arguments {
    /// Keeps `text`, which must be one JSON object.
    ///
    /// # Errors
    ///
    /// Returns [`ArgumentsError`] if `text` is not JSON or not an object.
    pub fn from_json(text: &str) -> Result<Self, ArgumentsError> {
        Self::try_from(RawJson::from_json(text)?)
    }

    /// The arguments as the JSON text that was sent.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl TryFrom<RawJson> for Arguments {
    type Error = ArgumentsError;

    fn try_from(raw: RawJson) -> Result<Self, ArgumentsError> {
        if raw.is_object() {
            Ok(Self(raw))
        } else {
            Err(ArgumentsError::NotAnObject)
        }
    }
}

impl<'de> Deserialize<'de> for Arguments {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawJson::deserialize(deserializer)?;
        Self::try_from(raw).map_err(serde::de::Error::custom)
    }
}

const fn one() -> u32 {
    1
}

/// A call the person approves in advance, as taskd requests it: the full
/// call, never a digest (ADR-0005).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreapprovedRequest {
    /// The tool.
    pub tool: ToolId,
    /// The action.
    pub action: ActionName,
    /// The exact arguments.
    pub arguments: Arguments,
    /// How many times it may run; 1 when absent.
    #[serde(default = "one")]
    pub uses: u32,
}

/// A preapproved call as capd holds it, with the digest capd computed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preapproved {
    /// The tool.
    pub tool: ToolId,
    /// The action.
    pub action: ActionName,
    /// The canonical arguments.
    pub arguments: Arguments,
    /// Uses left.
    pub uses: u32,
    /// SHA-256 of the canonical `{grant_id, tool, action, arguments}`.
    pub args_digest: Sha256Digest,
}

/// A pre snapshot taskd took (ADR-0009).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    /// The snapper configuration.
    pub config: String,
    /// The subvolume path it covers.
    pub path: GrantPath,
    /// Paths below it that the snapshot does not cover.
    #[serde(default)]
    pub excluded: Vec<GrantPath>,
}

/// What can undo the task's file changes (ADR-0005 `undo`, ADR-0009).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UndoCoverage {
    /// Pre snapshots.
    #[serde(default)]
    pub snapshots: Vec<Snapshot>,
    /// Roots taskd journals.
    #[serde(default)]
    pub journal: Vec<GrantPath>,
}

/// Protected paths that taskd adds at `Issue` (ADR-0005, "Protected paths",
/// tier 2: "taskd adds at `Issue` the person's actual XDG directories when
/// they are not the defaults, and the targets of any symbolic links the
/// person set up for protected entries").
///
/// capd always protects the defaults itself, from the owner's home directory
/// in the user database, so these fields can only add protection. A base
/// directory named here is protected as a whole (tier 2), and AtenIA's own
/// directory inside it (`<dir>/atenia`, except in the cache directory) can
/// never be granted (tier 1).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedAdditions {
    /// `$XDG_CONFIG_HOME`, when it is not `~/.config`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xdg_config_home: Option<GrantPath>,
    /// `$XDG_DATA_HOME`, when it is not `~/.local/share`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xdg_data_home: Option<GrantPath>,
    /// `$XDG_STATE_HOME`, when it is not `~/.local/state`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xdg_state_home: Option<GrantPath>,
    /// `$XDG_CACHE_HOME`, when it is not `~/.cache`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xdg_cache_home: Option<GrantPath>,
    /// Further paths protected like tier-2 entries, such as the targets of
    /// links the person made for `~/.config` or `~/.bashrc`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<GrantPath>,
}

impl ProtectedAdditions {
    /// Whether nothing is added.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

/// What taskd asks capd to issue (`atenia.grant-request/1`,
/// `Capabilities1.Issue`). It has no grant ID and no digest: capd assigns
/// and computes both.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantRequest {
    /// What the grant allows.
    pub scope: Scope,
    /// Its limits.
    pub budget: Budget,
    /// When it ends.
    pub expiry: Expiry,
    /// Calls approved in advance.
    #[serde(default)]
    pub preapproved: Vec<PreapprovedRequest>,
    /// Undo coverage.
    #[serde(default)]
    pub undo: UndoCoverage,
    /// Protected paths taskd adds (ADR-0005 tier 2); absent adds nothing.
    /// Boxed because a plan embeds the request in a trace payload, and the
    /// payload enum keeps its variants close in size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected: Option<Box<ProtectedAdditions>>,
}

impl GrantRequest {
    /// What taskd adds to the protected paths; nothing when absent.
    #[must_use]
    pub fn protected_additions(&self) -> ProtectedAdditions {
        self.protected.as_deref().cloned().unwrap_or_default()
    }
}

impl Document for GrantRequest {
    const SCHEMA: &'static str = "atenia.grant-request/1";
}

/// A grant as capd holds it and returns it (`atenia.grant/1`,
/// `Capabilities1.Get`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    /// Grant ID.
    pub id: GrantId,
    /// The task it was issued for.
    pub task_id: TaskId,
    /// The person the task runs for.
    pub owner_uid: u32,
    /// When it was issued.
    pub issued_at: Timestamp,
    /// When it expires.
    pub expires_at: Timestamp,
    /// Its state.
    pub state: GrantState,
    /// What it allows.
    pub scope: Scope,
    /// Its limits.
    pub budget: Budget,
    /// What has been used.
    #[serde(default)]
    pub usage: Usage,
    /// Calls approved in advance, with their remaining uses.
    #[serde(default)]
    pub preapproved: Vec<Preapproved>,
    /// Undo coverage.
    #[serde(default)]
    pub undo: UndoCoverage,
}

impl Document for Grant {
    const SCHEMA: &'static str = "atenia.grant/1";
}

wire_enum! {
    /// Why capd answered `needs_decision` (ADR-0005 rule 6).
    #[derive(PartialOrd, Ord)]
    pub enum NeedsDecisionReason ("decision reason of a check") {
        /// Irreversible without an exact match.
        Irreversible = "irreversible",
        /// Egress-capable, private, below `user` integrity.
        PrivateEgress = "private_egress",
        /// Writes private data into a public directory.
        Declassify = "declassify",
    }
}

/// The codes a `deny` verdict may carry (ADR-0005 rules 1 to 4).
pub const DENY_REASONS: &[Code] = &[
    Code::AccessDenied,
    Code::Expired,
    Code::Revoked,
    Code::OutOfScope,
    Code::ProtectedPath,
    Code::BudgetExhausted,
];

wire_enum! {
    /// The verdict of `Capabilities1.Check`, as a string.
    pub enum VerdictKind ("verdict") {
        /// The call may run.
        Allow = "allow",
        /// The call is refused.
        Deny = "deny",
        /// The call needs the person.
        NeedsDecision = "needs_decision",
    }
}

/// The verdict of one check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case", deny_unknown_fields)]
pub enum Verdict {
    /// The call may run.
    Allow {
        /// Whether this `allow` consumed an exact match (ADR-0005 rules 6
        /// and 7): a recorded approval or one use of a `preapproved` entry
        /// for this digest. taskd needs it for ADR-0015 section 1: an
        /// `allow` without an exact match whose directories hold a
        /// repository or a direnv file is not forwarded but raised with
        /// `Capabilities1.Escalate`.
        exact_match: bool,
    },
    /// The call is refused for `reason`, one of [`DENY_REASONS`].
    Deny {
        /// The catalog code.
        reason: Code,
    },
    /// The call needs a decision, for every reason that applies.
    NeedsDecision {
        /// The reasons, sorted, without duplicates, never empty.
        reasons: Vec<NeedsDecisionReason>,
    },
}

/// A verdict that breaks the rules of [`Verdict::from_wire`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerdictError {
    /// A string is not a known value.
    #[error(transparent)]
    Unknown(#[from] UnknownValue),
    /// The fields do not fit the verdict.
    #[error("inconsistent verdict: {0}")]
    Inconsistent(&'static str),
}

impl Verdict {
    /// The kind of verdict.
    #[must_use]
    pub const fn kind(&self) -> VerdictKind {
        match self {
            Self::Allow { .. } => VerdictKind::Allow,
            Self::Deny { .. } => VerdictKind::Deny,
            Self::NeedsDecision { .. } => VerdictKind::NeedsDecision,
        }
    }

    /// Whether the verdict is an `allow` that consumed an exact match.
    #[must_use]
    pub const fn exact_match(&self) -> bool {
        matches!(self, Self::Allow { exact_match: true })
    }

    /// The `(verdict, reason, reasons, exact_match)` arguments of `Check`.
    #[must_use]
    pub fn to_wire(&self) -> (String, String, Vec<String>, bool) {
        let reason = match self {
            Self::Deny { reason } => reason.name().to_owned(),
            _ => String::new(),
        };
        let reasons = match self {
            Self::NeedsDecision { reasons } => {
                reasons.iter().map(|r| r.as_str().to_owned()).collect()
            }
            _ => Vec::new(),
        };
        (
            self.kind().as_str().to_owned(),
            reason,
            reasons,
            self.exact_match(),
        )
    }

    /// Reads the `(verdict, reason, reasons, exact_match)` arguments of
    /// `Check`.
    ///
    /// # Errors
    ///
    /// Returns [`VerdictError`] for unknown strings, a `deny` without one of
    /// [`DENY_REASONS`], a `needs_decision` without reasons or with
    /// duplicates, reasons on a verdict that has none, or `exact_match` set
    /// on anything but `allow`.
    pub fn from_wire(
        verdict: &str,
        reason: &str,
        reasons: &[String],
        exact_match: bool,
    ) -> Result<Self, VerdictError> {
        let kind: VerdictKind = verdict.parse()?;
        if exact_match && kind != VerdictKind::Allow {
            return Err(VerdictError::Inconsistent(
                "only an allow consumes an exact match",
            ));
        }
        match kind {
            VerdictKind::Allow => {
                if !reason.is_empty() || !reasons.is_empty() {
                    return Err(VerdictError::Inconsistent("allow carries no reason"));
                }
                Ok(Self::Allow { exact_match })
            }
            VerdictKind::Deny => {
                if !reasons.is_empty() {
                    return Err(VerdictError::Inconsistent("deny carries one reason"));
                }
                let code: Code = reason.parse()?;
                if !DENY_REASONS.contains(&code) {
                    return Err(VerdictError::Inconsistent("not a reason for deny"));
                }
                Ok(Self::Deny { reason: code })
            }
            VerdictKind::NeedsDecision => {
                if !reason.is_empty() {
                    return Err(VerdictError::Inconsistent("needs_decision carries reasons"));
                }
                let mut list = reasons
                    .iter()
                    .map(|r| r.parse())
                    .collect::<Result<Vec<NeedsDecisionReason>, _>>()?;
                let n = list.len();
                list.sort();
                list.dedup();
                if list.is_empty() || list.len() != n {
                    return Err(VerdictError::Inconsistent(
                        "needs_decision has distinct reasons, at least one",
                    ));
                }
                Ok(Self::NeedsDecision { reasons: list })
            }
        }
    }
}

wire_enum! {
    /// Why taskd raises an `allow` to a decision
    /// (`Capabilities1.Escalate`, ADR-0015 section 1).
    #[derive(PartialOrd, Ord)]
    pub enum CheckEscalationReason ("escalation reason of a check") {
        /// A directory among the call's paths holds an entry named `.git`,
        /// `.envrc` or `.direnv` at some depth, or more entries than the
        /// walk's limit, and the call writes or creates something.
        RepositoryInSubtree = "repository_in_subtree",
    }
}

impl CheckEscalationReason {
    /// The reason of the `needs_decision` that the escalated check becomes.
    /// Each reason is irreversible in ADR-0015 section 1.
    #[must_use]
    pub const fn decision_reason(self) -> NeedsDecisionReason {
        match self {
            Self::RepositoryInSubtree => NeedsDecisionReason::Irreversible,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        Access, AccessSet, AccessSetError, ActionName, Capability, CheckEscalationReason, Expiry,
        ExpiryInPast, GrantPath, GrantState, HostPattern, MAX_GRANT_DURATION, MemoryScope,
        NeedsDecisionReason, Scope, Sha256Digest, ToolId, ToolScope, Verdict,
    };
    use crate::catalog::Code;
    use crate::time::Timestamp;

    #[test]
    fn paths_are_absolute_and_normalized() {
        for ok in ["/", "/home/a", "/home/a/.config", "/a b/ñ"] {
            assert!(GrantPath::parse(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "home",
            "/home/",
            "//home",
            "/home//a",
            "/home/./a",
            "/home/../etc",
            "/a\0b",
        ] {
            assert!(GrantPath::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn prefixes_end_at_component_boundaries() {
        let p = |s| GrantPath::parse(s).unwrap();
        assert!(p("/home/a").is_prefix_of(&p("/home/a")));
        assert!(p("/home/a").is_prefix_of(&p("/home/a/b")));
        assert!(!p("/home/a").is_prefix_of(&p("/home/ab")));
        assert!(!p("/home/a/b").is_prefix_of(&p("/home/a")));
        assert!(p("/").is_prefix_of(&p("/etc")));
    }

    #[test]
    fn access_sets_reject_empty_and_duplicates() {
        assert_eq!(AccessSet::new(&[]), Err(AccessSetError::Empty));
        assert_eq!(
            AccessSet::new(&[Access::Read, Access::Read]),
            Err(AccessSetError::Duplicate(Access::Read))
        );
        let s = AccessSet::new(&[Access::Delete, Access::Read]).unwrap();
        assert_eq!(serde_json::to_string(&s).unwrap(), r#"["read","delete"]"#);
        assert!(s.contains(Access::Delete) && !s.contains(Access::Write));
        assert!(serde_json::from_str::<AccessSet>("[]").is_err());
    }

    #[test]
    fn host_patterns() {
        for ok in [
            "example.org",
            "*.example.org",
            "a-b.c1.example",
            "xn--bcher-kva.example",
        ] {
            assert!(HostPattern::parse(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "*.",
            "Example.org",
            "-a.org",
            "a-.org",
            "a..org",
            "*.*.org",
            "a.org.",
            "a_b.org",
            "[::1]",
        ] {
            assert!(HostPattern::parse(bad).is_err(), "{bad:?}");
        }
        let w = HostPattern::parse("*.example.org").unwrap();
        assert!(w.matches("api.example.org"));
        assert!(w.matches("a.b.example.org"));
        assert!(!w.matches("example.org"), "subdomains only");
        assert!(!w.matches("badexample.org"));
        let e = HostPattern::parse("example.org").unwrap();
        assert!(e.matches("example.org") && !e.matches("api.example.org"));
        assert_eq!(e.address(), None);
        assert_eq!(w.address(), None);
    }

    #[test]
    fn numeric_looking_names_are_refused() {
        // Each of these is an address for inet_aton(3), or has an
        // all-numeric top-level label (RFC 1123 section 2.1, RFC 3696
        // section 2), and none is a canonical address.
        for bad in [
            "127.1",
            "2130706433",
            "0x7f",
            "0x7f.1",
            "0x7f.0.0.1",
            "010.0.0.1",
            "127.0.0.01",
            "1.2.3.4.5",
            "256.0.0.1",
            "a.1",
            "example.123",
            "example.0x10",
            "1e3",
        ] {
            assert!(HostPattern::parse(bad).is_err(), "{bad:?}");
        }
        // Digits are fine anywhere but at the start of the last label.
        for ok in [
            "1.example.org",
            "123.example",
            "a1.b2.example",
            "example.x1",
        ] {
            assert!(HostPattern::parse(ok).is_ok(), "{ok}");
        }
    }

    #[test]
    fn literal_addresses_only_in_canonical_form_and_never_under_a_wildcard() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        for (ok, addr) in [
            ("127.0.0.1", IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ("10.0.0.5", IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))),
            ("::1", IpAddr::V6(Ipv6Addr::LOCALHOST)),
            (
                "2001:db8::1",
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            ),
            (
                "::ffff:127.0.0.1",
                IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
            ),
        ] {
            let p = HostPattern::parse(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
            assert_eq!(p.address(), Some(addr), "{ok}");
            assert!(!p.is_wildcard());
            assert!(p.matches(ok));
        }
        for bad in [
            // Not the canonical form.
            "[::1]",
            "::0001",
            "0:0:0:0:0:0:0:1",
            "2001:DB8::1",
            "2001:db8:0:0:0:0:0:1",
            "fe80::1%eth0",
            "::ffff:7f00:1",
            // A wildcard over an address.
            "*.0.0.1",
            "*.127.0.0.1",
            "*.::1",
            "*.1",
        ] {
            assert!(HostPattern::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn matches_refuses_hosts_the_pattern_syntax_cannot_contain() {
        let wild = HostPattern::parse("*.example.org").unwrap();
        let exact = HostPattern::parse("example.org").unwrap();
        for good in ["a.example.org", "a.b.example.org", "x-1.example.org"] {
            assert!(wild.matches(good), "{good}");
        }
        assert!(exact.matches("example.org"));
        for bad in [
            "..example.org",
            "a/.example.org",
            "a..example.org",
            ".example.org",
            "a.example.org.",
            "A.example.org",
            "a b.example.org",
            "*.a.example.org",
            "-a.example.org",
            "",
        ] {
            assert!(!wild.matches(bad), "{bad:?}");
        }
        assert!(!exact.matches("example.org."));
        assert!(!exact.matches("*.example.org"));
        assert!(!wild.matches("example.org"));
        let addr = HostPattern::parse("2001:db8::1").unwrap();
        assert!(addr.matches("2001:db8::1"));
        assert!(!addr.matches("2001:db8:0:0:0:0:0:1"));
    }

    #[test]
    fn identifiers_and_digests() {
        assert!(ToolId::parse("fs").is_ok());
        assert!(ToolId::parse(ToolId::MODEL).unwrap().is_reserved());
        for bad in ["", "Fs", ".fs", "f/s", "f s", &"a".repeat(65)] {
            assert!(ToolId::parse(bad).is_err(), "{bad:?}");
        }
        assert!(ActionName::parse("read_file.v2-x").is_ok());
        assert!(ActionName::parse("read file").is_err());
        assert!(Sha256Digest::parse(&"a1".repeat(32)).is_ok());
        assert!(Sha256Digest::parse(&"A1".repeat(32)).is_err());
        assert!(Sha256Digest::parse("abc").is_err());
    }

    #[test]
    fn reserved_tools_follow_model_and_memory_scope() {
        let cap = |t: &str, a: &str| Capability {
            tool: ToolId::parse(t).unwrap(),
            action: ActionName::parse(a).unwrap(),
        };
        let mut scope = Scope {
            tools: vec![ToolScope {
                tool: ToolId::parse("fs").unwrap(),
                actions: vec![ActionName::parse("read").unwrap()],
            }],
            ..Scope::default()
        };
        assert!(scope.allows(&cap("fs", "read")));
        assert!(!scope.allows(&cap("fs", "delete")));
        assert!(!scope.allows(&cap("web", "read")));
        assert!(!scope.allows(&cap(ToolId::MEMORY, "search")));
        scope.memory = MemoryScope {
            read: true,
            write: false,
        };
        assert!(scope.allows(&cap(ToolId::MEMORY, "search")));
        assert!(!scope.allows(&cap(ToolId::MEMORY, "remember")));
        assert!(scope.allows(&cap(ToolId::MODEL, "call")));
        assert!(!scope.allows(&cap(ToolId::MODEL, "other")));
    }

    #[test]
    fn expiry_is_capped_at_24_hours() {
        let t0 = Timestamp::from_micros(1_000_000).unwrap();
        let day = t0.checked_add(MAX_GRANT_DURATION).unwrap();
        let week = Duration::from_hours(7 * 24);
        assert_eq!(Expiry::TaskEnd.resolve(t0, week), Ok(day));
        let hour = t0.checked_add(Duration::from_secs(3600)).unwrap();
        assert_eq!(
            Expiry::TaskEnd.resolve(t0, Duration::from_secs(3600)),
            Ok(hour)
        );
        assert_eq!(Expiry::At(hour).resolve(t0, week), Ok(hour));
        let later = t0.checked_add(week).unwrap();
        assert_eq!(Expiry::At(later).resolve(t0, week), Ok(day));
        assert_eq!(Expiry::At(t0).resolve(t0, week), Err(ExpiryInPast));
    }

    #[test]
    fn grants_only_leave_active() {
        for &from in GrantState::ALL {
            for &to in GrantState::ALL {
                let legal = from == GrantState::Active && to != GrantState::Active;
                assert_eq!(from.can_transition_to(to), legal, "{from} -> {to}");
            }
        }
    }

    #[test]
    fn verdicts_from_the_wire_are_consistent() {
        for exact_match in [false, true] {
            let allow = Verdict::Allow { exact_match };
            assert_eq!(
                Verdict::from_wire("allow", "", &[], exact_match),
                Ok(allow.clone())
            );
            assert_eq!(allow.exact_match(), exact_match);
            assert_eq!(allow.to_wire().3, exact_match);
        }
        assert_eq!(
            Verdict::from_wire("deny", "out_of_scope", &[], false),
            Ok(Verdict::Deny {
                reason: Code::OutOfScope
            })
        );
        let v = Verdict::from_wire(
            "needs_decision",
            "",
            &["private_egress".into(), "irreversible".into()],
            false,
        )
        .unwrap();
        assert_eq!(
            Verdict::from_wire("needs_decision", "", &v.to_wire().2, false),
            Ok(v.clone())
        );
        assert!(!v.exact_match());
        assert!(Verdict::from_wire("allow", "oom", &[], false).is_err());
        assert!(
            Verdict::from_wire("deny", "oom", &[], false).is_err(),
            "not a deny reason"
        );
        assert!(Verdict::from_wire("deny", "", &[], false).is_err());
        assert!(Verdict::from_wire("needs_decision", "", &[], false).is_err());
        assert!(
            Verdict::from_wire(
                "needs_decision",
                "",
                &["declassify".into(), "declassify".into()],
                false
            )
            .is_err()
        );
        assert!(Verdict::from_wire("maybe", "", &[], false).is_err());
        // Only an allow consumes an exact match.
        assert!(
            Verdict::from_wire("deny", "out_of_scope", &[], true).is_err(),
            "a deny with an exact match"
        );
        assert!(
            Verdict::from_wire("needs_decision", "", &["irreversible".into()], true).is_err(),
            "a needs_decision with an exact match"
        );
    }

    #[test]
    fn escalation_raises_to_irreversible() {
        assert_eq!(
            "repository_in_subtree".parse::<CheckEscalationReason>(),
            Ok(CheckEscalationReason::RepositoryInSubtree)
        );
        for &r in CheckEscalationReason::ALL {
            assert_eq!(r.decision_reason(), NeedsDecisionReason::Irreversible);
        }
        assert!("because".parse::<CheckEscalationReason>().is_err());
    }
}
