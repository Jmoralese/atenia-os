//! `org.atenia.Capabilities1` (`data/dbus/org.atenia.Capabilities1.xml`),
//! served by atenia-capd on the system bus.
//!
//! The server parses the grant request (`atenia.grant-request/1`), the IDs,
//! the tool and action names and the labels. It never interprets tool
//! arguments, which capd parses itself as strict I-JSON (ADR-0005): `Check`
//! passes `arguments_json` on as the string it received, and `Issue` passes
//! each `preapproved[].arguments` on as the exact text inside
//! `grant_request_json` ([`crate::capability::Arguments`]), so a repeated
//! member name or an out-of-range integer reaches capd as sent and is
//! refused there. A member repeated anywhere in the grant request outside
//! the arguments is refused here, as `InvalidArgument`.

use std::collections::HashMap;
use std::future::Future;

use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::{interface, proxy};

use super::{Caller, Dict, Page, dict_value, owned_value, parse_arg, server_failure, unknown_key};
use crate::capability::{
    Access, ActionName, Capability, CheckEscalationReason, Grant, GrantPath, GrantRequest,
    GrantState, Sha256Digest, ToolId, Verdict,
};
use crate::catalog::Error;
use crate::document::Document;
use crate::id::{CheckId, DecisionId, GrantId, TaskId};
use crate::label::Label;
use crate::time::Timestamp;

/// Bus name of the capability broker (system bus).
pub const BUS_NAME: &str = "org.atenia.Capabilities1";
/// Object of the capability broker.
pub const PATH: &str = "/org/atenia/Capabilities1";
/// Interface of the capability broker.
pub const INTERFACE: &str = "org.atenia.Capabilities1";
/// polkit action for privileged scopes (ADR-0003).
pub const POLKIT_GRANT_PRIVILEGED: &str = "org.atenia.capabilities.grant-privileged";

/// The options of `Issue`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IssueOptions {
    /// `interactive`: let polkit ask for authentication.
    pub interactive: bool,
}

impl IssueOptions {
    /// Reads the options, refusing unknown keys and wrong types.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`].
    pub fn from_dict(dict: Dict) -> Result<Self, Error> {
        let mut o = Self::default();
        for (key, value) in dict {
            match key.as_str() {
                "interactive" => o.interactive = dict_value(&key, value)?,
                _ => return Err(unknown_key(&key)),
            }
        }
        Ok(o)
    }

    /// The options as `Issue` takes them.
    ///
    /// # Errors
    ///
    /// As [`owned_value`].
    pub fn to_dict(self) -> Result<Dict, Error> {
        let mut d = Dict::new();
        if self.interactive {
            d.insert("interactive".into(), owned_value(true)?);
        }
        Ok(d)
    }
}

/// The parsed arguments of `Check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckRequest {
    /// The grant.
    pub grant_id: GrantId,
    /// The tool and action.
    pub capability: Capability,
    /// The arguments, unparsed: capd parses them strictly itself.
    pub arguments_json: String,
    /// The labels taskd computed for the arguments.
    pub labels: Label,
}

/// The answer of `Check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResponse {
    /// The verdict with its reasons, and for `allow` whether it consumed an
    /// exact match (the `exact_match` out argument).
    pub verdict: Verdict,
    /// The audit record, and for `needs_decision` the pending call.
    pub check_id: CheckId,
    /// SHA-256 of the canonical `{grant_id, tool, action, arguments}`.
    pub args_digest: Sha256Digest,
    /// The RFC 8785 bytes capd checked; on `allow` the bytes that run.
    pub canonical_arguments: String,
    /// On `allow` and `needs_decision`, every path with its access.
    pub paths: Vec<(GrantPath, Access)>,
    /// On `allow` of a journalled call, the paths to journal first.
    pub journal_paths: Vec<GrantPath>,
}

/// The out arguments of `Check` on the wire: `(verdict, reason, reasons,
/// exact_match, check_id, args_digest, canonical_arguments, paths,
/// journal_paths)`.
pub type WireCheckResponse = (
    String,
    String,
    Vec<String>,
    bool,
    String,
    String,
    String,
    Vec<(String, String)>,
    Vec<String>,
);

impl CheckResponse {
    /// The answer as `Check` returns it.
    #[must_use]
    pub fn to_wire(&self) -> WireCheckResponse {
        let (verdict, reason, reasons, exact_match) = self.verdict.to_wire();
        (
            verdict,
            reason,
            reasons,
            exact_match,
            self.check_id.to_string(),
            self.args_digest.to_string(),
            self.canonical_arguments.clone(),
            self.paths
                .iter()
                .map(|(p, a)| (p.to_string(), a.as_str().to_owned()))
                .collect(),
            self.journal_paths.iter().map(ToString::to_string).collect(),
        )
    }

    /// Reads the answer of `Check`, for taskd and routerd.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`] for any malformed field, a `deny`
    /// with paths, journal paths on anything but `allow`, or `exact_match`
    /// on anything but `allow` (it is false for `deny` and
    /// `needs_decision`).
    pub fn from_wire(wire: &WireCheckResponse) -> Result<Self, Error> {
        let (verdict, reason, reasons, exact_match, check_id, digest, canonical, paths, journal) =
            wire;
        let verdict =
            Verdict::from_wire(verdict, reason, reasons, *exact_match).map_err(Error::invalid)?;
        let paths = paths
            .iter()
            .map(|(p, a)| Ok((parse_arg("paths", p)?, parse_arg("paths", a)?)))
            .collect::<Result<Vec<_>, Error>>()?;
        let journal_paths = journal
            .iter()
            .map(|p| parse_arg("journal_paths", p))
            .collect::<Result<Vec<_>, Error>>()?;
        if matches!(verdict, Verdict::Deny { .. }) && !paths.is_empty() {
            return Err(Error::invalid("a deny verdict carries no paths"));
        }
        if !matches!(verdict, Verdict::Allow { .. }) && !journal_paths.is_empty() {
            return Err(Error::invalid(
                "only an allow verdict carries journal paths",
            ));
        }
        Ok(Self {
            verdict,
            check_id: parse_arg("check_id", check_id)?,
            args_digest: parse_arg("args_digest", digest)?,
            canonical_arguments: canonical.clone(),
            paths,
            journal_paths,
        })
    }
}

/// The amounts of `Charge`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChargeAmounts {
    /// `input_tokens`.
    pub input_tokens: u64,
    /// `output_tokens`.
    pub output_tokens: u64,
    /// `money_micros`.
    pub money_micros: u64,
}

impl ChargeAmounts {
    /// Reads the `a{st}` amounts, refusing unknown keys.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`].
    pub fn from_wire(amounts: &HashMap<String, u64>) -> Result<Self, Error> {
        let mut a = Self::default();
        for (key, &value) in amounts {
            match key.as_str() {
                "input_tokens" => a.input_tokens = value,
                "output_tokens" => a.output_tokens = value,
                "money_micros" => a.money_micros = value,
                _ => return Err(unknown_key(key)),
            }
        }
        Ok(a)
    }

    /// The amounts as `Charge` takes them; zero amounts are left out.
    #[must_use]
    pub fn to_wire(self) -> HashMap<String, u64> {
        [
            ("input_tokens", self.input_tokens),
            ("output_tokens", self.output_tokens),
            ("money_micros", self.money_micros),
        ]
        .into_iter()
        .filter(|&(_, v)| v > 0)
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
    }
}

/// One item of `List`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantSummary {
    /// Grant ID.
    pub grant_id: GrantId,
    /// Its task.
    pub task_id: TaskId,
    /// Its state.
    pub state: GrantState,
    /// When it was issued.
    pub issued_at: Timestamp,
    /// When it expires.
    pub expires_at: Timestamp,
}

/// One item of `List` on the wire: `(grant_id, task_id, state, issued_at,
/// expires_at)`.
pub type WireGrantSummary = (String, String, String, u64, u64);

impl GrantSummary {
    /// The item as `List` returns it.
    #[must_use]
    pub fn to_wire(&self) -> WireGrantSummary {
        (
            self.grant_id.to_string(),
            self.task_id.to_string(),
            self.state.as_str().to_owned(),
            self.issued_at.as_micros(),
            self.expires_at.as_micros(),
        )
    }
}

/// The service behind `org.atenia.Capabilities1`, implemented by atenia-capd.
///
/// Every method gets the [`Caller`]; capd classifies it from its credentials
/// at every call (ADR-0005) and refuses with [`Error::AccessDenied`].
pub trait Capabilities1Service: Send + Sync + 'static {
    /// `Issue`.
    fn issue(
        &self,
        caller: Caller,
        task_id: TaskId,
        request: GrantRequest,
        options: IssueOptions,
    ) -> impl Future<Output = Result<GrantId, Error>> + Send;

    /// `Check`.
    fn check(
        &self,
        caller: Caller,
        request: CheckRequest,
    ) -> impl Future<Output = Result<CheckResponse, Error>> + Send;

    /// `Charge`.
    fn charge(
        &self,
        caller: Caller,
        grant_id: GrantId,
        amounts: ChargeAmounts,
    ) -> impl Future<Output = Result<(), Error>> + Send;

    /// `RecordApproval`.
    fn record_approval(
        &self,
        caller: Caller,
        grant_id: GrantId,
        check_id: CheckId,
        decision_id: DecisionId,
    ) -> impl Future<Output = Result<(), Error>> + Send;

    /// `Escalate`: turns the `allow` that `check_id` answered into a pending
    /// `needs_decision` with reason [`CheckEscalationReason::decision_reason`]
    /// (ADR-0015 section 1).
    ///
    /// capd accepts it only from taskd ([`Error::AccessDenied`] otherwise),
    /// and only for an `allow` of this grant that consumed no exact match
    /// and was not escalated before ([`Error::InvalidArgument`] otherwise,
    /// so a `deny` or a `needs_decision` never changes). The step the
    /// `Check` debited stays debited.
    fn escalate(
        &self,
        caller: Caller,
        grant_id: GrantId,
        check_id: CheckId,
        reason: CheckEscalationReason,
    ) -> impl Future<Output = Result<(), Error>> + Send;

    /// `Revoke`.
    fn revoke(
        &self,
        caller: Caller,
        grant_id: GrantId,
        reason: String,
    ) -> impl Future<Output = Result<(), Error>> + Send;

    /// `Get`.
    fn get(
        &self,
        caller: Caller,
        grant_id: GrantId,
    ) -> impl Future<Output = Result<Grant, Error>> + Send;

    /// `List`: the caller's grants.
    fn list(
        &self,
        caller: Caller,
        cursor: String,
        limit: u32,
    ) -> impl Future<Output = Result<Page<GrantSummary>, Error>> + Send;

    /// `Version` property.
    fn version(&self) -> u32;

    /// `MaxGrantDuration` property, in microseconds.
    fn max_grant_duration(&self) -> u64;
}

/// The zbus server of `org.atenia.Capabilities1` for a
/// [`Capabilities1Service`], to register at [`PATH`].
#[derive(Debug)]
pub struct Capabilities1Server<S> {
    service: S,
}

impl<S> Capabilities1Server<S> {
    /// A server for `service`.
    pub const fn new(service: S) -> Self {
        Self { service }
    }

    /// The service.
    pub const fn service(&self) -> &S {
        &self.service
    }
}

#[interface(name = "org.atenia.Capabilities1", introspection_docs = false)]
impl<S: Capabilities1Service> Capabilities1Server<S> {
    #[zbus(out_args("grant_id"))]
    async fn issue(
        &self,
        task_id: String,
        grant_request_json: String,
        options: Dict,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, Error> {
        let task_id = parse_arg("task_id", &task_id)?;
        let request = GrantRequest::from_json(&grant_request_json)?;
        let options = IssueOptions::from_dict(options)?;
        let id = self
            .service
            .issue(Caller::from_header(&header), task_id, request, options)
            .await?;
        Ok(id.into())
    }

    // The return type is spelled out rather than `WireCheckResponse`: zbus
    // only splits a tuple it can see into separate out arguments, and would
    // send the alias as one struct.
    #[zbus(out_args(
        "verdict",
        "reason",
        "reasons",
        "exact_match",
        "check_id",
        "args_digest",
        "canonical_arguments",
        "paths",
        "journal_paths"
    ))]
    async fn check(
        &self,
        grant_id: String,
        tool: String,
        action: String,
        arguments_json: String,
        labels: (String, String),
        #[zbus(header)] header: Header<'_>,
    ) -> Result<
        (
            String,
            String,
            Vec<String>,
            bool,
            String,
            String,
            String,
            Vec<(String, String)>,
            Vec<String>,
        ),
        Error,
    > {
        let request = CheckRequest {
            grant_id: parse_arg("grant_id", &grant_id)?,
            capability: Capability {
                tool: parse_arg::<ToolId>("tool", &tool)?,
                action: parse_arg::<ActionName>("action", &action)?,
            },
            arguments_json,
            labels: Label::from_wire(&labels.0, &labels.1).map_err(Error::invalid)?,
        };
        let response = self
            .service
            .check(Caller::from_header(&header), request)
            .await?;
        Ok(response.to_wire())
    }

    async fn charge(
        &self,
        grant_id: String,
        amounts: HashMap<String, u64>,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), Error> {
        let grant_id = parse_arg("grant_id", &grant_id)?;
        let amounts = ChargeAmounts::from_wire(&amounts)?;
        self.service
            .charge(Caller::from_header(&header), grant_id, amounts)
            .await
    }

    async fn record_approval(
        &self,
        grant_id: String,
        check_id: String,
        decision_id: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), Error> {
        self.service
            .record_approval(
                Caller::from_header(&header),
                parse_arg("grant_id", &grant_id)?,
                parse_arg("check_id", &check_id)?,
                parse_arg("decision_id", &decision_id)?,
            )
            .await
    }

    async fn escalate(
        &self,
        grant_id: String,
        check_id: String,
        reason: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), Error> {
        self.service
            .escalate(
                Caller::from_header(&header),
                parse_arg("grant_id", &grant_id)?,
                parse_arg("check_id", &check_id)?,
                parse_arg("reason", &reason)?,
            )
            .await
    }

    async fn revoke(
        &self,
        grant_id: String,
        reason: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), Error> {
        let grant_id = parse_arg("grant_id", &grant_id)?;
        self.service
            .revoke(Caller::from_header(&header), grant_id, reason)
            .await
    }

    #[zbus(out_args("grant_json"))]
    async fn get(
        &self,
        grant_id: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, Error> {
        let grant_id = parse_arg("grant_id", &grant_id)?;
        let grant = self
            .service
            .get(Caller::from_header(&header), grant_id)
            .await?;
        grant.to_json().map_err(|e| server_failure(&e))
    }

    #[zbus(out_args("grants", "next_cursor"))]
    async fn list(
        &self,
        cursor: String,
        limit: u32,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(Vec<WireGrantSummary>, String), Error> {
        let page = self
            .service
            .list(Caller::from_header(&header), cursor, limit)
            .await?;
        Ok((
            page.items.iter().map(GrantSummary::to_wire).collect(),
            page.wire_cursor(),
        ))
    }

    /// Sent unicast to the owner's taskd: build the emitter with
    /// `SignalEmitter::set_destination`.
    #[zbus(signal)]
    pub async fn grant_state_changed(
        emitter: &SignalEmitter<'_>,
        grant_id: &str,
        state: &str,
        reason: &str,
    ) -> zbus::Result<()>;

    #[zbus(property(emits_changed_signal = "const"))]
    fn version(&self) -> u32 {
        self.service.version()
    }

    #[zbus(property)]
    fn max_grant_duration(&self) -> u64 {
        self.service.max_grant_duration()
    }
}

/// Client of `org.atenia.Capabilities1` (system bus).
#[proxy(
    interface = "org.atenia.Capabilities1",
    default_service = "org.atenia.Capabilities1",
    default_path = "/org/atenia/Capabilities1"
)]
pub trait Capabilities1 {
    /// `Issue(in s task_id, in s grant_request_json, in a{sv} options, out s grant_id)`.
    fn issue(
        &self,
        task_id: &str,
        grant_request_json: &str,
        options: &Dict,
    ) -> Result<String, Error>;

    /// `Check(in s grant_id, in s tool, in s action, in s arguments_json, in (ss) labels, ...)`.
    fn check(
        &self,
        grant_id: &str,
        tool: &str,
        action: &str,
        arguments_json: &str,
        labels: &(String, String),
    ) -> Result<WireCheckResponse, Error>;

    /// `Charge(in s grant_id, in a{st} amounts)`.
    fn charge(&self, grant_id: &str, amounts: &HashMap<String, u64>) -> Result<(), Error>;

    /// `RecordApproval(in s grant_id, in s check_id, in s decision_id)`.
    fn record_approval(
        &self,
        grant_id: &str,
        check_id: &str,
        decision_id: &str,
    ) -> Result<(), Error>;

    /// `Escalate(in s grant_id, in s check_id, in s reason)`.
    fn escalate(&self, grant_id: &str, check_id: &str, reason: &str) -> Result<(), Error>;

    /// `Revoke(in s grant_id, in s reason)`.
    fn revoke(&self, grant_id: &str, reason: &str) -> Result<(), Error>;

    /// `Get(in s grant_id, out s grant_json)`.
    fn get(&self, grant_id: &str) -> Result<String, Error>;

    /// `List(in s cursor, in u limit, out a(ssstt) grants, out s next_cursor)`.
    fn list(&self, cursor: &str, limit: u32) -> Result<(Vec<WireGrantSummary>, String), Error>;

    /// `GrantStateChanged(s grant_id, s state, s reason)`.
    #[zbus(signal)]
    fn grant_state_changed(&self, grant_id: &str, state: &str, reason: &str) -> zbus::Result<()>;

    /// `Version` property.
    #[zbus(property)]
    fn version(&self) -> zbus::Result<u32>;

    /// `MaxGrantDuration` property.
    #[zbus(property)]
    fn max_grant_duration(&self) -> zbus::Result<u64>;
}
