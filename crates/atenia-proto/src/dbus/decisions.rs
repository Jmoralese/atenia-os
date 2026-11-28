//! `org.atenia.Decisions1` and `org.atenia.Decision1`
//! (`data/dbus/org.atenia.Decisions1.xml`, `data/dbus/org.atenia.Decision1.xml`),
//! served by atenia-taskd on the session bus.
//!
//! taskd also serves `zbus::fdo::ObjectManager` at [`ROOT_PATH`]; it is a
//! standard interface, so it has no XML here.

use std::future::Future;

use zbus::message::Header;
use zbus::{OwnedObjectPath, interface, proxy};

use super::{
    Caller, Dict, Page, dict_value, item_path, parse_arg, parse_list, string_value, unknown_key,
};
use crate::capability::Sha256Digest;
use crate::catalog::Error;
use crate::decision::{Binding, Decision, DecisionKind, DecisionState};
use crate::id::{DecisionId, TaskId};
use crate::time::Timestamp;

/// Bus name of the decision service.
pub const BUS_NAME: &str = "org.atenia.Decisions1";
/// Root object of the decision service.
pub const ROOT_PATH: &str = "/org/atenia/Decisions1";
/// Interface of the root object.
pub const DECISIONS_INTERFACE: &str = "org.atenia.Decisions1";
/// Interface of each decision object.
pub const DECISION_INTERFACE: &str = "org.atenia.Decision1";

/// The object path of a decision: `/org/atenia/Decisions1/decision/<id>`.
///
/// # Errors
///
/// Never for a valid [`DecisionId`]; zbus validates every path.
pub fn decision_path(id: &DecisionId) -> Result<OwnedObjectPath, Error> {
    item_path(ROOT_PATH, "decision", id.as_str())
}

/// One item of `Decisions1.List`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionSummary {
    /// Decision ID.
    pub id: DecisionId,
    /// Its task.
    pub task_id: TaskId,
    /// Its kind.
    pub kind: DecisionKind,
    /// Its state.
    pub state: DecisionState,
    /// Whether the bound action cannot be undone.
    pub irreversible: bool,
}

/// One item of `Decisions1.List` on the wire: `(path, id, task_id, kind,
/// state, irreversible)`.
pub type WireDecisionSummary = (OwnedObjectPath, String, String, String, String, bool);

impl DecisionSummary {
    /// The item as `List` returns it.
    ///
    /// # Errors
    ///
    /// As [`decision_path`].
    pub fn to_wire(&self) -> Result<WireDecisionSummary, Error> {
        Ok((
            decision_path(&self.id)?,
            self.id.to_string(),
            self.task_id.to_string(),
            self.kind.as_str().to_owned(),
            self.state.as_str().to_owned(),
            self.irreversible,
        ))
    }
}

/// The service behind `org.atenia.Decisions1`, implemented by atenia-taskd.
pub trait Decisions1Service: Send + Sync + 'static {
    /// `List`: decisions in `states` (all when empty), newest first.
    fn list(
        &self,
        caller: Caller,
        states: Vec<DecisionState>,
        cursor: String,
        limit: u32,
    ) -> impl Future<Output = Result<Page<DecisionSummary>, Error>> + Send;

    /// `Version` property.
    fn version(&self) -> u32;

    /// `PendingCount` property.
    fn pending_count(&self) -> impl Future<Output = Result<u32, Error>> + Send;
}

/// The zbus server of `org.atenia.Decisions1` for a [`Decisions1Service`].
#[derive(Debug)]
pub struct Decisions1Server<S> {
    service: S,
}

impl<S> Decisions1Server<S> {
    /// A server for `service`, to register at [`ROOT_PATH`].
    pub const fn new(service: S) -> Self {
        Self { service }
    }

    /// The service.
    pub const fn service(&self) -> &S {
        &self.service
    }
}

#[interface(name = "org.atenia.Decisions1", introspection_docs = false)]
impl<S: Decisions1Service> Decisions1Server<S> {
    #[zbus(out_args("decisions", "next_cursor"))]
    async fn list(
        &self,
        states: Vec<String>,
        cursor: String,
        limit: u32,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(Vec<WireDecisionSummary>, String), Error> {
        let states = parse_list("states", &states)?;
        let page = self
            .service
            .list(Caller::from_header(&header), states, cursor, limit)
            .await?;
        let items = page
            .items
            .iter()
            .map(DecisionSummary::to_wire)
            .collect::<Result<_, _>>()?;
        Ok((items, page.wire_cursor()))
    }

    #[zbus(property(emits_changed_signal = "const"))]
    fn version(&self) -> u32 {
        self.service.version()
    }

    #[zbus(property)]
    async fn pending_count(&self) -> Result<u32, Error> {
        self.service.pending_count().await
    }
}

/// Client of `org.atenia.Decisions1`.
#[proxy(
    interface = "org.atenia.Decisions1",
    default_service = "org.atenia.Decisions1",
    default_path = "/org/atenia/Decisions1"
)]
pub trait Decisions1 {
    /// `List(in as states, in s cursor, in u limit, out a(ossssb) decisions, out s next_cursor)`.
    fn list(
        &self,
        states: &[&str],
        cursor: &str,
        limit: u32,
    ) -> Result<(Vec<WireDecisionSummary>, String), Error>;

    /// `Version` property.
    #[zbus(property)]
    fn version(&self) -> zbus::Result<u32>;

    /// `PendingCount` property.
    #[zbus(property)]
    fn pending_count(&self) -> zbus::Result<u32>;
}

/// The options of `Decision1.Decide`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DecideOptions {
    /// `note`: a short comment stored in the trace.
    pub note: Option<String>,
}

impl DecideOptions {
    /// Reads the options, refusing unknown keys and wrong types.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`].
    pub fn from_dict(dict: Dict) -> Result<Self, Error> {
        let mut o = Self::default();
        for (key, value) in dict {
            match key.as_str() {
                "note" => o.note = Some(dict_value(&key, value)?),
                _ => return Err(unknown_key(&key)),
            }
        }
        Ok(o)
    }

    /// The options as `Decide` takes them.
    #[must_use]
    pub fn to_dict(&self) -> Dict {
        let mut d = Dict::new();
        if let Some(n) = &self.note {
            d.insert("note".into(), string_value(n));
        }
        d
    }
}

/// `Decision1.Binding` as `a{sv}`: for `action` `grant_id`, `tool`, `action`,
/// `args_digest`, `check_id`; for `grant` `grant_request_digest`; for
/// `escalation` `provider`, `model`, `call_id`; empty for `undo_conflict`.
#[must_use]
pub fn binding_to_wire(binding: &Binding) -> Dict {
    let entries: Vec<(&str, &str)> = match binding {
        Binding::Grant {
            grant_request_digest,
        } => vec![("grant_request_digest", grant_request_digest.as_str())],
        Binding::Action {
            grant_id,
            tool,
            action,
            args_digest,
            check_id,
        } => vec![
            ("grant_id", grant_id.as_str()),
            ("tool", tool.as_str()),
            ("action", action.as_str()),
            ("args_digest", args_digest.as_str()),
            ("check_id", check_id.as_str()),
        ],
        Binding::Escalation {
            provider,
            model,
            call_id,
        } => vec![
            ("provider", provider.as_str()),
            ("model", model.as_str()),
            ("call_id", call_id.as_str()),
        ],
        Binding::UndoConflict => Vec::new(),
    };
    entries
        .into_iter()
        .map(|(k, v)| (k.to_owned(), string_value(v)))
        .collect()
}

/// The service behind one `org.atenia.Decision1` object, implemented by
/// atenia-taskd for each decision.
pub trait Decision1Service: Send + Sync + 'static {
    /// The stored decision, from which every property comes.
    fn decision(&self) -> impl Future<Output = Result<Decision, Error>> + Send;

    /// `Decide`: answers with `option_id`; `binding_digest` must equal the
    /// bound digest ([`Binding::digest`]), or nothing changes and the answer
    /// is [`Error::BindingMismatch`].
    fn decide(
        &self,
        caller: Caller,
        option_id: String,
        binding_digest: Sha256Digest,
        options: DecideOptions,
    ) -> impl Future<Output = Result<(), Error>> + Send;
}

/// The zbus server of `org.atenia.Decision1` for a [`Decision1Service`], to
/// register at [`decision_path`].
#[derive(Debug)]
pub struct Decision1Server<S> {
    service: S,
}

impl<S> Decision1Server<S> {
    /// A server for `service`.
    pub const fn new(service: S) -> Self {
        Self { service }
    }

    /// The service.
    pub const fn service(&self) -> &S {
        &self.service
    }
}

#[interface(name = "org.atenia.Decision1", introspection_docs = false)]
impl<S: Decision1Service> Decision1Server<S> {
    async fn decide(
        &self,
        option_id: String,
        binding_digest: String,
        options: Dict,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), Error> {
        // A malformed digest can never equal the bound one: it is a binding
        // mismatch, not a malformed call, so the client learns the same
        // thing as for a wrong digest.
        let digest = Sha256Digest::parse(&binding_digest)
            .map_err(|e| Error::BindingMismatch(e.to_string()))?;
        let options = DecideOptions::from_dict(options)?;
        self.service
            .decide(Caller::from_header(&header), option_id, digest, options)
            .await
    }

    #[zbus(property(emits_changed_signal = "const"))]
    async fn id(&self) -> Result<String, Error> {
        Ok(self.service.decision().await?.id.into())
    }

    #[zbus(property(emits_changed_signal = "const"))]
    async fn task_id(&self) -> Result<String, Error> {
        Ok(self.service.decision().await?.task_id.into())
    }

    #[zbus(property(emits_changed_signal = "const"))]
    async fn kind(&self) -> Result<String, Error> {
        Ok(self.service.decision().await?.kind().as_str().to_owned())
    }

    #[zbus(property)]
    async fn state(&self) -> Result<String, Error> {
        Ok(self.service.decision().await?.state.as_str().to_owned())
    }

    #[zbus(property(emits_changed_signal = "const"))]
    async fn created_at(&self) -> Result<u64, Error> {
        Ok(self.service.decision().await?.created_at.as_micros())
    }

    #[zbus(property(emits_changed_signal = "const"))]
    async fn expires_at(&self) -> Result<u64, Error> {
        Ok(self.service.decision().await?.expires_at.as_micros())
    }

    #[zbus(property)]
    async fn decided_at(&self) -> Result<u64, Error> {
        Ok(Timestamp::to_wire(
            self.service.decision().await?.decided_at,
        ))
    }

    #[zbus(property(emits_changed_signal = "const"))]
    async fn irreversible(&self) -> Result<bool, Error> {
        Ok(self.service.decision().await?.irreversible)
    }

    #[zbus(property(emits_changed_signal = "const"))]
    async fn title(&self) -> Result<String, Error> {
        Ok(self.service.decision().await?.title)
    }

    #[zbus(property(emits_changed_signal = "const"))]
    async fn explanation(&self) -> Result<String, Error> {
        Ok(self.service.decision().await?.explanation)
    }

    #[zbus(property(emits_changed_signal = "const"))]
    async fn reasons(&self) -> Result<Vec<String>, Error> {
        Ok(self
            .service
            .decision()
            .await?
            .reasons
            .iter()
            .map(|r| r.as_str().to_owned())
            .collect())
    }

    #[zbus(property(emits_changed_signal = "const"))]
    async fn options(&self) -> Result<Vec<(String, String, String, bool)>, Error> {
        Ok(self
            .service
            .decision()
            .await?
            .options
            .into_iter()
            .map(|o| (o.id, o.label, o.description, o.recommended))
            .collect())
    }

    #[zbus(property(emits_changed_signal = "const"))]
    async fn recommendation(&self) -> Result<String, Error> {
        Ok(self.service.decision().await?.recommendation)
    }

    #[zbus(property(emits_changed_signal = "const"))]
    async fn binding(&self) -> Result<Dict, Error> {
        Ok(binding_to_wire(&self.service.decision().await?.binding))
    }

    #[zbus(property(emits_changed_signal = "const"))]
    async fn arguments(&self) -> Result<String, Error> {
        Ok(self.service.decision().await?.arguments)
    }

    #[zbus(property(emits_changed_signal = "const"))]
    async fn highlights(&self) -> Result<Vec<(String, String)>, Error> {
        Ok(self
            .service
            .decision()
            .await?
            .highlights
            .into_iter()
            .map(|h| (h.json_pointer, h.origin))
            .collect())
    }
}

/// Client of one `org.atenia.Decision1` object; build it with the
/// decision's path.
#[proxy(
    interface = "org.atenia.Decision1",
    default_service = "org.atenia.Decisions1"
)]
pub trait Decision1 {
    /// `Decide(in s option_id, in s binding_digest, in a{sv} options)`.
    fn decide(&self, option_id: &str, binding_digest: &str, options: &Dict) -> Result<(), Error>;

    /// `Id` property.
    #[zbus(property)]
    fn id(&self) -> zbus::Result<String>;
    /// `TaskId` property.
    #[zbus(property)]
    fn task_id(&self) -> zbus::Result<String>;
    /// `Kind` property.
    #[zbus(property)]
    fn kind(&self) -> zbus::Result<String>;
    /// `State` property.
    #[zbus(property)]
    fn state(&self) -> zbus::Result<String>;
    /// `CreatedAt` property.
    #[zbus(property)]
    fn created_at(&self) -> zbus::Result<u64>;
    /// `ExpiresAt` property.
    #[zbus(property)]
    fn expires_at(&self) -> zbus::Result<u64>;
    /// `DecidedAt` property.
    #[zbus(property)]
    fn decided_at(&self) -> zbus::Result<u64>;
    /// `Irreversible` property.
    #[zbus(property)]
    fn irreversible(&self) -> zbus::Result<bool>;
    /// `Title` property.
    #[zbus(property)]
    fn title(&self) -> zbus::Result<String>;
    /// `Explanation` property.
    #[zbus(property)]
    fn explanation(&self) -> zbus::Result<String>;
    /// `Reasons` property.
    #[zbus(property)]
    fn reasons(&self) -> zbus::Result<Vec<String>>;
    /// `Options` property.
    #[zbus(property)]
    fn options(&self) -> zbus::Result<Vec<(String, String, String, bool)>>;
    /// `Recommendation` property.
    #[zbus(property)]
    fn recommendation(&self) -> zbus::Result<String>;
    /// `Binding` property.
    #[zbus(property)]
    fn binding(&self) -> zbus::Result<Dict>;
    /// `Arguments` property.
    #[zbus(property)]
    fn arguments(&self) -> zbus::Result<String>;
    /// `Highlights` property.
    #[zbus(property)]
    fn highlights(&self) -> zbus::Result<Vec<(String, String)>>;
}

/// Reads a `Decisions1.List` item; unknown values are errors that a client
/// may choose to show raw.
///
/// # Errors
///
/// Returns [`Error::InvalidArgument`] for a malformed item.
pub fn summary_from_wire(item: &WireDecisionSummary) -> Result<DecisionSummary, Error> {
    let (_, id, task_id, kind, state, irreversible) = item;
    Ok(DecisionSummary {
        id: parse_arg("id", id)?,
        task_id: parse_arg("task_id", task_id)?,
        kind: parse_arg("kind", kind)?,
        state: parse_arg("state", state)?,
        irreversible: *irreversible,
    })
}
