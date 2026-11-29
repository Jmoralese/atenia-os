//! Domain types, D-Bus interfaces and the error catalog shared by the AtenIA
//! OS components (ADR-0002, ADR-0003).
//!
//! **Pre-alpha.** The types and interfaces follow the accepted ADRs and the
//! interface drafts in `docs/architecture/dbus/`; nothing here has shipped,
//! and the services that implement the interfaces come in later tasks.
//!
//! * [`task`]: [`TaskState`] and its state machine, [`TaskClass`], the stored
//!   [`Task`] and its [`Plan`].
//! * [`address`]: how a literal address in a host entry is treated (ADR-0015
//!   section 3).
//! * [`capability`]: grants (ADR-0005): [`Scope`], [`Budget`], [`Expiry`],
//!   [`Grant`], [`GrantRequest`], and capd's [`Verdict`].
//! * [`reversibility`]: declared [`Effect`]s and effective [`Reversibility`].
//! * [`label`]: taint labels (ADR-0012).
//! * [`tool`]: [`ToolCall`] and [`ToolResult`].
//! * [`decision`]: [`Decision`], [`DecisionOption`] and the [`Binding`].
//! * [`routing`]: [`RoutingDecision`] and the privacy modes (ADR-0007).
//! * [`model`]: model calls through the router: the request, the events of
//!   its stream and a provider's definition (ADR-0007).
//! * [`trace`]: [`TraceEvent`] and its typed payloads.
//! * [`catalog`]: the stable [`Code`]s and the D-Bus [`Error`].
//! * [`document`]: versioned JSON documents (`"schema": "atenia.<name>/<n>"`),
//!   and [`document::RawJson`] for tool arguments kept as written.
//! * [`dbus`]: for each of the five services, a service trait, a zbus server
//!   and a zbus proxy that match the introspection XML in `data/dbus/`.
//! * [`id`] and [`time`]: identifiers and timestamps as the wire carries them.

pub mod address;
pub mod capability;
pub mod catalog;
pub mod dbus;
pub mod decision;
pub mod document;
mod enums;
pub mod id;
pub mod label;
pub mod model;
pub mod reversibility;
pub mod routing;
pub mod task;
pub mod time;
pub mod tool;
pub mod trace;

pub use capability::{Budget, Expiry, Grant, GrantRequest, Scope, Verdict};
pub use catalog::{Code, Error};
pub use decision::{Binding, Decision, DecisionOption};
pub use document::Document;
pub use enums::UnknownValue;
pub use label::Label;
pub use reversibility::{Effect, Reversibility};
pub use routing::RoutingDecision;
pub use task::{Plan, Task, TaskClass, TaskState};
pub use tool::{ToolCall, ToolResult};
pub use trace::TraceEvent;
