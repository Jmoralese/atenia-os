//! atenia-capd, the capability broker of AtenIA OS (ADR-0005).
//!
//! **Pre-alpha.** capd serves `org.atenia.Capabilities1` on the system bus
//! as the system user `atenia-capd`. It issues grants to taskd for one task
//! (scope, budget, expiry, preapproved calls), checks every call against
//! them, records approvals, lets taskd raise an allowed call to a decision,
//! revokes and lists grants, and writes every operation to the journal.
//!
//! Modules:
//!
//! * [`ijson`], strict I-JSON parsing and RFC 8785 canonical JSON;
//! * [`digest`], the `args_digest` of a call;
//! * [`manifest`], the trusted tool manifests;
//! * [`protect`], protected paths and repository execution points;
//! * [`hosts`], literal addresses in host entries (`atenia_proto::address`,
//!   shared with the `grant` decision of taskd);
//! * [`policy`], what `Issue` accepts and what `Check` answers, as pure
//!   functions;
//! * [`caller`], who is calling, from the bus, at every call;
//! * [`polkit`], privileged scopes;
//! * [`store`], the grant database;
//! * [`audit`], the journal records;
//! * [`limits`], the per-uid call rate;
//! * [`ids`], new grant and check IDs;
//! * [`config`], the configuration file `capd.toml`;
//! * [`service`], the D-Bus methods.

pub mod audit;
pub mod caller;
pub mod config;
pub mod digest;
pub use atenia_proto::address as hosts;
pub mod ids;
pub mod ijson;
pub mod limits;
pub mod manifest;
pub mod policy;
pub mod polkit;
pub mod protect;
pub mod service;
pub mod store;
