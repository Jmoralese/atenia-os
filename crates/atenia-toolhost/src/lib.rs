//! The AtenIA OS tool host (ADR-0006, threat model `docs/security/THREAT_MODEL.md`
//! controls C08, C09, C12, C14 to C19).
//!
//! A task's tools run as MCP servers, each in its own bubblewrap sandbox
//! with a Landlock domain and a seccomp filter, inside the task's tools unit
//! (ADR-0004). The toolhost serves `org.atenia.ToolHost1` to taskd over a
//! peer-to-peer D-Bus connection on its standard input and output, starts
//! the servers on first use, speaks MCP to them and returns their results.
//! It never sees the system bus: taskd asks capd to check each call and
//! hands the toolhost the check ID and the canonical arguments capd
//! returned, which the toolhost places verbatim in `tools/call`.
//!
//! * [`manifest`]: the tool manifest schema and loading.
//! * [`sandbox`]: the view of one tool and the bubblewrap command line.
//! * [`seccomp`]: the seccomp filters passed to bubblewrap.
//! * [`domain`]: Landlock domains.
//! * [`launcher`]: `atenia-sandbox-exec`, which checks a sandbox and applies
//!   its domain, and the TCP forwarder.
//! * [`mcp`]: the dual-era MCP client and message validation.
//! * [`server`]: one running tool server.
//! * [`host`] and [`service`]: the `ToolHost1` logic and its D-Bus interface.
//! * [`egress`]: the egress proxy and its `org.atenia.Egress1` interface.

pub mod domain;
pub mod egress;
pub mod host;
pub mod launcher;
pub mod manifest;
pub mod mcp;
pub mod sandbox;
pub mod seccomp;
pub mod server;
pub mod service;
