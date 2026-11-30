//! atenia-agent, the agent loop of one AtenIA OS task (ADR-0004, T014).
//!
//! It runs in `atenia-agent-<id>.service`, a transient user unit that taskd
//! starts in the task's slice, with no network, no address family, an empty
//! home and `/run`, its own PID namespace and no buses. Its only channel is
//! the socket pair taskd passed as its standard input and output, over
//! which it speaks `org.atenia.TaskRuntime1` ([`protocol`]) as the client.
//!
//! The agent does not talk to routerd, capd or the toolhost itself: it asks
//! taskd for model calls, which taskd forwards to `Router1.Complete`, and
//! for tool calls, which taskd checks with `Capabilities1.Check` and
//! forwards to `ToolHost1.Call` only when capd allows them, with capd's
//! canonical arguments (ADR-0004, "Communication"; ADR-0005). So a
//! compromised agent can only ask for what capd checks, and it never sees
//! or sets a label (ADR-0012).
//!
//! | Module | What it holds |
//! |---|---|
//! | [`agent`] | The loop: context, model call, tool calls, observation, until done or out of budget. |
//! | [`budget`] | The agent's own count of the budget (threat model C30, AG-6). |
//! | [`context`] | The instructions, the request message, results as text, the result surface. |
//! | [`tools`] | The offered tools and the names the model calls them by. |
//! | [`session`] | The client side of `TaskRuntime1`, with bounded streams. |
//! | [`protocol`] | `TaskRuntime1` itself: service trait, server and proxy. |
//! | [`taint`] | taskd's side: the labels of a task's context, calls and results (ADR-0012). |
//!
//! **Pre-alpha.** The loop is tested against a stand-in for taskd that
//! routes model calls through routerd's router with its mock provider; taskd
//! does not serve `TaskRuntime1` yet.

pub mod agent;
pub mod budget;
pub mod context;
pub mod protocol;
pub mod session;
pub mod taint;
pub mod tools;
