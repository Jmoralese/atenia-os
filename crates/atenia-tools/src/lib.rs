//! The built-in tools of AtenIA OS (T021): MCP servers that the toolhost
//! runs, each in its own sandbox (ADR-0006), for one task at a time.
//!
//! * [`fs`]: list, read, search, write, create, move and delete files;
//! * [`sys`]: what the operating system, the kernel, memory, CPUs and file
//!   systems look like (read-only);
//! * [`web`]: fetch an HTTPS URL through the egress proxy, with size and
//!   time limits.
//!
//! Each speaks MCP revision `2026-07-28` on standard input and output
//! ([`mcp`]). None of them decides what it may do: capd checks every call
//! against the grant before taskd forwards it, from the tool's manifest
//! (`data/tools/<id>.toml`), and the sandbox shows the tool only what the
//! grant allows. The tools add their own layer where the system's cannot
//! see: every path is opened one component at a time without following
//! links ([`path`]), and every answer has a size limit.
//!
//! Nothing a tool returns carries a label: taskd labels each result from the
//! manifest, `untrusted` for all three (ADR-0012).

pub mod fs;
pub mod mcp;
pub mod path;
pub mod sys;
pub mod web;
