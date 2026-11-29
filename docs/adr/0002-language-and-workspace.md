---
status: accepted
date: 2026-11-28
decision-makers: architect agent (reviewed in the T002 pull request)
---

# ADR-0002: Rust, one Cargo workspace, edition 2024

## Context and Problem Statement

Every AtenIA component except the packaged upstream software (llama.cpp, labwc,
bubblewrap, snapper) is ours: daemons that parse untrusted input (model output,
tool output, MCP messages), a capability broker, a CLI and a GTK4 shell. Which
language do we use, how is the code laid out, and which compiler and lint rules
apply?

## Decision Drivers

* **Memory safety** in code that parses untrusted data and enforces security
  policy (`atenia-capd`, `atenia-toolhost`, `atenia-agent`).
* **One toolchain** for daemons, CLI, shell, tests and the VM harness, so the
  gates in `docs/process/ENGINEERING.md` cover everything.
* **Mature libraries** for the mechanisms we reuse: D-Bus, GTK4, Landlock,
  seccomp, SQLite, HTTP.
* **Small runtime footprint** for services that run all the time on 8 GB machines.
* **Reproducible builds** with pinned compiler and locked dependencies (ADR-0011).

## Considered Options

* Rust
* Go
* C (with GLib)
* Python for services, Rust only for security-critical parts

## Decision Outcome

Chosen option: **Rust**, in one Cargo workspace.

### Toolchain, edition and MSRV

* **Edition 2024** for every crate (stable since Rust 1.85.0, February 2025)
  [rust-1.85].
* The toolchain is pinned in `rust-toolchain.toml` to an exact stable version,
  never `stable`. T004 pinned **1.100.1**; `scripts/dev.sh` passes it to the
  dev container build, which installs exactly that version with `rustup`.
* **MSRV is the pinned toolchain's minor release.** We ship binaries, not
  libraries for other projects, so supporting older compilers buys nothing.
  `rust-version` in the root `[workspace.package]` is `"1.100"`, which Cargo
  reads as 1.100.0. Patch releases of a minor version fix bugs without changing
  the language, so `rust-version` names the minor release only; but the only
  compiler the gates run, and the only one we claim builds AtenIA, is the exact
  pin, 1.100.1. When the pin moves to a new minor release, `rust-version` moves
  with it in the same pull request.
* The pin moves forward in a dedicated pull request, at most once per stable
  release, and only after `scripts/dev.sh check` and the QEMU suite pass with it.
* Packages (`PKGBUILD`, T008) build with the pinned toolchain through `rustup` in
  the dev container, not with whatever `rust` package the Arch snapshot contains,
  so the compiler that built a release is known exactly.

### Workspace layout

```
Cargo.toml                 workspace root: members, [workspace.package], [workspace.lints], [workspace.dependencies]
Cargo.lock                 committed; builds use --locked
rust-toolchain.toml        exact toolchain
crates/
  atenia-common/           config layering, paths, logging, credentials (library)
  atenia-proto/            domain types, D-Bus interface traits, error catalog (library)
  atenia-taskd/            task service (binary)
  atenia-agent/            agent loop for one task (binary)
  atenia-capd/             capability broker (binary, system service)
  atenia-routerd/          model router (binary)
  atenia-toolhost/         MCP host and sandbox launcher (binary)
  atenia-egress/           egress proxy for one task (binary, ADR-0006)
  atenia-tools/            built-in MCP tool servers (one binary per tool)
  atenia-undo/             snapshots and undo journal (library + helper)
  atenia-memd/             personal memory (binary)
  atenia-ctl/              command line (binary)
  atenia-shell/            GTK4 desktop shell (binary)
  atenia-install/          installer (binary)
  atenia-firstboot/        first-boot assistant (binary)
tests/
  vm/harness/              QEMU harness (binary crate, ADR-0013)
  adversarial/             attack suite (T025)
```

* Crate and binary names carry the `atenia-` prefix; the binary installed as
  `/usr/bin/atenia-<name>` is built from `crates/atenia-<name>`.
* Shared dependency versions live in `[workspace.dependencies]`; member crates
  write `dep = { workspace = true }`.
* Libraries expose typed errors (`thiserror`); binaries add context (`anyhow`)
  only at their edges, as `ENGINEERING.md` requires.

### Core libraries

| Need | Crate | Licence | Why |
|---|---|---|---|
| Async runtime | `tokio` | MIT | De facto standard; zbus supports it via its `tokio` feature [zbus]. One runtime everywhere. |
| D-Bus | `zbus` (6.x) | MIT | Pure Rust, "doesn't depend on C libraries" [zbus]; ADR-0003. |
| GTK4 | `gtk4` (gtk4-rs), `gtk4-layer-shell` bindings | MIT | Official Rust bindings; ADR-0008. |
| Landlock | `landlock` | MIT OR Apache-2.0 | Maintained by the Landlock authors; safe API with best-effort ABI handling [rust-landlock]. |
| seccomp | `seccompiler` | Apache-2.0 OR BSD-3-Clause | Pure-Rust BPF compiler from rust-vmm; produces the filter that bubblewrap loads with `--seccomp FD` [seccompiler]. |
| SQLite | `rusqlite` | MIT | Mature; bundled or system SQLite. |
| Logging | `tracing`, `tracing-journald` | MIT | Structured fields to the journal. |

These are the expected choices; each one still passes `cargo deny` when it is
added, and a better-maintained alternative can replace it without a new ADR.

### Lints

The **source of truth** for the lint set is `[workspace.lints]` in the root
`Cargo.toml` together with `clippy.toml`; every member has
`[lints] workspace = true`. This ADR fixes the principles, and a change to the
lint set that keeps to them needs no new ADR:

* `unsafe` is denied workspace-wide (`unsafe_code`, `unsafe_op_in_unsafe_fn`),
  so a crate can opt in only through the procedure below.
* Public items are documented (`missing_docs`), and so are `Debug`
  implementations and anything else the root `Cargo.toml` asks for.
* Clippy runs with its default groups and `pedantic`.
* Errors are handled, not ignored: `unwrap_used` and `expect_used` warn, and
  `clippy.toml` allows them in tests only, where a panic is how a test fails.
* Leftovers (`dbg_macro`, `todo`, `unimplemented`) do not reach `main`.
* Every `unsafe` block carries a `// SAFETY:` comment
  (`undocumented_unsafe_blocks`).
* The gates run clippy with `-D warnings`, so every warning blocks a merge.
* A lint is silenced only locally, with `#[allow(...)]` or `#[expect(...)]` and a
  comment that says why.

**Unsafe code.** One module is allowed `unsafe` today (below); no other crate
or module is. The expected needs have safe
answers: Landlock through the `landlock` crate, seccomp through `seccompiler`,
passing a file descriptor to bubblewrap by clearing `FD_CLOEXEC` with a safe
wrapper (`rustix`) before `exec`. A crate that needs `unsafe` must amend this ADR
with the reason, and every block carries a `// SAFETY:` comment.

Allowed by amendment:

* **`atenia-memd`, module `vector` only (T026, 2026-11-29).** memd's vector
  search is the sqlite-vec extension (ADR-0015 §8 pins it at 0.1.9 for its
  delete path). The `sqlite-vec` crate compiles its C source into the binary
  against rusqlite's bundled SQLite, but registering it on a connection means
  calling its C entry point `sqlite3_vec_init` with the connection's raw
  `sqlite3` handle, and rusqlite has no safe API for that: its own ways in
  (`load_extension`, auto-extensions) are `unsafe` too, and loading a shared
  object from disk would add a file memd must trust. The allowance is one
  `#[allow(unsafe_code)]` on `pub mod vector` (not crate-wide), around one
  `unsafe` call with its `// SAFETY:` comment: the handle belongs to a
  connection borrowed for the whole call, the error pointer is one memd owns
  and frees with `sqlite3_free`, and only `sqlite3_vec_init` is registered
  (not the NumPy entry point, which reads files). The module's tests check
  that the registered extension reports the pinned version.

### Licences of dependencies

`deny.toml` (from T004) is the source of truth for the allow-list. It allows only
permissive licences compatible with distributing the whole under Apache-2.0:
0BSD, Apache-2.0, Apache-2.0 WITH LLVM-exception, BSD-2-Clause, BSD-3-Clause,
BSL-1.0, CC0-1.0, CDLA-Permissive-2.0, ISC, MIT, MIT-0, Unicode-3.0, Unlicense
and Zlib. Copyleft (GPL, LGPL, AGPL) and weak copyleft (MPL, EPL) are not on it:
for crates we link statically they would add conditions to our binaries that
Apache-2.0 alone does not have. Adding a licence of either kind is a decision for
the maintainers, recorded in a new ADR; adding another permissive licence is an
ordinary reviewed change to `deny.toml`. System libraries that are dynamically
linked and packaged separately (GTK, GLib) are not crates and are outside this
rule.

### Consequences

* Good, because memory safety removes whole classes of bugs from the code that
  parses untrusted input.
* Good, because one workspace means one `cargo test`, one `cargo deny` and one
  set of lints for the whole project.
* Good, because zbus and gtk4-rs are maintained and used by other desktop
  projects, so we are not alone in depending on them.
* Bad, because Rust compile times are long; mitigated by cached target and
  registry volumes in the dev container (T004).
* Bad, because GTK4 in Rust has a learning curve (GObject subclassing), which
  raises the bar for shell contributors.
* Bad, because pinning to the newest stable means contributors on distribution
  compilers must use `rustup` (it reads `rust-toolchain.toml` automatically).

### Confirmation

* T004: `scripts/dev.sh check` runs `cargo fmt --check`, `cargo clippy
  --workspace --all-targets -- -D warnings`, `cargo test --workspace` and
  `cargo deny check`, with the toolchain from `rust-toolchain.toml`.
* Reviewer rejects any `unsafe` block or lint suppression without the required
  ADR or comment.

## Pros and Cons of the Options

### Rust

* Good, because of memory safety without a garbage collector.
* Good, because the ecosystem covers every mechanism we reuse.
* Bad, because of compile times and a steeper learning curve.

### Go

* Good, because it is simple to learn and compiles fast.
* Good, because `godbus` and many system tools exist.
* Bad, because GTK4 bindings for Go are less mature than gtk4-rs, so the shell
  would likely be a second language.
* Bad, because Landlock, seccomp and namespace setup need care around the
  multi-threaded Go runtime (namespaces and Landlock apply per thread unless the
  whole process is restricted), which is exactly where we need precision.

### C (with GLib)

* Good, because GLib, GDBus and GTK are native, and most of the Linux desktop is
  written this way.
* Bad, because memory-unsafe parsing of untrusted model and tool output is the
  wrong default for a security-critical agent layer.

### Python for services, Rust for security-critical parts

* Good, because Python is fast to write and has the largest AI ecosystem.
* Bad, because two languages double the gates, the packaging and the review
  skills needed.
* Bad, because a resident Python interpreter per service costs memory on the
  8 GB minimum tier.

## More Information

Sources (retrieved 2026-11-28):

* [rust-1.85] "Announcing Rust 1.85.0 and Rust 2024":
  <https://blog.rust-lang.org/2025/02/20/Rust-1.85.0/>
* [zbus] zbus README and `Cargo.toml` (version 6.5.0, licence MIT):
  <https://github.com/z-galaxy/zbus>
* [rust-landlock] <https://github.com/landlock-lsm/rust-landlock> (`Cargo.toml`
  licence `MIT OR Apache-2.0`).
* [seccompiler] <https://github.com/rust-vmm/seccompiler> (`Cargo.toml` licence
  `Apache-2.0 OR BSD-3-Clause`).
* Rust 1.100 was reported released on 2026-11-12 (Phoronix,
  <https://phoronix.com/news/Rust-1.100-Released>); the official announcement
  was not retrieved for this ADR. T004 pinned 1.100.1 in `rust-toolchain.toml`,
  and the dev container installs it with `rustup`, which fails for a version
  that does not exist, so every passing `scripts/dev.sh check` confirms the pin.
