# AtenIA OS — Architecture overview

Status: baseline written before the first ADRs. Each section below is confirmed,
refined or overturned by an ADR in `docs/adr/`. When an ADR and this file
disagree, the ADR wins and this file is updated.

## 1. The idea

Today the unit of work on a computer is the application: the person opens
programs and carries data between them. In AtenIA OS the unit of work is the
**task** (an *encargo*): the person states an outcome, agents carry it out with
explicit, scoped permissions, and the person supervises and decides. Programs
stop being screens and become **capabilities** that agents can use.

Three properties are non-negotiable from the first version:

1. **Permissions per task, not per application.** A task gets a grant with scope
   (paths, hosts, tools), budget (steps, tokens, time, money) and expiry. When
   the task ends, the grant ends.
2. **Irreversibility is a system concept.** Every action is classified as
   reversible or irreversible. Reversible actions run and can be undone (snapshot
   or undo journal). Irreversible actions need the person's explicit approval.
3. **Data is not instructions.** Content from outside (web, mail, documents,
   tool output) is labelled untrusted. An irreversible action that derives from
   untrusted content always goes to the decision tray. This is the system-level
   answer to prompt injection.

## 2. Base distribution

Arch Linux, built with `archiso`, with an own signed pacman repository
(`[atenia]`). Releases pin upstream packages to a dated snapshot of the Arch
Linux Archive so a release is reproducible. Rationale and rejected options are
recorded in ADR-0001.

## 3. Components

All components are small services that follow Linux conventions. Rust is the
implementation language for daemons, CLI and desktop shell.

| Component | Runs as | Bus | Responsibility |
|---|---|---|---|
| `atenia-taskd` | systemd user service | session bus `org.atenia.Tasks1` | Task lifecycle: create, plan, run, pause, cancel, undo. Persistent (SQLite under `$XDG_STATE_HOME/atenia`), survives restarts. |
| `atenia-agent` | one transient systemd user unit per running task | talks to taskd, capd, routerd, toolhost | The agent loop for one task: model call → tool call (checked) → observation → … under the task's budget. Emits trace events. |
| `atenia-capd` | systemd system service | system bus `org.atenia.Capabilities1` | Capability broker: issues, checks and revokes grants; enforces policy; asks polkit for privileged grants; writes the audit log. Nothing reaches a tool without passing through it. |
| `atenia-routerd` | systemd user service | session bus `org.atenia.Router1` | Chooses the model for each call (local or remote) from task class, data sensitivity, user policy (e.g. local-only) and local confidence; records every routing decision. Provider adapters: OpenAI-compatible API (covers most providers and self-hosted servers) and Anthropic Messages API. |
| `atenia-llm` | systemd system service | HTTP on a local Unix socket / localhost | Local model runtime (llama.cpp `llama-server`), CPU, CUDA or Vulkan. Model chosen by hardware profile. |
| `atenia-toolhost` | inside each task's unit | stdio (MCP) | Hosts tools as MCP servers, each sandboxed (bubblewrap, Landlock, seccomp, network namespace with allow-list). Tools declare their actions and reversibility in a manifest. |
| `atenia-memd` | systemd user service | session bus `org.atenia.Memory1` | Personal memory: entities, documents, decisions, each with provenance; vector search; user-controlled forgetting and export. |
| Decisions | part of taskd | session bus `org.atenia.Decisions1` | Pending decisions with options, recommendation and an explicit irreversibility flag. |
| `atenia-ctl` | CLI | both buses | Everything without a desktop, `systemctl`-style. Works on servers. |
| `atenia-shell` | Wayland layer-shell client (GTK4 + gtk4-layer-shell) on labwc | session bus | Four surfaces: task board, decision tray, generated surfaces per task, expandable trace. Classic windows remain available ("manual mode"). |

## 4. Paths (FHS and XDG)

- Binaries `/usr/bin/atenia-*`, private helpers `/usr/lib/atenia/`.
- Vendor defaults `/usr/share/atenia/`, admin overrides `/etc/atenia/`, user
  overrides `$XDG_CONFIG_HOME/atenia/`. Later layers override earlier ones.
- System state `/var/lib/atenia/`, user state `$XDG_STATE_HOME/atenia/`, user
  data `$XDG_DATA_HOME/atenia/`, runtime `/run/atenia/` and `$XDG_RUNTIME_DIR/atenia/`.
- Units in `/usr/lib/systemd/{system,user}/`, D-Bus policy and service files,
  polkit actions, `sysusers.d` and `tmpfiles.d` entries shipped by packages.

## 5. Models

- **Local** handles everyday, repetitive work: classify, route, extract,
  summarise, short drafts, simple tool use. Chosen per hardware tier by a
  measured benchmark (task T018), never by reputation.
- **Remote** is whatever the user connects: an API key for a provider, or a
  self-hosted OpenAI-compatible server. Keys are stored with `systemd-creds` or
  the Secret Service, never in plain text.
- Without a usable local model the system still works, sending everything to the
  remote model. A local-only privacy mode is available.

| Tier | CPU | RAM | GPU memory | Local model (indicative) |
|---|---|---|---|---|
| Minimum | x86-64 with AVX2, 4 cores | 8 GB | none | 1–2 B parameters on CPU |
| Recommended | 6–8 cores | 16 GB | 8 GB | 7–9 B, 4-bit, on GPU |
| Comfortable | 8+ cores | 32 GB | 12–16 GB | 12–14 B, or a fast and a good model |

These tiers are a hypothesis until T018 measures them.

## 6. Storage and undo

Installed systems use btrfs with subvolumes (`@`, `@home`, `@snapshots`).
Before a task with write capabilities runs, a snapshot is taken (snapper for the
system, subvolume snapshots for home). Where btrfs is not available, tools keep
an undo journal (copy before write). `atenia-ctl task undo <id>` reverts a task.

## 7. Security model (summary)

The full threat model lives in `docs/security/THREAT_MODEL.md`. In short:
untrusted content is labelled and the label propagates; capd checks every tool
call against the grant; tools run sandboxed with least privilege; irreversible
actions require a human decision; every decision and action is logged to the
journal with structured fields; secrets live in systemd credentials or the
Secret Service.

## 8. Build, test and release

- A dev container (Arch, pinned) builds everything, so builds do not depend on
  the host.
- CI on every pull request: format, lints, tests, licence and advisory checks.
- CI on main: packages, ISO, and a boot test of the ISO in QEMU.
- Releases: signed ISO, checksums, release notes that say exactly what works.
