# AtenIA OS — Architecture overview

Status: baseline, refined by ADR-0001 to ADR-0015 (2026-11-28). The decisions
and their reasons live in [`docs/adr/`](../adr/README.md); this file is the
summary. When an ADR and this file disagree, the ADR wins and this file is
updated. Interface drafts are in [`dbus/`](dbus/README.md).

## 1. The idea

Today the unit of work on a computer is the application: the person opens
programs and carries data between them. In AtenIA OS the unit of work is the
**task** (an *encargo*): the person states an outcome, agents carry it out with
explicit, scoped permissions, and the person supervises and decides. Programs
stop being screens and become **capabilities** that agents can use.

Three properties are non-negotiable from the first version:

1. **Permissions per task, not per application.** A task gets a grant with scope
   (paths, hosts, tools), budget (steps, tokens, time, money) and expiry. When
   the task ends, the grant ends. (ADR-0005)
2. **Irreversibility is a system concept.** Every action is classified as
   reversible or irreversible. Reversible actions run and can be undone (snapshot
   or undo journal). Irreversible actions need the person's explicit approval,
   either for the exact call or, when the person approves the plan, for exact
   arguments bound in advance. (ADR-0005, ADR-0009)
3. **Data is not instructions.** Content from outside (web, mail, documents,
   tool output) is labelled untrusted. An irreversible action that derives from
   untrusted content always goes to the decision tray, and so does sending
   private data out when untrusted content is in play. This is the system-level
   answer to prompt injection. (ADR-0012)

## 2. Base distribution

Arch Linux, built with `archiso`, with an own signed pacman repository
(`[atenia]`) (ADR-0001). Releases pin every upstream repository to one date of
the Arch Linux Archive, the dev container image by digest, the Rust toolchain
and `Cargo.lock`, so a release can be rebuilt from its tag (ADR-0011).

## 3. Components

All components are small services that follow Linux conventions. Rust (edition
2024, one Cargo workspace) is the implementation language for daemons, CLI,
desktop shell and test harness (ADR-0002). Services talk over D-Bus through
zbus (ADR-0003).

| Component | Runs as | Talks over | Responsibility |
|---|---|---|---|
| `atenia-taskd` | systemd user service | session bus `org.atenia.Tasks1`, `org.atenia.Decisions1`; system bus to capd; peer-to-peer to each task | Task lifecycle: create, plan, run, wait for decisions, cancel, undo. Starts each task as transient units (ADR-0004). Sees all traffic of a task, computes its taint labels (ADR-0012), checks every tool call with capd and forwards only allowed ones, and writes the undo journal (ADR-0009). Persistent (SQLite under `$XDG_STATE_HOME/atenia`), survives restarts. |
| `atenia-agent` | `atenia-agent-<id>.service`, transient user unit in the task's slice | peer-to-peer `TaskRuntime1` with taskd only | The agent loop for one task: model call → tool call → observation → … under the task's budget. No network, no home, no buses, no `/run`, its own PID namespace and a Landlock domain, so it cannot see or reach any other process (ADR-0004). |
| `atenia-toolhost` | `atenia-tools-<id>.service`, transient user unit in the task's slice | peer-to-peer `ToolHost1` with taskd; MCP over stdio to tools | Runs the calls taskd forwards, on tool servers each under bubblewrap, Landlock and seccomp. No buses, no `/run`, never the host network; tools reach the network only through the egress proxy (ADR-0006). |
| `atenia-egress` | `atenia-egress-<id>.service`, transient user unit in the task's slice, only with host scopes | peer-to-peer `Egress1` with taskd; HTTPS `CONNECT` to granted hosts | Outbound half of the egress proxy: each tool reaches only its own granted hosts, only while one of its calls is in flight (ADR-0006). |
| `atenia-capd` | systemd system service, user `atenia-capd` | system bus `org.atenia.Capabilities1` | Capability broker: issues, checks and revokes grants; applies the irreversibility and taint policy; asks polkit for privileged grants; writes the audit log. Accepts issue, check and approval only from taskd's unit (and model checks from routerd's), identified by pidfd (ADR-0003, ADR-0005). |
| `atenia-routerd` | systemd user service | session bus `org.atenia.Router1`; system bus to capd | Chooses the model for each call from task class, confidentiality, privacy mode and local self-check; records every routing decision. Adapters: OpenAI-compatible Chat Completions, Anthropic Messages API, local, mock. Keys encrypted with `systemd-creds --user` (ADR-0007). |
| `atenia-llm` | systemd system service, user `atenia-llm` | HTTP on the UNIX socket `/run/atenia-llm/llm.sock` only; no network | Local model runtime (llama.cpp `llama-server`), CPU, Vulkan or CUDA. Model chosen by hardware tier (ADR-0007). |
| `atenia-memd` | systemd user service | session bus `org.atenia.Memory1` | Personal memory: entities and facts with provenance and labels; vector search; forgetting and export. Tasks reach it only through taskd. |
| Decisions | part of taskd | session bus `org.atenia.Decisions1` | Pending decisions with options, recommendation, irreversibility flag, and a binding to the exact call (digest). |
| `atenia-ctl` | CLI | session and system buses | Everything without a desktop, `systemctl`-style. Works on servers. |
| `atenia-shell` | GTK4 + gtk4-layer-shell client on labwc, login through greetd | session bus | Four surfaces: task board, decision tray, generated surfaces per task, expandable trace. Renders untrusted text as plain text and results from a declarative schema only. Classic windows remain available ("manual mode") (ADR-0008). |

Each running task is a slice `app-atenia-task-<id>.slice` with the budget's
memory, CPU and process limits, containing the agent, tools and egress services
(diagram: [task execution](diagrams/task-execution.svg)). Task processes never
reach the session bus, the system bus, the user's systemd manager, the Wayland
socket, the cgroup file system or any process outside their own unit.

## 4. Paths (FHS and XDG)

- Binaries `/usr/bin/atenia-*`, private helpers `/usr/lib/atenia/` (for example
  `atenia-sandbox-exec`, tool servers in `/usr/lib/atenia/tools/`).
- Vendor defaults `/usr/share/atenia/`, admin overrides `/etc/atenia/`, user
  overrides `$XDG_CONFIG_HOME/atenia/`. Later layers override earlier ones.
  Exception: tool manifests (`/usr/share/atenia/tools/`, `/etc/atenia/tools/`)
  have no user layer in 0.1 (ADR-0006).
- System state: `/var/lib/atenia-capd/` (grants, mode `0700`),
  `/var/lib/atenia-llm/models/` (GGUF models, `0700`). User state `$XDG_STATE_HOME/atenia/` (tasks, traces, undo
  journal), user data `$XDG_DATA_HOME/atenia/` (memory), encrypted provider keys
  `$XDG_CONFIG_HOME/atenia/credentials/`.
- Runtime: `/run/atenia-llm/` (model socket), `$XDG_RUNTIME_DIR/atenia/`.
- Units in `/usr/lib/systemd/{system,user}/`, D-Bus policy and service files,
  polkit actions, `sysusers.d` (`atenia-capd`, `atenia-llm`) and `tmpfiles.d`
  entries shipped by packages.

## 5. Models

- **Local** handles everyday, repetitive work: classify, route, extract,
  summarise, short drafts, simple tool use. Chosen per hardware tier by a
  measured benchmark (task T018), never by reputation.
- **Remote** is whatever the person connects: an API key for a provider, or a
  self-hosted OpenAI-compatible server. Keys are encrypted with
  `systemd-creds --user`, never stored in plain text (ADR-0007).
- Without a usable local model the system still works, sending everything to the
  remote model.
- Privacy modes: `local-only`, `prefer-local` (proposed default), `prefer-remote`.
  Under `prefer-local`, private content never goes to a remote model without a
  decision.

| Tier | CPU | RAM | GPU memory | Local model (indicative) |
|---|---|---|---|---|
| Minimum | x86-64 with AVX2, 4 cores | 8 GB | none | 1–2 B parameters on CPU |
| Recommended | 6–8 cores | 16 GB | 8 GB | 7–9 B, 4-bit, on GPU |
| Comfortable | 8+ cores | 32 GB | 12–16 GB | 12–14 B, or a fast and a good model |

These tiers are a hypothesis until T018 measures them.

## 6. Storage and undo

Installed systems use btrfs with subvolumes `@` (root), `@home`, one subvolume
per person's home (`@home/<user>`), `@snapshots`, and `@var_log` and
`@var_cache_pkg` excluded from root snapshots (ADR-0009). Before a task with
write access runs, snapper takes a pre snapshot of the affected config
(`home-<user>` or `root`), and a post snapshot when it ends. taskd keeps a write
record of every path the task's calls write, hashed before and after each call.
Undo restores only paths whose whole history in that record is the task's own;
a path that someone else also changed (before, during or after the task), a
path that changed during the task without any call of the task writing it, and
a path whose parent is now a link or a mount point are listed in a decision
instead of being restored. Undo never follows links the task left behind.
Where btrfs is not available (the live ISO, ext4), taskd keeps an undo
journal (copy before write, outside every task unit) with a size limit, for
actions whose manifest declares they change only the paths they name; what
cannot be undone is treated as irreversible. `atenia-ctl task undo <id>` reverts a task.

## 7. Security model (summary)

The full threat model, with every control, the task that implements it and the
test that will attack it, lives in
[`docs/security/THREAT_MODEL.md`](../security/THREAT_MODEL.md) (T003). In short:

- **Grants** (ADR-0005): default deny, never widened, checked per call by capd
  outside the user's trust domain; a task cannot issue or approve anything, and
  each approval allows its exact call once. Grant paths are resolved without
  following links. Under a grant on the home directory, a task sees only the
  home's non-hidden entries: AtenIA's own state, the home's snapshots, every
  hidden entry of the home and every XDG directory (where code that runs at
  login or in the session is configured) are masked and refused. AtenIA's own
  state and the snapshots can never be granted; the others only by name with
  administrator approval, and every write there needs a decision. Inside a
  granted project, writes to git's configuration and hooks and to direnv's
  files need a decision too, also when a call moves or copies a directory that
  contains them into place (ADR-0015). Whether a file change can be undone is decided
  from the paths an action writes, never from the effect its manifest
  declares, and taskd forwards no write whose path goes through a symbolic link
  or names a file that has another name through a hard link, so these name
  rules cannot be sidestepped by a call. Execution points that run only when
  the person runs something (build files, package scripts) remain reachable
  under a write grant, and so does anything a compromised tool server writes
  outside a call; T003 lists them.
- **Public directories** (ADR-0005, ADR-0012): the person declares a directory
  public once, and every task treats writing private data into it as a
  declassification that needs a decision.
- **Containment** (ADR-0004, ADR-0006): the agent has no file, network, bus or
  process access; tools see only the grant's paths, and reach only their granted
  hosts through the egress proxy during their own calls, under bubblewrap,
  Landlock and seccomp. The proxy connects only to globally reachable unicast
  addresses, so a granted name that resolves to a loopback, private, shared or
  other special-purpose address reaches nothing, unless the grant names that
  address literally; a literal local-network address is then a privileged
  scope, and loopback and link-local addresses are refused (ADR-0015). No task process reaches a bus, the desktop, the cgroup
  file system or another process of the person: `/run` is empty, each unit has
  its own PID namespace and a Landlock domain. Task units see only pseudo
  devices in `/dev` (no microphone, camera, tokens or the host's shared
  memory), nothing of `/var`, `/srv`, `/opt`, `/mnt` or `/media` (so no core
  dumps or journal files), and leave no core dumps. No task unit or tool can
  use io_uring, and the tools unit opens no netlink socket but `NETLINK_ROUTE`
  (ADR-0015). The residual risk is stated
  honestly: a toolhost compromised by a malicious tool server can act within the
  grant without decisions (ADR-0005); T003 lists it.
- **Labels** (ADR-0012): integrity and confidentiality labels, computed by taskd
  only, sticky per task, private unless a trusted source says public;
  irreversible actions after untrusted content, and private data leaving after
  untrusted content (including what a network tool can read), need a decision
  bound to the exact canonical arguments.
- **Decisions** (Decisions1, ADR-0015): titles and explanations come from fixed
  templates, arguments are shown exactly, with control, bidirectional, line
  separator and invisible characters escaped; a task has at most one pending
  decision, is not asked again about a call the person denied, and ends after
  20 decisions.
- **Audit**: every grant operation and check is logged to the journal with
  structured fields, written by capd's own unit.
- **Secrets**: provider keys encrypted with systemd credentials, never logged;
  routerd, which holds them decrypted, is not dumpable and leaves no core dumps.
- **Forgetting** (ADR-0015): on btrfs installs, where the installer and
  `atenia-ctl` create AtenIA's own data and state directories as nested
  subvolumes, they are outside home snapshots; elsewhere memd and taskd log a
  warning at start. memd overwrites what it forgets in its database, its
  indexes and its write-ahead log before `Forget` returns; blocks the file
  system frees (btrfs copy-on-write, on any medium) stay on the device, and
  only full-disk encryption protects them (threat model R19). `Forget` reaches memd's store
  only: the context and trace of a task that remembered or retrieved the fact
  keep it until the task is deleted, and deleted tasks are not yet scrubbed
  from taskd's database (threat model R32, gap G4).

## 8. Build, test and release

- A dev container (Arch, pinned by date and digest) builds everything, so builds
  do not depend on the host (ADR-0011).
- CI on every pull request: format, lints, tests, licence and advisory checks.
- CI on main: packages, ISO, and QEMU scenarios run by our harness
  (`tests/vm/harness`, TOML scenarios over the serial console and QMP,
  ADR-0013).
- Releases: signed ISO, checksums, release notes that say exactly what works and
  which reproducibility level was reached (rebuildable is the 0.1 target;
  bit-for-bit is claimed only when a CI job proves it).
