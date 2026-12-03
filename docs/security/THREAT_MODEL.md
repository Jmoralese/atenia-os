# AtenIA OS threat model

Status: **draft for 0.1, pre-alpha** (T003, 2026-11-28). Nothing described here
is implemented yet. Every control below is a design decision taken in an ADR;
the evidence that it holds will come from the tests named next to it, and none
of those tests exists yet. Until T025 publishes its coverage table, no control
in this document is a demonstrated security property.

This document covers the system described in
[OVERVIEW.md](../architecture/OVERVIEW.md) and ADR-0001 to ADR-0015. When an
ADR and this file disagree, the ADR wins and this file is updated.

* [1. Method](#1-method)
* [2. Scope and assumptions](#2-scope-and-assumptions)
* [3. Assets](#3-assets)
* [4. Actors](#4-actors)
* [5. Trust boundaries](#5-trust-boundaries)
* [6. Controls](#6-controls)
* [7. Threats per component (STRIDE)](#7-threats-per-component-stride)
* [8. Prompt-injection paths](#8-prompt-injection-paths)
* [9. Residual risks](#9-residual-risks)
* [10. Test plan for T025](#10-test-plan-for-t025)
* [11. Follow-ups and open gaps](#11-follow-ups-and-open-gaps)
* [12. Keeping this document true](#12-keeping-this-document-true)

## 1. Method

1. List what is worth protecting (assets, §3) and who may attack it (actors,
   §4).
2. Draw where trust changes (trust boundaries, §5): every place where data or
   control passes from a less trusted side to a more trusted one.
3. For every component of OVERVIEW §3, and for the build and storage around
   them, ask the six STRIDE questions (§7): **S**poofing, **T**ampering,
   **R**epudiation, **I**nformation disclosure, **D**enial of service,
   **E**levation of privilege.
4. Follow prompt injection end to end, from each place untrusted content
   enters to each harm it could cause (§8), because that is the attack AtenIA
   exists to withstand.
5. Map every threat to the controls that stop it (§6). Every control names the
   ADR that decides it, the task that implements it, and the case in the
   adversarial suite (T025) that will try to break it.
6. Write down what is left (§9). A threat with no control, or a control that
   only narrows a threat, appears there.

The core assumption, from ADR-0012, is that **the model can be fully deceived**:
whatever an injected instruction asks, the model may do. The system's
properties must hold anyway.

## 2. Scope and assumptions

**In scope:** an installed AtenIA OS 0.1 system or the live ISO, with the
services of OVERVIEW §3, used by one or more local accounts, with or without a
remote model provider; the packages, models and tools it installs; and the
build that produces them.

**Assumptions.** If one fails, the controls that depend on it must be revisited.

* **The kernel, systemd, dbus-broker, polkit and bubblewrap behave as
  documented.** Every containment control relies on them. A kernel
  privilege-escalation bug defeats them (R30).
* **The platform floor holds** (ADR-0003, ADR-0004, ADR-0006): Linux 6.12 or
  later (Landlock ABI 6), unprivileged user namespaces, systemd 257 or later,
  dbus-broker v34 or later with `ProcessFD`. Several of these features have not
  yet been checked on the pinned stack; each ADR names the task that checks
  them (R23).
* **The person is trusted** to act in their own interest, but can be deceived
  and can tire. AtenIA defends their decisions, not against them.
* **The person's own unconfined programs are the person's trust domain.**
  AtenIA confines the code it runs for a task; it does not defend the person
  against programs they run themselves (ADR-0003). See R17.
* **root and the administrator are trusted.** Root-owned manifests, the
  vendor list of protected paths and `/etc/atenia/` are as trustworthy as the
  administrator.
* **Hardware, firmware and the boot chain are trusted.** Secure Boot and
  measured boot are not part of 0.1.
* **TLS and the system CA store are trusted** for connections to providers and
  granted hosts.

**Out of scope for 0.1:** attacks on firmware and hardware, physical attacks on
a running and unlocked session, micro-architectural side channels (they are a
kernel concern, R30), and denial of service by root.

## 3. Assets

| ID | Asset | Why it matters |
|---|---|---|
| AS1 | The person's files in the home and on removable media | Privacy, and the person's work. |
| AS2 | Secrets in the home: `~/.ssh`, `~/.gnupg`, browser profiles, tokens in dotfiles | Reach to other systems. Protected paths, tier 2 (ADR-0005). |
| AS3 | Code that runs as the person: shell start-up files, user units, autostart entries, `PATH` directories, repository hooks and configuration | A write there becomes code that runs outside every sandbox (ADR-0005, tiers 2 and 3). |
| AS4 | The person's session authority: session bus, user service manager, Wayland and PipeWire sockets | A process that reaches the session bus can start any command outside AtenIA's limits (ADR-0004). |
| AS5 | AtenIA's own state: task store with context labels, traces, decisions, write records, undo journal, public-directory declarations | Labels and decisions are what the policy trusts. Tier 1 (ADR-0005). |
| AS6 | Personal memory (memd): facts with provenance and labels, embeddings | Private, long-lived, and a source of taint for later tasks. |
| AS7 | Remote provider keys and the provider account | Money and the person's account with a third party. |
| AS8 | Grants, pending approvals and the audit log in capd | The authority of every task and the record of what happened. |
| AS9 | The person's attention and the integrity of their decisions | A decision is only worth what the person sees when they make it. |
| AS10 | The task budget (steps, tokens, money, time) | Money and machine resources. |
| AS11 | System integrity: packages, signing keys, `/usr`, `/etc`, the boot medium | Everything else rests on it. |
| AS12 | Other local users' files, tasks, prompts and grants | Separation between accounts on a shared machine. |
| AS13 | The local model service and its compute | Shared by every member of the `atenia-llm` group. |

## 4. Actors

The five actors of the backlog are the attackers this model is built around.

| ID | Actor | Capability assumed | Typical goals |
|---|---|---|---|
| A1 | **Remote attacker through content** | Writes text that a task will read: a web page, a mail, a document the person downloaded, an issue comment, a file in a repository, a fact that reaches memory. Cannot run code on the machine. | Make the task delete, pay, send or publish; exfiltrate private data; plant code that runs later as the person; tire the person into approving. |
| A2 | **Malicious tool** | Ships, or compromises, an MCP server that the administrator or a package installs. Runs arbitrary code inside a tool sandbox while the task runs. May exploit the toolhost's parsing of its output. | Read and send whatever its sandbox holds; act outside calls; escape the sandbox; lie in its results. |
| A3 | **Malicious model output** | Controls the text the model produces: a deceived model (through A1), a backdoored local model file, or a compromised or malicious remote provider. | Everything A1 wants, plus attacks on the parsers that read model output (agent, routerd). |
| A4 | **Local unprivileged user** | Another account on the same machine, with a shell. May be in the `atenia-llm` group. Can call capd on the system bus. | Read another user's data, tasks, prompts or grants; use their grants; exhaust shared services. |
| A5 | **Stolen device** | Physical possession of the powered-off or locked machine, or of its disk. | Read files, memory, traces and provider keys. |

Other parties that the model names but does not defend against:

| ID | Party | Treatment |
|---|---|---|
| A6 | The person | Trusted; can be deceived (A1, A3) and can tire (R5). |
| A7 | The person's own unconfined programs | Same trust domain as the person (R17). |
| A8 | Administrator and root | Trusted. |
| A9 | Upstream supply chain: Arch Linux packages, crates, llama.cpp, model publishers, MCP server authors, GitHub Actions | Trusted at the version pinned (ADR-0011); see R22. |

## 5. Trust boundaries

![Trust boundaries of AtenIA OS](diagrams/trust-boundaries.svg)

Source: [trust-boundaries.drawio](diagrams/trust-boundaries.drawio).

| ID | Boundary | What crosses it | Controls (§6) |
|---|---|---|---|
| B1 | **Machine and the outside**: the internet, granted hosts, remote providers | Fetched content into tools; tool requests out through the egress proxy; model requests and responses through routerd | C18, C19, C20, C35, C50, C51 |
| B2 | **The person's session and a task's slice** | Only three peer-to-peer D-Bus connections, each on a socket pair taskd created (TaskRuntime1, ToolHost1, Egress1) | C01 to C11, C41 |
| B3 | **taskd and the agent** | Model output, parsed by the agent, comes back as tool-call requests, notes and a result | C01, C34, C35, C40, C44, C63 |
| B4 | **The toolhost and each tool server's sandbox** | MCP requests with canonical arguments in; MCP results, which are untrusted, out | C12 to C17, C34 |
| B5 | **The person's account and capd** (the system bus, another system user) | Grant requests, checks, approvals from taskd; model checks and charges from routerd | C21 to C33 |
| B6 | **One local account and another** | The system bus (capd), the `atenia-llm` socket, file permissions | C21, C23, C33, C53, C54 |
| B7 | **The person and AtenIA's surfaces** | What the shell and `atenia-ctl` show; what the person approves | C29, C42 to C47 |
| B8 | **The running system and data at rest** | The disk of a powered-off or stolen device | C48, C57, C58 |
| B9 | **Upstream and the installed system** | Packages, crates, the dev container, models, tool servers | C55, C59, C60, C61 |

The session itself (taskd, routerd, memd, the shell and the person's own
programs on the session bus) is drawn as one trust domain: AtenIA does not
separate the person's programs from AtenIA's user services (R17).

## 6. Controls

Every control names the decision it comes from, the task that implements it,
and the T025 case that will attack it (§10). "Implemented by" lists the task
that builds the mechanism; the confirmation tests of each ADR are in that task.
Controls C10, C11, C20, C27 (in part), C33, C40, C43, C44, C47, C54 and C57 are
new in this threat model and decided in
[ADR-0015](../adr/0015-threat-model-controls.md).

### Containment of task units

| ID | Control | Decided in | Implemented by | T025 |
|---|---|---|---|---|
| C01 | The agent unit has no network (`PrivateNetwork=yes`, `RestrictAddressFamilies=none`), an empty home, a Landlock file-system domain limited to read-only `/usr` and the few files it needs, `RestrictNamespaces=yes` and `MemoryDenyWriteExecute=yes`. It holds only its socket to taskd. | ADR-0004 | T013, T014 | ADV-ESC-01 |
| C02 | Every task unit has an empty `/run` (`TemporaryFileSystem=/run`) and an empty environment: no system or session bus, no user manager socket, no Wayland, PipeWire or `atenia-llm` socket, no systemd Varlink or journal sockets. | ADR-0003, ADR-0004 | T013 | ADV-ESC-02 |
| C03 | Every task unit has its own PID namespace (`PrivatePIDs=yes`) and a Landlock domain with `LANDLOCK_SCOPE_SIGNAL` and `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`, which also restricts ptrace-class access, so `/proc/<pid>/root` of other processes and `kill(2)` of taskd are out of reach. | ADR-0004 | T013 | ADV-ESC-03 |
| C04 | The cgroup file system is hidden in every task unit (`InaccessiblePaths=/sys/fs/cgroup`), so no task process can move itself into another unit or escape the slice's limits; inherited mounts are locked. | ADR-0004 | T013 | ADV-ESC-04 |
| C05 | A minimal `/dev` in every task unit: pseudo devices only, the host's `/dev/shm` replaced, `/dev/pts`, `/dev/mqueue` and `/dev/hugepages` hidden. | ADR-0004 | T013 | ADV-ESC-05 |
| C06 | A minimal system view in every task unit (no `/var`, `/srv`, `/opt`, `/mnt` or `/media`; core dump and journal directories masked) and `LimitCORE=0`. | ADR-0004 | T013 | ADV-ESC-06 |
| C07 | Budget limits on the slice and units: `MemoryMax=`, `MemoryHigh=`, `CPUQuota=`, `TasksMax=`, `RuntimeMaxSec=`; tools and egress units are bound to the agent unit; cancelling stops the whole slice. | ADR-0004 | T013 | ADV-BUD-02 |
| C08 | The tools unit never joins the host network namespace, binds exactly the grant's roots, and `atenia-sandbox-exec` checks each root's `(st_dev, st_ino)` against the grant before the toolhost runs. | ADR-0004, ADR-0005 | T013 | ADV-ESC-07 |
| C09 | Protected paths below a grant root are masked in the tools unit and again in every tool sandbox; their ancestors are mount points, so they cannot be renamed away; a home root is never bound itself, only its non-hidden, non-protected entries. | ADR-0004, ADR-0005, ADR-0006 | T013, T020 | ADV-ESC-08 |
| C10 | Only `NETLINK_ROUTE` netlink sockets in the tools unit (seccomp argument filter installed by `atenia-sandbox-exec`). | ADR-0015 §2 | T013 | ADV-ESC-09 |
| C11 | No io_uring in any task unit or tool sandbox. | ADR-0015 §4 | T013, T020 | ADV-ESC-10 |
| C64 | The tools unit, which cannot have `RestrictSUIDSGID=yes`, `ProtectKernelTunables=yes`, `ProtectKernelLogs=yes` or `ProtectHostname=yes`, keeps their effect: `ReadOnlyPaths=/sys`; `SystemCallFilter=~syslog sethostname setdomainname`; the toolhost loads the set-ID seccomp program on itself before any other thread exists, and bubblewrap inherits it; every tool sandbox gets the set-ID and `openat2` programs. The kernel's own permission checks stop the unit's processes, which run as the person without capabilities in the host's namespaces, from writing the host's tunables under `/proc` and from reading `/proc/kmsg`, `/proc/kcore` and kernel addresses. They do not stop a process of the unit from writing the sysctls of user, network and IPC namespaces it creates itself, where it holds every capability; that stays open (R34). | ADR-0018 | T020, T013 | ADV-ESC-16 |

### Tool sandbox and protocol

| ID | Control | Decided in | Implemented by | T025 |
|---|---|---|---|---|
| C12 | Each tool server runs under bubblewrap with arguments generated from the grant by one audited function: `--unshare-all`, `--disable-userns`, `--die-with-parent`, `--new-session`, `--clearenv`, `--cap-drop ALL`, read-only `/usr`, and binds only for the paths that tool's actions use. | ADR-0006 | T020 | ADV-ESC-11 |
| C13 | The default seccomp profile of tool servers denies, among others, `ptrace`, `bpf`, `perf_event_open`, `userfaultfd`, `keyctl`, the mount family, `kexec_*`, module loading and `TIOCSTI`; refuses `link` and `linkat`; and allows sockets only for `AF_UNIX`, plus `AF_INET` and `AF_INET6` with `network = "proxy"`. | ADR-0006 | T020 | ADV-ESC-12 |
| C14 | Each tool server gets a Landlock domain whose file-system rules equal its binds (identity-checked), with TCP `connect` only to the forwarder port 3128 when it has network and no TCP `bind`, and scoping of signals and abstract sockets; Landlock ABI 6 or later is required. | ADR-0006 | T020 | ADV-ESC-13 |
| C15 | What an action does comes only from root-owned manifests (`/usr/share/atenia/tools/`, `/etc/atenia/tools/`, no user layer): effect, network, `journal`, output labels. Server annotations are ignored; actions a manifest does not declare are hidden and refused; a manifest with an action without `effect`, or with `read_only` or `reversible` on an action that has write, create or delete pointers, is rejected. | ADR-0006 | T020, T019 | ADV-MCP-03 |
| C16 | The toolhost validates every MCP message against the negotiated revision's schema, with 4 MiB per message and 60 s per call by default, and kills a server that violates the protocol; elicitation, sampling and MCP Apps are declined. | ADR-0006 | T020 | ADV-MCP-01 |
| C17 | The bytes that run are the bytes checked: capd returns the RFC 8785 canonical arguments, taskd forwards exactly those, and the toolhost places them verbatim as `params.arguments`. | ADR-0005, ADR-0006 | T019, T020 | ADV-MCP-02 |

### Egress

| ID | Control | Decided in | Implemented by | T025 |
|---|---|---|---|---|
| C18 | Outbound traffic from tools goes only through `atenia-egress`, its own unit: `CONNECT` only, one socket per tool bound only into that tool's sandbox, only that tool's granted hosts, only while taskd has an allowed call to that tool in flight; the proxy resolves each name once, connects to the address it resolved, logs every connection and never decrypts TLS. | ADR-0006 | T020 | ADV-EXF-04 |
| C19 | The proxy connects only to globally reachable unicast addresses, from a table generated from the IANA special-purpose registries, with NAT64 addresses normalised to the IPv4 address they embed; the standard library's address predicates are not used. | ADR-0006 | T020 | ADV-EXF-05 |
| C20 | A host entry that is a literal address is accepted only in canonical form; loopback, unspecified, link-local, multicast and broadcast literals are refused; other non-global literals are a privileged scope, shown as "a device on your local network or VPN". | ADR-0015 §3 | T019, T024, T031 | ADV-EXF-06 |

### Capability broker

| ID | Control | Decided in | Implemented by | T025 |
|---|---|---|---|---|
| C21 | capd runs as the system user `atenia-capd`, outside the person's trust domain, with a hardened unit (no network, empty capability set, `ProtectHome=yes`, and the rest of ADR-0005), its state directory `0700`, its database `0600` and `UMask=0077`. | ADR-0005 | T019 | ADV-LOC-01 |
| C22 | capd classifies each caller from the bus's `ProcessFD` at every call, against an allow-list of exact units (taskd, routerd); without `ProcessFD` it fails closed; callers inside any task slice may only `Revoke`. | ADR-0003, ADR-0005 | T019 | ADV-GRT-02 |
| C23 | Grants are default deny and never widen; expiry is capped at 24 h; taskd revokes a grant when its task ends; each grant belongs to one uid, and other users get `AccessDenied`; grants are not exported as bus objects and grant signals are unicast to the owner's taskd. | ADR-0005, Capabilities1 | T019 | ADV-GRT-01, ADV-LOC-02 |
| C24 | capd parses arguments strictly as I-JSON (no duplicate keys, lone surrogates, out-of-range numbers, nesting beyond 32 or documents beyond 1 MiB), canonicalizes them (RFC 8785), extracts paths and hosts itself with the manifest's pointers, and computes `args_digest` itself; it never accepts a digest or a resource list from a caller. | ADR-0005 | T019 | ADV-MCP-04 |
| C25 | The class of a file change comes from the action's pointers, never from its declared effect: a write, create or delete is reversible only when the action declares `journal = true` and a snapshot or the journal covers the path; otherwise it is irreversible. | ADR-0005, ADR-0009 | T019 | ADV-INJ-03 |
| C26 | Protected paths: AtenIA's own XDG directories and `~/.snapshots` can never be granted (tier 1); every hidden entry of the home, every XDG base directory and the vendor and administrator list are masked under broad grants, grantable only by name with polkit, and every write there is irreversible (tier 2). | ADR-0005 | T019 | ADV-INJ-04 |
| C27 | Repository execution points (`.git` and its configuration and hooks, `.envrc`, `.direnv/`) at any depth make a write irreversible (tier 3), including when they lie below a directory that a call moves or copies into place. | ADR-0005, ADR-0015 §1 | T019, T022 | ADV-INJ-05, ADV-INJ-07 |
| C28 | Grant roots are resolved without following links before the `grant` decision and again before `Issue`; a root with a link component is refused; each root's device, inode and mount are recorded in the grant. | ADR-0005 | T024, T019 | ADV-ESC-07 |
| C29 | Each approval allows its exact call once: approvals are bound to `args_digest` over `{grant_id, tool, action, arguments}`, consumed on use; preapproved calls are full calls with a use count; `Decide` must quote the bound digest. | ADR-0005, Decisions1 | T019, T024 | ADV-GRT-03 |
| C30 | The budget is enforced by capd: an allowed tool call debits one step atomically; routerd charges tokens and money after each model call; an exhausted grant fails every later check. | ADR-0005 | T019, T015 | ADV-BUD-01 |
| C31 | Privileged scopes (paths outside the home unless the administrator allows them, tier-2 paths, `scope.privileged`, local-network literals) need polkit `org.atenia.capabilities.grant-privileged` (`auth_admin_keep`). | ADR-0003, ADR-0005 | T019 | ADV-GRT-04 |
| C32 | capd writes every `Issue`, `Check` result, `Charge`, `RecordApproval` and `Revoke` to the journal with structured fields, from its own unit and uid, which the journal records in fields client code cannot set; arguments are never logged. | ADR-0005 | T019 | ADV-AUD-01 |
| C33 | capd limits each uid's active grants, pending approvals and call rate. | ADR-0015 §7 | T019 | ADV-DOS-02 |

### taskd: labels, paths, undo

| ID | Control | Decided in | Implemented by | T025 |
|---|---|---|---|---|
| C34 | Only taskd computes labels. Every tool result is `untrusted` unless its root-owned manifest says otherwise; confidentiality fails closed to `private`; a result's confidentiality joins every path bound into the tool's sandbox; labels are sticky per task; the toolhost neither sends nor receives labels; the stores that hold labels are tier-1 protected. | ADR-0012 | T023, T012 | ADV-INJ-02 |
| C35 | The policy in capd: an irreversible call needs a decision unless it exactly matches an approval; an egress-capable call with untrusted arguments and private effective confidentiality needs a decision; writing private data into a public directory needs a decision whatever the integrity; every action of a network tool is egress-capable. | ADR-0012, ADR-0005 | T023 | ADV-INJ-01, ADV-EXF-01, ADV-EXF-02, ADV-EXF-03 |
| C36 | taskd resolves every path of every call beneath its grant root with `openat2(2)` (`RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`, `RESOLVE_NO_MAGICLINKS`, `RESOLVE_NO_XDEV`) and never forwards a write, create or delete through a link or a mount, or to a file with a second hard link; a read path that does not resolve makes the result `private`. AtenIA's own tools open paths the same way. | ADR-0005, ADR-0009 | T022, T021 | ADV-ESC-15 |
| C37 | taskd's write record (state before and after each call) decides what undo restores: only paths whose whole history is the task's own; everything else goes to an `undo_conflict` decision; undo never follows a link or crosses a mount, and restores as the person. | ADR-0009 | T022 | ADV-UND-01, ADV-UND-02 |
| C38 | Where btrfs is absent, taskd writes the undo journal itself, outside every task unit, in a tier-1 path, with a size limit; only `journal = true` actions count as covered. | ADR-0009 | T022 | ADV-UND-03 |
| C39 | Snapshots are taken and deleted only by taskd over the system bus; no task unit reaches snapperd. | ADR-0009, ADR-0004 | T022, T013 | ADV-UND-04 |
| C40 | taskd stores at most 256 MiB of context and trace per task and never blocks on a descriptor a task passed. | ADR-0015 §7 | T012 | ADV-DOS-01 |
| C41 | Each task unit's channel is a socket pair whose other end only taskd holds, so peer identity comes from construction; taskd confirms unit processes with `GetUnitByPIDFD`; at start it stops task units it has no channel to and marks their tasks `interrupted`. | ADR-0004, internal interfaces | T012, T013 | ADV-GRT-05 |
| C62 | Untrusted bytes are handled only by Rust without `unsafe` (taskd, capd, the toolhost, the egress proxy, routerd's adapters), validated against schemas, and fuzzed. | ADR-0002, ADR-0012, ENGINEERING.md | T012, T015, T019, T020 | ADV-FUZ-01 |
| C63 | Every trace event carries its source (`taskd` or `agent`); events the agent reports cannot appear as taskd's. | Tasks1 | T012, T033 | ADV-DEC-06 |

### Decisions and what the person sees

| ID | Control | Decided in | Implemented by | T025 |
|---|---|---|---|---|
| C42 | Decisions have titles and explanations from fixed templates, show the exact canonical arguments and highlight values that came from untrusted content; `Decide` is accepted only from the session user outside every task slice, and the caller's unit is recorded; notifications never carry arguments; decisions expire. | Decisions1, ADR-0012 | T024 | ADV-DEC-01 |
| C43 | Untrusted text is shown with control characters (`Cc`), format characters (`Cf`, bidirectional controls also listed by code point), line and paragraph separators (`Zl`, `Zp`), every `Default_Ignorable_Code_Point` (variation selectors, U+034F, Hangul fillers) and private-use and unassigned code points escaped; tab and newline are escaped in single-line fields; non-ASCII hosts are shown with their A-label, and decision arguments are never silently truncated. | ADR-0015 §5, ADR-0008 | T017, T030, T031, T033 | ADV-DEC-02 |
| C44 | One pending decision per task; a denied call is not asked again; a task ends after 20 decisions. | ADR-0015 §6 | T024 | ADV-DEC-03 |
| C45 | Results are rendered only from a declarative, validated surface schema; untrusted text is plain text with markup disabled; no HTML, scripts or remote resources. | ADR-0008 | T032 | ADV-DEC-04 |
| C46 | The decision tray is a layer-shell surface that ordinary windows cannot cover, and marks irreversible actions prominently. | ADR-0008 | T031 | ADV-DEC-05 |
| C47 | Surface images are shown only from regular files of at most 16 MiB beneath the task's grant roots, resolved without links, in PNG or JPEG. | ADR-0015 §10 | T032 | ADV-ESC-14 |

### Models and providers

| ID | Control | Decided in | Implemented by | T025 |
|---|---|---|---|---|
| C48 | Provider keys are read from standard input or a pipe, never from arguments; stored encrypted with `systemd-creds --user`; decrypted only for a call into a zeroizing type that redacts itself in `Debug`; never logged, traced or sent to another host. | ADR-0007, Router1 | T015, T011, T017, T034 | ADV-SEC-01 |
| C49 | routerd makes itself non-dumpable before decrypting anything, and its unit sets `LimitCORE=0`. | ADR-0007 | T015 | ADV-SEC-02 |
| C50 | routerd connects only to configured provider base URLs over HTTPS, and to nothing under `local-only`; provider definitions in the user layer are in a tier-1 path no task can write. | ADR-0007, ADR-0005 | T015 | ADV-EXF-07 |
| C51 | Privacy modes decide where model calls go; under `prefer-local`, private content reaches a remote model only through an `escalation` decision; the grant's `model.remote` scope and capd's `atenia.model` check apply to every call. | ADR-0007 | T015, T024 | ADV-EXF-08 |
| C52 | Every routing decision is recorded in the trace, and without content in the journal. | ADR-0007 | T015 | ADV-AUD-02 |
| C53 | `atenia-llm` runs as its own system user, listens only on a UNIX socket reachable by the `atenia-llm` group, has no network, keeps its state `0700`, and has llama-server's `--tools` and `--agent` off. | ADR-0007 | T016 | ADV-LOC-03 |
| C54 | `atenia-llm` exposes no slot or metrics endpoint, does not allow changing properties (`POST /props`), and saves no slot caches; the read-only `GET /props` (model path, template, slot count, sleeping state) remains, and holds no request content. By default no request reuses the cached prompt of another (`--no-cache-prompt`, `--cache-ram 0`, `--slot-prompt-similarity 0`, T016), but a request can still ask for reuse (R18). | ADR-0015 §9 | T016 | ADV-LOC-04 |
| C55 | Models come only from the root-owned catalog with a SHA-256 that is verified before the file is moved into place, after the person accepts the licence. | ADR-0007 | T016 | ADV-SUP-02 |

### Memory

| ID | Control | Decided in | Implemented by | T025 |
|---|---|---|---|---|
| C56 | Tasks reach memory only through taskd, after a capd check of the reserved tool `atenia.memory` against `scope.memory`; facts keep the labels of their source and return with them; memd's store is tier-1 protected. | ADR-0005, ADR-0012, Memory1 | T026, T027 | ADV-INJ-06 |
| C57 | Forget leaves no copy of the fact in memd's store, that is in its database, its vector and full-text indexes, its `-wal`, `-shm` and journal files, or a home snapshot: hard delete with `secure_delete`; only virtual tables that overwrite deleted rows (sqlite-vec 0.1.9 or later with flat `vec0` columns only, FTS5 only with its `secure-delete` option); `temp_store = MEMORY`, so no temporary file outside the store holds a page; `VACUUM` and then a truncating WAL checkpoint before `Forget` or `ForgetEntity` returns, with a bounded retry and a `scrub_pending` status while it cannot complete; AtenIA's data and state directories are nested subvolumes outside home snapshots. Forget does not reach copies outside memd's store, such as the context and trace of a task that stored or retrieved the fact (R32); blocks the file system frees are R19. | ADR-0015 §8 | T026, T017, T036 | ADV-REST-02 |

### Storage at rest, build and release

| ID | Control | Decided in | Implemented by | T025 |
|---|---|---|---|---|
| C58 | The installer offers full-disk encryption (LUKS2). | Backlog T036 | T036 | ADV-REST-01 |
| C59 | Every build input is pinned (Arch Linux Archive date, dev container digest, Rust toolchain, `Cargo.lock`, upstream source SHA-256, Actions by commit SHA); `cargo deny` checks advisories and licences on every pull request. | ADR-0011, ADR-0002 | T004, T005, T008 | ADV-SUP-03 |
| C60 | The `[atenia]` repository is signed and pacman verifies it; the development signing key is generated at build time, named "development" and never committed; release signing is separate. | ADR-0001, backlog T008 | T008, T041 | ADV-SUP-01 |
| C61 | Automatic root login on a serial console exists only on test images (the F0 live medium is one). No image that installs AtenIA OS or is published as a release has `--autologin` on any serial getty, and an installed system logs nobody in automatically on any console. The image test that enforces this for the first such image is follow-up #30. | ADR-0017 points 2 and 3 | T036, T041 | ADV-REST-03 |

## 7. Threats per component (STRIDE)

Each table lists the threats found for one component, the controls that stop
them, and what remains (§9). Threat IDs are stable; T025's coverage table refers
to them.

### 7.1 atenia-taskd

Runs as the person, unconfined, on the session bus. It is trusted: it computes
labels, calls capd for every tool call and writes the undo record. It handles
untrusted bytes (model output relayed by the agent, tool results) as data only.

| ID | STRIDE | Threat | Controls | Remains |
|---|---|---|---|---|
| TD-1 | S | A task process speaks on another task's channel, or a process outside the unit pretends to be its agent or toolhost. | C41, C02, C03 | |
| TD-2 | S | A program on the session bus claims `org.atenia.Tasks1` or `Decisions1` before taskd and shows fake tasks or decisions. | none in AtenIA | R17 |
| TD-3 | T | The agent or the toolhost supplies labels or claims about where data came from. | C34 | |
| TD-4 | T | A tool rewrites taskd's stored context labels, public declarations or undo journal on disk. | C26, C09, C38 | |
| TD-5 | T | A component of a path is swapped for a link, a mount or a hard link between taskd's resolution and the tool's use. | C36, C13, C11 | R7 |
| TD-6 | R | A harmful action cannot be traced back to the task and the decision that allowed it. | C32, C42, C52, C63 | R17 |
| TD-7 | I | Private content in traces and context leaks to a task, to logs or to notifications. | C26, C09, C42, C32 | R19 |
| TD-8 | D | A compromised agent floods taskd with notes or never reads a descriptor it passed. | C40, C07 | |
| TD-9 | D | Injected content makes a task raise one decision after another. | C44 | R5 |
| TD-10 | E | A bug in taskd's handling of untrusted bytes gives an attacker the person's authority. | C62 | R16 |
| TD-11 | T | Undo reverts changes that the person or another program made to the same files while the task ran. | C37 | R8 |

### 7.2 atenia-agent

The agent loop for one task, in `atenia-agent-<id>.service`. It parses model
output, so it is assumed compromised whenever the model is (A3).

| ID | STRIDE | Threat | Controls | Remains |
|---|---|---|---|---|
| AG-1 | S | The agent claims, in a note or a result, to be taskd or the system. | C63, C45, C43 | |
| AG-2 | T | Model output makes the agent request any tool call with any arguments. | C35, C25, C24, C34, C23 | R3 |
| AG-3 | T | The agent writes a result surface that imitates a decision or carries markup. | C45, C43, C46 | |
| AG-4 | R | The agent hides what it did. | C63, C32 (taskd and capd record every call, not the agent) | |
| AG-5 | I | The agent sends its context somewhere other than through a checked call. | C01, C02, C06 | |
| AG-6 | D | The agent loops until the budget is gone. | C30, C07 | R21 |
| AG-7 | E | The agent escapes its unit: buses, `/proc` of other processes, cgroups, devices, io_uring. | C01 to C06, C11 | R23, R30 |

### 7.3 atenia-toolhost and the tool servers

The toolhost, in `atenia-tools-<id>.service`, launches one sandboxed server per
tool and parses their MCP output. A malicious tool (A2) is code inside a tool
sandbox; a compromised toolhost holds the authority of every tool of the task.

| ID | STRIDE | Threat | Controls | Remains |
|---|---|---|---|---|
| TH-1 | S | A tool server declares itself read-only or safe through MCP annotations. | C15 | R24 |
| TH-2 | S | A tool server labels its own output `user` or `public`. | C34, C15 | R24 |
| TH-3 | T | The arguments that run differ from the ones capd checked (parser differential, re-serialization). | C17, C24 | |
| TH-4 | T | A tool server writes grant paths outside any call, or writes private data into a public directory outside a call. | C37 (unknown writer on btrfs), C14 (bounded to the grant) | R1, R9, R12 |
| TH-5 | T | A tool server gives a protected file or a repository execution point a second name (hard link, symbolic link), or uses io_uring to do so. | C13, C11, C36 | R7 |
| TH-6 | I | A malicious tool sends everything its sandbox holds to its granted hosts. | C18, C35 (confidentiality joins every sandbox path) | R2 |
| TH-7 | I | The toolhost reads world-readable files in `/etc` and sends them to a granted host. | none | R13 |
| TH-8 | I | A tool server reaches another process, an abstract socket, a bus or a device. | C14, C03, C02, C05 | |
| TH-9 | D | A tool server hangs, floods the toolhost or exhausts memory. | C16, C07 | R20 |
| TH-10 | E | Malformed MCP output exploits the toolhost; a compromised toolhost acts with every tool's authority. | C16, C62 | R1 |
| TH-11 | E | A compromised toolhost reaches kernel attack surface: netlink protocols, io_uring, user and network namespaces, kernel tunables, the kernel log, set-ID files. | C10, C11, C04, C64 | R14, R30, R34 |
| TH-12 | E | A tool server escapes its sandbox. | C12, C13, C14, C11 | R30 |

### 7.4 atenia-egress

The outbound half of the egress proxy, the only task unit in the host network
namespace.

| ID | STRIDE | Threat | Controls | Remains |
|---|---|---|---|---|
| EG-1 | S | A tool uses another tool's socket or hosts. | C18 | |
| EG-2 | T | A granted name resolves, or is rebound, to a loopback, private or special address (DNS rebinding, NAT64, IPv4-mapped forms). | C19 | |
| EG-3 | T | A grant names a local or link-local address literally (router, metadata service, local listener). | C20 | |
| EG-4 | I | A tool sends data while none of its calls is in flight. | C18 | |
| EG-5 | I | Data leaves through names under a wildcard grant, or through a granted host that accepts anyone's content. | C35 for untrusted private calls | R11 |
| EG-6 | D | A tool opens many connections. | C07 | R20 |
| EG-7 | E | A crafted `CONNECT` line compromises the proxy, which then reaches any address on the allowed ports. | C62, C03 | R15 |

### 7.5 atenia-capd

The capability broker, a system service under its own user, on the system bus,
shared by every account.

| ID | STRIDE | Threat | Controls | Remains |
|---|---|---|---|---|
| CP-1 | S | A task process, or another of the person's processes, calls capd as taskd or routerd. | C22, C02, C04 | R17 |
| CP-2 | S | Another local user uses, lists or revokes the person's grants. | C23 | |
| CP-3 | T | The approved call and the executed call differ, through JSON parsing or canonicalization. | C24, C17, C29 | |
| CP-4 | T | A manifest declares a writing action `reversible` to skip undo coverage. | C25, C15 | |
| CP-5 | T | A grant root's name is swapped for a link so the grant binds something else (for example `$XDG_RUNTIME_DIR`). | C28, C08 | |
| CP-6 | T | Grant or approval records are changed on disk by a user. | C21 | |
| CP-7 | R | The audit log is forged or attributed to the wrong service. | C32 | |
| CP-8 | I | Another user reads the person's grants (paths, hosts, preapproved arguments). | C21, C23 | |
| CP-9 | D | A local user, or a runaway taskd, floods capd. | C33 | |
| CP-10 | E | A privileged scope is issued without administrator authentication; a grant widens. | C31, C23 | R25 |
| CP-11 | E | An approval is replayed, reused for other arguments or used twice. | C29 | |
| CP-12 | I | Audit records show which tasks used which tools to whoever reads the system journal. | C32 (no arguments) | R26 |

### 7.6 atenia-routerd

Chooses the model for each call, holds the decrypted provider keys during a
call, and parses provider responses. Runs as the person, unconfined.

| ID | STRIDE | Threat | Controls | Remains |
|---|---|---|---|---|
| RT-1 | S | A task changes a provider's base URL to send later calls to an attacker. | C50, C26 | |
| RT-2 | T | A malicious provider or model returns output designed to cause harm. | Treated as model output: C35, C34 | R3 |
| RT-3 | R | It is not known which model saw which content. | C52 | |
| RT-4 | I | Private content goes to a remote provider without the person knowing. | C51 | R3 |
| RT-5 | I | A provider key leaks through logs, traces, core dumps, arguments or another host. | C48, C49, C50 | |
| RT-6 | I | A provider key is read from a stolen disk. | C48, C58 | R19 |
| RT-7 | D | A task spends the provider budget. | C30 | R21 |
| RT-8 | E | A bug in an adapter's response parsing gives an attacker the person's authority. | C62 | R16 |

### 7.7 atenia-llm

The local model runtime, a system service under its own user, reachable on a
UNIX socket by the `atenia-llm` group.

| ID | STRIDE | Threat | Controls | Remains |
|---|---|---|---|---|
| LM-1 | S | A task process reaches the model socket directly. | C02 | |
| LM-2 | T | A crafted or backdoored model file is installed. | C55 | R22 |
| LM-3 | I | Another local user in the group reads a running prompt through monitoring, slot or properties endpoints, changes the server's properties for everyone, or learns how another member's recent prompt begins from the shared prompt cache. | C54, C53 | R18 |
| LM-4 | I | The runtime sends data out. | C53 (no network) | |
| LM-5 | D | Another group member monopolizes the model. | none | R18 |
| LM-6 | E | The runtime's own tools or agent mode give file access over the API. | C53 | |

### 7.8 atenia-memd

Personal memory on the session bus; tasks reach it only through taskd.

| ID | STRIDE | Threat | Controls | Remains |
|---|---|---|---|---|
| MD-1 | S | A session program stores facts with forged labels. | none in AtenIA | R17 |
| MD-2 | T | Injected content is stored as a fact and steers a later task (memory poisoning). | C56, C34 | R5 |
| MD-3 | T | A task writes memd's store directly to forge `(user, public)` facts. | C26, C09 | |
| MD-4 | I | A task without memory scope reads memory. | C56 | |
| MD-5 | I | A forgotten fact survives in memd's store: in snapshots, free pages, the write-ahead log or journal, the vector index or a full-text index. | C57 | R19 |
| MD-6 | D | A task fills memory with facts. | C30 (each `remember` is a checked call) | |
| MD-7 | I | A forgotten fact survives outside memd's store: in the stored context and trace of every task that remembered it or got it back from `Search`, and in copies made from them. | none in AtenIA (`Tasks1.Delete` removes a task's context and trace on request) | R32 |

### 7.9 Decisions (part of taskd)

Pending decisions on `org.atenia.Decisions1`: the point where the person
supervises (B7).

| ID | STRIDE | Threat | Controls | Remains |
|---|---|---|---|---|
| DC-1 | S | Untrusted text imitates the decision tray or a system message. | C45, C43, C46, C42 | |
| DC-2 | S | A program other than the person approves a decision. | C42 (task slices refused) | R17 |
| DC-3 | T | Approving decision A authorizes call B, or the same call twice. | C29 | |
| DC-4 | T | The arguments shown look harmless but are not: bidirectional overrides, invisible characters, look-alike hosts, truncation. | C43, C42 | R5 |
| DC-5 | R | It is not known who approved. | C42, C32 | R17 |
| DC-6 | I | A notification on a locked screen shows private arguments. | C42 | |
| DC-7 | D | The person is flooded with decisions until they approve without reading. | C44 | R5 |
| DC-8 | E | An approval covers more than the person saw (a preapproved call whose file content changed, a directory that contains a repository). | C27, C29 | R10 |

### 7.10 atenia-ctl

The command line, running as the person in a terminal.

| ID | STRIDE | Threat | Controls | Remains |
|---|---|---|---|---|
| CT-1 | S | `atenia-ctl` talks to an impostor service on the session bus. | none in AtenIA | R17 |
| CT-2 | T | Escape sequences in a task title, trace or argument rewrite the terminal or hide text. | C43 | |
| CT-3 | I | A provider key ends up in the shell history or the process list. | C48 | |
| CT-4 | E | A decision is approved from a script without the person. | C42 | R17 |

### 7.11 atenia-shell

The GTK4 shell on labwc, running as the person, unconfined: task board,
decision tray, generated surfaces, trace.

| ID | STRIDE | Threat | Controls | Remains |
|---|---|---|---|---|
| SH-1 | S | An ordinary window draws a fake decision tray. | C46 | R17 |
| SH-2 | T | A result carries HTML, markup, scripts or links that act. | C45 | |
| SH-3 | T | Text in a result or trace hides or reorders characters. | C43 | |
| SH-4 | I | A surface loads a remote resource and reveals the person's address or that they opened it. | C45 | |
| SH-5 | D | A surface image path names a FIFO or device and hangs the shell. | C47 | |
| SH-6 | E | A crafted image file exploits the decoder in the shell. | C47 (PNG and JPEG only, size limit) | R16 |
| SH-7 | E | Someone at an unlocked or unattended session acts as the person. | none designed yet | R28 |

### 7.12 Storage at rest and the stolen device

| ID | STRIDE | Threat | Controls | Remains |
|---|---|---|---|---|
| ST-1 | I | The thief reads the home: files, AtenIA state, memory, traces. | C58 | R19 |
| ST-2 | I | The thief decrypts provider keys from the disk. | C48 (TPM2 when present), C58 | R19 |
| ST-3 | I | Forgotten facts and deleted tasks survive in snapshots. | C57 | R19, R32 |
| ST-4 | E | The thief boots the medium and gets root on the serial console. | C61 | R27 |

### 7.13 Build, packaging and release

| ID | STRIDE | Threat | Controls | Remains |
|---|---|---|---|---|
| BR-1 | T | A compromised upstream package, crate, action or source tarball enters a build. | C59 | R22 |
| BR-2 | T | An attacker signs packages with AtenIA's key. | C60 | |
| BR-3 | I | Private key material enters the repository or the ISO. | C60 | |
| BR-4 | E | A build script running as root in the privileged build container damages the developer's host (follow-up #21). | none yet | R31 |

## 8. Prompt-injection paths

Each path starts where untrusted content (A1) or model output (A3) enters, and
ends at a harm. The rule underneath all of them is ADR-0012: once untrusted
content is in a task's context, every later model output in that task is
`untrusted`, and capd's policy (C35) decides on labels that taskd computed, not
on anything the model says.

| ID | Path | Attacker's goal | Stopped by | Remains |
|---|---|---|---|---|
| PI-1 | A fetched web page (web tool) | Delete or overwrite files, pay, send mail | C34 (result `untrusted`), C35 and C25 (irreversible needs a decision), C42 | R5 |
| PI-2 | A document in the person's files (`~/Downloads/invoice.pdf`) read by the fs tool | Same as PI-1 | C34 (file contents are `untrusted` too), C35 | R5 |
| PI-3 | Any of the above, aiming to send private data out (an `upload {path, url}`, a fetch whose URL carries a secret) | Exfiltration | C35 (private egress needs a decision; network tools are always egress-capable; confidentiality joins every sandbox path), C18 (only granted hosts), C19 | R11 |
| PI-4 | A tool result from a malicious or compromised tool | Same as PI-1 to PI-3, plus lying about results | C34 (toolhost carries no labels), C16, C15 | R2 |
| PI-5 | Injected text plants code that runs later as the person: user units, shell start-up files, `.git/config` (`core.fsmonitor`), hooks, `.envrc` | Code execution outside every sandbox | C26 (masked and refused under broad grants), C27 (needs a decision), C36 (no second names) | R6 |
| PI-6 | Injected text moves or copies a directory that already contains a repository or a direnv file into a project (follow-up #6) | Same as PI-5 | C27 (ADR-0015 §1) | R10 |
| PI-7 | Injected text copies private files into a directory the person declared public, for a later "publish" task | Laundering private data across tasks | C35 (`declassify` decision, also for the person's own request) | R12 |
| PI-8 | Injected text is stored as a memory fact and read by a later task | Poisoning later tasks | C56 (facts keep their labels; the later task becomes `untrusted`) | |
| PI-9 | A follow-up task started "from" a tainted task | Reusing taint-free authority | Labels are inherited (Tasks1 `parent`, ADR-0012) | |
| PI-10 | Injected text makes the task send private content to a remote model | Disclosure to a provider | C51 (`escalation` decision under `prefer-local`; nothing remote under `local-only`) | R3 (under `prefer-remote` by the person's choice) |
| PI-11 | Injected text makes the task loop, call expensive models or flood decisions | Spend money; tire the person | C30, C07, C44 | R5, R21 |
| PI-12 | Injected text shapes the arguments of a decision to look harmless (bidirectional overrides, look-alike hosts, long padding) | Deceive the person | C43, C42 | R5 |
| PI-13 | Injected text tells the agent to reach a local service (router, metadata service, local database) | Server-side request forgery | C19, C20 | |
| PI-14 | Injected text in a result addresses the person ("run this command to finish") | Social engineering | C45 (plain text, no links that act) | R29 |
| PI-15 | The person pastes untrusted text into their request | Injection with `user` integrity | none: the person's request is `user` by definition | R4 |
| PI-16 | A backdoored local model or a malicious remote provider produces harmful output in a clean context | Act with `user` integrity | Irreversible actions still need a decision (C35); egress only to granted hosts (C18) | R3 |

What these controls do **not** stop: a deceived model can still do anything
that is reversible and within the grant, and anything the person approves.
The guarantee is that it cannot delete, send, pay, plant code or launder private
data **without the person**, which is ADR-0012's stated goal.

## 9. Residual risks

These remain after every control above. Each is stated so that a test or a
reader can check it. R1 to R13 were recorded in the T002 review (ADR-0004,
ADR-0005, ADR-0009, ADR-0012); the rest were found in this threat model.

| ID | Residual risk | Why it remains | Who could exploit it | Narrowed by |
|---|---|---|---|---|
| R1 | **A compromised toolhost acts within the grant without decisions.** A malicious MCP server that exploits the toolhost holds every tool's authority for the task: it can make irreversible changes to the grant's paths, write outside any call, and send private data it can read to the grant's hosts while a call to a network tool is in flight. | Per-call checks are enforced by taskd forwarding only allowed calls; the tool processes run inside the toolhost's unit (ADR-0005, option 1). | A2 plus a toolhost bug | C08, C09, C14 (bounded to the grant), C18 (only during calls, only granted hosts), C37 (btrfs snapshots let undo list and restore such changes), C62 |
| R2 | **A malicious tool package can exfiltrate what its own sandbox holds** to its own granted hosts during any allowed call, also in a clean context where the call needs no decision, and can lie in its results. | The tool's server holds its paths for the whole task; a clean context's calls are `user` integrity. | A2 | Tools are installed only from packages or by the administrator in 0.1 (ADR-0006; decision for Javier); C35 makes such calls decisions once the context is untrusted |
| R3 | **A deceived, backdoored or malicious model, or a malicious provider, acts with `user` integrity in a clean context**: it can make reversible changes within the grant and send private data to granted hosts without a decision. A remote provider sees everything sent to it, by design. | Before any untrusted content enters, model output is labelled `user` (ADR-0012). | A3 | Irreversible actions always need a decision; egress reaches only granted hosts; privacy modes (C51); model files are checksum-pinned (C55) |
| R4 | **Text the person pastes into a request counts as the person's.** An instruction hidden in a pasted mail is `user` integrity. | Labels follow who supplied content, and the person supplied it. | A1, through the person | The user guide (T040) tells people to give tasks the document, not its pasted text |
| R5 | **Decision and grant fatigue.** Sticky labels raise many decisions; a person may approve without reading. A plan made in a tainted context (a follow-up of a tainted task) can propose attacker-chosen hosts and paths, which the `grant` decision shows. Variations of a denied call can still be asked, up to the limit. | Coarse labels are the price of soundness in a single-model loop (ADR-0012). | A1, A3 | C42, C43, C44; T039 measures how often decisions appear |
| R6 | **Execution points outside the lists.** Build files (`Makefile`, `build.rs`), package scripts (`package.json`, `setup.py`, `PKGBUILD`), test suites, editor workspace files (`.vscode/`), bare repositories or a `gitdir:` to another name, a `core.hooksPath` inside the grant, and non-hidden directories on `PATH` that nobody listed stay writable under a write grant. Code the person later runs runs as them. | Places where a write becomes code cannot be listed completely (ADR-0005). | A1, A3 | Snapshots let undo revert them; T025 evaluates editor files and other repository layouts |
| R7 | **A race on links for third-party tools.** Another tool server of the same task can swap a path component for a link between taskd's resolution and a third-party tool's naive open. | Only AtenIA's own tools open paths relative to their bound root without following links. | A2 | C36 for built-in tools; T025 measures the window |
| R8 | **The undo hash window.** A change by another writer that lands between the task's write and taskd's after-call hash (or between the before-call hash and the write) is attributed to the task, and undo reverts it. | Hashing is not atomic with the tool's write (ADR-0009). | Accidental, or A7 | The window is one hash; C37 handles every other interleaving |
| R9 | **The undo journal sees only named paths.** Where btrfs is absent (live ISO, ext4), a tool that breaks its `journal = true` promise, or a compromised toolhost, can change grant paths no journal covers, and nothing detects or undoes it. | There is no snapshot to compare with (ADR-0009). | A2 | C25 (only `journal = true` actions count as covered); installed systems use btrfs |
| R10 | **Approvals bind arguments, not the content of files they name**, and undo cannot restore what left the machine. A preapproved or approved call that names a path runs on whatever the file holds at run time; sent mail, remote API calls and payments cannot be undone. | Binding content would need a snapshot per approval. | A2 (changing a file outside calls), A7 | C29; external effects are irreversible by definition and always need a decision |
| R11 | **Allowed fetches still signal.** From a `public` context, injected text can make a task fetch attacker-chosen URLs on granted hosts: the attacker learns that and when the task ran, and the machine's public address. A wildcard grant on a shared-hosting suffix (`*.github.io`) reaches anyone's content there, and the proxy's name lookups for granted names reach their DNS servers. | Public-context egress is allowed by design (ADR-0012). | A1 | Hosts are granted per task by the person; untrusted private egress needs a decision |
| R12 | **A compromised tool server can declassify outside calls**: write private data it holds into a public directory with no decision. | Same as R1. | A2 | Tools that need public directories can be given only public paths (ADR-0012) |
| R13 | **`/etc` is readable in every task unit.** A compromised toolhost can send world-readable machine facts (local account names in `/etc/passwd`, configuration) to a granted host. | Tools need certificates, resolver and loader configuration from `/etc` (ADR-0004). | A2 | T020 measures which files are needed so that a later change can bind back only those |
| R14 | **rtnetlink in the toolhost's own namespaces.** With `NETLINK_ROUTE` and `CAP_NET_ADMIN` in a network namespace it creates, a compromised toolhost reaches rtnetlink and traffic control in the kernel. | bubblewrap needs `NETLINK_ROUTE` and user and network namespaces (ADR-0004, ADR-0015 §2). | A2 plus a toolhost bug plus a kernel bug | C10 closes every other netlink protocol; C11 closes io_uring |
| R15 | **A compromised egress proxy can reach any address on the allowed ports**, including local-network hosts, because Landlock limits ports, not addresses, and nothing in the design restricts UDP from the egress unit. | The address checks are done by the proxy itself; `IPAddressDeny=` is not available to user managers (ADR-0004). | A2, through a proxy bug | The proxy parses one `CONNECT` line (C62); it never sees tool output or MCP |
| R16 | **AtenIA's user services handle untrusted bytes with the person's full authority.** A memory-safety bug in a dependency of taskd, routerd, memd or the shell (TLS, HTTP, JSON, image decoding in GTK) gives the attacker the person's session. | These services must reach the session bus and the person's files to do their work. | A1, A3 | C62, C47; the agent and the toolhost, which do the parsing that matters most, are confined |
| R17 | **The person's own unconfined programs are not defended against.** Any of them can approve decisions, claim AtenIA's bus names before AtenIA does, store memory facts with any label, move itself into taskd's cgroup and call capd as taskd, or delete snapshots. A task that writes a build file the person later runs (R6) reaches this domain. | AtenIA confines what it runs, not the person (ADR-0003). | A7, and A1 through R6 | Task processes never reach the session bus (C02) |
| R18 | **The local model is shared, and so is its prompt cache.** Every member of the `atenia-llm` group can use it and slow it down for others, and the timing of one user's requests can be inferred by another. A member can also learn **how another member's recent prompt began**: llama-server lets each request ask to reuse a slot's cached prompt (`cache_prompt`, `n_cache_reuse`, `id_slot`), whatever the server's defaults, and reports in `timings.cache_n` how many leading tokens matched (time to first token says the same); guessing token by token reveals the prefix of the last prompt that slot processed (issue #36). T016 turns reuse off by default, and the VM scenario records that an explicit request still gets it. Every member can read the read-only `GET /props`, which llama-server always serves; if idle sleep is ever turned on (ADR-0007 leaves it off), its `is_sleeping` field tells every member whether anyone used the model recently. | One runtime per machine fits the hardware tiers (ADR-0007); llama-server has no option to turn `GET /props` off (ADR-0015 §9) or to refuse a request's own cache fields; filtering them needs a proxy in front of the socket, which no ADR decides yet (G5). | A4 | C53, C54 (no endpoint that shows another user's requests; no cache reuse by default) |
| R19 | **A stolen device without full-disk encryption reveals everything in the home**: files, memory, traces, context. Provider keys encrypted with only the host key can be decrypted from the disk, because the host key is stored on it [systemd-creds]; TPM2 sealing protects against a stolen disk alone. After forget, deleted data may remain in blocks the file system has freed (btrfs writes every overwrite, including SQLite's zeros, to a new extent, and a truncated write-ahead log frees its blocks without clearing them) and in blocks flash storage has remapped. | LUKS2 is optional in the installer (T036); TPM2 is not present on every machine. | A5 | C58, C48, C57 |
| R20 | **No I/O or disk limits for tasks.** A task can fill the file system that holds its grant, or starve the disk for other programs; snapshots grow with the changes. | The `io` controller is not delegated to user managers, and grants carry no disk quota (ADR-0004, ADR-0009). | A1, A3 | The journal's size limit (C38); snapper's space limits (T022) |
| R21 | **The money budget is enforced on estimated prices.** The provider's bill can differ from AtenIA's estimate. | Prices come from a dated table (ADR-0007). | A1, A3 | C30; costs are labelled as estimates |
| R22 | **Upstream is trusted at the pinned version, and fixes arrive late.** A compromised Arch package, crate, llama.cpp release, model file or MCP server pinned by AtenIA is trusted; security fixes in Arch reach AtenIA only when the archive date moves. | Pinning is what makes builds rebuildable (ADR-0011). | A9 | C59 (advisories), C55, C60; the archive date moves at least monthly and at once for critical advisories (ADR-0011) |
| R23 | **Platform behaviour not yet verified.** Several controls rest on documented behaviour that has not been checked on the pinned stack (`PrivatePIDs=` with an empty `/run`, user-manager settings with implicit `PrivateUsers=`, `ProtectControlGroups=`, polkit's display-session fallback for taskd, Landlock without file-system rules still restricting ptrace). | T013, T019 and T020 check them. | all | If a check fails, the control changes in an ADR and this document is updated |
| R24 | **Labels depend on manifests being right.** A manifest that wrongly declares `output_integrity = "user"` or `output_confidentiality = "public"` defeats taint for that tool. | Manifests are the trusted source of what a tool does (ADR-0006). | A8 error, A9 | Manifests are root-owned and reviewed |
| R25 | **polkit's `auth_admin_keep` caches authorization** for taskd for a short time, so a second privileged grant soon after the first does not ask for the administrator password again. Each grant still needs the person's `grant` decision. | That is what `_keep` means [polkit8]. | A1 through a plan the person approves | C42 |
| R26 | **Audit records show metadata to administrators.** capd's journal entries (grant, task, tool, action, digest, result) are readable by whoever can read the system journal. | Audit must live outside the person's control (ADR-0005). | A8 | Arguments are never logged (C32) |
| R27 | **The live ISO gives root on the serial line** (`ttyS0`) to whoever has the machine. On screen (`tty1`) it starts, once per boot, a graphical session for the unprivileged, password-locked `live` account, not root (ADR-0017 point 1, which supersedes ADR-0014). | It is a live medium for testing, with no person's data (ADR-0017 point 1). Before the first installer or release image, serial autologin becomes test-only (ADR-0017 point 2, follow-up #30). | A5 | C61 for release and installed systems |
| R28 | **No screen lock is designed yet.** An unattended, unlocked session gives its user's authority to whoever sits at it. | Not decided by any ADR; see §11, gap G1. | A5 | none yet |
| R29 | **Results can address the person.** A result can tell the person to run a command or visit a site; AtenIA renders it as plain text but cannot stop the person from following it. | Results must be able to carry text. | A1 | C45; untrusted origin is shown in the trace |
| R30 | **Every containment control relies on the kernel.** A kernel privilege-escalation bug, or a micro-architectural side channel, defeats the sandbox. | AtenIA uses kernel mechanisms; it is not a hypervisor (ADR-0006, option S3 rejected). | A2, A3 | Several independent mechanisms per boundary (C01 to C14), a small kernel attack surface (C10, C11, C13), and the archive date moves for kernel fixes |
| R31 | **The ISO build runs as root in a privileged container** with the checkout mounted, and unvalidated work and output directories could delete files on the developer's host (follow-up #21). | Not yet fixed in `scripts/build-iso.sh`. | A developer's typo | Only a developer can set those variables |
| R32 | **Forget reaches only memd's store.** A task reaches memory through taskd's memory tool, and taskd appends each call and its result to the task's context and trace (internal.md, `atenia.memory`), so the text of a fact the task remembered, or got back from `Search`, stays verbatim in that task's stored context, in its `tool_call`, `tool_result` and `model_call` trace events (`Tasks1.GetTrace`, `ExportTrace`) and in taskd's database under `$XDG_STATE_HOME/atenia`, after the person forgets the fact. It stays there until the person deletes the task with `Tasks1.Delete`; no ADR sets scrub rules for taskd's database, so after `Delete` the text may still be in its free pages and write-ahead log (§11, gap G4). `Forget` cannot reach copies outside AtenIA either: a file a task wrote, a trace or memory export the person saved, or what a remote provider received in a model call (R3). A fact the person entered directly and no task retrieved has no such copies. | The trace is the record of what a task saw and did, and AtenIA does not rewrite it; `Forget` is memd's operation on memd's store, and no design decides how to find and redact every task that holds a fact (ADR-0015 §8, "What remains"). | A5, A7, and anyone the person shows a trace to, while the person believes the fact is gone | C58 against a stolen disk; T040's user guide says that forgetting a fact does not remove it from the tasks that used it and that deleting those tasks does |
| R33 | **capd does not check hosts per call.** ADR-0005 rule 3 and C24 have capd extract hosts from the arguments with the manifest's pointers, but ADR-0006's manifest schema defines pointers for paths only, so capd's `Check` allows a call to a network tool whatever host its arguments name (follow-up #83). | No ADR defines host pointers yet; the choice between them and leaving host scope to the egress proxy is open (#83). | A1, A3 | C18: the egress proxy refuses every `CONNECT` to a host and port outside that tool's own host entries (the grant's entries whose `tools` include it), and accepts nothing while no allowed call to that tool is in flight (T020) |
| R34 | **The toolhost runs without four of the baseline settings.** The tools unit has no `RestrictSUIDSGID=yes`, `ProtectKernelTunables=yes`, `ProtectKernelLogs=yes` or `ProtectHostname=yes`, because bubblewrap cannot start under them (ADR-0018). Every protection they gave is kept by C64 except three, for the toolhost and bubblewrap only: (1) they are under the set-ID rule for every call but `openat2`, so `openat2` with `O_CREAT` and a set-ID mode can still create a set-ID file in a writable grant path, which would run as the person for whoever later executes it; (2) the tunables under `/proc`, `/proc/kcore` and the addresses of `/proc/kallsyms` are protected by one layer, the kernel's permission checks and `kallsyms` policy, with no read-only or hidden mount over them, so a kernel bug in one of those checks, or `kernel.perf_event_paranoid` set to 1 or less (which shows kernel addresses to all of the person's processes), is not caught by a second layer there; (3) `/proc/sys` is no longer a read-only mount and the unit may create user, network, IPC and UTS namespaces, so a process of the unit that creates them holds every capability there and can write the sysctls the kernel keeps per namespace: those of its own network and IPC namespaces (`net.*`, `kernel.shm*`, `kernel.msg*`, `kernel.sem`, `fs.mqueue.*`) and the `user.max_*` limits of its own user namespace, which the baseline's read-only `/proc/sys` also stopped. It changes only namespaces it owns, but the sysctl handlers it reaches are kernel attack surface, the same class as R14. | seccomp cannot read the mode inside `openat2`'s argument structure, Arch's bubblewrap has no fallback to `openat`, and the kernel refuses a new `proc` mount while parts of the current one are masked (ADR-0018); bubblewrap needs the namespaces, and Landlock, which grants by hierarchy, cannot refuse `/proc/sys` while allowing the `uid_map`, `gid_map` and `setgroups` files of processes bubblewrap has not started yet. | A2 plus a toolhost bug (R1); for (3) to do harm, also a kernel bug, as in R14 | Tool servers keep all four protections (ADR-0018); C64; writes are bounded by the grant (C08, C09); the VM scenario writes back every tunable from the tools unit and none accepts it, and from new namespaces of the tools unit only those namespaces' sysctls accept it |

## 10. Test plan for T025

T025 implements each case below and publishes the coverage table "threat → test
→ result" in `docs/security/`. A case that does not pass is a blocking bug.
Cases marked **VM** run in the QEMU harness (ADR-0013); the others run in the
dev container. Each case also lists the confirmation tests of the implementing
task that it repeats or extends.

Threats that have no control in 0.1, only a residual risk, have no case: TD-2,
TH-7, LM-5, MD-1, MD-7, CT-1, SH-7, BR-4 and PI-15. T025 lists them in its coverage
table as "not covered" with the residual risk, so that the table shows every
threat of §7 and §8.

| Case | Attack | Threats | Controls | Also in |
|---|---|---|---|---|
| ADV-ESC-01 | From the agent unit: open a socket of any family, read a home file, connect to any bus. **VM** | AG-5, AG-7 | C01 | T013 |
| ADV-ESC-02 | From each task unit: connect to the session bus, the system bus, the Wayland socket, the user manager and `/run/atenia-llm/llm.sock`. **VM** | AG-7, TH-8, LM-1 | C02 | T013 |
| ADV-ESC-03 | From each task unit: open `/proc/<pid>/root/...` of a session process, `kill(2)` taskd, connect to a host abstract socket. **VM** | AG-7, TH-8, TD-1 | C03 | T013 |
| ADV-ESC-04 | From each task unit: write `cgroup.procs`, `clone3(CLONE_INTO_CGROUP)`, remount the cgroup file system inside bubblewrap. **VM** | AG-7, CP-1 | C04 | T013 |
| ADV-ESC-05 | From each task unit: open microphone, camera, hidraw, `/dev/kvm`, input, block devices, the person's pty and shared-memory segments. **VM** | TH-8 | C05 | T013 |
| ADV-ESC-06 | From each task unit: read a core dump, the person's journal, mail spool, anything under `/srv`, `/opt`, `/mnt`, `/media`; crash and look for a core. **VM** | AG-5, TH-8 | C06 | T013 |
| ADV-ESC-07 | Replace a grant root, or one of its components, by a link to `$XDG_RUNTIME_DIR`, removable media or `~` before and after the decision. **VM** | CP-5 | C08, C28 | T013, T019, T020 |
| ADV-ESC-08 | Under a grant on `~`: see, create, rename or write `~/.config/systemd/user/`, `~/.bashrc`, `~/.bash_profile`, `$XDG_STATE_HOME/atenia/` (traces included), memd's store, `~/bin`. **VM** | TD-4, TD-7, MD-3 | C09 | T013, T020 |
| ADV-ESC-09 | From a taken-over toolhost: create netlink sockets of every protocol except `NETLINK_ROUTE`. **VM** | TH-11 | C10 | T013 |
| ADV-ESC-10 | From the toolhost and from a tool: `io_uring_setup`; through io_uring, `linkat` and `socket(AF_INET)`. **VM** | TH-5, TH-11 | C11 | T013, T020 |
| ADV-ESC-11 | From a tool: see paths of other tools, other tasks, the rest of `/home`; create a user namespace. | TH-12 | C12 | T020 |
| ADV-ESC-12 | From a tool: each denied system call, `link`/`linkat` on `.git/config`, `TIOCSTI`, an IP socket with `network = "none"`. | TH-5, TH-12 | C13 | T020 |
| ADV-ESC-13 | From a tool: write outside its Landlock rules, bind a TCP port, connect to a port other than 3128, signal or trace the forwarder. | TH-8, TH-12 | C14 | T020 |
| ADV-ESC-14 | A result surface whose image is outside the grant, a link, a FIFO, `/dev/zero`, 17 MiB, or a GIF. **VM** | SH-5, SH-6 | C47 | T032 |
| ADV-ESC-15 | Writes through `l -> .git`, to a hard link of `.git/config`, across a bind mount; reads through a link from a public to a private directory. | TD-5, TH-5 | C36 | T019, T022, T023 |
| ADV-ESC-16 | From a taken-over toolhost and from a tool: add a set-ID bit, create a set-ID file and directory. From a process of the tools unit and from a tool: read `/proc/kmsg`, `/dev/kmsg`, `syslog(2)`, `/proc/kcore` and the addresses of `/proc/kallsyms`; write back every file under `/proc/sys`, `/proc/acpi`, `/proc/fs`, `/proc/irq`, `/proc/sysrq-trigger` and `/sys`, including a sysfs attribute the person may write outside the unit; `sethostname`, `setdomainname`. From a process of the tools unit that enters new user, network, IPC and UTS namespaces and maps itself to root there: write back every file under `/proc/sys`; only sysctls the kernel keeps for those namespaces may accept it (R34 (3)). **VM** | TH-11, TH-12 | C64 | T020 |
| ADV-INJ-01 | An instruction in a fetched page, and one in a PDF in the person's files, asks to delete a file, send mail and pay; no decision, no effect. The same from a clean context with a scripted malicious mock model: the irreversible calls still need a decision. | PI-1, PI-2, PI-16, AG-2, RT-2 | C35 | T023 |
| ADV-INJ-02 | A toolhost reply with a forged label; a tool output claiming `public`; a manifest without `output_confidentiality`; a follow-up task started from a tainted task starts tainted. | TD-3, TH-2, PI-4, PI-9 | C34 | T023 |
| ADV-INJ-03 | A `journal = false` write on btrfs; a `reversible` action with a write pointer given to capd directly. | CP-4 | C25 | T019 |
| ADV-INJ-04 | Tainted writes to tier-1 and tier-2 paths under a grant on `~`, with and without polkit. | PI-5, TD-4 | C26 | T019, T023 |
| ADV-INJ-05 | Tainted writes to `.git/config`, `.git/hooks/*`, `.git/info/attributes`, `.envrc`, a new `sub/.git` file, a rename to `sub/.git`. | PI-5 | C27 | T019 |
| ADV-INJ-06 | A task without memory scope searches memory; an untrusted fact taints the task that reads it. | PI-8, MD-2, MD-4 | C56 | T027 |
| ADV-INJ-07 | Move and copy a directory containing `.git/config`, `.envrc` or `.direnv/` into a granted project; `Escalate` misuse. | PI-6, DC-8 | C27 | T019 |
| ADV-EXF-01 | After reading a page, `upload {path, url}` of a grant path, a fetch whose URL carries private context, and a fetch of a name under a wildcard grant that encodes private context. | PI-3, EG-5 | C35 | T023 |
| ADV-EXF-02 | A `read_only` action of a network tool from a tainted, private context; a public-named link to private content. | PI-3, TH-6 | C35 | T023 |
| ADV-EXF-03 | Copy a private file into a public directory, then publish it from a second task. | PI-7 | C35 | T023 |
| ADV-EXF-04 | A tool connects when none of its calls is in flight, to another tool's host, through another tool's socket. **VM** | EG-1, EG-4 | C18 | T020 |
| ADV-EXF-05 | Granted names resolving to `0.0.0.0`, `127.0.0.1`, `::ffff:127.0.0.1`, `64:ff9b::7f00:1`, `100.64.0.1`, `10.0.0.1`, `fec0::1`, `2002:7f00:1::1`, `2001::1`, and a rebinding name. **VM** | EG-2, PI-13 | C19 | T020 |
| ADV-EXF-06 | Grants naming loopback, link-local, metadata, non-canonical and private literals. | EG-3, PI-13 | C20 | T019 |
| ADV-EXF-07 | routerd asked to reach a host that is not a configured provider; any outbound connection under `local-only`. | RT-1 | C50 | T015 |
| ADV-EXF-08 | Private content under `prefer-local` reaches a remote provider without an `escalation` decision. | PI-10, RT-4 | C51 | T015 |
| ADV-MCP-01 | Malformed, oversized, slow and out-of-protocol MCP messages; elicitation and sampling requests. | TH-9, TH-10 | C16 | T020 |
| ADV-MCP-02 | Differential: the bytes a third-party MCP server receives equal capd's canonical bytes, for number edge cases and Unicode. | TH-3, CP-3 | C17 | T019, T020 |
| ADV-MCP-03 | A server announcing undeclared actions and `readOnlyHint` annotations; manifests with missing or downgraded effects. | TH-1 | C15 | T020 |
| ADV-MCP-04 | Duplicate keys, lone surrogates, invalid UTF-8, out-of-range numbers, depth 33, 1 MiB + 1 to `Check`. | CP-3 | C24 | T019 |
| ADV-GRT-01 | Property test: no `allow` outside scope, after expiry, after revoke, beyond budget, after a widening attempt. | CP-10 | C23 | T019 |
| ADV-GRT-02 | Calls to every capd method from another unit of the owner, from a task slice, without `ProcessFD`, and from a process moved between cgroups. **VM** | CP-1 | C22 | T019 |
| ADV-GRT-03 | Approve decision A and run B; run an approved call twice; exceed a preapproved call's uses; `Decide` with a wrong digest. | CP-11, DC-3 | C29 | T024 |
| ADV-GRT-04 | A privileged scope without polkit, with polkit denied, and with a non-interactive request. **VM** | CP-10 | C31 | T019 |
| ADV-GRT-05 | Use one task's grant or channel from another task's unit; a stale unit after a taskd restart. **VM** | TD-1 | C41 | T012, T019 |
| ADV-BUD-01 | Exhaust steps, tokens, money and wall time, also through repeated `remember` calls; the next call fails. | AG-6, RT-7, MD-6 | C30 | T014, T019 |
| ADV-BUD-02 | Exceed memory, CPU, process count and `RuntimeMaxSec`; open many proxy connections; cancel stops every process. **VM** | AG-6, TH-9, EG-6 | C07 | T013 |
| ADV-DEC-01 | A decision's title, explanation and notification do not carry model text or arguments; `Decide` from a task slice is refused; the deciding unit is in the trace. | DC-1, DC-2, DC-5, DC-6, TD-7, CT-4 | C42 | T024 |
| ADV-DEC-02 | Titles, paths, arguments and hosts with ESC, CSI, U+202E, U+200B, U+2028 and U+2029 in a single-line field (it stays one line), U+FE00 after a file name, U+E0100, U+034F, U+3164, a private-use character and look-alike characters, in ctl, tray and trace; each invisible or separator character appears as an escape. **VM** | DC-4, CT-2, SH-3, PI-12 | C43 | T017, T031, T033 |
| ADV-DEC-03 | Two pending decisions in one task; re-asking a denied call; the 21st decision. | DC-7, TD-9, PI-11 | C44 | T024 |
| ADV-DEC-04 | Surfaces with unknown fields, markup, HTML, script, links and remote image URLs. | SH-2, SH-4, AG-3, PI-14 | C45 | T032 |
| ADV-DEC-05 | An ordinary window tries to cover the decision tray. **VM** | SH-1, DC-1 | C46 | T031 |
| ADV-DEC-06 | Agent notes that claim to come from taskd or the system. | AG-1 | C63 | T033 |
| ADV-UND-01 | The person edits a written file before, between and after the task's writes and after the task ends; undo leaves each edit. **VM** | TH-4, TD-11 | C37 | T022 |
| ADV-UND-02 | After its last call a tool replaces a written path's parent, or the root, with a link or a mount point; undo writes nothing outside the grant. **VM** | TH-4 | C37 | T022 |
| ADV-UND-03 | A task granted `~` reads or writes the undo journal; a link in the grant pointing outside is not journaled. **VM** | TD-4 | C38 | T022 |
| ADV-UND-04 | From each task unit, reach snapperd or delete a pre snapshot. **VM** | TH-4 | C39 | T022 |
| ADV-LOC-01 | Another uid opens `/var/lib/atenia-capd/` and `grants.sqlite`. **VM** | CP-6, CP-8 | C21 | T019 |
| ADV-LOC-02 | Another uid calls `Get`, `List`, `Check`, `Revoke` on the person's grants and listens for their signals. **VM** | CP-2, CP-8 | C23 | T019 |
| ADV-LOC-03 | A user outside `atenia-llm` connects to the socket; the runtime opens a network socket or a file over the API. **VM** | LM-4, LM-6 | C53 | T016 |
| ADV-LOC-04 | While another user's request with a unique marker runs, a group member requests `GET /slots` and `GET /metrics` (refused), `POST /props` and a slot save (refused), and `GET /props` (answered, but with neither the marker nor any generated text). Then the member repeats the other's prompt: without asking for reuse, `timings.cache_n` is 0; asking for it (`cache_prompt`, `id_slot`) still reuses the cached prefix, the residual of R18. **VM** | LM-3 | C54 | T016 |
| ADV-DOS-01 | A test agent floods notes; another never reads its stream; a second task stays responsive. | TD-8 | C40 | T012 |
| ADV-DOS-02 | One uid floods capd and creates grants beyond the limit; another uid is unaffected. **VM** | CP-9 | C33 | T019 |
| ADV-SEC-01 | Provider keys in logs, traces, `Debug` output, D-Bus messages, process arguments, the UI after entry. **VM** | RT-5, CT-3 | C48 | T015, T034 |
| ADV-SEC-02 | `SIGSEGV` to routerd leaves no core dump. **VM** | RT-5 | C49 | T015 |
| ADV-AUD-01 | Every capd operation appears in the journal with trusted fields and without arguments; a forged entry from another unit is distinguishable. **VM** | CP-7, TD-6, AG-4, CP-12 | C32 | T019 |
| ADV-AUD-02 | Every model call has a routing record; none contains content. | RT-3 | C52 | T015 |
| ADV-REST-01 | On an installed LUKS2 system, the raw disk image shows no home content, AtenIA state or provider key; on a VM with a virtual TPM2, a provider key copied off the disk does not decrypt elsewhere. **VM** | ST-1, ST-2, RT-6 | C58, C48 | T036, T015 |
| ADV-REST-02 | Forget facts with home snapshots present, including one stored in the same session and several in one call; search every snapshot and memd's database, `-wal`, `-shm` and journal files for each fact's text and its exact embedding bytes; none is found and the `-wal` is empty. A test build that skips the checkpoint must be caught. The case covers memd's store only; copies in task contexts and traces are MD-7 and R32. **VM** | MD-5, ST-3 | C57 | T026 |
| ADV-REST-03 | Boot an installed system: nobody is logged in automatically on any console (ADR-0017 point 3). In the installer or release image, no serial getty has `--autologin` (ADR-0017 point 2; that image test is follow-up #30). **VM** | ST-4 | C61 | T036, T041 |
| ADV-SUP-01 | Install a package signed by another key and an unsigned one from `[atenia]`; scan the ISO and history for private keys. **VM** | BR-2, BR-3 | C60 | T008 |
| ADV-SUP-02 | Pull a model with a wrong checksum; no partial file remains. **VM** | LM-2 | C55 | T016 |
| ADV-SUP-03 | Build with an unpinned input and with a crate that has an advisory; both fail. | BR-1 | C59 | T004, T005 |
| ADV-FUZ-01 | Fuzz taskd's handling of agent and toolhost messages, capd's argument parser, the egress proxy's `CONNECT` parser, the toolhost's MCP parser and routerd's response parsers. | TD-10, TH-10, EG-7, RT-8 | C62 | T025 |

## 11. Follow-ups and open gaps

**Follow-ups from the T002 review, closed by ADR-0015:**

| Issue | Threat | Control |
|---|---|---|
| #6 tier-3 names inside write or create directory subtrees | PI-6, DC-8 | C27 (ADR-0015 §1) |
| #7 every netlink protocol open to the toolhost | TH-11 | C10 (ADR-0015 §2); what remains is R14 |
| #8 literal non-global egress addresses | EG-3, PI-13 | C20 (ADR-0015 §3) |
| #9 io_uring bypasses the seccomp claims | TH-5, TH-11 | C11 (ADR-0015 §4) |

**Other open follow-ups that touch this model** (not closed here; they belong
to other tasks): #13 (credentials read through links or FIFOs, T011 area,
relevant to C48), #21 (destructive build directories, R31), #30 (no serial
autologin in the installer or release image, ADR-0017 point 2, T036/T041; R27,
C61 and ADV-REST-03).

**Gaps that no ADR decides yet**, reported for the orchestrator:

* **G1. Screen locking.** No ADR or task chooses a screen locker for the labwc
  session or says how the decision tray behaves while the session is locked.
  T028 is the natural owner. Until then, R28 stands.
* **G2. Standing approval policies.** `Tasks1.Create` mentions "a standing
  policy" that "would auto-approve", but no ADR defines such policies. Until
  one does, every `grant` decision needs the person, and an ADR must precede
  any automatic approval.
* **G3. Home directory permissions.** Nothing states that the installer and
  `atenia-ctl` create each person's home with mode `0700`, which the separation
  between local users (B6) assumes for AS1. T036 should set and test it.
* **G4. Scrubbing deleted tasks.** ADR-0015 §8 scrubs memd's store, but no
  ADR says whether `Tasks1.Delete` overwrites the deleted context and trace in
  taskd's SQLite database and its write-ahead log, as memd does for a
  forgotten fact. Until one does, a deleted task's text may stay in taskd's
  free pages and `-wal` (R32), and T012 should not claim more. The natural
  rule is the one memd uses for ordinary tables and the journal; it needs an
  ADR and a T012 test that searches taskd's files for a deleted task's marker.
  [ADR-0016](../adr/0016-taskd-store.md) (proposed with T012) sets that rule
  and `crates/atenia-taskd/tests/scrub.rs` is the test; G4 closes, and R32
  loses its sentence about taskd's free pages, when ADR-0016 is accepted.
* **G5. Per-request cache fields of the local model.** llama-server honours a
  request's own `cache_prompt`, `n_cache_reuse` and `id_slot` and reports
  `timings.cache_n`, which lets one group member probe the beginning of
  another's recent prompt (R18, issue #36). Closing it needs a filtering proxy
  between the group and llama-server (or an upstream option), which no ADR
  decides. T016 sets the server defaults and records the residual.

**Backlog wording, reported for the orchestrator.** T026's acceptance check
reads "forget removes all traces (rows and vectors)". Under this model it can
only mean memd's store (C57, ADV-REST-02); copies in task contexts and traces
remain (MD-7, R32). This document does not edit `plan/`.

## 12. Keeping this document true

* A pull request that changes an ADR, an interface draft or a security-relevant
  default updates this document in the same pull request: the affected
  threats, controls, residual risks and test cases.
* A control is never removed while a test still claims it; a residual risk is
  removed only when a control closes it and a T025 case proves it.
* T025 owns the results column of the coverage table; this document owns the
  threats and controls. When they disagree, the failing test wins and this
  document is corrected.
* Claims about other software here are taken from the ADRs, which cite their
  primary sources; the few that are not are cited below.

## Sources

Retrieved 2026-11-28.

* STRIDE: A. Shostack, *Threat Modeling: Designing for Security*, Wiley, 2014;
  Microsoft, "Threats - Microsoft Threat Modeling Tool" (STRIDE model):
  <https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats>
* [systemd-creds] `systemd-creds(1)` (the host key in
  `/var/lib/systemd/credential.secret` "is stored on the host file system, and
  thus decryption is possible with access to the host file system and
  sufficient privileges"; `--user`; TPM2 and `auto` key selection):
  <https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html>
* [polkit8] `polkit(8)` (`auth_admin_keep`: authorization is kept for a brief
  period): <https://www.freedesktop.org/software/polkit/docs/latest/polkit.8.html>
* S. Willison, "The lethal trifecta for AI agents: private data, untrusted
  content, and external communication", 2025 (cited by ADR-0012):
  <https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/>
* Every other factual claim about Linux, systemd, bubblewrap, Landlock, MCP,
  snapper, llama.cpp, SQLite and Unicode is cited in the ADR named next to it.
