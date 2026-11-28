---
status: accepted
date: 2026-11-28
decision-makers: architect agent (reviewed in the T002 pull request)
---

# ADR-0003: D-Bus through zbus for IPC, a session/system split, and polkit

## Context and Problem Statement

AtenIA's services (taskd, routerd, memd, capd), its clients (ctl, shell) and the
per-task processes (agent, toolhost) must talk to each other. Each caller must be
identified reliably, because capd's decisions depend on who is asking. Which IPC
mechanism, which buses, and how are callers authenticated and authorized?

## Decision Drivers

* **Follow Linux conventions** (hard limit 6): desktop and system services talk
  over D-Bus, and privileged operations are authorized with polkit.
* **Reliable caller identity** that does not suffer from PID reuse races.
* **Introspectable, versioned interfaces** that `busctl` and `gdbus` can inspect,
  so the system can be administered and debugged without AtenIA tools.
* **Signals for the UI** (task state, new decisions) without polling.
* **Containment of task processes**: code running for a task must not reach
  services that would let it escape its limits (see ADR-0004).

## Considered Options

* D-Bus with zbus (pure Rust)
* D-Bus with sd-bus (libsystemd) through FFI
* Varlink (for example with the `zlink` crate)
* gRPC or a custom protocol over UNIX sockets

## Decision Outcome

Chosen option: **D-Bus with zbus**, with the following topology and rules.

### Topology

| Endpoint | Bus | Well-known name | Served by |
|---|---|---|---|
| Tasks | session | `org.atenia.Tasks1` | `atenia-taskd` |
| Decisions | session | `org.atenia.Decisions1` | `atenia-taskd` |
| Router | session | `org.atenia.Router1` | `atenia-routerd` |
| Memory | session | `org.atenia.Memory1` | `atenia-memd` |
| Capabilities | system | `org.atenia.Capabilities1` | `atenia-capd` |
| Task runtime (internal) | peer-to-peer | none | `atenia-taskd` ↔ `atenia-agent` |
| Tool host (internal) | peer-to-peer | none | `atenia-taskd` ↔ `atenia-toolhost` |
| Egress (internal) | peer-to-peer | none | `atenia-taskd` ↔ `atenia-egress` |

* **Session bus** for everything that acts as the user and belongs to the user's
  session. Services are D-Bus-activatable through systemd (`SystemdService=` in
  `/usr/share/dbus-1/services/`), so they start on first use and are also
  pulled in by `atenia-session.target`.
* **System bus** only for `atenia-capd`, which must sit outside the user's trust
  domain so that a process running as the user cannot rewrite grants or the audit
  log. It runs as the dedicated system user `atenia-capd` (created by
  `sysusers.d`), not as root. A static user, not `DynamicUser=`, because the
  D-Bus policy file that lets it own its name refers to it by user name.
* **Peer-to-peer D-Bus** (no bus daemon) between taskd and the processes of a
  task, over a socket that taskd creates and passes to the unit (ADR-0004). zbus
  supports peer-to-peer connections. Task processes never connect to the session
  bus: a process on the user's session bus can ask the user's systemd manager to
  start any command outside every AtenIA limit (`StartTransientUnit` on
  `org.freedesktop.systemd1`), so session-bus access would void the sandbox.
* **No task process connects to the system bus either.** The toolhost parses
  output from tool servers that may be malicious; on the system bus it would
  reach every service the person can reach (snapperd, polkit-mediated services,
  logind). taskd calls capd for every tool call instead (ADR-0005), and the task
  units hide `/run` entirely (ADR-0004). Only AtenIA's user services (taskd,
  routerd) and clients (ctl) talk to capd.

### Caller identity

* On a bus, services identify the caller with
  `org.freedesktop.DBus.GetConnectionCredentials`, using `UnixUserID` and
  `ProcessFD`. `ProcessFD` is a pidfd that the bus obtained with `SO_PEERPIDFD`;
  it was added to the D-Bus specification in revision 0.42 (2023-08-21)
  [dbus-spec] and is implemented by dbus-broker since v34 and dbus-daemon since
  1.15.7, on Linux 6.5 or later [lpc-pidfd] [polkit-pidfd]. zbus exposes it as
  `ConnectionCredentials::process_fd` [zbus-creds].
* With the pidfd, a service reads the caller's cgroup (and so its systemd unit)
  from `/proc/<pid>/cgroup` and then checks the pidfd is still alive, which rules
  out PID reuse. capd does this at every call and recognises taskd and routerd
  by their exact units (ADR-0005). The unit is only meaningful because task
  processes cannot write the cgroup file system (ADR-0004).
* On the peer-to-peer connections to task units, **identity comes from
  construction**: taskd creates the socket pair and hands one end only to the
  unit it starts (ADR-0004). The kernel does not identify that peer:
  `SO_PEERCRED` and `SO_PEERPIDFD` on a socket pair return the credentials "in
  effect at the time of the call to ... socketpair(2)" [unix7], which are
  taskd's own. Where taskd needs the unit's process, it asks systemd for the
  unit's `MainPID` and confirms the pidfd with `GetUnitByPIDFD`.
* **Fail closed:** if the bus does not return `ProcessFD`, capd refuses every
  method that depends on the caller's unit. AtenIA OS ships dbus-broker, so this
  only happens on unsupported setups.

### Authorization

* Methods on the session bus trust the caller's uid, which is always the session
  user. The session bus is the user's trust domain; AtenIA does not try to defend
  the user against their own unconfined programs. Code that AtenIA runs on the
  user's behalf is confined instead (ADR-0004).
* capd authorizes per method from uid and unit (ADR-0005). Its D-Bus policy file
  (`/usr/share/dbus-1/system.d/org.atenia.Capabilities1.conf`) allows user
  `atenia-capd` to own the name and allows everyone to call it; capd does the
  per-method checks itself. The bus policy is not the place for that logic.
* **polkit** authorizes operations that extend authority beyond the user's own
  files: issuing a grant with a privileged scope requires the action
  `org.atenia.capabilities.grant-privileged` with default `auth_admin_keep`
  [polkit8]. capd calls `CheckAuthorization` with a `system-bus-name` subject
  (the caller's unique name) and passes `AllowUserInteraction` only when the
  request comes from a user action, as the polkit API requires [polkit-api].
  Because capd is not root and the subject belongs to another user, the action
  sets the `org.freedesktop.policykit.owner` annotation to
  `unix-user:atenia-capd` [polkit8].
* AtenIA ships **no root daemon** in 0.1. Privileged effects go through the
  existing mechanisms that already have polkit actions (systemd's
  `org.freedesktop.systemd1`, `hostname1`, `timedate1` and similar), so the
  person sees the normal polkit prompt for the real operation as well.

### Interface conventions

Detailed in [docs/architecture/dbus/README.md](../architecture/dbus/README.md).
In short:

* Names carry the major version, as the D-Bus specification recommends
  ("include the major version of the interface in the name") [dbus-spec]:
  `org.atenia.Tasks1`. An incompatible change creates `org.atenia.Tasks2`; both
  are served during a deprecation period.
* Collections are objects under an `org.freedesktop.DBus.ObjectManager`
  (`/org/atenia/Tasks1/task/<id>`), so clients get standard
  `InterfacesAdded`/`InterfacesRemoved` and `PropertiesChanged` signals.
* Signals carry identifiers and states, never content (prompts, file contents,
  tool output). Content is fetched by method call, so it does not reach every
  match rule on the bus.
* Large or streaming data goes through a file descriptor passed in the call
  (`h`), not through signals or huge messages.
* Errors are named `org.atenia.Error.<Name>` from a single catalog in
  `atenia-proto` (T010).

### Consequences

* Good, because every service can be inspected with `busctl --user introspect`
  and administered without AtenIA tools.
* Good, because D-Bus activation, polkit and systemd integration come for free.
* Good, because pidfd-based identity removes PID-reuse races from capd's checks.
* Good, because zbus is pure Rust, so no C D-Bus library is linked.
* Bad, because D-Bus is not designed for bulk data; we must use file descriptors
  for streams and traces.
* Bad, because the D-Bus type system is awkward for deeply nested documents
  (chat messages, tool schemas); those travel as versioned JSON strings, which
  moves part of the type checking to serde (see the interface conventions).
* Bad, because three internal peer-to-peer interfaces add surface that `busctl`
  cannot see on a bus; taskd exposes their state through `Tasks1` instead.

### Confirmation

* T012: integration tests against a private `dbus-daemon` cover methods and
  signals; the VM scenario runs `busctl --user introspect org.atenia.Tasks1`.
* T019: a test proves that a process in one task unit cannot use another task's
  grant, and that capd refuses when `ProcessFD` is missing.
* T013: a VM test proves that no task unit can connect to the session bus or
  the system bus.

## Pros and Cons of the Options

### D-Bus with zbus

* Good, because it is the Linux convention for desktop and system services.
* Good, because zbus is pure Rust, maintained, async, with `#[interface]` and
  `#[proxy]` macros that generate both sides from one trait.
* Bad, because of the D-Bus limits above (bulk data, nested types).

### D-Bus with sd-bus through FFI

* Good, because sd-bus is systemd's own, fast and well tested.
* Bad, because it needs `unsafe` FFI bindings, which ADR-0002 forbids without
  a strong reason, and no maintained high-level Rust binding exists.

### Varlink (`zlink`)

* Good, because Varlink is simple JSON over UNIX sockets with an IDL, and
  systemd uses it for a growing number of its own services.
* Good, because `zlink` (by the zbus author) is an async Rust implementation
  with code generation from IDL files [zlink].
* Bad, because desktop clients (GTK, notifications, portals, polkit agents) speak
  D-Bus, not Varlink, so the shell would need D-Bus anyway.
* Bad, because there is no broadcast signal model; the UI would need one
  connection per subscription.
* Neutral, because it stays a candidate for future internal channels; nothing in
  this ADR prevents it.

### gRPC or a custom protocol over UNIX sockets

* Good, because of rich typing and streaming (gRPC).
* Bad, because it invents a parallel ecosystem that no Linux administration tool
  understands, which is the opposite of hard limit 6.

## More Information

Sources (retrieved 2026-11-28):

* [dbus-spec] D-Bus Specification, revision history (0.42: "GetConnectionCredentials
  can return ProcessFD") and "Valid Names" (major version in interface names):
  <https://dbus.freedesktop.org/doc/dbus-specification.html>
* [lpc-pidfd] "PID FDs: where we were, where we are and where we would like to
  go", Linux Plumbers Conference 2024 slides (dbus-broker v34,
  dbus-daemon 1.15.8 add `ProcessFD`):
  <https://lpc.events/event/18/contributions/1691/>
* [polkit-pidfd] polkit commit notes, September 2023 (requires dbus-broker v34 or
  dbus-daemon 1.15.7): <https://lists.freedesktop.org/archives/hal-commit/2023-September/005652.html>
* dbus-daemon merge request adding `ProcessFD` (kernel `SO_PEERPIDFD`, Linux 6.5):
  <https://gitlab.freedesktop.org/dbus/dbus/-/merge_requests/398>
* [zbus-creds] zbus source, `fdo::ConnectionCredentials::process_fd`:
  <https://github.com/z-galaxy/zbus/blob/main/zbus/src/fdo/dbus.rs>
* [polkit8] polkit(8), action defaults and rules directories:
  <https://www.freedesktop.org/software/polkit/docs/latest/polkit.8.html>
* [polkit-api] `org.freedesktop.PolicyKit1.Authority.CheckAuthorization`:
  <https://www.freedesktop.org/software/polkit/docs/latest/eggdbus-interface-org.freedesktop.PolicyKit1.Authority.html>
* systemd `StartTransientUnit`:
  <https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.systemd1.html>
* [zlink] <https://docs.rs/crate/zlink/latest>
* [unix7] `unix(7)`, `SO_PEERCRED`:
  <https://man7.org/linux/man-pages/man7/unix.7.html>

**Not verified:** the exact dbus-broker release notes for v34 were not read; the
version comes from the two secondary sources above, which agree. T019 checks the
installed dbus-broker returns `ProcessFD` in the VM.
