---
status: accepted
date: 2026-11-28
decision-makers: architect agent (reviewed in the T002 pull request)
---

# ADR-0004: Each task runs in its own slice of transient systemd user units

## Context and Problem Statement

A task (OVERVIEW §1) runs an agent loop that calls models and tools for minutes
or hours. Tasks must be isolated from each other, bounded by their budget
(memory, CPU, processes, time), cancellable at once, visible to the
administrator, and unable to escape the permissions of their grant. How does a
task execute?

## Decision Drivers

* **Reuse the init system** for process lifetime, limits and logging instead of
  writing a process supervisor (hard limit 6).
* **Containment**: code that runs for a task, and the tools it uses, must not
  gain more authority than the grant gives (ADR-0005).
* **Clean cancellation**: stopping a task must stop every process it started.
* **Observability**: `systemctl --user status` and `journalctl --user` should
  show what a task is doing and what limits it has.
* **No root daemon** in 0.1 (ADR-0003).

## Considered Options

1. Transient units in the **user** service manager, one slice per task
   (`StartTransientUnit`).
2. Transient units in the **system** service manager with `User=` set, started
   by a privileged helper.
3. taskd forks the agent itself and manages cgroups directly.
4. One container per task (Podman or systemd-nspawn).

## Decision Outcome

Chosen option: **1, transient units in the user service manager, one slice per
task**, because it reuses systemd for lifetime, limits, logs and cancellation,
needs no privileged component, and lets us split each task into two units with
different confinement.

### Shape of a running task

![Task execution topology](../architecture/diagrams/task-execution.svg)

Source: [task-execution.drawio](../architecture/diagrams/task-execution.drawio).

For a task with ID `<id>`, taskd asks the user manager
(`org.freedesktop.systemd1.Manager.StartTransientUnit` on the user's systemd
instance [sd-dbus]) to create:

| Unit | Contains | Purpose |
|---|---|---|
| `app-atenia-task-<id>.slice` | both services below | Budget limits for the whole task. |
| `atenia-agent-<id>.service` | `atenia-agent` | The agent loop. Talks only to taskd. |
| `atenia-tools-<id>.service` | `atenia-toolhost` and the sandboxed tool servers | Runs tool calls after capd allows them. |

* **Task IDs** are lowercase ULIDs (26 characters of Crockford base32, no
  dashes). A dash in a slice name means nesting: `app-atenia-task-<id>.slice`
  lives in `app-atenia-task.slice`, inside `app-atenia.slice`, inside
  `app.slice`, which is the slice for normal applications in the systemd desktop
  conventions [sd-desktop]. A dash inside the ID would create extra levels.
* **Limits on the slice**, from the grant's budget: `MemoryMax=`,
  `MemoryHigh=` (90 % of the maximum), `CPUQuota=` and `TasksMax=`
  [sd-resource]. Upstream `user@.service` delegates the `pids`, `memory` and
  `cpu` controllers to the user manager (`Delegate=pids memory cpu`) [sd-user],
  so these limits work for unprivileged users. The `io` controller is not
  delegated, so **there is no I/O limit** in 0.1.
* **Wall time** is `RuntimeMaxSec=` on the agent service. When it expires
  systemd stops the unit and reports `Result=timeout`; taskd maps that to the
  task state `timed_out`.
* The tools service has `BindsTo=` and `After=` on the agent service, so it never
  outlives the agent.
* Both services have `CollectMode=inactive-or-failed`, so finished units do not
  accumulate; taskd stores the outcome first.

### Communication

* taskd creates a connected `AF_UNIX` socket pair per service and passes one end
  as the service's standard input and output, using the transient-unit
  properties `StandardInputFileDescriptor` and `StandardOutputFileDescriptor`,
  as `systemd-run --pipe` does [sd-run-src]. Standard error goes to the journal.
* Over that socket runs a **peer-to-peer D-Bus** connection (ADR-0003):
  `org.atenia.TaskRuntime1` between taskd and the agent, `org.atenia.ToolHost1`
  between taskd and the toolhost (see
  [internal interfaces](../architecture/dbus/internal.md)).
* The agent asks taskd for model calls (forwarded to routerd), tool calls
  (forwarded to the toolhost), and decisions; it reports trace events. taskd is
  the single place that sees all traffic of a task, which is what lets it compute
  taint labels outside the agent (ADR-0012).
* The toolhost additionally talks to capd on the system bus (ADR-0005) and checks
  every call there before running it.

### Confinement

Both services get a baseline of systemd hardening: `NoNewPrivileges=yes`,
`PrivateTmp=yes`, `ProtectSystem=strict`, `ProtectHome=tmpfs`,
`LockPersonality=yes`, `RestrictRealtime=yes`, `RestrictSUIDSGID=yes`,
`MemoryDenyWriteExecute=yes` (agent only; tools may embed JITs),
`SystemCallArchitectures=native`, an empty environment except what taskd sets,
and `InaccessiblePaths=%t` (the user's runtime directory).

`%t` hides the session bus socket, the user manager's private socket, and the
Wayland and PipeWire sockets. **This is the key containment rule:** a process
that can reach the session bus can call `StartTransientUnit` on the user's
systemd manager and run anything outside every AtenIA limit. A process that can
reach the Wayland socket can read or inject input into the desktop.

Per service:

| Setting | Agent | Tools |
|---|---|---|
| Network | `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX` | `PrivateNetwork=yes` unless the grant has host scopes; tool servers always get an empty network namespace and reach the network only through the egress proxy (ADR-0006) |
| Home | empty tmpfs | empty tmpfs plus `BindPaths=` / `BindReadOnlyPaths=` for exactly the paths in the grant |
| System bus | `InaccessiblePaths=/run/dbus` | allowed (needs capd) |
| Namespaces | `RestrictNamespaces=yes` | user, mount, pid, net, ipc, uts allowed (bubblewrap needs them) |
| System calls | `SystemCallFilter=@system-service` | `@system-service @mount`, tuned by T020 |

In the user manager, file-system namespacing and `PrivateNetwork=` are available
only together with a user namespace: systemd enables `PrivateUsers=`
implicitly, which "requires unprivileged user namespaces support to be enabled in
the kernel" [sd-exec]. AtenIA OS requires unprivileged user namespaces; bubblewrap
needs them too, since its setuid mode was removed upstream [bwrap].

### Lifecycle

| Event | systemd signal taskd watches | Task state |
|---|---|---|
| Agent exits 0 | unit inactive, `ExecMainStatus=0` | `done` |
| Agent exits with a code from the `atenia-proto` catalog | `ExecMainStatus=<code>` | `failed`, `budget_exhausted`, ... (T010) |
| `RuntimeMaxSec` reached | `Result=timeout` | `timed_out` |
| Out of memory | `Result=oom-kill` | `failed` (reason `oom`) |
| Person cancels | taskd calls `StopUnit` on the slice | `cancelled` |
| taskd dies | the socket closes; the agent exits | `interrupted` on taskd restart |

* **Waiting for a decision** stops the task's units after a short grace period
  (default 60 s). Waiting costs no memory and does not consume `RuntimeMaxSec`.
  When the person decides, taskd starts new units and the agent resumes from the
  state taskd stores (task, context, trace). The wall-time budget is the sum of
  active periods, tracked by taskd.
* On startup taskd lists units matching `atenia-agent-*.service`, stops any it
  does not have a live channel to, and marks those tasks `interrupted`.
* Tasks run while the user's service manager runs, which is while the person has
  a session (or has lingering enabled). Logging out stops running tasks; they are
  marked `interrupted`.

### Consequences

* Good, because systemd provides limits, accounting, cancellation (stopping a
  slice stops every process in it), logs per unit, and `systemctl --user status`
  for free.
* Good, because the agent, which parses model output, has no file, network or
  bus access at all. A compromised agent can only ask taskd for things that capd
  checks.
* Good, because the tools unit's file-system view is exactly the grant's paths,
  set by taskd from the grant, before any tool runs.
* Bad, because there is no I/O limit (the `io` controller is not delegated to
  user managers by default).
* Bad, because it depends on unprivileged user namespaces, which some hardened
  kernels disable; AtenIA OS controls its kernel configuration, other
  distributions running AtenIA packages may not.
* Bad, because two units per task means more moving parts than one; the split is
  what keeps the agent without file access.
* Bad, because a task cannot keep running after logout unless lingering is
  enabled.

### Confirmation

* T013: VM scenario: a task runs in its slice, `systemctl --user status` shows
  the limits, cancel stops both services; exceeding `RuntimeMaxSec` ends the task
  as `timed_out`.
* T013: a test proves a process in a task unit cannot connect to the session bus
  or the Wayland socket, and cannot see paths outside the grant.
* `systemd-analyze --user security atenia-agent-<id>.service` is recorded in the
  T013 pull request.

## Pros and Cons of the Options

### 1. Transient user units, one slice per task

* Good, because it needs no privilege and reuses systemd fully.
* Bad, because sandboxing in the user manager needs user namespaces, and some
  settings are system-only (for example `IPAccounting=` and `NFTSet=` are "only
  available for system services" [sd-resource]).

### 2. Transient system units with `User=`

* Good, because the system manager offers every sandboxing option without user
  namespaces, and the `io` controller.
* Bad, because something privileged must create the units, which is a root
  daemon or a polkit rule that lets the user's services start system units; both
  enlarge the most sensitive attack surface we have.

### 3. taskd forks and manages cgroups itself

* Good, because it is simple to start with.
* Bad, because it re-implements what systemd already does (limits, cleanup,
  logs), and gets cancellation of grandchildren wrong unless done with care.

### 4. One container per task

* Good, because containers are a familiar isolation unit.
* Bad, because images, a container runtime and its configuration are a large
  dependency for something systemd units already provide.
* Bad, because the container would still need the person's files bound in, which
  is what the tools unit does with less machinery.

## More Information

Sources (retrieved 2026-11-28, systemd 262 documentation):

* [sd-dbus] `org.freedesktop.systemd1(5)`, `StartTransientUnit`, `GetUnitByPIDFD`
  (added in version 253): <https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.systemd1.html>
* [sd-resource] `systemd.resource-control(5)`:
  <https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html>
* [sd-exec] `systemd.exec(5)`, Sandboxing section and `PrivateTmp=`, `ProtectHome=`,
  `PrivateNetwork=` notes on per-user managers:
  <https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html>
* [sd-user] upstream `units/user@.service.in` (`Delegate=pids memory cpu`):
  <https://github.com/systemd/systemd/blob/main/units/user%40.service.in>
* [sd-desktop] "Desktop Environment Integration" (`app.slice`, `app-` prefix):
  <https://systemd.io/DESKTOP_ENVIRONMENTS/>
* [sd-run-src] `systemd-run` sends `StandardInputFileDescriptor`,
  `StandardOutputFileDescriptor`, `StandardErrorFileDescriptor` for `--pipe`:
  <https://github.com/systemd/systemd/blob/main/src/run/run.c>
* [bwrap] bubblewrap README ("this has been removed" about setuid mode):
  <https://github.com/containers/bubblewrap>

**To verify in T013:** that Arch's `user@.service` keeps the upstream `Delegate=`
line, and that nested user namespaces (bubblewrap inside a unit with implicit
`PrivateUsers=`) work with the chosen system-call filter.
