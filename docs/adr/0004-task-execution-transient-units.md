---
status: accepted
date: 2026-11-28
decision-makers: architect agent (reviewed in the T002 pull request)
---

# ADR-0004: Each task runs in its own slice of transient systemd user units

Amended by [ADR-0018](0018-tools-unit-settings-for-bubblewrap.md): the tools
unit has none of `RestrictSUIDSGID=yes`, `ProtectKernelTunables=yes`,
`ProtectKernelLogs=yes` and `ProtectHostname=yes` of the baseline below, and
keeps their effect by other means.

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
  gain more authority than the grant gives (ADR-0005). In particular, no task
  process may reach a bus, the desktop, the user's service manager, another
  process of the person, or the cgroup file system.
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
needs no privileged component, and lets us split each task into units with
different confinement.

### Shape of a running task

![Task execution topology](../architecture/diagrams/task-execution.svg)

Source: [task-execution.drawio](../architecture/diagrams/task-execution.drawio).

For a task with ID `<id>`, taskd asks the user manager
(`org.freedesktop.systemd1.Manager.StartTransientUnit` on the user's systemd
instance [sd-dbus]) to create:

| Unit | Contains | Purpose |
|---|---|---|
| `app-atenia-task-<id>.slice` | the services below | Budget limits for the whole task. |
| `atenia-agent-<id>.service` | `atenia-agent` | The agent loop. Talks only to taskd. |
| `atenia-tools-<id>.service` | `atenia-toolhost` and the sandboxed tool servers | Runs the tool calls that taskd forwards after capd allowed them. |
| `atenia-egress-<id>.service` | `atenia-egress` | Outbound half of the egress proxy (ADR-0006). Started only when the grant has host scopes. |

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
* The tools and egress services have `BindsTo=` and `After=` on the agent
  service, so they never outlive the agent.
* All services have `Type=exec` and `CollectMode=inactive-or-failed`, so
  finished units do not accumulate; taskd stores the outcome first.

### Communication

* taskd creates a connected `AF_UNIX` socket pair per service and passes one end
  as the service's standard input and output, using the transient-unit
  properties `StandardInputFileDescriptor` and `StandardOutputFileDescriptor`,
  as `systemd-run --pipe` does [sd-run-src]. Standard error goes to the journal;
  task services log there, because the journal's own sockets under `/run` are
  hidden from them (below).
* Over that socket runs a **peer-to-peer D-Bus** connection (ADR-0003):
  `org.atenia.TaskRuntime1` between taskd and the agent, `org.atenia.ToolHost1`
  between taskd and the toolhost, `org.atenia.Egress1` between taskd and the
  egress proxy (see [internal interfaces](../architecture/dbus/internal.md)).
* **The peer's identity comes from construction**, not from the socket: taskd
  created the pair and gave the other end only to the unit it started.
  `SO_PEERCRED` and `SO_PEERPIDFD` on a `socketpair(2)` return the credentials
  "in effect at the time of the call to ... socketpair(2)" [unix7], that is,
  taskd's own, so they say nothing about the unit and are not used for this.
* The agent asks taskd for model calls (forwarded to routerd), tool calls,
  and decisions; it reports trace events. For each tool call **taskd itself**
  calls capd's `Check` with the labels it computed, and forwards only allowed
  calls to the toolhost, with the canonical arguments capd returned (ADR-0005).
  taskd is the single place that sees all traffic of a task, which is what lets
  it compute taint labels outside every component that reads untrusted data
  (ADR-0012).
* **No task unit talks to capd or to any other bus.** The toolhost receives the
  grant's scope from taskd and never sees the system bus.

### Confinement

Every task service gets the same baseline. Settings marked † are documented as
available in per-user managers only together with a user namespace: systemd then
enables `PrivateUsers=` implicitly, which "requires unprivileged user namespaces
support to be enabled in the kernel" [sd-exec]. AtenIA OS requires unprivileged
user namespaces; bubblewrap needs them too, since its setuid mode was removed
upstream [bwrap].

| Setting | Why |
|---|---|
| `NoNewPrivileges=yes`, `RestrictSUIDSGID=yes`, `LockPersonality=yes`, `RestrictRealtime=yes`, `SystemCallArchitectures=native`, `UMask=0077` | Standard hardening. |
| `LimitCORE=0` | No core dumps of task processes, which hold the task's context. |
| `ProtectSystem=strict`†, `ProtectHome=tmpfs`†, `PrivateTmp=yes`† | Read-only system, empty home, private `/tmp` (which also hides the path-based X11 socket `/tmp/.X11-unix/X0`). |
| `TemporaryFileSystem=/var:ro /srv:ro /opt:ro /mnt:ro /media:ro`†, `InaccessiblePaths=-/var/lib/systemd/coredump -/var/log/journal`† | A **minimal system view**. `ProtectSystem=strict` makes the system read-only but leaves it readable, and the person's uid can read some of the most sensitive data on the machine there: core dumps in `/var/lib/systemd/coredump/` (systemd-coredump gives the owning user read access [coredump]), so a dump of routerd or of the browser; the person's journal files in `/var/log/journal/`; mail in `/var/spool/mail/`. The tmpfs mounts hide all of `/var`, `/srv`, `/opt`, `/mnt` and `/media`; nothing is bound back, because the toolhost, bubblewrap, the agent and the egress proxy need only `/usr` and `/etc`. The two `InaccessiblePaths=` are a second layer if a later change binds part of `/var` back. |
| `PrivateDevices=yes`†, `TemporaryFileSystem=/dev/shm`†, `InaccessiblePaths=/dev/pts -/dev/mqueue -/dev/hugepages`† | A **minimal `/dev`**: only `/dev/null`, `zero`, `full`, `random`, `urandom` and `tty` [sd-exec]. No microphone (`/dev/snd`), camera (`/dev/video*`), FIDO or other HID tokens (`/dev/hidraw*`), `/dev/kvm`, input devices or disks, whatever the person's logind `uaccess` ACLs allow. systemd's private `/dev` bind-mounts the host's `/dev/pts` and `/dev/shm`, and `/dev/mqueue` and `/dev/hugepages` when present [sd-namespace-src]; the host's `/dev/shm` holds POSIX shared memory of the person's other processes and `/dev/pts` their terminals, so both are replaced or hidden. Task units have no terminal, so `/dev/tty` opens nothing. |
| `TemporaryFileSystem=/run`† | Empty `/run`. Hides the system bus (`/run/dbus`), the user's runtime directory `/run/user/<uid>` (session bus, the user manager's private socket, Wayland and PipeWire sockets), `/run/atenia-llm/llm.sock`, and systemd's Varlink and journal sockets under `/run/systemd`. Only what a unit needs is bound back (table below). |
| `PrivatePIDs=yes` | Own PID namespace with its own `/proc`, which shows only the unit's processes (systemd 257 or later) [sd-exec]. |
| `InaccessiblePaths=/sys/fs/cgroup`† | No access to the cgroup file system (see below). |
| `ProtectKernelTunables=yes`†, `ProtectKernelModules=yes`†, `ProtectKernelLogs=yes`†, `ProtectHostname=yes`†, `ProtectClock=yes`†, `PrivateIPC=yes`† | Read-only `/proc/sys` and `/sys`, no module loading, no kernel log, private UTS and IPC namespaces. |
| An empty environment except what taskd sets | No inherited `DBUS_SESSION_BUS_ADDRESS`, `WAYLAND_DISPLAY` or `XDG_RUNTIME_DIR`. |
| `ExecStart=/usr/lib/atenia/atenia-sandbox-exec ...` | A **Landlock domain** on the service's main process, before `exec` (below). |

`%t` (the runtime directory) is the reason for the strongest rule: **a process
that can reach the session bus can call `StartTransientUnit` on the user's
systemd manager and run anything outside every AtenIA limit**, and a process
that can reach the Wayland socket can read or inject input into the desktop.
`TemporaryFileSystem=/run` removes both, together with every other socket under
`/run`.

**Other processes of the person.** Task services run as the person's uid, so
without further measures `/proc` would list the shell, taskd and labwc, and a
same-uid process may follow `/proc/<pid>/root` and `/proc/<pid>/cwd` into
another process's mount namespace: dereferencing them "is governed by a ptrace
access mode `PTRACE_MODE_READ_FSCREDS` check" [proc-root], which Yama
`ptrace_scope=1` does not restrict. That would reach the whole home and
`/run/user/<uid>/bus` despite the settings above, and `kill(2)` of taskd would be
possible. Two independent layers close it:

1. **PID namespace** (`PrivatePIDs=yes`): processes outside the unit have no
   PID in its namespace, so there is no `/proc/<pid>` to open and no PID to
   signal. `ProtectProc=` and `ProcSubset=` would add little and are not
   available: both are documented as "only available for system services"
   [sd-exec].
2. **Landlock domain** (ABI 6 or later, the floor set in ADR-0006):
   `atenia-sandbox-exec` restricts the main process before `exec` with
   `LANDLOCK_SCOPE_SIGNAL` and `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`. Every
   Landlock domain also restricts ptrace-class access: "the tracee must be in a
   sub-domain of the tracer" [landlock-doc], and the kernel's ptrace access check
   calls the LSM hook `security_ptrace_access_check()` [ptrace2], which covers
   `/proc/<pid>/root`, `cwd`, `fd`, `environ` and `mem` of processes outside the
   domain. The agent's and the egress proxy's domains also handle file-system
   access (read-only `/usr` and the few files they need). The toolhost's domain
   handles **no** file-system access, because Landlock forbids `mount(2)` and
   `pivot_root(2)` to threads restricted on file systems [landlock-doc], and
   bubblewrap needs both; its tool servers get their own nested file-system
   domain (ADR-0006). It does handle TCP: `bind` and `connect` only on port
   3128, the sandboxes' forwarder port (below).

**Cgroup file system.** `ProtectSystem=strict` leaves `/sys` writable, and
`ProtectKernelTunables=` deliberately keeps `/sys/fs/cgroup` writable (systemd
leaves that path to `ProtectControlGroups=`) [sd-namespace-src]. The person's uid
owns the delegated subtree of `user@<uid>.service`, so without further measures a
task process could write its PID into the `cgroup.procs` of
`atenia-taskd.service` (it has write access to the common ancestor, which is what
the kernel requires [cgroup-v2]): it would escape the slice's limits and be
classified as taskd by capd. The control:

* `InaccessiblePaths=/sys/fs/cgroup`† hides the hierarchy. Without a path there
  is also no directory descriptor for `clone3(CLONE_INTO_CGROUP)`.
* `ProtectControlGroups=` is **not** relied on: its documentation says it "is
  not supported for services running in per-user instances of the service
  manager" [sd-exec], although systemd's source lists the cgroup mount among the
  settings that imply `PrivateUsers=` in user managers [sd-exec-src]. T013 checks
  whether `ProtectControlGroups=strict` is honoured by the pinned systemd and
  adds it as an extra layer only if it is.
* A new `cgroup2` mount does not help an attacker. Mounting it needs
  `CAP_SYS_ADMIN` in the user namespace that owns the current cgroup namespace,
  so a task process must first create its own cgroup namespace, which is rooted
  at its own cgroup; migrations need "both the source and destination cgroups"
  to be "reachable from the namespace of the process which is attempting the
  migration" [cgroup-v2]. The agent cannot create namespaces at all.
* Mounts inherited from a more privileged mount namespace are locked in a less
  privileged one and cannot be unmounted or remounted read-write to reveal what
  is beneath [mount-ns]; T013 tests this for bubblewrap inside the tools unit.

Per service:

| Setting | Agent | Tools | Egress |
|---|---|---|---|
| Network | `PrivateNetwork=yes`, `RestrictAddressFamilies=none` | `PrivateNetwork=yes` **always**, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK` (why: below) | host network namespace, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`; Landlock TCP `connect` only to port 53 and the grant's ports, no TCP `bind` |
| Home | empty tmpfs | empty tmpfs plus `BindPaths=` / `BindReadOnlyPaths=` for exactly the grant's roots, resolved without links (ADR-0005), with protected paths masked (below) | empty tmpfs |
| Bound back into `/run` | nothing | `%t/atenia/egress/<id>/` at `/run/atenia-egress` (only with host scopes) | `%t/atenia/egress/<id>/` at `/run/atenia-egress`; `/run/systemd/resolve/stub-resolv.conf` read-only |
| Namespaces | `RestrictNamespaces=yes` | user, mount, pid, net, ipc, uts, cgroup allowed (bubblewrap needs them) | `RestrictNamespaces=yes` |
| System calls | `SystemCallFilter=@system-service` | `@system-service @mount`, tuned by T020 | `@system-service` |
| `MemoryDenyWriteExecute=` | yes | no (tools may embed JITs) | yes |

* The **agent** has no file, network, bus or process access: it holds only its
  socket to taskd. Its address-family list is `none` [sd-exec], because it never
  creates a socket.
* The **tools** unit never shares the host network namespace. Abstract UNIX
  sockets belong to a network namespace, so the host's (for example Xwayland's
  `@/tmp/.X11-unix/X0`) are unreachable from it, and `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`
  blocks them a second time. The only way out of it is the per-tool sockets in
  `/run/atenia-egress`.
* The tools unit's **address families** are wider than `AF_UNIX` because
  `RestrictAddressFamilies=` is a seccomp filter that every process of the unit
  inherits across `fork` and `exec` and that nothing can lift [sd-exec], and
  two things inside the unit need more: bubblewrap brings up the loopback of
  each sandbox's new network namespace through an `AF_NETLINK` (`NETLINK_ROUTE`)
  socket and aborts if it cannot create one [bwrap-net], and a tool with
  `network = "proxy"` reaches the egress proxy through a forwarder on the
  sandbox's TCP loopback port 3128 (ADR-0006, step 4). This gives no route out:
  `PrivateNetwork=yes` leaves the unit only its own loopback, each sandbox has
  its own loopback-only namespace, and none of them has an interface to the
  host. Inside, the families are narrowed again: the toolhost's Landlock domain
  allows TCP `bind` and `connect` on port 3128 only (the forwarder and the tool
  run below it, and a nested domain can only lose rights [landlock-doc]), and
  each tool's seccomp profile allows `AF_INET` and `AF_INET6` only with
  `network = "proxy"` and never `AF_NETLINK` (ADR-0006).
* The **egress** unit is the only task unit in the host network namespace. It
  runs AtenIA's own small proxy, which reads one `CONNECT` line per connection
  and then copies bytes without parsing them; it never sees tool output or MCP.
  Its Landlock domain blocks abstract sockets and limits TCP ports; the address
  filtering (only globally reachable unicast destinations, besides the
  configured resolver) is done by the proxy itself (ADR-0006), because
  `IPAddressDeny=` is not available to unprivileged user managers.

**The grant's paths in the tools unit.** systemd resolves a `BindPaths=` source
when the unit starts, following links. The names taskd passes have no link
components (ADR-0005 resolves and refuses them), but a component could be
swapped for a link between taskd's check and the start. So
`atenia-sandbox-exec`, before it applies Landlock and runs the toolhost, opens
each bound root inside the unit with `O_PATH | O_NOFOLLOW` (and
`RESOLVE_NO_SYMLINKS` from `/`) and compares its `(st_dev, st_ino)` with the
identity recorded in the grant. A bind mount shows the device and inode of its
source, so any mismatch means something else was bound; the unit then exits
with a catalog code and taskd fails the task. Nothing in the unit runs before
this check.

**Protected paths** (ADR-0005) below a grant root are removed from the unit's
view, because Landlock cannot carve exceptions out of a hierarchy it allows:

1. taskd creates each missing protected **directory** with mode `0700` before
   starting the unit (the XDG base directories are created the same way when
   missing [xdg-basedir]), so that every one exists and can be masked;
2. each existing protected path below a root is masked with
   `InaccessiblePaths=`†;
3. every directory between a root and a masked path is made a mount point of the
   unit (a `BindPaths=` of itself). Linux refuses to rename or remove a mount
   point (`EBUSY` [rename2] [rmdir2]); a plain directory that only contains a
   mount point has no such protection, and renaming it would carry the mask away
   and let a tool create a fresh `~/.config/systemd/user/`;
4. a root that directly contains protected entries by rule, or the name of a
   protected **file** that does not exist yet, is not bound itself. In practice
   this is a grant on the home directory, where every hidden entry is protected
   (ADR-0005, tier 2) and which holds the shell start-up files. A mount needs an
   existing target, and creating an empty start-up file changes how shells
   start: bash reads only the first of `~/.bash_profile`, `~/.bash_login` and
   `~/.profile` that exists [bash]. The unit instead gets a read-only empty
   directory at that root with a bind of each existing entry that is not
   protected; for the home, that is its non-hidden entries except protected ones
   such as `~/bin` or a relocated XDG directory. taskd resolves each entry like a
   root and the identity check above covers each one. The task can work inside
   those entries but cannot see or create any hidden entry, nor create entries
   directly in the root; the `grant` decision says so.

`atenia-sandbox-exec` also checks, before running the toolhost, that each
masked path is inaccessible, and exits otherwise.

### Lifecycle

| Event | systemd signal taskd watches | Task state |
|---|---|---|
| Agent exits 0 | unit inactive, `ExecMainStatus=0` | `done` |
| Agent exits with a code from the `atenia-proto` catalog | `ExecMainStatus=<code>` | `failed`, `budget_exhausted`, ... (T010) |
| `RuntimeMaxSec` reached | `Result=timeout` | `timed_out` |
| Out of memory | `Result=oom-kill` | `failed` (reason `oom`) |
| Person cancels | taskd calls `StopUnit` on the slice | `cancelled` |
| taskd dies | the socket closes; the agent exits | `interrupted` on taskd restart |

* Each service's main process is PID 1 in its namespace. It must install
  handlers for the signals it expects (PID 1 ignores signals without one) and
  the toolhost must reap its children. `PrivatePIDs=` is not supported with
  `Type=forking` [sd-exec], which these units do not use.
* For monitoring, taskd reads each unit's `MainPID`, opens a pidfd for it and
  confirms with `GetUnitByPIDFD` [sd-dbus] that it belongs to the expected unit,
  which rules out PID reuse.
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
* Good, because the agent, which parses model output, has no file, network, bus
  or process access at all. A compromised agent can only ask taskd for things
  that capd checks.
* Good, because the component that parses untrusted MCP output (the toolhost)
  has no bus, no host network, no view of other processes, no device beyond the
  pseudo devices, no shared memory of other processes, and no `/var`, `/srv`,
  `/opt`, `/mnt` or `/media`; its authority is the grant's paths and, while a
  network tool's call is in flight, the grant's hosts, plus reading the
  world-readable system files in `/usr` and `/etc`.
* Bad, because `/etc` stays readable to every task unit: tools need its
  certificates, resolver and loader configuration, and it also holds
  world-readable facts about the machine such as local account names in
  `/etc/passwd`. A compromised toolhost can send those to a granted host; T003
  lists it, and T020 measures which files the toolhost and bubblewrap actually
  open, so that a later change can bind back only those.
* Good, because each barrier (empty `/run`, PID namespace, Landlock scoping,
  hidden cgroup file system) is a separate kernel mechanism, so one
  misconfiguration does not open a path by itself.
* Bad, because there is no I/O limit (the `io` controller is not delegated to
  user managers by default).
* Bad, because it depends on unprivileged user namespaces, which some hardened
  kernels disable, on systemd 257 or later (`PrivatePIDs=`), and on Landlock ABI
  6; AtenIA OS controls these, other distributions running AtenIA packages may
  not. `PrivatePIDs=yes` also fails in user services when `/proc` is masked, as
  inside `systemd-nspawn` [sd-exec], so AtenIA tasks do not run in such
  containers.
* Bad, because three units per task means more moving parts than one; the split
  is what keeps the agent without file access and the toolhost without network.
* Bad, because a task cannot keep running after logout unless lingering is
  enabled.

### Confirmation

* T013: VM scenario: a task runs in its slice, `systemctl --user status` shows
  the limits, cancel stops every service; exceeding `RuntimeMaxSec` ends the task
  as `timed_out`.
* T013: from inside each task unit, each of these fails: connecting to the
  session bus, the system bus, the Wayland socket, `/run/atenia-llm/llm.sock`
  and an abstract UNIX socket created in the host network namespace; opening
  `/proc/<pid>/root/home/...` and connecting to
  `/proc/<pid>/root/run/user/<uid>/bus` for the PID (in the host namespace) of a
  session process; `kill(2)` of taskd; seeing paths outside the grant.
* T013: from each task unit, opening `/dev/snd/*`, `/dev/video*`,
  `/dev/hidraw*`, `/dev/kvm`, `/dev/input/*`, a block device, a `/dev/pts/<n>` of
  the person's terminal and a POSIX shared-memory segment the person's session
  created in `/dev/shm` fails; `/dev` lists only `null`, `zero`, `full`,
  `random`, `urandom`, `tty` and their symbolic links.
* T013: from each task unit, and in particular the tools unit, reading a core
  dump of a crashed test process of the person in `/var/lib/systemd/coredump/`,
  the person's journal file `/var/log/journal/*/user-<uid>.journal`,
  `/var/spool/mail/<user>`, and any file under `/srv`, `/opt`, `/mnt` and
  `/media` fails; a crash inside a task unit leaves no core dump.
* T013: writing to any `cgroup.procs` from each unit fails, and bubblewrap
  inside the tools unit cannot remount `/sys/fs/cgroup` read-write or unmount
  what hides it.
* T013: a grant on a path whose component is a symbolic link to
  `$XDG_RUNTIME_DIR`, to removable media under `/run/media` or to `~` is
  refused and no unit starts with that target bound; a grant root replaced by a
  link (or by another directory) after the decision makes the tools unit exit
  before the toolhost runs.
* T013: in a task granted `~`, the tools unit cannot see
  `$XDG_STATE_HOME/atenia/`, `$XDG_DATA_HOME/atenia/`, `$XDG_CONFIG_HOME/atenia/`,
  `~/.config/systemd/user/`, `~/.local/lib/` or any other hidden entry of the
  home, nor `~/bin`, cannot rename `~/.config`, `~/.local` or
  `~/.local/share` (`EBUSY`), and cannot create `~/.bashrc` or
  `~/.bash_profile`.
* T013 records `systemctl --version` of the pinned systemd (257 or later is
  required) and `systemd-analyze --user security` for each service in its pull
  request.

## Pros and Cons of the Options

### 1. Transient user units, one slice per task

* Good, because it needs no privilege and reuses systemd fully.
* Bad, because sandboxing in the user manager needs user namespaces, and some
  settings are system-only (for example `IPAccounting=`, `NFTSet=` [sd-resource],
  `ProtectProc=`, `ProcSubset=` and, per its documentation,
  `ProtectControlGroups=` [sd-exec]); the design above does not depend on them.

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

Sources (retrieved 2026-11-28; systemd documentation of version 262 and the
source on its main branch):

* [sd-dbus] `org.freedesktop.systemd1(5)`, `StartTransientUnit`, `GetUnitByPIDFD`
  (added in version 253): <https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.systemd1.html>
* [sd-resource] `systemd.resource-control(5)`:
  <https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html>
* [sd-exec] `systemd.exec(5)`: Sandboxing section; per-user availability notes
  ("only available for system services, or for services running in per-user
  instances of the service manager in which case `PrivateUsers=` is implicitly
  enabled"; "only available for system services and is not supported for
  services running in per-user instances" for `ProtectProc=`,
  `ProtectControlGroups=`; `ProcSubset=` "is only available to system
  services"); `PrivatePIDs=` (version 257, `Type=forking` and masked `/proc`
  caveats); `RestrictAddressFamilies=none`:
  <https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html>
* [sd-namespace-src] systemd `src/core/namespace.c`, table
  `protect_kernel_tunables_sys_table` (`/sys/fs/cgroup` is
  `MOUNT_READ_WRITE_IMPLICIT`, "READ_ONLY is set by ProtectControlGroups=
  option"): <https://github.com/systemd/systemd/blob/main/src/core/namespace.c>
* [sd-namespace-src], same file, `mount_private_dev()`: creates `null`, `zero`,
  `full`, `random`, `urandom` and `tty`, and bind-mounts the host's `/dev/pts`
  and `/dev/shm` (and, best effort, `/dev/mqueue` and `/dev/hugepages`) into the
  private `/dev`.
* [coredump] systemd `src/coredump/coredump-submit.c`: `fix_acl()` adds a read
  ACL for the crashing process's uid to the stored core (skipped for system,
  dynamic and greeter uids); `save_external_coredump()` refuses to store a core
  when the process's `RLIMIT_CORE` is below one page ("Resource limits disable
  core dumping"): <https://github.com/systemd/systemd/blob/main/src/coredump/coredump-submit.c>
* [sd-exec-src] systemd `src/core/exec-invoke.c`, `exec_needs_cap_sys_admin()`:
  <https://github.com/systemd/systemd/blob/main/src/core/exec-invoke.c>
* [sd-user] upstream `units/user@.service.in` (`Delegate=pids memory cpu`):
  <https://github.com/systemd/systemd/blob/main/units/user%40.service.in>
* [sd-desktop] "Desktop Environment Integration" (`app.slice`, `app-` prefix):
  <https://systemd.io/DESKTOP_ENVIRONMENTS/>
* [sd-run-src] `systemd-run` sends `StandardInputFileDescriptor`,
  `StandardOutputFileDescriptor`, `StandardErrorFileDescriptor` for `--pipe`:
  <https://github.com/systemd/systemd/blob/main/src/run/run.c>
* [unix7] `unix(7)`, `SO_PEERCRED`: "The returned credentials are those that were
  in effect at the time of the call to connect(2), listen(2), or socketpair(2)":
  <https://man7.org/linux/man-pages/man7/unix.7.html>
* [proc-root] `proc_pid_root(5)`: <https://man7.org/linux/man-pages/man5/proc_pid_root.5.html>
* [ptrace2] `ptrace(2)`, "Ptrace access mode checking", step 5:
  <https://man7.org/linux/man-pages/man2/ptrace.2.html>
* [landlock-doc] Landlock userspace API ("Ptrace restrictions", "IPC scoping",
  "Current limitations: Filesystem topology modification"):
  <https://docs.kernel.org/userspace-api/landlock.html>
* [cgroup-v2] "Control Group v2", Delegation Containment:
  <https://docs.kernel.org/admin-guide/cgroup-v2.html>
* [mount-ns] `mount_namespaces(7)`, "Restrictions on mount namespaces":
  <https://man7.org/linux/man-pages/man7/mount_namespaces.7.html>
* [bwrap] bubblewrap README ("this has been removed" about setuid mode):
  <https://github.com/containers/bubblewrap>
* [bwrap-net] bubblewrap `network.c`, `loopback_setup()`
  (`socket (PF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE)`, and
  "loopback: Failed to create NETLINK_ROUTE socket" on failure):
  <https://github.com/containers/bubblewrap/blob/main/network.c>
* [rename2] `rename(2)`, `EBUSY` ("in use by the system (for example as a mount
  point)"; POSIX allows but does not require the error, so T013 tests it on
  Linux): <https://man7.org/linux/man-pages/man2/rename.2.html>
* [rmdir2] `rmdir(2)`, `EBUSY` ("On Linux, this means path is currently used as
  a mount point or is the root directory of the calling process"):
  <https://man7.org/linux/man-pages/man2/rmdir.2.html>
* [bash] Bash Reference Manual, "Bash Startup Files" (a login shell "looks for
  ~/.bash_profile, ~/.bash_login, and ~/.profile, in that order" and reads the
  first that exists):
  <https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files.html>
* [xdg-basedir] XDG Base Directory Specification (a missing destination
  directory: "an attempt should be made to create it with permission `0700`"):
  <https://specifications.freedesktop.org/basedir/latest/>

**To verify in T013:** that Arch's `user@.service` keeps the upstream `Delegate=`
line; that the pinned systemd is 257 or later and applies every † setting in the
user manager; whether it honours `ProtectControlGroups=strict` there (the
documentation and the source disagree); that nested user namespaces (bubblewrap
inside a unit with implicit `PrivateUsers=`) work with the chosen system-call
filter; that a Landlock domain without file-system rules still restricts ptrace
access and does not block bubblewrap's mounts; that `PrivatePIDs=` works
together with `TemporaryFileSystem=/run`; and that, in the user manager,
`InaccessiblePaths=` masks and self-`BindPaths=` of their ancestors apply in the
order the protected-path rules need, and the masks carry into bubblewrap's
binds; that `PrivateDevices=yes` works in the user manager with the implicit
`PrivateUsers=` (the documentation says it does [sd-exec]) and that the
`TemporaryFileSystem=/dev/shm` and `InaccessiblePaths=/dev/pts` on top of it
apply; that `PrivateTmp=yes` still gives a private `/var/tmp` inside the
read-only `TemporaryFileSystem=/var`, or else that nothing needs `/var/tmp`;
and that bubblewrap's `--dev` inside the tools unit works with that `/dev`;
and that bubblewrap's `--unshare-net` and the TCP forwarder of ADR-0006 work
under the tools unit's address-family list, and that no narrower list does.
