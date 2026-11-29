# atenia-toolhost reference

`atenia-toolhost` runs a task's tools as MCP servers, each in its own sandbox,
and `atenia-egress` is the only way out to the network for the tools that may
have one. Design: [ADR-0004](../adr/0004-task-execution-transient-units.md)
(units), [ADR-0006](../adr/0006-tool-protocol-and-sandbox.md) (protocol,
manifest, sandbox, egress), threat model controls C08, C09, C12, C14 to C19.
Interfaces: [internal interfaces](../architecture/dbus/internal.md).

## Programs

The package `atenia-toolhost` installs three programs in `/usr/lib/atenia/`.
None has a unit of its own: taskd starts them in the task's transient units.

| Program | Runs in | Does |
|---|---|---|
| `atenia-toolhost` | `atenia-tools-<id>.service`, under `atenia-sandbox-exec unit --no-fs --tcp-bind 3128 --tcp-connect 3128` | Serves `org.atenia.ToolHost1` to taskd on its standard input and output (peer-to-peer D-Bus), loads the manifests, starts each tool server on first use with bubblewrap and speaks MCP to it. |
| `atenia-sandbox-exec` | `ExecStart=` of every task unit, and inside every tool sandbox | Checks identities and masks, applies a Landlock domain (ABI 6 required) and executes the program; in a tool sandbox with network it also starts the TCP forwarder first. Exits with a catalog code: `root_identity_mismatch` (43), `mask_not_applied` (44), `unavailable` (16), `invalid_argument` (10). |
| `atenia-egress` | `atenia-egress-<id>.service`, host network namespace | Serves `org.atenia.Egress1` to taskd and the per-tool sockets in `/run/atenia-egress/`. |

`atenia-sandbox-exec` modes:

```
atenia-sandbox-exec tool --plan <json> -- <program> [args...]
atenia-sandbox-exec unit [--no-fs] [--ro <path>]... [--rw <path>]... [--tcp-bind <port>]...
                         [--tcp-connect <port>]... [--expect <path>:<dev>:<ino>]...
                         [--masked <path>]... -- <program> [args...]
atenia-sandbox-exec forward --socket <path>
```

## Tool manifests

`/usr/share/atenia/tools/<file>.toml` (packages) and `/etc/atenia/tools/<file>.toml`
(the administrator; a file with the same name replaces the vendor's). Only
regular files owned by root and not writable by group or others are read; only
the manifests of the tools in the grant are parsed. The tools unit's user
namespace maps only the person's own user ID (ADR-0004), so inside it root's
files show the overflow user ID; the toolhost takes the owner `/usr` shows as
root's, and cannot tell root from another unmapped account there. capd, outside
any user namespace, makes the exact check on the same files and refuses calls
to a tool whose manifest fails it. The schema is ADR-0006's;
the toolhost rejects the whole manifest when:

* a key is unknown, `schema` is not 1, `id` is not a tool ID or is reserved;
* `exec` is not an absolute, normalised path under `/usr/`;
* `protocol` is empty, repeats a revision, or names one the toolhost does not
  speak (`2026-07-28`, and the legacy `2025-11-25`, `2025-06-18`, `2025-03-26`,
  `2024-11-05`);
* `[sandbox] landlock_min_abi` is below 6, `seccomp` is not `"default"`;
* an action has no `effect`, declares `read_only` or `reversible` with a
  `write`, `create` or `delete` pointer, repeats a name, has an invalid JSON
  pointer, or a `timeout_s` outside 1 to 3600 (default 60).

capd parses the same files with the same shared rules, so both see the same
actions and effects.

## The sandbox of one tool server

One function, `sandbox::bwrap_args`, makes every bubblewrap command line:
`--unshare-all --unshare-user --disable-userns --die-with-parent --new-session
--clearenv --cap-drop ALL`, read-only `/usr` with the `/bin`, `/sbin`, `/lib`
and `/lib64` links, a new `/proc`, a minimal `/dev`, a private `/tmp`, and with
`network = "proxy"` the CA certificates (`/etc/ca-certificates/extracted`,
`/etc/ssl/certs`), the tool's egress socket and `HTTPS_PROXY=http://127.0.0.1:3128`.
`--unshare-user` is there because `--unshare-all` only *tries* a user
namespace and `--disable-userns` refuses to run without one.

Grant paths are bound only for the accesses the tool's pointers use, read-only
unless the tool may write, create or delete there. Each root is opened
without following a link in any component and must have the grant's
`(st_dev, st_ino)`. That is the guarantee of `openat2(2)` with
`RESOLVE_NO_SYMLINKS` from `/` that ADR-0004 and ADR-0006 name, built from
`openat(2)` with `O_NOFOLLOW` one component at a time, because the tool
sandboxes and the other task units refuse `openat2(2)` with `ENOSYS`, as
systemd's `RestrictSUIDSGID=yes` does (`systemd.exec(5)`); the VM scenario
found this.
Protected paths below a root (capd's tiers, ADR-0005 rule 3: a tier-2 path only
when the grant entry is equal to or below it) are masked with an empty
read-only tmpfs and their ancestors bound onto themselves; the home, and a
directory whose protected entry is a file or does not exist, is shown as a
read-only tmpfs with a bind of each entry the grant may cover (no hidden
entries of the home, no links, no special files). The launcher checks every
identity and mask again inside the sandbox before it restricts itself.

**seccomp** (`seccomp::profile_fds`): four programs, passed with
`--add-seccomp-fd` from sealed memfds (bubblewrap runs every program it is
given). The first is an allow-list close to systemd's `@system-service`, with
`EPERM` for everything else, including `ptrace`, `process_vm_*`, `bpf`,
`perf_event_open`, `userfaultfd`, keyrings, mount calls, `setns`, `unshare`,
`clone` with any namespace flag, `io_uring_*`, `link` and `linkat`,
`name_to_handle_at`, `open_by_handle_at`, `seccomp`, `personality`, and
`ioctl(TIOCSTI)` and `ioctl(TIOCLINUX)`. The second refuses `socket(2)` with
`EAFNOSUPPORT` for every family but `AF_UNIX`, and `AF_INET`/`AF_INET6` with
`network = "proxy"`. The third and fourth are systemd's `RestrictSUIDSGID=yes`
(ADR-0018): `chmod`, `fchmod`, `fchmodat`, `fchmodat2`, `mkdir`, `mkdirat`,
`mknod`, `mknodat`, `creat`, and `open`/`openat` with `O_CREAT` or
`O_TMPFILE`, fail with `EPERM` when the mode has the set-user-ID or
set-group-ID bit, and `openat2` fails with `ENOSYS`. ADR-0006 writes
`--seccomp FD`; bubblewrap accepts only one such program, so the toolhost uses
the equivalent `--add-seccomp-fd` four times.

The toolhost loads the third program on itself when it starts, so that it and
the bubblewrap processes it starts cannot set those bits either, except
through `openat2(2)`, which bubblewrap needs (ADR-0018, threat model R34).

**Landlock** (inside the sandbox, by the launcher): ABI 6 required
(`CompatLevel::HardRequirement`); file-system rules equal to the binds
(`/usr` read and execute, `/proc` read, `/dev` read and write without
`ioctl`, `/tmp` everything but execute, grant paths with the rights of their
accesses); TCP `connect` only to 3128 with network, no TCP `bind`; signals and
abstract UNIX sockets scoped.

## The tools unit's system-call filter (tuned by T020)

ADR-0004 gives the tools unit `SystemCallFilter=@system-service @mount`,
"tuned by T020". The tuning: add `@sandbox` (the launcher's `landlock_*` calls
and bubblewrap's `prctl(PR_SET_SECCOMP)`/`seccomp`) and remove
`io_uring_setup io_uring_enter io_uring_register`:

```
SystemCallFilter=@system-service @mount @sandbox
SystemCallFilter=~io_uring_setup io_uring_enter io_uring_register
```

The tools unit also refuses `syslog`, `sethostname` and `setdomainname`
(`SystemCallFilter=~syslog sethostname setdomainname`), and it has neither
`RestrictSUIDSGID=yes` nor `ProtectKernelTunables=yes`,
`ProtectKernelLogs=yes` or `ProtectHostname=yes` (ADR-0018), because the VM
scenario found that bubblewrap cannot start under them:

* under `RestrictSUIDSGID=yes`, systemd makes `openat2(2)` fail with `ENOSYS`,
  and Arch's bubblewrap 0.13.1 is built without its fallback to `openat(2)`
  (`bwrap: Can't open source /usr: Function not implemented`);
* the other three put mounts over parts of the unit's `/proc`, and the kernel
  then refuses the new `proc` mount bubblewrap makes for the sandbox
  (`bwrap: Can't mount proc on /proc: Operation not permitted`).

To keep their effect, the tools unit adds `ReadOnlyPaths=/sys` (the `/sys`
half of `ProtectKernelTunables=yes`; the kernel's check for a new `proc` mount
looks only at `proc` mounts, so bubblewrap still starts) to the
system-call filter above, and the toolhost loads the set-ID program on
itself. The rest of `/proc` is left to the kernel's permission checks: the
unit's processes run as the person without capabilities in the namespaces
the unit starts in. Those checks do not stop a process of the unit from
writing the sysctls of user, network and IPC namespaces it creates itself,
which the unit allows because bubblewrap needs them; this touches only
namespaces that process owns. ADR-0018 lists, for
each protection of the four settings, what keeps it and what is left
(threat model R34).

The egress unit keeps all four. The tool sandboxes keep their effect: the
set-ID and `openat2` seccomp programs above, and bubblewrap's own `/proc`,
UTS namespace and allow-list.

The egress unit uses `@system-service @sandbox` without io_uring. The VM
scenario `tests/vm/scenarios/toolhost.toml` starts both units with these
filters and proves the sandbox works under them.

## MCP

Dual-era client over stdio (ADR-0006): `server/discover` first; a
`DiscoverResult` means modern (`2026-07-28`, every request carries
`io.modelcontextprotocol/protocolVersion` and `clientCapabilities` in
`_meta`); a recognised modern error (`-32020`, `-32021`, `-32022`) is final;
another error or no answer within 10 s falls back to `initialize` with the
newest legacy revision the manifest lists. The client declares no
capabilities: elicitation is declined, sampling and roots are refused. Every
message is one line of at most 4 MiB, parsed as JSON that may not repeat a
member name, and checked against the schema of its era; any violation, or a
call longer than the action's timeout, kills the server and fails the call.

## ToolHost1 options

`Configure`'s `options`: `protected_json` `s`, the grant's
`ProtectedAdditions` (`atenia.grant-request/1`), added to the protected paths
the toolhost computes like capd (home from the user database, capd's
`protected` lists). Unknown keys are `InvalidArgument`.

`Call` refuses (before any MCP) a malformed check ID, a tool or action that is
not configured, not declared, outside the grant's tool scope or not listed by
the server, and arguments that are not strict I-JSON objects already in their
RFC 8785 form. The bytes are then placed verbatim as `params.arguments`.

## Egress proxy

Accepts on `/run/atenia-egress/<tool>.sock` only while taskd has a call to the
tool open (`Egress1.Open`/`Close`), cuts open connections when the last call
closes, reads one `CONNECT host:port`, checks it against the tool's host
entries, resolves the name once and connects to the first resolved address
that is globally reachable unicast, then relays bytes without reading them.
The address table is generated at start from the IANA IPv4 and IPv6
Special-Purpose Address Registries of 2025-10-09, shipped in
`crates/atenia-toolhost/data/iana/`; a registry update means replacing those
files and reviewing the tests in `egress.rs`. A literal address in the grant
is accepted as named.

## The VM scenario

`tests/vm/scenarios/toolhost.toml` runs the toolhost, the egress proxy and the
test tool `atenia-test-probe` inside real task units on the live ISO. taskd
(T012) does not start task units or forward tool calls yet (T013, T014), so
`atenia-test-drive` in the `atenia-toolhost-testkit` package stands in for
that part of it: it issues the grant with capd, starts the units with the
ADR-0004 properties (the tools unit's launcher checks the identity of each
bound root, `--expect`), asks capd to `Check` every call and forwards only
allowed calls, with capd's check ID and canonical arguments. The package is
installed only on test images. Besides the tool's own probes, the scenario
checks from the tools unit itself that the system bus, the session bus,
`/run/atenia-llm/llm.sock` and an abstract socket of the host namespace are
unreachable; that a grant root replaced by a link to `~` after the grant stops
the tools unit (launcher) or, without that check, the tool's start (toolhost);
and that the egress socket accepts nothing while no call is open.

## `/etc` in the task units (threat model R13)

The scenario's fanotify watcher (`atenia-test-drive watch-opens /etc`)
records every file below `/etc` that a process of a tools or egress unit
opens during tasks A and B. The list it printed on the live ISO is in the
T020 pull request; it is the input for a later change that binds back only
those files instead of the whole of `/etc`. That narrowing is not done here.
