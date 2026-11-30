---
status: accepted
date: 2026-11-29
decision-makers: implementer agent (T020), with the architecture and security review of pull request #96, to which Javier Morales delegated this technical decision; Javier can overturn it
---

# ADR-0018: The tools unit drops four ADR-0004 settings that stop bubblewrap, and keeps their effect by other means (amends ADR-0004)

## Context and Problem Statement

ADR-0004 gives every task unit a common baseline ("Confinement"), and
ADR-0006 starts each tool server under bubblewrap inside the tools unit, with
a fresh `/proc`. On the pinned stack (systemd 262.2, Arch's bubblewrap 0.13.1,
Linux 7.3) the T020 VM scenario (`tests/vm/scenarios/toolhost.toml`) found two
settings of the baseline that make every tool start fail, and a VM
experiment narrowed the second failure to three settings.

1. **`RestrictSUIDSGID=yes`.** Every start failed with
   `bwrap: Can't open source /usr: Function not implemented`.
   * systemd implements the setting with a seccomp filter that refuses
     set-ID modes in `chmod`, `mkdir`, `mknod`, `open` and their relatives,
     and blocks `openat2(2)` "entirely", with `ENOSYS`, because its mode is in
     a structure seccomp cannot read [sd-exec] [sd-seccomp].
   * bubblewrap 0.13.1 opens every bind source with `openat2(2)` and
     `RESOLVE_IN_ROOT`; it falls back to a user-space resolver only when built
     for kernels older than 5.6 (`USE_OPENAT_FALLBACK`) [bwrap-safe-openat].
     Arch builds it with `-D assume_kernel=6.18.0` [arch-bwrap], so the
     fallback is compiled out.
2. **`ProtectKernelTunables=yes`, `ProtectKernelLogs=yes`,
   `ProtectHostname=yes`.** With the first one fixed, every start failed with
   `bwrap: Can't mount proc on /proc: Operation not permitted`. The kernel
   lets a user namespace mount a new `proc` only if a `proc` mount of the
   current mount namespace is "fully visible": no part of it hidden by
   another mount, other than on an empty directory [mount-too-revealing].
   These three settings put read-only or inaccessible mounts over parts of
   the unit's `/proc` (`/proc/sys`, `/proc/acpi`, `/proc/kallsyms`,
   `/proc/kmsg`, `/proc/sys/kernel/hostname`, ...). In the VM, bubblewrap
   with ADR-0006's arguments mounted its `/proc` in a unit with every other
   baseline setting once these three were removed, and failed with any of
   them (experiment recorded in the T020 pull request).

A seccomp filter or a mount that a unit setting installs cannot be lifted by
anything later in the unit, so the tools unit can have either these settings
or bubblewrap with a fresh `/proc`. ADR-0004 does not decide which gives way,
and the threat model's R23 asks for an ADR when a platform check fails.

## Decision Drivers

* Keep ADR-0006's sandbox (bubblewrap with a fresh `/proc`, Landlock,
  seccomp, its own network namespace) unchanged: it is the boundary around
  untrusted tool code.
* Keep what each dropped setting protects, by another mechanism, wherever
  that is possible, and name what is left.
* Use the pinned Arch packages; do not fork or rebuild bubblewrap.

## Considered Options

* **A.** Drop the four settings from the tools unit only, and keep their
  effect with seccomp programs, filters and mounts AtenIA controls.
* **B.** Package our own bubblewrap built with the `openat` fallback, and bind
  the unit's `/proc` into each sandbox instead of mounting a fresh one.
* **C.** Start bubblewrap outside the tools unit (from taskd, or from a
  second unit), and keep the baseline on the tools unit.

## Decision Outcome

Chosen option: **A**, because it keeps the pinned bubblewrap and the ADR-0006
sandbox exactly as they are, and leaves only the three narrow gaps listed
under "Residual risk", none of which a tool server can reach.

1. The **tools unit** (`atenia-tools-<id>.service`) has every setting of
   ADR-0004's baseline **except** `RestrictSUIDSGID=yes`,
   `ProtectKernelTunables=yes`, `ProtectKernelLogs=yes` and
   `ProtectHostname=yes`. The agent and egress units keep all four.
2. **`RestrictSUIDSGID=yes` is replaced** by two seccomp programs built by
   `atenia_toolhost::seccomp`:
   * `set_id`: `chmod`, `fchmod`, `fchmodat`, `fchmodat2`, `mkdir`,
     `mkdirat`, `mknod`, `mknodat` and `creat` with `S_ISUID` or `S_ISGID` in
     the mode, and `open` and `openat` with `O_CREAT` or `O_TMPFILE` and
     either bit in the mode, fail with `EPERM`, the rules systemd uses
     [sd-seccomp];
   * `no_openat2`: `openat2` fails with `ENOSYS`.
   Every tool sandbox gets both, after the two programs of ADR-0006, so a
   tool server is under exactly the rule `RestrictSUIDSGID=yes` would give
   it. The toolhost loads `set_id` on itself first thing in `main`, before
   any other thread exists (`seccomp::restrict_self_set_id`); bubblewrap,
   which it starts, inherits it. `openat2` stays available to the toolhost
   and to bubblewrap, which need it. Both programs match x86-64 system-call
   numbers; calls of other ABIs (i386, x32) are refused by the unit's
   `SystemCallArchitectures=native`, which the tools unit keeps.
3. **The other three are replaced** by settings the tools unit adds:
   * `ReadOnlyPaths=/sys`: the `/sys` half of `ProtectKernelTunables=yes`.
     The kernel's visibility check for a new `proc` mount looks only at
     mounts of the same file-system type [mount-too-revealing], so a
     read-only `/sys` does not stop bubblewrap;
   * `SystemCallFilter=~syslog sethostname setdomainname`, the calls
     `ProtectKernelLogs=` and `ProtectHostname=` refuse [sd-exec].

### What each setting protected, and what protects it now

systemd.exec(5) lists what each setting does [sd-exec]. A unit setting never
reached the fresh `/proc` bubblewrap mounts for a tool, so the "tool server"
column is what the tool servers had under ADR-0006 with the settings, and
still have. The "toolhost" column covers every process of the tools unit
outside the sandboxes: the launcher `atenia-sandbox-exec` (the unit's
`ExecStart=`), the toolhost it becomes, and bubblewrap.

| Setting: protection | Tool servers | Toolhost and bubblewrap | Evidence |
|---|---|---|---|
| `RestrictSUIDSGID=`: no set-ID bit is added or created | `set_id` and `no_openat2` in the profile: the same rule | `set_id`, loaded by the toolhost on itself and inherited by bubblewrap; **not** through `openat2` (residual 1). The launcher runs before it with no such program: it is AtenIA's own code, creates no file and becomes the toolhost | unit tests of `seccomp`; `tests/kernel.rs`; VM: a tool's `chmod 4755`, `open(O_CREAT, 2755)` and `openat2` fail, and a tool runs under exactly five filters more than a process of the tools unit (the toolhost's `set_id` and the profile's four) |
| `ProtectKernelTunables=`: `/proc/sys`, `/proc/sysrq-trigger`, `/proc/latency_stats`, `/proc/acpi`, `/proc/timer_stats`, `/proc/fs`, `/proc/irq` read-only | bubblewrap's `/proc` binds `sys`, `sysrq-trigger`, `irq` and `bus` read-only [bwrap-proc]; the Landlock domain allows only reading `/proc` (ADR-0006) | in the namespaces the unit starts in, the kernel's permission checks for a uid without capabilities there: no read-only mount (residual 2). In user, network and IPC namespaces the toolhost or bubblewrap creates itself, it holds every capability, and the sysctls the kernel keeps for those namespaces are writable (residual 3) | VM, from the tools unit and from a tool: every file there that opens for writing is written back with its own value, and none accepts it. VM, from the tools unit in new user, network, IPC and UTS namespaces mapped to root: the same write-back is accepted by files among the network, IPC and `user.max_*` sysctls, which the kernel keeps for those namespaces, and by no other file |
| `ProtectKernelTunables=`: `/sys` read-only | no `/sys` in the sandbox | `ReadOnlyPaths=/sys` | VM: from the tools unit `/sys` is read-only, and a sysfs attribute the person can write outside the unit fails there with `EROFS` |
| `ProtectKernelTunables=`: `/proc/kallsyms`, `/proc/kcore` inaccessible | `/proc/kcore` is root's (mode `0400`); `/proc/kallsyms` shows no address to a caller without `CAP_SYSLOG` in the initial user namespace under the default `kernel.perf_event_paranoid` of 2 [kallsyms] | the same, so no mount (residual 2) | VM, from both: `/proc/kcore` fails with `EACCES`, `/proc/kallsyms` has no address other than zero |
| `ProtectKernelLogs=`: `/proc/kmsg`, `/dev/kmsg` inaccessible, `syslog(2)` refused, `CAP_SYSLOG` out of the bounding set | no `kmsg` in bubblewrap's `/dev`; `/proc/kmsg` is root's (`0400`); no `syslog` in the allow-list; `--cap-drop ALL` | `PrivateDevices=yes` (no `/dev/kmsg`); `/proc/kmsg` is root's; `SystemCallFilter=~syslog`; the unit runs as the person with `NoNewPrivileges=yes`, so it never holds `CAP_SYSLOG` in the initial user namespace, which `syslog(2)` and `/proc/kmsg` check [printk] | VM, from both: `/proc/kmsg` fails with `EACCES`, `/dev/kmsg` with `ENOENT`, `syslog(2)` with `EPERM` |
| `ProtectHostname=`: own UTS namespace, `sethostname` and `setdomainname` refused | own UTS namespace (`--unshare-all`); neither call in the allow-list | `SystemCallFilter=~sethostname setdomainname`. No UTS namespace of its own, which matters only to a process that could rename the host: that needs `CAP_SYS_ADMIN` over the user namespace owning the UTS namespace [sys], here the initial one, which the unit never holds | VM, from both: both calls fail with `EPERM` |

### Residual risk

Recorded in the threat model as R34; none is reachable by a tool server,
which runs with a read-only `/proc/sys`, under `--disable-userns` and with
no `unshare` in its allow-list (ADR-0006).

1. A compromised toolhost (threat model R1), or bubblewrap driven by it, can
   create a set-ID file through `openat2(2)` with `O_CREAT` and a set-ID
   mode, which no seccomp filter can see, on a grant path it may write. The
   file would run as the person for whoever later executes it outside AtenIA.
2. For the toolhost and bubblewrap, the kernel tunables of the namespaces
   the unit starts in, `/proc/kcore` and the addresses in `/proc/kallsyms`
   under `/proc` are protected by one layer, the kernel's own permission
   checks and `kallsyms` policy, not also by a read-only or hidden mount. A
   kernel bug in one of those checks, or an administrator who sets
   `kernel.perf_event_paranoid` to 1 or less (which shows kernel addresses
   to every process of the person, and to tool servers too), is not caught
   by a second layer there.
3. A compromised toolhost, or bubblewrap driven by it, can create user,
   network, IPC and UTS namespaces, which the tools unit allows because
   bubblewrap needs them, and map itself to root there as bubblewrap does.
   It then holds every capability in them [userns], and the kernel's
   permission checks let it write the sysctls the kernel keeps per
   namespace [sysctl-ns]: those of
   its own network and IPC namespaces (`net.*`, `kernel.shm*`,
   `kernel.msg*`, `kernel.sem`, `fs.mqueue.*`) and the `user.max_*` limits
   of its own user namespace. Under the baseline the read-only `/proc/sys`
   stopped these writes too, and a fresh `proc` mount was refused; now
   `/proc/sys` is an ordinary part of the unit's `proc`. The writes change
   only namespaces the toolhost owns (the VM scenario writes back every file
   under `/proc/sys` from such namespaces, and no file outside the network,
   IPC and `user` sysctls accepts it; a network namespace other than the
   initial one does not show the host-wide network sysctls, which the
   kernel registers for the initial one only, and has its other entries
   that hold no data of its own read-only [sysctl-ns]), but the sysctl
   handlers they reach are kernel
   attack surface that was closed before. Doing harm through them needs a
   kernel bug as well: the same class as R14 (rtnetlink in the toolhost's
   own namespaces). A child in a new PID namespace reaches that namespace's
   `kernel.ns_last_pid` the same way; the VM scenario does not try it. No
   control closes this without breaking bubblewrap: a read-only `/proc/sys`
   stops its `proc` mount (above), seccomp cannot see paths, and Landlock,
   which grants by hierarchy, cannot refuse `/proc/sys` while allowing the
   `uid_map`, `gid_map` and `setgroups` files of processes bubblewrap has
   not started yet.

### Consequences

* Good, because the sandbox of ADR-0006 works on the pinned stack, with the
  pinned bubblewrap.
* Good, because tool servers, the untrusted code, keep the protection of all
  four settings.
* Good, because every protection of the four settings is either kept by a
  named control, proved in the VM, or listed above.
* Bad, because of the three residual risks above.
* Bad, because the tools unit's property list differs from the baseline,
  which T013 must reproduce when it starts the units.

### Confirmation

* `seccomp::tests::set_id_bits_are_refused_and_openat2_is_enosys` (every call
  and both bits through the compiled programs),
  `tests/kernel.rs::the_seccomp_profile_holds_on_this_kernel` (the programs
  loaded on the running kernel: `chmod 4755` and `open(O_CREAT, 2755)` fail
  with `EPERM`, `openat2` with `ENOSYS`, `chmod 755` succeeds) and
  `tests/kernel.rs::the_toolhost_restricts_set_id_bits_on_itself_but_keeps_openat2`
  (what the toolhost loads on itself: set-ID modes refused, `openat2` open).
* The T020 VM scenario, with the tools unit's properties as the stand-in
  for taskd sets them (`BASELINE` and `TOOLS` in
  `crates/atenia-toolhost/testkit/src/bin/drive.rs`): bubblewrap starts the test tool with a fresh
  `/proc`; a tool and a process of the tools unit itself try every
  protection of the table and fail as listed; a tool runs under five seccomp
  filters more than a process of the tools unit; a process of the tools
  unit in new user, network, IPC and UTS namespaces writes back every file
  under `/proc/sys`; some network, IPC and `user.max_*` sysctls accept it,
  and no other file does (residual 3).
* T013 starts the tools unit with these properties.

## Pros and Cons of the Options

### A. Drop the settings from the tools unit; keep their effect by other means

* Good, because nothing upstream changes.
* Good, because the rules hold where untrusted code runs.
* Bad, because of the `openat2` gap, the single layer over `/proc` for the
  toolhost, and the writable sysctls of namespaces the toolhost creates.

### B. Our own bubblewrap build, and the unit's `/proc` bound into each sandbox

* Good, because the baseline could stay on the whole unit.
* Bad, because AtenIA would maintain a build of a security tool with a
  fallback upstream keeps only for old kernels.
* Bad, because a bound `/proc` of the unit shows the toolhost and every other
  tool server of the task to each tool, where ADR-0006 promises a fresh
  `/proc` with only the sandbox's own processes.

### C. bubblewrap outside the tools unit

* Good, because the unit settings could stay.
* Bad, because the sandbox would no longer nest inside the tools unit, which
  ADR-0004 and ADR-0006 rely on (grant-only mounts, `PrivateNetwork=`, the
  unit's Landlock domain and cgroup limits around every tool).

## More Information

Sources (retrieved 2026-11-29):

* [sd-exec] `systemd.exec(5)`, `RestrictSUIDSGID=` ("implemented using
  seccomp filtering ... such as openat2(), the call is blocked entirely"),
  `ProtectKernelTunables=` (the read-only and inaccessible paths of the
  table), `ProtectKernelLogs=` (`/proc/kmsg`, `/dev/kmsg`, `syslog(2)`,
  `CAP_SYSLOG`), `ProtectHostname=` (new UTS namespace, `sethostname()` and
  `setdomainname()` prevented):
  <https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html>
* [sd-seccomp] systemd `src/shared/seccomp-util.c`, `seccomp_restrict_sxid()`
  (the rules; `ENOSYS` for `openat2` "to force programs to call open() or
  openat() instead"): <https://github.com/systemd/systemd/blob/main/src/shared/seccomp-util.c>
* [bwrap-safe-openat] bubblewrap v0.13.1, `safe_openat.c` (`openat2` with
  `RESOLVE_IN_ROOT`; `USE_OPENAT_FALLBACK` only when `ASSUMED_KERNEL` is below
  5.6) and `bubblewrap.c` (`setup_op_bind_mount`, "Can't open source"):
  <https://github.com/containers/bubblewrap/blob/v0.13.1/safe_openat.c>
* [bwrap-proc] bubblewrap v0.13.1, `bubblewrap.c`, `SETUP_MOUNT_PROC`
  (`cover_proc_dirs`: `sys`, `sysrq-trigger`, `irq`, `bus` bound read-only):
  <https://github.com/containers/bubblewrap/blob/v0.13.1/bubblewrap.c>
* [arch-bwrap] Arch Linux `bubblewrap` 0.13.1-1 PKGBUILD,
  `-D assume_kernel=6.18.0`:
  <https://gitlab.archlinux.org/archlinux/packaging/packages/bubblewrap/-/blob/main/PKGBUILD>
* [mount-too-revealing] Linux `fs/namespace.c`, `mount_too_revealing()` and
  `mnt_already_visible()`, which skips every mount whose super block type is
  not the new mount's (`sb_visible->s_type != sb->s_type`):
  <https://github.com/torvalds/linux/blob/master/fs/namespace.c>
* [kallsyms] Linux `kernel/ksyms_common.c`, `kallsyms_show_value()`: with
  `kptr_restrict` 0 addresses are shown when `perf_event_paranoid` is 1 or
  less, otherwise (and with `kptr_restrict` 1) only to a caller with
  `CAP_SYSLOG`: <https://github.com/torvalds/linux/blob/master/kernel/ksyms_common.c>
* [printk] Linux `kernel/printk/printk.c`, `check_syslog_permissions()`:
  `capable(CAP_SYSLOG)`, the initial user namespace:
  <https://github.com/torvalds/linux/blob/master/kernel/printk/printk.c>
* [sys] Linux `kernel/sys.c`, `sethostname` and `setdomainname`:
  `ns_capable(current->nsproxy->uts_ns->user_ns, CAP_SYS_ADMIN)`:
  <https://github.com/torvalds/linux/blob/master/kernel/sys.c>
* [userns] `user_namespaces(7)`: a process that creates a user namespace
  has every capability in it:
  <https://man7.org/linux/man-pages/man7/user_namespaces.7.html>
* [sysctl-ns] Linux `net/sysctl_net.c`, `net_ctl_permission()` (the owner
  bits of a network namespace's sysctls for a caller with `CAP_NET_ADMIN`
  over its user namespace, or its root); `net/ipv4/sysctl_net_ipv4.c`,
  `ipv4_sysctl_init_net()` (host-wide entries are in a table registered for
  `init_net` only; an entry of the per-namespace table without data of its
  own loses its write bits outside `init_net`);
  `ipc/ipc_sysctl.c`,
  `ipc_permissions()`, and `ipc/mq_sysctl.c` (the owner bits for the IPC
  namespace's root, the `*_next_id` files for `CAP_CHECKPOINT_RESTORE` or
  `CAP_SYS_ADMIN` over its user namespace); `kernel/ucount.c`,
  `set_permissions()` (`user.max_*` for `CAP_SYS_RESOURCE` over the user
  namespace): <https://github.com/torvalds/linux/tree/master>

The kernel sources were read on their `master` branch, not at the pinned
Linux 7.3 tag; the VM scenario checks the behaviour on the pinned kernel.

Not verified: whether a later bubblewrap release restores a fallback on
`ENOSYS`, and whether a later systemd can mask `/proc` in a way the kernel
still counts as fully visible; either would let a setting come back, and this
ADR should then be revisited.
