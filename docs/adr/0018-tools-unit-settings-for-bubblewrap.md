---
status: proposed
date: 2026-11-29
decision-makers: implementer agent (T020); needs the architect's and the security auditor's review, and can be overturned by Javier
---

# ADR-0018: The tools unit drops four ADR-0004 settings that stop bubblewrap, and keeps their effect by other means (refines ADR-0004)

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
  that is possible.
* Use the pinned Arch packages; do not fork or rebuild bubblewrap.

## Considered Options

* **A.** Drop the four settings from the tools unit only, and keep their
  effect with seccomp programs and filters AtenIA controls.
* **B.** Package our own bubblewrap built with the `openat` fallback, and bind
  the unit's `/proc` into each sandbox instead of mounting a fresh one.
* **C.** Start bubblewrap outside the tools unit (from taskd, or from a
  second unit), and keep the baseline on the tools unit.

## Decision Outcome

Chosen option: **A**, because it keeps the pinned bubblewrap and the ADR-0006
sandbox exactly as they are, and leaves only the narrow gaps listed below.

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
   it. The toolhost loads `set_id` on itself when it starts, before any other
   thread exists; bubblewrap, which it starts, inherits it. `openat2` stays
   available to the toolhost and to bubblewrap, which need it.
3. **The other three are replaced** as follows:
   * the tools unit's system-call filter adds
     `SystemCallFilter=~syslog sethostname setdomainname`, the calls
     `ProtectKernelLogs=` and `ProtectHostname=` refuse;
   * every tool already gets a fresh `/proc` from bubblewrap, which covers
     `/proc/sys`, `/proc/sysrq-trigger`, `/proc/irq` and `/proc/bus` with
     read-only mounts [bwrap-proc], its own UTS namespace (`--unshare-all`),
     no `/sys`, and a seccomp allow-list without `syslog`, `sethostname` or
     `setdomainname` (ADR-0006);
   * the tools unit keeps `PrivateDevices=yes`, so `/dev/kmsg` is not there,
     and its processes run as the person, so the kernel's own permissions
     keep them from writing kernel tunables in `/proc/sys` and `/sys`
     (root-owned) and from reading `/proc/kmsg` (mode `0400`, root).

### Consequences

* Good, because the sandbox of ADR-0006 works on the pinned stack, with the
  pinned bubblewrap.
* Good, because tool servers, the untrusted code, keep the protection of all
  four settings.
* Bad, because the toolhost and bubblewrap can still create a set-ID file
  through `openat2(2)` with `O_CREAT` and a set-ID mode, which no seccomp
  filter can see. Only a compromised toolhost (threat model R1) would do it,
  and only on grant paths it may write. The threat model records it (R34).
* Bad, because the toolhost sees the unit's `/proc` and `/sys` with no
  read-only mounts over them: what stops writes there is the kernel's file
  permissions for an unprivileged user, not a mount (R34).
* Bad, because the tools unit's property list differs from the baseline,
  which T013 must reproduce when it starts the units.

### Confirmation

* `seccomp::tests::set_id_bits_are_refused_and_openat2_is_enosys` (every call
  and both bits through the compiled programs) and
  `tests/kernel.rs::the_seccomp_profile_holds_on_this_kernel` (the programs
  loaded on the running kernel: `chmod 4755` and `open(O_CREAT, 2755)` fail
  with `EPERM`, `openat2` with `ENOSYS`, `chmod 755` succeeds).
* The T020 VM scenario: the tools unit runs with these properties,
  bubblewrap starts the test tool with a fresh `/proc`, and inside the
  sandbox the tool's `chmod 4755`, `open(O_CREAT, 2755)` and `openat2` fail
  as above.
* T013 starts the tools unit with these properties.

## Pros and Cons of the Options

### A. Drop the settings from the tools unit; keep their effect by other means

* Good, because nothing upstream changes.
* Good, because the rules hold where untrusted code runs.
* Bad, because of the `openat2` gap and the unmasked `/proc` and `/sys` for
  the toolhost.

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
  `ProtectKernelTunables=`, `ProtectKernelLogs=`, `ProtectHostname=`:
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
  `mnt_already_visible()`: <https://github.com/torvalds/linux/blob/master/fs/namespace.c>

Not verified: whether a later bubblewrap release restores a fallback on
`ENOSYS`, and whether a later systemd can mask `/proc` in a way the kernel
still counts as fully visible; either would let a setting come back, and this
ADR should then be revisited.
