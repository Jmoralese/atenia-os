---
status: proposed
date: 2026-11-29
decision-makers: implementer agent (T028); review by the architect and security reviewer agents
---

# ADR-0017: The live medium logs root in on the serial console only; its screen starts an unprivileged live session once per boot

Supersedes [ADR-0014](0014-serial-autologin-test-images.md). Points 2, 3 and
4 below are ADR-0014's, unchanged; point 1 is new.

## Context and Problem Statement

ADR-0014 point 1 says the F0 live medium is a test image that logs root in
automatically on the first serial port (`ttyS0`) and, like archiso's
`releng` profile, on the first virtual console (`tty1`). The VM harness
(ADR-0013) needs the serial shell; the `tty1` shell was there because
`releng` has it.

T028 adds the graphical session that ADR-0008 decides: greetd runs on `tty1`
as the display manager, with the ReGreet greeter. `tty1` can no longer be a
root text console, because greetd and `getty@tty1` cannot both own it
(greetd's unit conflicts with `getty@tty1.service`). Its acceptance check is
a VM scenario in which "graphical login reaches the session" and a
screenshot shows the desktop.

On the live medium every account's password is locked (ADR-0014 point 1
locks root's; there is nobody's data on it). So the greeter alone gives no
way into the session that someone booting the medium by hand could use.
What does the live medium's screen give, and to whom, now that `tty1`
belongs to greetd?

## Decision Drivers

* The VM tests still need a root shell on the serial console with no
  password, from the first boot (ADR-0013, ADR-0014 point 1).
* A person who boots the medium by hand should see the desktop, as they saw
  a shell before.
* What is on the screen should not be more than what is needed: no root
  shell and no privileged account in front of anyone who sits at the
  machine.
* No account on the medium may have a usable password: ReGreet starts a
  session for any account PAM accepts, and Arch's `pam_unix` accepts an
  empty password (`nullok` in `/etc/pam.d/system-auth`).
* An installed system never logs anyone in automatically (ADR-0014 point 3);
  whatever the live medium does must not reach the `atenia-session` package
  that an installed system uses.

## Considered Options

* **A.** greetd's `[initial_session]` on the live medium only, for an
  unprivileged `live` account with a locked password; root stays on
  `ttyS0` only.
* **B.** greetd's `[initial_session]` for root.
* **C.** No automatic session on screen: give `live` (or root) a known
  password and log in through the greeter.
* **D.** Keep a root text console on another virtual console (`tty2`)
  besides greetd on `tty1`.

## Decision Outcome

Chosen option: **A**.

1. Until the installer (T036) or release engineering (T041) starts, the only
   image is the F0 live medium, and it **is a test image** in the sense of
   ADR-0013: it logs root in automatically on `ttyS0` only. Its root
   password stays locked. It is called pre-alpha and is not published.
   On the screen, `tty1` belongs to greetd (ADR-0008). The live medium's own
   greetd configuration (`iso/airootfs/etc/greetd/atenia-live.toml`, which
   the drop-in `greetd.service.d/20-atenia-live.conf` selects) is the
   package's configuration plus an `[initial_session]`: once per boot greetd
   starts the AtenIA OS session for `live` without a password. `live` is an
   unprivileged account (uid 1100), in no group but its own and named by no
   sudo rule, and its password is locked like every account's on the
   medium; no account has an empty one. greetd records in `/run/greetd.run`
   that it has started the initial session, so it does not start it again
   in that boot, after a logout or a restart of greetd; the greeter then
   appears and nobody can log in from it. That configuration and that
   account exist only on the live medium.
2. **No image that installs AtenIA OS or that is published as a release logs
   root in on a serial port.** The task that first builds such an image
   (T036 or T041, whichever comes first) makes the serial autologin a
   test-only setting, either as a separate build flavour or as a switch only
   the test harness sets, records the mechanism in an ADR that supersedes
   point 1, and adds an image test that fails if the release image has
   `--autologin` on any serial getty. The harness boots the test flavour.
3. An installed system never logs anyone in automatically, on any console.
4. The harness does not try to work around a missing autologin: if the
   console asks for a login, it fails and says that the image is not a test
   image (see `tests/vm/README.md`).

### Consequences

* Good, because F0 keeps one ISO, the same one people boot by hand and the
  tests boot, and the person who boots it sees the desktop.
* Good, because the screen no longer gives root: what anyone at the machine
  gets on `tty1` is an unprivileged session, once per boot. Root stays on
  the serial line, which the tests need.
* Good, because the risk is bounded by a rule with a named owner (T036/T041)
  and a test, rather than left to memory.
* Bad, because until then anyone with the serial line of a machine running
  the live medium gets root. With a live medium that is already true in
  practice (whoever controls the boot can boot any medium), and the medium
  holds no data or secrets, so this is accepted for pre-alpha.
* Bad, because anyone at the screen gets the `live` session without a
  password. It holds no data and has no privilege, and whoever can boot the
  medium can do as much; accepted for pre-alpha.
* Bad, because after a logout the live medium cannot be used on screen
  until it is rebooted; the serial shell still works.
* Bad, because the live medium has two greetd configurations to keep in
  step (`tests/iso/profile.test.sh` checks that their shared lines agree).
* Bad, because the split of point 2 is work deferred to a later task.

### Confirmation

* `tests/iso/image.test.sh` on a built ISO: the medium has exactly one getty
  drop-in, `serial-getty@ttyS0.service.d/autologin.conf`, which logs root in
  on `ttyS0`; root's password is locked; every account's password is locked
  and none is empty; `live` has uid 1100 and is in no extra group; greetd is
  the display manager and starts with the live configuration, which has an
  `[initial_session]`, and the package's configuration has none.
* `tests/iso/profile.test.sh`: the live configuration is the package's
  (same `vt`, greeter command and greeter user) plus an `[initial_session]`
  whose user is `live` and whose command is `/usr/bin/atenia-session`; no
  sudo rule or group names `live`.
* `tests/packaging/session.test.sh` and `tests/packaging/packages.test.sh`:
  the package's greetd configuration, as written and as packaged, has no
  `[initial_session]` (point 3).
* `tests/vm/scenarios/session.toml`: on the live medium, `live` has a locked
  password and only its own group, and the session greetd starts on `seat0`
  is `live`'s; after a logout and after a restart of greetd, only the
  greeter runs. With the live configuration removed, greetd logs nobody in
  (point 3).
* `tests/vm/scenarios/boot-smoke.toml`: the serial shell is root
  (`id -un`) and `passwd --status root` reports a locked password (`L`).
* Point 2 is confirmed by the image test that T036 or T041 adds; the
  orchestrator adds it to that task's acceptance checks (issue #30).

## Pros and Cons of the Options

### A. An initial session for an unprivileged `live` account

* Good, because the screen shows the desktop with no password and no
  privilege.
* Good, because greetd has this mechanism (`[initial_session]`, run only on
  greetd's first run since boot; greetd(5)), so nothing is invented.
* Bad, because it needs a second account and a second greetd configuration
  on the medium.

### B. An initial session for root

* Good, because it is one account fewer.
* Bad, because the graphical session, its terminal and every application in
  it would run as root, in front of anyone at the machine; and the session
  would not be the one an installed system runs (as a person), so the VM
  test would check the wrong thing.

### C. A known password, through the greeter

* Good, because the greeter is used exactly as on an installed system.
* Bad, because a password that is published with the medium protects
  nothing, and an account with a usable password is one more way in for
  anyone at the machine, also after a logout.
* Bad, because it breaks the rule that no account on the medium has a
  usable password, which is what makes the greeter safe after a logout.

### D. A root text console on `tty2`

* Good, because it keeps releng's on-screen root shell.
* Bad, because it puts root back on the screen, for anyone who presses
  `Ctrl+Alt+F2`, which is more than the tests or a person trying the
  desktop need; the serial shell already serves the tests.

## More Information

* greetd(5), from the greetd package on the live medium built from the
  pinned snapshot (checked 2026-11-29): "The initial session will only be
  executed during the first run of greetd since boot in order to ensure
  signing out works properly and to prevent security issues whenever greetd
  or the greeter exit. This is checked through the presence of the
  runfile", which "should be in a location that is cleared during a
  reboot". The man page does not name the runfile's default path; on the
  medium it is `/run/greetd.run`, a tmpfs, which part 2 of
  `tests/vm/scenarios/session.toml` removes to run the package's
  configuration.
* `greetd.service` of the same package (checked 2026-11-29) has
  `Conflicts=getty@tty1.service`, as greetd(5) recommends for a fixed VT.
* `/etc/pam.d/system-auth` on the same medium (checked 2026-11-29) has
  `pam_unix.so try_first_pass nullok` for `auth`.
* archiso 92 (`/usr/share/archiso/configs/releng/` in the dev container,
  checked 2026-11-28): `releng` logs root in on `tty1` through
  `getty@tty1.service.d/autologin.conf` and configures no serial console.
* Issue #18 (raised in the review of T006) asked for ADR-0014; issue #30
  tracks point 2.
* Not verified: how a future installer image will boot (live system or
  directly into the installer); that is T036's to decide.
