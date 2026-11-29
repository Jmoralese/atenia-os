---
status: accepted
date: 2026-11-28
decision-makers: architect role (reviewed in the T007 pull request; issue #18)
---

# ADR-0014: Root autologin on the serial console is for test images; the F0 live medium is one

## Context and Problem Statement

ADR-0013 says the VM harness "logs in as root on test images only". The T006
live ISO logs root in automatically on the first serial port (`ttyS0`) and on
the first virtual console (`tty1`), in every build, because the profile has a
single flavour (issue #18). The harness depends on that shell: the root
password is locked, so there is no other way to log in.

That is fine for a pre-alpha live medium that only boots in VMs. It is not
fine for an image that installs AtenIA OS on a disk or that is published as a
release: there, a root shell for anyone on the serial line is a surprise
nobody asked for. Which images may log root in on the serial console, and
what has to change before the first image that is not only a test image?

## Decision Drivers

* The VM tests (ADR-0013) need a shell on the serial console with no
  password, from the first boot, without a guest agent.
* An image people install or download as a release must not open a root
  shell on a serial port they may not know is connected (a BMC's
  serial-over-LAN, a hypervisor's console log).
* The root password of the live medium stays locked (`tests/iso/image.test.sh`
  checks it), so autologin is the only way in; nothing else to protect is on
  the medium today.
* Keep F0 simple: one ISO, the one the tests boot.

## Considered Options

* **A.** Keep serial autologin in every image built from `iso/`, forever.
* **B.** Split the profile now into a test flavour (serial autologin) and a
  release flavour (none).
* **C.** Keep the single F0 flavour, which is a test image, and require the
  split (or an equivalent test-only switch) before any image that installs or
  is released.

## Decision Outcome

Chosen option: **C**.

1. Until the installer (T036) or release engineering (T041) starts, the only
   image is the F0 live medium, and it **is a test image** in the sense of
   ADR-0013: it logs root in on `ttyS0` only. Its root password stays locked.
   It is called pre-alpha and is not published.

   *Amended by T028 (2026-11-29).* This point first said the medium also logs
   root in on `tty1`, like archiso's `releng` profile. Since T028, `tty1`
   belongs to greetd (ADR-0008), and no console logs root in except `ttyS0`.
   The live medium's own greetd configuration
   (`iso/airootfs/etc/greetd/atenia-live.toml`) starts the graphical session
   once per boot, without a password, for `live`: an unprivileged account in
   no extra group and with no sudo, whose password is locked like every other
   account's on the medium. After a logout the greeter appears and nobody can
   log in from it. That configuration exists only on the live medium; the
   `atenia-session` package's greetd configuration has no
   `[initial_session]`, so point 3 is unchanged.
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
  tests boot.
* Good, because the risk is bounded by a rule with a named owner (T036/T041)
  and a test, rather than left to memory.
* Bad, because until then anyone with the serial line of a machine running the
  live medium gets root. With a live medium that is already true in practice
  (whoever controls the boot can boot any medium), and the medium holds no
  data or secrets, so this is accepted for pre-alpha.
* Bad, because the split is work deferred to a later task.

### Confirmation

* `tests/iso/image.test.sh`: the medium has exactly one getty drop-in,
  `serial-getty@ttyS0.service.d/autologin.conf`, which logs root in on
  `ttyS0`; root's password is locked; every account's password is locked and
  none is empty; `live` is in no extra group; greetd starts with the live
  configuration, which has an `[initial_session]`, and the package's
  configuration has none. (Amended by T028; before it, this check was root
  on `ttyS0` and `tty1` and nowhere else.)
* `tests/vm/scenarios/boot-smoke.toml`: the serial shell is root
  (`id -un`) and `passwd --status root` reports a locked password (`L`).
* Point 2 is confirmed by the image test that T036 or T041 adds; the
  orchestrator adds it to that task's acceptance checks.

## Pros and Cons of the Options

### A. Serial autologin in every image

* Good, because nothing ever changes.
* Bad, because a release or installer ISO would give a root shell on the
  serial line to anyone who can reach it.

### B. Split the profile now

* Good, because the release flavour exists from the start.
* Bad, because no release or installer image exists yet: the second flavour
  would be built and tested for nothing, and its shape depends on decisions of
  T036 and T041 (what the installer image boots into, how releases are
  built).

### C. One test image now, the split before the first non-test image

* Good, because it costs nothing now and puts the rule where it will be
  needed.
* Bad, because it relies on T036/T041 honouring this ADR; the acceptance
  check above is what makes that visible.

## More Information

* archiso 92 (`/usr/share/archiso/configs/releng/` in the dev container,
  checked 2026-11-28): `releng` logs root in on `tty1` through
  `getty@tty1.service.d/autologin.conf` and configures no serial console.
* Issue #18 (raised in the review of T006) asked for this decision.
* Not verified: how a future installer image will boot (live system or
  directly into the installer); that is T036's to decide.
