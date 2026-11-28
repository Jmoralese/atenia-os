---
status: accepted
date: 2026-11-28
decision-makers: Javier Morales (founder)
consulted: architect agent
---

# ADR-0001: Arch Linux as the base distribution

## Context and Problem Statement

AtenIA OS is an agent layer delivered as a Linux distribution. It needs a base
that provides the packages, kernel, init system and image tooling, so that the
project only builds what is new: the agent services, the capability broker, the
sandbox and the shell. Which distribution do we build on?

The founder decided "Arch Linux" on 2026-11-28 (see `plan/DECISIONS.md`). This
ADR records the reasoning and the consequences, so that contributors can see
what the choice costs and what it buys.

## Decision Drivers

* **systemd, D-Bus and polkit as first-class citizens.** Task execution (ADR-0004),
  IPC (ADR-0003) and credentials (ADR-0007) are built on them.
* **Current kernel.** The sandbox (ADR-0006) relies on Landlock ABI versions that
  only exist in recent kernels: TCP rules need ABI 4 (Linux 6.7), scoping of
  abstract UNIX sockets and signals needs ABI 6 (Linux 6.12) [landlock(7)].
* **Current desktop stack.** labwc, GTK4, gtk4-layer-shell and llama.cpp move
  fast; a base that ships them years old forces us to backport.
* **Simple packaging** that a community can learn in an afternoon.
* **Image tooling** that is maintained by the base distribution itself.
* **Reproducibility**: a release must be rebuildable from pinned inputs (ADR-0011).
* **FHS conventions** (hard limit 6 in `CLAUDE.md`).

## Considered Options

* Arch Linux
* Debian (stable)
* Fedora Atomic / bootc images
* NixOS
* Alpine Linux
* Void Linux

## Decision Outcome

Chosen option: **Arch Linux**, because it is the only option that satisfies all
the drivers at once: systemd-native, a current kernel and desktop stack, PKGBUILD
packaging, an official image builder (`archiso`) and a dated package archive that
makes a rolling base pinnable.

* ISO built with `archiso`, derived from the `releng` profile (T006).
* Own signed repository `[atenia]` for AtenIA packages (T008).
* Each release pins all upstream repositories to one date of the Arch Linux
  Archive (ADR-0011).

### Consequences

* Good, because systemd, dbus-broker (Arch's default D-Bus daemon since January
  2024 [arch-dbus-broker]) and polkit are standard parts of the base, not add-ons.
* Good, because current kernels give us the Landlock ABIs and `SO_PEERPIDFD`
  (Linux 6.5) that ADR-0003 and ADR-0006 depend on.
* Good, because PKGBUILDs are short shell files; contributors can read and review
  them without a packaging toolchain to learn.
* Good, because `archiso` is maintained by Arch release engineering and supports
  BIOS (`bios.syslinux`) and UEFI (`uefi.systemd-boot`, `uefi.grub`) boot modes
  [archiso-profile].
* Bad, because Arch is rolling: there is no long-term-support branch. We carry
  the cost of pinning, testing and moving the pin forward ourselves (ADR-0011).
* Bad, because Arch does not support derivatives. Bugs in AtenIA OS must never be
  reported to Arch; our issue tracker is the place, and our documentation says so.
* Bad, because the Arch name and logo are trademarks. AtenIA OS is a
  substantially modified derivative, so under the Arch Linux trademark policy
  (version 2021-04-18) it "may not use the Trademarks to refer to [the]
  product"; it may describe itself as "based on Arch Linux" or "derived from Arch
  Linux" [arch-tm]. The ISO and documentation use our own name and artwork, never
  the Arch logo (T006).
* Neutral, because `ID_LIKE=arch` in `os-release` keeps tools that detect Arch
  working while making the identity explicit.

### Confirmation

* T006: the ISO boots and `/etc/os-release` says `NAME="AtenIA OS"`, `ID=atenia`,
  `ID_LIKE=arch`.
* T008: packages build with `makepkg` and pass `namcap`.
* Reviewer checks that no artwork or text implies endorsement by Arch.

## Pros and Cons of the Options

### Arch Linux

* Good, because of the drivers listed above.
* Good, because the Arch Linux Archive keeps dated snapshots of the official
  repositories, which turns a rolling distribution into a pinnable one.
* Bad, because rolling updates can break; mitigated by pinning and by the QEMU
  test suite gating every pin bump (ADR-0013).
* Bad, because there is no installer by default; we write our own (T036), which
  we would need anyway for btrfs and undo (ADR-0009).

### Debian (stable)

* Good, because it is the reference for stability, with long security support and
  a strong free-software policy.
* Good, because of its large contributor base and mature reproducible-builds work.
* Bad, because stable releases freeze kernel and desktop versions for about two
  years; Landlock scoping, recent labwc and gtk4-layer-shell, and fast-moving
  llama.cpp would need backports that we would have to maintain.
* Bad, because Debian packaging (debhelper, policy, lintian) is much heavier to
  learn than a PKGBUILD.

### Fedora Atomic / bootc images

* Good, because atomic updates and rollbacks are built in (OSTree/bootc), which
  overlaps with our undo goals.
* Good, because it is systemd-native and current.
* Bad, because the system image model makes "the agent changes the system"
  harder: system changes go through image rebuilds or layering, and our undo model
  is about the user's files more than the OS.
* Bad, because the release cadence and tooling are controlled by Fedora's
  infrastructure; building a derivative image pipeline is heavier than `archiso`.
* Neutral, because it is a strong candidate for a later "immutable edition" if
  the community asks for one.

### NixOS

* Good, because the system is declarative and rollbacks are first-class.
* Good, because builds are reproducible by construction.
* Bad, because it deliberately departs from FHS (`/nix/store`), which conflicts
  with hard limit 6 (follow Linux conventions) and with tools that expect FHS.
* Bad, because the Nix language is a steep barrier for a community we want to
  grow quickly.

### Alpine Linux

* Good, because it is small and security-minded.
* Bad, because it uses OpenRC, not systemd: transient units, systemd credentials
  and the user service manager (ADR-0004, ADR-0007) would not exist.
* Bad, because musl libc makes CUDA and some GPU stacks for the local model
  harder to support.

### Void Linux

* Good, because it is simple and independent.
* Bad, because it uses runit, not systemd, with the same consequences as Alpine.
* Bad, because its contributor base is small, which adds bus-factor risk to a
  base we depend on entirely.

## More Information

Sources (retrieved 2026-11-28):

* [landlock(7)] Linux man-pages 6.19, VERSIONS section (ABI-to-kernel table):
  <https://man7.org/linux/man-pages/man7/landlock.7.html>
* [arch-dbus-broker] "Making dbus-broker our default D-Bus daemon", Arch Linux
  news, January 2024: <https://archlinux.org/news/making-dbus-broker-our-default-d-bus-daemon/>
* [archiso-profile] archiso profile documentation, `bootmodes`:
  <https://gitlab.archlinux.org/archlinux/archiso/-/blob/master/docs/README.profile.rst>
  (read through the GitHub mirror <https://github.com/archlinux/archiso>).
* [arch-tm] Arch Linux trademark policy, version 2021-04-18, sections 2 and 3:
  <https://terms.archlinux.org/docs/trademark-policy/>
* Arch Linux Archive: <https://wiki.archlinux.org/title/Arch_Linux_Archive>.

**Not verified first-hand:** the Arch wiki refused automated access (bot
protection) while this ADR was written, so the Archive usage notes in ADR-0011
come from secondary sources and must be re-read by T006's reviewer.
