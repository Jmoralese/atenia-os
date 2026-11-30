# The AtenIA OS live ISO

`iso/` is the [archiso](https://gitlab.archlinux.org/archlinux/archiso) profile
of the AtenIA OS live medium. Its design follows archiso's `releng` profile
(archiso 92, the version in the dev container), trimmed to what F0 needs: it
boots with BIOS and UEFI to the AtenIA OS desktop session on screen (labwc,
for an unprivileged `live` account) and to a root shell on the serial console.
It has no agent services, no shell or panel and no installer yet. It is
pre-alpha.
Its files are written for AtenIA OS and are Apache-2.0 like the rest of the
repository; none is a copy of a `releng` file (see [Licence](#licence)).

## Build

```sh
scripts/dev.sh packages   # the signed [atenia] repository, out/repo/ and out/keyring/
scripts/dev.sh iso
```

The ISO needs the repository: `scripts/build-iso.sh` stops, before it
deletes or downloads anything, when `out/repo/` or `out/keyring/` is missing
or does not look like what `scripts/build-packages.sh` writes. See
[packaging/README.md](../packaging/README.md).

From Windows, run it in WSL as the other `dev.sh` commands
(see [tools/dev-container/README.md](../tools/dev-container/README.md)).
The result is `out/atenia-<version>-x86_64.iso` and its `.sha256` file;
`out/` is ignored by Git. `<version>` is the date of `SOURCE_DATE_EPOCH`.

`scripts/build-iso.sh` does the work, as root in a privileged dev container
(mkarchiso mounts file systems):

1. It reads the Arch Linux Archive date from `ARG ARCHIVE_DATE=` in
   `tools/dev-container/Dockerfile`, the one place it is pinned (ADR-0011),
   and copies this profile to `/work/profile`, writing the date into
   `pacman.conf` (used for the build) and `airootfs/etc/pacman.d/mirrorlist`
   (used by the live system). Both point only at
   `https://archive.archlinux.org/repos/<date>/$repo/os/$arch`.
2. It downloads the packages into `/work/pkg/<date>`, retrying, because the
   Archive throttles parallel downloads and sometimes stalls. Caches of other
   dates are deleted. `/work` is the Docker volume `atenia-work-<id>`, so
   later builds of the same date download nothing. `ATENIA_ISO_WORK_DIR`
   moves it; it must be an absolute path of letters, digits and `. _ + - /`
   only, because pacman splits `CacheDir` at spaces, without `.` or `..`
   components, and neither inside the checkout nor containing it (as `/`
   does), because the build deletes directories in it as root.
   `ATENIA_ISO_OUT_DIR` moves the output; the same rules hold, except that
   it may be in the checkout, and it must be apart from the work directory.
   The build checks both before it deletes or downloads anything.
   Packages of `[atenia]` that an earlier build cached are deleted first:
   each build signs them with a new key, under the same file names.
3. It copies `out/repo/` into the live system as `/usr/share/atenia-repo`
   and makes a pacman keyring for this build only, in `/work/gnupg`
   (`pacman-key --init`, `--populate archlinux`, and `--populate-from
   out/keyring --populate atenia`), which the staged `pacman.conf` names as
   `GPGDir`. Every package, Arch's and ours, is installed only with a valid
   signature from it. The keyring is deleted when the build ends, also when
   it fails; mkarchiso installs with `pacstrap -G`, so it never reaches the
   ISO.
4. It runs `mkarchiso` in an empty work directory. Our `/etc/issue`,
   `/etc/pacman.conf` and mirror list are in place before pacman installs the
   packages that own them, so pacman writes the stock files next to them as
   `.pacnew`; mkarchiso deletes every `.pacnew`, `.pacsave` and `.pacorig`
   file after installing, and `tests/iso/image.test.sh` checks that none is
   left.

`SOURCE_DATE_EPOCH` sets the timestamps, the version and the volume label.
`scripts/dev.sh iso` sets it to the commit time of `HEAD` (ADR-0011). In a
Git worktree made on Windows, whose `.git` file names its Git directory by a
Windows path that Git in WSL cannot follow, `dev.sh` translates that path
with `wslpath` and reads the commit time from there. Where neither works,
set it yourself, for example from Git for Windows:

```sh
SOURCE_DATE_EPOCH=<output of: git log -1 --format=%ct> scripts/dev.sh iso
```

Without it the build warns that it uses the current time and cannot be
rebuilt identically. What is promised about rebuilding is in ADR-0011: the
same pinned inputs (level 1); bit-for-bit identical ISOs are a goal, not yet
a claim.

## Boot it

To try it in a window, from WSL on Windows or from a Linux desktop, run
`scripts/run-vm.sh` on the host; see
[docs/user/virtual-machines.md](../docs/user/virtual-machines.md), which also
covers VirtualBox and VMware.

In the dev container (`scripts/dev.sh shell`), with the serial console on the
terminal:

```sh
# UEFI
cp /usr/share/edk2/x64/OVMF_VARS.4m.fd /tmp/vars.fd
qemu-system-x86_64 -machine q35 -accel kvm -m 2048 -nographic \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/edk2/x64/OVMF_CODE.4m.fd \
  -drive if=pflash,format=raw,file=/tmp/vars.fd \
  -cdrom out/atenia-*.iso

# BIOS (SeaBIOS)
qemu-system-x86_64 -machine q35 -accel kvm -m 2048 -nographic -cdrom out/atenia-*.iso
```

Use `-accel tcg` where `/dev/kvm` is missing. The VM test harness
(`scripts/dev.sh vm`, ADR-0013) boots it the same way.

## What is in the profile

| Part | What it does |
|---|---|
| `profiledef.sh` | Name `atenia`, label `ATENIA_<yyyymm>`, version `<yyyy.mm.dd>`, boot modes `bios.syslinux` and `uefi.systemd-boot`, squashfs with xz. |
| `packages.x86_64` | `base`, `linux`, CPU microcode, the archiso initramfs, `syslinux`, the VM guest tools, and from `[atenia]` `atenia-capd`, `atenia-common`, `atenia-keyring`, `atenia-session` (the graphical session, which brings labwc, greetd, PipeWire, the portals and the fonts), `atenia-taskd` (started in root's session by D-Bus activation; `tests/vm/scenarios/taskd.toml`), `atenia-agent` (the agent loop, which taskd runs in each task's agent unit), `atenia-routerd` (the model router, started in root's session by D-Bus activation; `tests/vm/scenarios/routerd.toml`), `atenia-toolhost` (which brings `bubblewrap`) and `atenia-tools` (the built-in tools fs, sys and web), with `polkit` for capd's privileged scopes and `wayland-utils` (`wayland-info`) for the VM tests. It also installs `atenia-toolhost-testkit`, the sandbox test tool and taskd stand-in of the `toolhost` VM scenario; `atenia-agent-testkit`, the taskd stand-in of the `agent` VM scenario (`tests/vm/scenarios/agent.toml`); `atenia-taskd-testkit`, the stand-in agent of the `task-units` VM scenario; and `atenia-tools-testkit`, the HTTPS test server of the `tools` VM scenario (`tests/vm/scenarios/tools.toml`): like the serial autologin, they make this ISO a test image, and a release image must not have them. It does **not** install `atenia-routerd-testkit`, the router with the mock provider as its local model: the mock never runs on this image unless a test installs that package from the medium's repository, as the `routerd` VM scenario does. No firmware blobs (`linux-firmware`), no network tools beyond systemd, no accessibility tools yet. |
| `airootfs/etc/pacman.conf` | pacman of the live system: `[core]` and `[extra]` from the pinned snapshot, and `[atenia]` from `/usr/share/atenia-repo` on the medium with `SigLevel = Required` (signed database, signed packages). |
| `syslinux/`, `efiboot/` | One boot entry each, named AtenIA OS, five-second timeout, text menus that also show on the serial port. No artwork: the releng splash is the Arch Linux logo, which we may not use (ADR-0001). |
| `airootfs/etc/os-release` | `NAME="AtenIA OS"`, `ID=atenia`, `ID_LIKE=arch`; mkarchiso appends `IMAGE_ID` and `IMAGE_VERSION`. It is a file in `/etc` because `/usr/lib/os-release` belongs to Arch's `filesystem` package; `/etc/os-release` takes precedence (os-release(5)). |
| `airootfs/etc/issue`, `motd`, `hostname` | AtenIA OS branding text; the motd says where to report problems (our tracker, never Arch's). |
| Serial console | The kernel command line has `console=ttyS0,115200 console=tty0`: kernel messages go to both, the screen stays `/dev/console`, and systemd starts a getty on `ttyS0`. |
| Root shell | `serial-getty@ttyS0` logs root in automatically. Live medium only; the root password stays locked. The serial autologin makes this ISO a test image; an installer or release image must not have it ([ADR-0017](../docs/adr/0017-live-medium-login.md)). tty1 has no root shell: it belongs to greetd. |
| Desktop session | greetd (enabled by the build hook, `display-manager.service`) runs on tty1. `airootfs/etc/systemd/system/greetd.service.d/20-atenia-live.conf` points it at `airootfs/etc/greetd/atenia-live.toml`, which is the `atenia-session` package's configuration plus an `[initial_session]`: once per boot greetd starts the AtenIA OS session for the `live` account (uid 1100, `airootfs/etc/sysusers.d/`, home from `tmpfiles.d/`) without a password. `live` has a locked password, no sudo and no extra group; after a logout the ReGreet greeter appears and nobody can log in from it until the next boot ([ADR-0017](../docs/adr/0017-live-medium-login.md) point 1). An installed system uses the package's configuration, which has no `[initial_session]` (ADR-0017 point 3, issue #30). See [docs/user/desktop-session.md](../docs/user/desktop-session.md). |
| Network | `systemd-networkd` with DHCP on wired interfaces, `systemd-resolved` (no multicast DNS), `systemd-timesyncd`. |
| pacman | `atenia-pacman-keyring.service` creates the keyring at every boot, on a tmpfs of its own with `noswap` (`etc-pacman.d-gnupg.mount`), so no two copies of the ISO share a private key, and trusts Arch's keys and the development key of the medium's `[atenia]` repository (`pacman-key --populate archlinux`, `--populate atenia`); the mirror list is the pinned snapshot. |
| `journald.conf.d/`, `logind.conf.d/` | The journal stays in memory; suspend and hibernate keys and the lid do nothing. |
| `network/20-atenia-wired.network` | DHCP and IPv6 router advertisements on physical Ethernet interfaces, no multicast DNS. `systemd-networkd-wait-online` is enabled and, through a drop-in, waits for one interface, not all of them. |
| `mkinitcpio.conf.d/archiso.conf` | The initramfs hooks: mkinitcpio's usual ones, microcode, `archiso` and `archiso_loop_mnt` (boot from an ISO file on another disk). Compression is mkinitcpio's default, zstd. |
| `systemd.gpt_auto=0` | The live system does not mount partitions it finds on disks (releng masks the generator instead). |
| `airootfs/etc/udev/rules.d/98-atenia-live-no-cdrom-loop.rules` | systemd 262's `99-systemd.rules` starts `systemd-loop@.service` on the optical drive systemd-boot booted from, to expose GPT partitions the kernel cannot read there; the medium has none `systemd-dissect` accepts, so the unit failed on every UEFI boot. The rule clears that request on the live system, which does not use GPT auto-discovery. |
| `systemd.firstboot=off` | Every live boot is a first boot (`/etc/machine-id` is `uninitialized`), and without this systemd-firstboot stops at a time zone question on the screen, so no getty starts. The live system runs in UTC with the default keymap (releng gets there with an `/etc/localtime` symlink, which this profile cannot hold). |

### Services are enabled by a build hook, not by symlinks

A Windows checkout turns symbolic links into text files, so the profile holds
none, and `scripts/build-iso.sh` refuses to build one that does.
`airootfs/etc/pacman.d/hooks/zz-atenia-enable-units.hook` runs
`systemctl enable` for the live services once, while mkarchiso installs the
packages, so systemd creates the usual `.wants` links from each unit's
`[Install]` section. The same hook then deletes itself, so it never runs on
the live system (where it would also run for a `pacstrap` into a new root). `/etc/resolv.conf` becomes the
systemd-resolved stub link at boot through `airootfs/etc/tmpfiles.d/`.

### VM guest support

| Package | Units | Runs when |
|---|---|---|
| `qemu-guest-agent` | `qemu-guest-agent.service` | udev sees the `org.qemu.guest_agent.0` virtio port, under QEMU or KVM |
| `spice-vdagent` | `spice-vdagentd.socket`, `.service` | udev sees the SPICE virtio port, under QEMU or KVM |
| `virtualbox-guest-utils` | `vboxservice.service` (enabled) | under VirtualBox |
| `open-vm-tools` | `vmtoolsd.service`, `vmware-vmblock-fuse.service` (enabled) | under VMware |

Each unit has a drop-in `/etc/systemd/system/<unit>.d/10-atenia-virt.conf`
with `ConditionVirtualization=`, which systemd evaluates with the same
detection as `systemd-detect-virt` (systemd.unit(5)). On bare metal, or in
another hypervisor, these units are skipped, which is not a failure. The
SPICE and VirtualBox clipboard and display helpers (`spice-vdagent`,
`VBoxClient`) run inside a graphical session, and the AtenIA OS session does
not start them yet, so for now these packages give time sync, clean shutdown
and guest information, not display integration.

## Tests

| Command | What it checks |
|---|---|
| `bash tests/iso/run.sh` | Runs `profile.test.sh` and `build.test.sh`, which need no root, no network and no built ISO. `scripts/dev.sh check` runs it as the `iso-tests` gate, so CI runs it on every pull request. |
| `bash tests/iso/profile.test.sh` | The profile and `build-iso.sh` without building: one archive date, staged correctly, rejected when malformed; the work directory; the `[atenia]` repository in the build's and the live system's `pacman.conf`; `SOURCE_DATE_EPOCH`; branding; serial console on every boot entry; VM conditions; the self-removing build hook; the licence rules below; no symlinks; LF endings. |
| `bash tests/iso/build.test.sh` | The build path of `build-iso.sh` with fake `id`, `pacman`, `pacman-key`, `gpgconf`, `mkarchiso`, `sleep` and `chown`: order of the steps, their arguments, download retries, the build's keyring (made before the download, deleted afterwards, also on failure), the repository copied into the live system, what is left in `out/` and in the work directory, and every failure it handles, including a non-root user, a missing or malformed repository, and work and output directories that are unsafe (`/`, the checkout, `..`) or that pacman cannot hold. |
| `scripts/dev.sh run bash tests/iso/run.sh --image` | The above, plus `image.test.sh` on a built `out/atenia-*.iso`: checksum, label, BIOS and UEFI El Torito images, boot menus, `/etc/os-release`, the pinned mirror list, the `[atenia]` repository and keyring (pacman verifies the repository with the medium's key and refuses a changed database), no private key material, enabled services, no leftover hooks or `.pacnew` files. |
| `scripts/dev.sh vm` | Boots it in QEMU and runs the scenarios in `tests/vm/scenarios/`: `boot-smoke` (UEFI) and `boot-smoke-bios` (BIOS, booted twice) check that it reaches multi-user with no failed units and reports AtenIA OS; `atenia-repo` (UEFI) checks on the live system that the keyring service trusts the medium's development key, that pacman syncs and installs from `[atenia]` with its signatures checked, and that it refuses a changed database and a package signed by a key it does not trust; `session` (UEFI) checks the desktop session, the greeter after a logout, and that the package's greetd configuration logs nobody in and accepts a password login. See [tests/vm/README.md](../tests/vm/README.md). |

## Licence

Everything in `iso/` is Apache-2.0, like the rest of the repository
(ADR-0010). archiso, and with it the `releng` profile, is GPL-3.0-or-later,
and ADR-0010 keeps GPLv3 code out of this repository. So `releng` is a
reference for what a live system needs, not a source of files: each file here
is written from the documentation of the program that reads it (archiso,
mkinitcpio, systemd, pacman, syslinux) and says in a comment why it is there.
A few settings are the same as `releng`'s, such as `Storage=volatile` or the
agetty command line (systemd's own, plus `--autologin root`), because there is
one way to write them.

`tests/iso/profile.test.sh` checks two rules:

* No file in `iso/` is byte for byte a file of the `releng` profile. This runs
  where archiso is installed (the dev container, and so CI); elsewhere the
  test says it skipped.
* A file that names `releng` as the origin of its text starts with
  `SPDX-License-Identifier: GPL-3.0-or-later`. No file does today. Whether
  such a file may be added at all is a licence question for Javier
  (ADR-0010); until he decides, none is.

## Known limits

* No `linux-firmware`: most Wi-Fi cards and some GPUs do not work on real
  hardware yet. It is left out to keep the medium small while it only has to
  boot in VMs; the installer task adds what real hardware needs.
* `/usr/lib/os-release` is still Arch's (it belongs to the `filesystem`
  package); a tool that reads only that file, and not `/etc/os-release` as
  os-release(5) asks, sees Arch Linux. An `atenia-release` package cannot
  own that file while `filesystem` does; the packaging work (T008) left it
  as it is, and it stays open.
* The `[atenia]` repository on the medium is signed with a development key
  made for that one build (see
  [docs/process/package-signing.md](../docs/process/package-signing.md)).
  It proves that the medium's packages were not changed after the build, not
  who built it.
* The early-boot rescue shell of the initramfs and systemd's status lines go
  to the screen, not to the serial port; the serial port gets kernel messages
  and the login shell.
