# Run AtenIA OS in a virtual machine

AtenIA OS is pre-alpha. Today the live ISO boots to the AtenIA OS desktop
session on screen (labwc, an empty desktop with a terminal on `Ctrl+Alt+T`;
see [desktop-session.md](desktop-session.md)) and to a root shell on the
serial console; it has no agent services, no shell or panel and no installer
yet ([iso/README.md](../../iso/README.md)). It is a test image
([ADR-0014](../adr/0014-serial-autologin-test-images.md)): root is logged in
automatically on the serial console, and the unprivileged `live` account on
screen. Use it in a virtual machine, never with real data.

There are no published downloads yet. Build the ISO from a checkout first
([tools/dev-container/README.md](../../tools/dev-container/README.md)):

```sh
scripts/dev.sh packages
scripts/dev.sh iso          # out/atenia-<date>-x86_64.iso
```

## The quick way: `scripts/run-vm.sh`

`scripts/run-vm.sh` boots the newest `out/atenia-*.iso` of the checkout in
QEMU and opens a window with the live system:

```sh
scripts/run-vm.sh
```

It runs on the host, not in the dev container.

### From Windows, in WSL 2

What has been checked: on the reference PC (Windows 11, WSL 2 with kernel
5.15.167.4, WSLg, Ubuntu 24.04 running as root with systemd, `/dev/kvm`
available), on 2026-11-28, with QEMU 8.2.2, OVMF 2024.02 and passt
2024-02-20 from Ubuntu: the live system boots with KVM in a window called
"QEMU (AtenIA OS)" on the Windows desktop, reaches `systemctl
is-system-running` = `running`, and reaches the Internet.

You need:

* WSL 2 with WSLg. `wsl --version` in Windows lists a WSLg version; if it
  does not, run `wsl --update`.
* `/dev/kvm` inside WSL (`ls -l /dev/kvm`). WSL 2 provides it when
  virtualisation is on in the PC's firmware and nested virtualisation is
  enabled for WSL (`nestedVirtualization=true` in the `[wsl2]` section of
  `%UserProfile%\.wslconfig`, the default on Windows 11). Without it the
  script still works, emulating the CPU in software, which is many times
  slower.
* About 4 GiB of free memory for the guest and its window.

Then, from a Windows terminal:

```sh
wsl -d Ubuntu-24.04
cd /mnt/c/code/atenia-os        # your checkout
scripts/run-vm.sh
```

The first run installs what is missing with `apt-get`, and says so before it
starts: `qemu-system-x86` (QEMU), `qemu-system-gui` (its window),
`ovmf` (UEFI firmware) and `passt` (the guest's network). That needs root,
or `sudo` as another user. `--no-install` stops instead and prints the
`apt-get` command.

In the window:

* Click into it to type; `Ctrl+Alt+G` releases the keyboard and mouse.
* The screen shows the live desktop session; `Ctrl+Alt+T` opens a terminal
  as the `live` account, which has no root rights.
* *View → serial0* shows the serial console, where root is logged in.
* Closing the window turns the VM off at once. The live system keeps
  nothing, so nothing is lost; with a disk image, run `poweroff` in the guest
  first.

WSLg puts `[WARN:COPY MODE]` in front of the title of some windows in the
Windows taskbar; it does not affect the VM.

Why the script uses WSLg's Wayland socket directly: with systemd enabled in
WSL, `XDG_RUNTIME_DIR` is systemd's `/run/user/0` and `/tmp/.X11-unix` is an
empty directory systemd mounts, so neither the `wayland-0` nor the X11
socket that `WAYLAND_DISPLAY` and `DISPLAY` name is there. The script then
points the window at `/mnt/wslg/runtime-dir/wayland-0`, where WSLg keeps it.

### On Linux

The same command works in a Wayland or X11 session. Install QEMU with its GTK
display, OVMF and passt first if your distribution does not use `apt-get`:

| Distribution | Packages |
|---|---|
| Debian, Ubuntu | `qemu-system-x86 qemu-system-gui ovmf passt` (the script installs them) |
| Arch Linux | `qemu-desktop edk2-ovmf passt` |
| Fedora | `qemu-kvm qemu-ui-gtk edk2-ovmf passt` |

Run it as your own user, in the `kvm` group for KVM. Under `sudo` the
session's display variables are gone, so it stops and says so. Only the
Debian and Ubuntu path has been tried (in WSL); the other package lists are
the distributions' names, not tested runs.

### Options

| Option | Default | What it does |
|---|---|---|
| `IMAGE` | newest `out/atenia-*.iso` | An ISO (booted as a read-only CD) or a disk image: `.qcow2`, or `.raw`/`.img` for raw images. |
| `--memory MIB` | 4096, or half the host's memory if less | Guest memory. |
| `--cpus N` | half the host's CPUs, at most 4 | Virtual CPUs. |
| `--firmware uefi\|bios` | `uefi` | UEFI through OVMF, or BIOS through SeaBIOS. |
| `--display gtk\|none` | `gtk` | `none`: no window; the serial console and the QEMU monitor are the terminal (`Ctrl-a x` quits, `Ctrl-a c` switches to the monitor). |
| `--net nat\|isolated\|none` | `nat` | See [Network](#network). |
| `--disk PATH` | none | Also attach a disk image, for example to install on. May be repeated. |
| `--snapshot` | off | Disk writes go to a temporary overlay and are discarded. |
| `--accel auto\|kvm\|tcg` | `auto` | KVM when `/dev/kvm` can be opened, otherwise software emulation (TCG), with a warning. |
| `--no-install` | off | Do not install missing packages. |
| `--dry-run` | off | Print the commands that would run, and stop. |

`ATENIA_OVMF_CODE` and `ATENIA_OVMF_VARS` (both or neither) choose other OVMF
images than the distribution's.

## What the virtual machine is

* QEMU, machine `q35`, with `-nodefaults` and `-no-user-config`: only the
  devices below exist.
* Firmware: OVMF without Secure Boot (the live medium is not signed for it),
  or SeaBIOS. With the ISO alone, or with `--snapshot`, every run starts from
  a fresh copy of the UEFI variable store. When a disk image is attached or
  booted, its variable store is kept in
  `$XDG_STATE_HOME/atenia-os/run-vm/` (default `~/.local/state/…`), one per
  disk path, so the boot entries an installed system writes survive.
* Screen: `virtio-vga` (virtio-gpu with a VGA mode, so firmware and boot
  menus show too), shown through QEMU's GTK window without OpenGL.
* Input: the PS/2 keyboard and a USB tablet, so the pointer needs no grab.
* Disks: the ISO as a read-only CD-ROM on SATA; disk images on `virtio-blk`
  with their format given explicitly (QEMU never guesses it from the
  content), so a guest cannot turn a raw image into another format.
* A `virtio-rng` device for the guest's entropy, and the serial console as a
  tab of the window.
* QEMU's QMP control socket in a private temporary directory (mode 700,
  printed when the VM starts), removed with it.

### Who QEMU runs as

Started as root, as WSL usually is, QEMU opens its files and devices as root
and then becomes `nobody` (`-run-with user=` when its `-help` offers it,
otherwise `-runas`, as on QEMU 8.2) before the guest runs. If QEMU can do
neither, the script refuses to start it.

QEMU also runs under its seccomp filter (`-sandbox on`): no obsolete system
calls, no new processes, no changes to its scheduling or resource limits.
When it has to become `nobody`, the filter still allows changing user ids
(`elevateprivileges=allow`): QEMU installs the filter before it drops root,
and with `deny` it is killed at that point (checked with QEMU 8.2.2). After
the change it has no privileges left to regain. Run as another user, the
filter also forbids changing user ids. A QEMU built without seccomp gets a
warning.

### Network

| `--net` | The guest can reach | How |
|---|---|---|
| `nat` (default) | the Internet and whatever the host can reach, **except** services that listen only on the host's loopback (`127.0.0.1`, `::1`) | [passt](https://passt.top/) with `--no-map-gw`: the gateway address is the real gateway, not the host's loopback as in QEMU's own user networking. No port of the host leads into the guest (`--tcp-ports none --udp-ports none`). passt itself drops root and runs as `nobody`, so its socket must be somewhere `nobody` can reach (see below). |
| `isolated` | nothing; it gets an address by DHCP | QEMU user networking with `restrict=on`. |
| `none` | nothing; it has no network card | |

On the reference PC, with the default, the guest fetched
`https://archive.archlinux.org/` (HTTP 200), and connections from the guest
to the gateway on ports 8080 and 8800, where the host has services bound to
`127.0.0.1`, timed out.

Started as root, passt becomes `nobody` before it creates its socket and
stops at once if `nobody` cannot reach it. The socket goes in a directory of
its own (mode 700, owned by `nobody`) in `$TMPDIR` (default `/tmp`). The
script first asks the kernel, as `nobody` with its own group only
(`setpriv`, from util-linux), whether that user may enter `$TMPDIR`. If it
may not, for example because `$TMPDIR` is a directory only root may enter,
the socket goes in `/tmp` instead, and the script says so. If `nobody` may
enter neither, the script stops and says why; `--net isolated` and
`--net none` do not need passt.

"Whatever the host can reach" includes the host's own private networks, such
as Docker bridge networks and the local network. AtenIA OS is pre-alpha
software that will run agents; if that matters on your machine, use
`--net isolated` or `--net none`.

## Install on a disk image

There is no installer yet (task T036). When there is one:

```sh
qemu-img create -f qcow2 ~/atenia.qcow2 32G   # qemu-img: package qemu-utils
scripts/run-vm.sh --disk ~/atenia.qcow2        # boot the ISO, install on the disk
scripts/run-vm.sh ~/atenia.qcow2               # boot the installed system
```

## VirtualBox

Not yet tried by this project: no run with VirtualBox has been checked. The
settings that follow from what the ISO needs, for VirtualBox 7:

* Type *Linux*, version *Arch Linux (64-bit)*.
* *System*: 4096 MB of memory, 2 CPUs, *Enable EFI* on, Secure Boot off
  (the ISO also boots with EFI off, through its BIOS boot loader).
* *Display*: graphics controller *VMSVGA*.
* *Storage*: the ISO in the optical drive.
* *Network*: NAT.

The same from the command line:

```sh
VBoxManage createvm --name AtenIA --ostype ArchLinux_64 --register
VBoxManage modifyvm AtenIA --firmware efi --memory 4096 --cpus 2 \
  --graphicscontroller vmsvga --nic1 nat
VBoxManage storagectl AtenIA --name SATA --add sata
VBoxManage storageattach AtenIA --storagectl SATA --port 0 --device 0 \
  --type dvddrive --medium out/atenia-<date>-x86_64.iso
VBoxManage startvm AtenIA
```

The live system starts the VirtualBox guest service (`vboxservice`) only under
VirtualBox: time synchronisation and clean shutdown. Clipboard and display
resizing need `VBoxClient` in the desktop session, which the session does
not start yet.

On Windows with WSL 2 or Hyper-V enabled, VirtualBox runs on top of
Hyper-V, which is slower; QEMU in WSL is the path that has been checked.

## VMware Workstation and Player

Not yet tried by this project either. The settings that follow from what the
ISO needs:

* *Create a New Virtual Machine*, installer disc image: the ISO.
* Guest operating system *Linux*, version *Other Linux 6.x kernel 64-bit*.
* 4 GB of memory, 2 processors.
* *VM Settings → Options → Advanced → Firmware type*: UEFI, Secure Boot off.

The live system starts `open-vm-tools` only under VMware: time
synchronisation, clean shutdown and guest information.

## When something goes wrong

| Message or symptom | What to do |
|---|---|
| `no graphical session to open a window in` | In Windows, `wsl --update`, then `wsl --shutdown` and start WSL again; check that `/mnt/wslg/runtime-dir/wayland-0` exists. Or use `--display none`. |
| `/dev/kvm is missing or you may not open it` | Turn on virtualisation in the PC's firmware and nested virtualisation for WSL (above); on Linux, join the `kvm` group and log in again. |
| `passt stopped before it was ready` | Its message follows. Use `--net isolated` to boot without it. |
| `cannot tell the format of …` | Name the disk image `.qcow2`, `.raw` or `.img`. |
| The window stays black for a few seconds | The firmware and the boot menu (five seconds) come first. |
