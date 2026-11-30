# The graphical session

AtenIA OS is pre-alpha. Its graphical session is the
[labwc](https://labwc.github.io/) compositor with AtenIA's configuration,
behind the [greetd](https://man.sr.ht/~kennylevinsen/greetd/) login daemon
with the [ReGreet](https://github.com/rharish101/ReGreet) greeter, as
[ADR-0008](../adr/0008-desktop.md) decides. The shell with the task board and
the decision tray (atenia-shell) does not exist yet; today the session is a
desktop background, ordinary windows and a terminal. The `atenia-session`
package installs all of it.

## Logging in

### On an installed system

greetd shows the ReGreet login screen on the first virtual console
(`tty1`). Choose your account, press **Login**, type your password, and the
session starts. The only session offered is **AtenIA OS**: labwc's package
also installs a plain `labwc` session, which would start without AtenIA's
configuration and services, and the greeter hides it (it runs with
`/usr/share/atenia/greetd/data` first in `XDG_DATA_DIRS`, where a hidden
`wayland-sessions/labwc.desktop` takes its place; nothing else reads that
directory).

Nobody is logged in automatically
([ADR-0017](../adr/0017-live-medium-login.md) point 3): the
package's greetd configuration, `/usr/share/atenia/greetd/config.toml`, has
no `[initial_session]`, so greetd only ever shows the login screen.

**An account with an empty password can be logged in by anyone.** ReGreet
starts a session for any account that PAM accepts, and Arch's PAM
configuration (`pam_unix` with `nullok`, in `/etc/pam.d/system-auth`)
accepts an empty password: whoever sits at the machine chooses the account,
presses **Login** and is in. Give every account a password (`passwd`), or
lock the ones that must not log in (`passwd -l`). AtenIA OS does not refuse
such accounts itself yet.

When you log out, the login screen comes back.

### On the live medium

The live ISO is a test image (ADR-0017 point 1) and its login works
differently:

* At boot, greetd starts the AtenIA OS session **once, without a password**,
  for the account `live` (user ID 1100). `live` is an ordinary, unprivileged
  account: it is in no extra group and there is no `sudo` on the medium.
  greetd notes in `/run/greetd.run` that it has done this, so it does not do
  it again until the next boot, not after a logout and not when greetd
  restarts.
* The password of `live` is locked. After you log out, the ReGreet login
  screen appears, and nobody can log in from it: the password of every
  account on the medium is locked, none is empty. Reboot to get a new live
  session.
* There is no root shell on the screen. Root is logged in automatically on
  the first serial port only (`ttyS0`), for the VM tests; in QEMU's window
  it is under *View → serial0*. Root's password is locked too.

The live medium gets this from `/etc/greetd/atenia-live.toml` and the drop-in
`/etc/systemd/system/greetd.service.d/20-atenia-live.conf`, which only the
ISO has (see [iso/README.md](../../iso/README.md)).

## What runs in the session

| Part | What it is |
|---|---|
| `/usr/bin/atenia-session` | What greetd runs for the session (the Wayland session file `/usr/share/wayland-sessions/atenia.desktop` names it). It adds `/usr/share/atenia/xdg` at the end of `XDG_CONFIG_DIRS` and starts `labwc --merge-config`. |
| labwc | The compositor. It stacks ordinary windows and draws their title bars; X11 applications run through Xwayland. |
| `atenia-session.target` | A systemd user target, started by labwc's autostart once the Wayland environment is in the user manager, and bound to `graphical-session.target`. It pulls in the session's user services (below). |
| `atenia-background.service` | The desktop background: a solid colour (`#1f2a37`), drawn by swaybg. Provisional until atenia-shell's design tokens. |
| PipeWire | `pipewire`, `wireplumber` and `pipewire-pulse` (sound and screen capture streams). |
| Portals | `xdg-desktop-portal`, with `xdg-desktop-portal-wlr` for screenshots and screen capture and `xdg-desktop-portal-gtk` for file choosers, as labwc's own `labwc-portals.conf` chooses. |
| Fonts and icons | Noto (`noto-fonts`) and the Adwaita icon and cursor themes. |
| foot | A terminal: Super+Return or Ctrl+Alt+T. |

The target also pulls in the AtenIA user services
([ADR-0003](../adr/0003-ipc-dbus.md), [ADR-0008](../adr/0008-desktop.md)), so
they run from the start of the session rather than only when a program first
calls them over D-Bus (which also starts them):

| Service | State |
|---|---|
| `atenia-taskd.service` | Tasks and decisions (`org.atenia.Tasks1`, `org.atenia.Decisions1`). Installed by the `atenia-taskd` package; on the live medium. |
| `atenia-routerd.service` | The model router (`org.atenia.Router1`). Installed by the `atenia-routerd` package; on the live medium ([routerd.md](../reference/routerd.md)). |

The memory service and atenia-shell join the list when they exist.

When labwc exits, its shutdown script stops `graphical-session.target`, which
stops `atenia-session.target` and the units that are part of one of the two
targets (`PartOf=`), such as the background and `atenia-routerd`.
`atenia-taskd` is not part of either, so it keeps running until the user
manager of the account stops.

## Changing the configuration

The session's configuration is layered like the rest of AtenIA OS (vendor,
administrator, person), with the places the programs themselves look in:

| Layer | labwc (`rc.xml`, `environment`, `autostart`, `shutdown`) | greetd and ReGreet |
|---|---|---|
| vendor | `/usr/share/atenia/xdg/labwc/` (do not edit) | `/usr/share/atenia/greetd/` (`config.toml`, `regreet.toml`, `data/`; do not edit) |
| administrator | `/etc/xdg/labwc/` | a drop-in in `/etc/systemd/system/greetd.service.d/` whose `ExecStart=` names another configuration file |
| person | `~/.config/labwc/` | none |

labwc runs with `--merge-config`: it reads the vendor files first, then the
administrator's, then yours, and a later file adds to or overrides the
earlier ones. Every `autostart` runs, so the session's services start even
when you have an autostart of your own. See `labwc-config(5)`.

greetd itself reads one file. The package's drop-in
`/usr/lib/systemd/system/greetd.service.d/10-atenia.conf` starts it with
`--config /usr/share/atenia/greetd/config.toml`, so `/etc/greetd/config.toml`
is not used. To use another file, add a drop-in with a later name, for
example `/etc/systemd/system/greetd.service.d/50-local.conf`:

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/greetd --config /etc/greetd/local.toml
```

## Known limits

* **No screen lock.** No locker is chosen yet, so an unlocked session that
  is left alone gives its account to whoever sits at it (threat model R28,
  gap G1). Log out when you leave the machine.
* No panel, launcher, notifications, network or sound applets yet: they come
  with atenia-shell and later tasks.
* The SPICE and VirtualBox display helpers (clipboard, automatic resizing)
  are installed but not started in the session.
* In a VM without 3D acceleration (QEMU's virtio-gpu without virgl, as
  `scripts/run-vm.sh` and the VM tests use), there is no graphics hardware
  to draw with: the compositor and applications draw on the CPU.
* The greeter account also gets a user manager while the login screen is
  shown, and with it the user services that start on their own for every
  account, such as PipeWire.
