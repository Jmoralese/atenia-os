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

Nobody is ever logged in automatically, on any console
([ADR-0014](../adr/0014-serial-autologin-test-images.md) point 3): the
package's greetd configuration, `/usr/share/atenia/greetd/config.toml`, has
no `[initial_session]`, and ReGreet refuses to start a session for an
account that PAM lets in without a password.

When you log out, the login screen comes back.

### On the live medium

The live ISO is a test image (ADR-0014 point 1) and its login works
differently:

* At boot, greetd starts the AtenIA OS session **once, without a password**,
  for the account `live` (user ID 1100). `live` is an ordinary, unprivileged
  account: it is in no extra group and there is no `sudo` on the medium.
  greetd notes in `/run/greetd.run` that it has done this, so it does not do
  it again until the next boot, not after a logout and not when greetd
  restarts.
* The password of `live` is locked. After you log out, the ReGreet login
  screen appears, and nobody can log in from it: `live` has no password, and
  no other account has one. Reboot to get a new live session.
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

An AtenIA user service that must run for the whole session joins it through
the target: its unit has `WantedBy=atenia-session.target` and
`PartOf=atenia-session.target`, and its package ships the link
`/usr/lib/systemd/user/atenia-session.target.wants/<unit>`. No package ships
one yet. `atenia-taskd` is not pulled in by the target: D-Bus starts it the
first time a program calls `org.atenia.Tasks1` or `org.atenia.Decisions1`.

When labwc exits, its shutdown script stops `graphical-session.target`, which
stops `atenia-session.target` and everything that is part of it.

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
