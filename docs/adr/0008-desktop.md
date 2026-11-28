---
status: accepted
date: 2026-11-28
decision-makers: architect agent (reviewed in the T002 pull request)
---

# ADR-0008: labwc, GTK4 with gtk4-layer-shell, and greetd

## Context and Problem Statement

The desktop presents four surfaces (OVERVIEW §3): the task board, the decision
tray, generated surfaces per task, and the expandable trace. Classic application
windows must stay available ("manual mode"). Which compositor, toolkit and login
manager do we build on?

## Decision Drivers

* **Our shell is the product**; the compositor should stack windows well and stay
  out of the way.
* **Layer-shell support**, so the shell can be panels and overlays drawn by the
  compositor in fixed layers, not ordinary windows that applications can cover.
* **Classic windows** for every existing Wayland and X11 application.
* **Light enough** for the 8 GB minimum tier with a local model loaded.
* **Accessibility**: keyboard navigation and screen-reader support.
* **One language** for the shell (Rust, ADR-0002).

## Considered Options

* labwc + a GTK4 shell with gtk4-layer-shell
* GNOME Shell with an extension
* KDE Plasma with plasmoids
* COSMIC with an applet or a fork
* A tiling compositor (sway, niri or Hyprland) + our shell

## Decision Outcome

Chosen option: **labwc + GTK4 + gtk4-layer-shell**, with **greetd** for login.

* **labwc** is "a wlroots-based window-stacking compositor for Wayland, inspired
  by Openbox", light-weight, with "a focus on simply stacking windows well", and
  it "relies on clients for panels, screenshots, wallpapers" [labwc]. It takes a
  no-animations approach and only understands wayland-protocols and wlr-protocols
  [labwc-readme]. Raspberry Pi OS made labwc its default compositor on all models
  in October 2024 [rpi-labwc], which is evidence that it works on modest hardware.
* **atenia-shell** is a GTK4 application in Rust (gtk4-rs). Its surfaces are
  layer-shell surfaces created with **gtk4-layer-shell**, a library for "the
  Layer Shell and Session Lock Wayland protocols with GTK4", which works on
  wlroots-based compositors and is "not supported" on GNOME [gtk4-layer-shell].
* **greetd** is the login daemon: it "does not have any user interface" and runs
  a greeter as its default session [greetd]. We use **ReGreet**, a GTK greeter
  written in Rust [regreet], inside the `cage` kiosk compositor, so the login
  screen matches the shell's look.
* **Session**: greetd starts a labwc session. labwc's autostart imports the
  Wayland environment into the user manager
  (`dbus-update-activation-environment --systemd WAYLAND_DISPLAY XDG_CURRENT_DESKTOP`)
  and starts `atenia-session.target`, which pulls in taskd, routerd, memd and
  the shell as user services (T028).
* **Portals**: `xdg-desktop-portal-wlr` for screen capture and
  `xdg-desktop-portal-gtk` for file choosers.
* **X11 applications** run through Xwayland, which labwc supports as an optional
  dependency [labwc-readme].

### Rules for what the shell renders

* Generated surfaces are built from a **declarative schema** (text, table, list,
  form, image from a local path), validated before rendering (T032). The shell
  never renders HTML, never runs scripts, and never loads remote resources from
  model or tool output.
* Text from models or tools is displayed as **plain text**: GTK widgets that
  accept Pango markup are used with markup disabled, so untrusted text cannot
  style itself or spoof the decision tray.
* The decision tray shows the exact action and arguments bound to the decision
  (ADR-0005), and an irreversible action is marked prominently (T031).

### Consequences

* Good, because labwc is small and stable, and does exactly the part we do not
  want to own: stacking windows.
* Good, because layer-shell surfaces cannot be covered or faked by ordinary
  application windows, which matters for the decision tray.
* Good, because GTK4 has a mature accessibility layer (AT-SPI) and keyboard
  navigation, and gtk4-rs keeps the shell in Rust.
* Good, because greetd, ReGreet and cage are small, replaceable pieces.
* Bad, because a wlroots compositor offers less than GNOME or Plasma for
  accessibility outside our shell (for example, screen-reader keyboard handling
  on Wayland compositors is less mature). T035 must measure what works with Orca,
  and the user guide must state the limits honestly.
* Bad, because we assemble the desktop from parts (portals, notifications,
  network and audio applets), which means more integration work than adopting a
  complete desktop.
* Bad, because labwc "cannot be controlled with dbus" [labwc-readme]; anything
  the shell needs from the compositor must use Wayland protocols (for example
  foreign-toplevel for window lists).

### Confirmation

* T028: VM scenario reaches the graphical session; a screenshot shows the desktop.
* T029: VM screenshot test of the empty shell in light and dark; every
  interactive widget has an accessible name.
* T035: keyboard-only walkthrough and AT-SPI tree checks.

## Pros and Cons of the Options

### labwc + GTK4 + gtk4-layer-shell

* Good, because of the reasons above.
* Bad, because of the integration work and the accessibility limits above.

### GNOME Shell with an extension

* Good, because GNOME is polished and has the best accessibility on Wayland.
* Bad, because Mutter does not implement layer-shell [gtk4-layer-shell], so the
  shell would have to be a GNOME Shell extension in JavaScript, and extensions
  break with GNOME releases.
* Bad, because GNOME's own design would compete with the task-first model.

### KDE Plasma with plasmoids

* Good, because Plasma supports layer-shell and is very configurable.
* Bad, because it is heavy for the minimum tier, and the shell would be QML/C++
  rather than Rust.

### COSMIC

* Good, because it is written in Rust, supports layer-shell (Smithay-based, as
  gtk4-layer-shell lists), and has been declared stable (Epoch 1, December 2025)
  [cosmic].
* Bad, because its toolkit is iced, not GTK4, and the desktop is young and
  evolving quickly; building our shell on it would tie us to its pace.
* Neutral, because it is the most interesting alternative to revisit after 0.1.

### A tiling compositor + our shell

* Good, because sway, niri and Hyprland all support layer-shell.
* Bad, because tiling or scrolling layouts are unfamiliar to most people we want
  to reach; "manual mode" should feel like an ordinary desktop.

## More Information

Sources (retrieved 2026-11-28):

* [labwc] <https://labwc.github.io/>
* [labwc-readme] <https://github.com/labwc/labwc/blob/master/README.md>
* [rpi-labwc] "Raspberry Pi OS's Wayland transition completed with switch to
  labwc", Hackaday, 2024-10-28:
  <https://hackaday.com/2024/10/28/raspberry-pi-oss-wayland-transition-completed-with-switch-to-labwc>;
  Raspberry Pi announcement: <https://raspberrypi.com/news/a-new-release-of-raspberry-pi-os>
* [gtk4-layer-shell] <https://github.com/wmww/gtk4-layer-shell/blob/main/README.md>
* [greetd] <https://man.sr.ht/~kennylevinsen/greetd/>
* [regreet] <https://github.com/rharish101/ReGreet> (GPL-3.0-or-later; packaged
  separately, not linked into our code)
* [cosmic] "The Latest Updates to COSMIC Epoch 1", System76:
  <https://system76.com/blog/post/cosmic-epoch-1-updates>; LWN coverage:
  <https://lwn.net/Articles/1050268/>

**Not verified:** labwc's exact list of supported protocols (layer-shell,
foreign-toplevel, session-lock) was not read from an official page; the README
states the protocol families, and secondary sources list layer-shell. T028
verifies with `wayland-info` in the VM.
