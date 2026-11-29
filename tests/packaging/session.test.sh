#!/usr/bin/env bash
# Tests of the graphical session's files (data/session/) and of their
# PKGBUILD (packaging/arch/atenia-session/) that need no desktop: the greetd
# configuration logs nobody in automatically (ADR-0017 point 3, issue #30),
# the drop-in points greetd at it, the paths the files name are the paths the
# package installs them at, and the session launcher, labwc's autostart and
# its shutdown script do what they must, run against fake programs.
#
# Usage: tests/packaging/session.test.sh   (on the host or in the dev
# container; tests/packaging/run.sh runs it, so `scripts/dev.sh check` does).
# The session itself is tested in a VM: tests/vm/scenarios/session.toml.

# Single-quoted strings with '$' are meant literally: PKGBUILD expressions
# evaluated after sourcing it.
# shellcheck disable=SC2016

set -euo pipefail

# shellcheck source=tests/dev/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../dev/lib.sh"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

DATA="${REPO_ROOT}/data/session"
PKGBUILD="${REPO_ROOT}/packaging/arch/atenia-session/PKGBUILD"

# toml_value <file> <table> <key>: the string value of `key = "..."` in
# [table] of a TOML file written in that simple form (one key per line, no
# inline tables); empty when absent.
toml_value() {
    awk -v want="[$2]" -v key="$3" '
        /^[[:space:]]*\[/ { gsub(/[[:space:]]/, ""); table = $0; next }
        table == want && $0 ~ "^[[:space:]]*" key "[[:space:]]*=" {
            sub(/^[^=]*=[[:space:]]*"/, ""); sub(/"[[:space:]]*(#.*)?$/, ""); print; exit
        }' "$1"
}

# toml_tables <file>: the table headers of a TOML file, space-separated.
toml_tables() {
    sed -n 's/^[[:space:]]*\(\[[^]]*\]\)[[:space:]]*\(#.*\)\{0,1\}$/\1/p' "$1" | paste -sd' '
}

# install_lines: the PKGBUILD's install commands joined with their
# continuation lines, one per line: install -Dm<mode> <source> "${pkgdir}<path>".
install_lines() {
    sed -e ':a' -e '/\\$/N; s/\\\n[[:space:]]*/ /; ta' "${PKGBUILD}" | grep '^[[:space:]]*install -Dm'
}

# installed <source under the checkout>: the path the PKGBUILD installs it at.
installed() {
    install_lines | awk -v src="$1" '$3 == src {
        dest = $4; gsub(/"/, "", dest); sub(/^\$\{pkgdir\}/, "", dest); print dest; exit }'
}

# --- the PKGBUILD -------------------------------------------------------------

pkgbuild_value() {
    env -i bash -c 'set -euo pipefail; source "$1"; eval "printf %s \"$2\""' _ "${PKGBUILD}" "$1"
}

t "the session PKGBUILD has the workspace version, builds from the checkout and is arch-independent"
cargo_version="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' "${REPO_ROOT}/Cargo.toml")"
assert_eq "${cargo_version}" "$(pkgbuild_value '${pkgver}')" "pkgver"
assert_eq "atenia-session" "$(pkgbuild_value '${pkgname[*]}')" "pkgname"
assert_eq "any" "$(pkgbuild_value '${arch[*]}')" "arch"
assert_eq "Apache-2.0" "$(pkgbuild_value '${license[*]}')" "license"
assert_eq "atenia-workspace.tar" "$(pkgbuild_value '${source[*]}')" "source"
grep -q '^package_atenia-session() {' "${PKGBUILD}" || fail "the PKGBUILD has no package_atenia-session()"

t "the run-time dependencies are the package's, not the build machine's"
# makepkg checks a top-level depends=() on the build machine, which has no
# desktop; the package function's depends=() is what pacman resolves.
assert_eq "" "$(pkgbuild_value '${depends[*]:-}')" "top-level depends"
# The words between "    depends=(" and its closing "    )".
depends="$(sed -n '/^    depends=($/,/^    )$/p' "${PKGBUILD}" | sed '1d;$d' | tr -s ' ' '\n' | sed '/^$/d')"
assert_ne "" "${depends}" "depends=() of package_atenia-session()"
for pkg in labwc xorg-xwayland swaybg foot greetd greetd-regreet cage xdg-desktop-portal \
    xdg-desktop-portal-wlr xdg-desktop-portal-gtk pipewire wireplumber pipewire-pulse \
    noto-fonts adwaita-icon-theme adwaita-cursors dbus systemd; do
    grep -qxF "${pkg}" <<<"${depends}" || fail "atenia-session does not depend on ${pkg}"
done

t "the PKGBUILD installs every file of data/session/, each from the checkout"
while IFS= read -r line; do
    src="$(awk '{ print $3 }' <<<"${line}")"
    [[ -f "${REPO_ROOT}/${src}" ]] || fail "the PKGBUILD installs ${src}, which does not exist"
done < <(install_lines)
while IFS= read -r file; do
    rel="${file#"${REPO_ROOT}/"}"
    grep -qE "install -Dm[0-9]+ ${rel} " <<<"$(install_lines)" || fail "${rel} is not installed by the PKGBUILD"
done < <(find "${DATA}" -type f | sort)

t "scripts are installed executable, everything else is not"
while IFS= read -r line; do
    mode="$(awk '{ print $2 }' <<<"${line}")"
    src="$(awk '{ print $3 }' <<<"${line}")"
    first="$(head -c2 "${REPO_ROOT}/${src}")"
    if [[ "${first}" == "#!" ]]; then
        assert_eq "-Dm755" "${mode}" "mode of ${src}"
    else
        assert_eq "-Dm644" "${mode}" "mode of ${src}"
    fi
done < <(install_lines)

# --- greetd and ReGreet -------------------------------------------------------

GREETD="${DATA}/greetd/config.toml"
DROPIN="${DATA}/systemd/system/greetd.service.d/10-atenia.conf"

t "the vendor greetd configuration logs nobody in automatically (issue #30)"
assert_eq "[terminal] [default_session]" "$(toml_tables "${GREETD}")" "tables of config.toml"
assert_eq "" "$(grep -n 'initial_session' "${GREETD}" | grep -v '^[0-9]*:#' || true)" \
    "initial_session in config.toml"
assert_eq "greeter" "$(toml_value "${GREETD}" default_session user)" "greeter account"
assert_eq "1" "$(sed -n 's/^vt = \([0-9]*\)$/\1/p' "${GREETD}")" "virtual console"

t "the greeter is ReGreet in cage, with the package's ReGreet configuration"
cmd="$(toml_value "${GREETD}" default_session command)"
regreet_conf="$(installed data/session/greetd/regreet.toml)"
assert_ne "" "${regreet_conf}" "where regreet.toml is installed"
hiding="$(installed data/session/greetd/wayland-sessions/labwc.desktop)"
assert_eq "/usr/share/atenia/greetd/data/wayland-sessions/labwc.desktop" "${hiding}" "greeter-only session file"
assert_eq "cage -s -m last -- env XDG_DATA_DIRS=${hiding%/wayland-sessions/*}:/usr/local/share:/usr/share regreet --config ${regreet_conf}" \
    "${cmd}" "default_session command"

t "the greeter offers only the AtenIA OS session: plain labwc is hidden from it"
# ReGreet 0.5 takes the first file of each name in $XDG_DATA_DIRS/wayland-sessions
# and skips hidden ones; the VM scenario checks what the greeter shows.
hidden="${DATA}/greetd/wayland-sessions/labwc.desktop"
assert_line "${hidden}" "Hidden=true"
assert_line "${hidden}" "NoDisplay=true"
assert_eq "labwc.desktop" "$(find "${DATA}/greetd/wayland-sessions" -type f -printf '%f\n')" \
    "files of the greeter's session directory"

t "the package's drop-in starts greetd with the vendor configuration"
assert_eq "/usr/lib/systemd/system/greetd.service.d/10-atenia.conf" \
    "$(installed data/session/systemd/system/greetd.service.d/10-atenia.conf)" "drop-in path"
assert_eq "ExecStart=|ExecStart=/usr/bin/greetd --config $(installed data/session/greetd/config.toml)" \
    "$(grep '^ExecStart=' "${DROPIN}" | paste -sd'|')" "ExecStart= lines (cleared first)"

t "ReGreet's commands are reboot and power off, nothing else"
assert_eq "[GTK] [commands] [appearance]" "$(toml_tables "${DATA}/greetd/regreet.toml")" "tables of regreet.toml"
assert_eq 'reboot = ["systemctl", "reboot"]|poweroff = ["systemctl", "poweroff"]' \
    "$(sed -n '/^\[commands\]/,/^\[/{/^[a-z]/p}' "${DATA}/greetd/regreet.toml" | paste -sd'|')" "commands"

# --- the session file, the target and the units -------------------------------

t "the Wayland session file runs the launcher the package installs"
desktop="${DATA}/atenia.desktop"
assert_eq "/usr/share/wayland-sessions/atenia.desktop" "$(installed data/session/atenia.desktop)" \
    "session file path"
launcher="$(installed data/session/atenia-session)"
assert_line "${desktop}" "Exec=${launcher}"
assert_line "${desktop}" "TryExec=${launcher}"
assert_line "${desktop}" "Type=Application"
# labwc's portal configuration is chosen by this name (labwc-portals.conf).
assert_line "${desktop}" "DesktopNames=labwc;wlroots"
# A hidden session file is skipped by the greeter, which would leave nothing
# to log in to (the greeter's own directory hides the plain labwc session).
assert_no_line "${desktop}" "Hidden=true"
assert_no_line "${desktop}" "NoDisplay=true"
assert_eq "atenia.desktop" "$(basename "$(installed data/session/atenia.desktop)")" "session file name"
assert_ne "$(basename "$(installed data/session/atenia.desktop)")" \
    "$(basename "$(installed data/session/greetd/wayland-sessions/labwc.desktop)")" \
    "name of the hiding file (it must never shadow the AtenIA OS session)"
if command -v desktop-file-validate >/dev/null 2>&1; then
    run desktop-file-validate "${desktop}" "${DATA}/greetd/wayland-sessions/labwc.desktop"
    # DesktopNames is the session-file key display managers read (labwc's own
    # labwc.desktop has it); desktop-file-validate only knows application
    # entries and calls it an error. Any other message fails.
    others="$(printf '%s%s' "${RUN_OUT}" "${RUN_ERR}" |
        grep -v 'atenia.desktop: error: file contains key "DesktopNames" in group "Desktop Entry", but keys extending the format should start with "X-"' || true)"
    assert_eq "" "${others}" "desktop-file-validate messages"
else
    skip "desktop-file-validate is not installed"
fi

t "atenia-session.target is bound to the graphical session and pulls in its services"
target="${DATA}/systemd/user/atenia-session.target"
assert_line "${target}" "BindsTo=graphical-session.target"
assert_line "${target}" "After=graphical-session-pre.target"
wants="$(sed -n 's/^Wants=//p' "${target}" | tr ' ' '\n' | sort | paste -sd' ')"
assert_eq "atenia-background.service atenia-routerd.service atenia-taskd.service graphical-session-pre.target pipewire-pulse.service pipewire.service wireplumber.service xdg-desktop-portal.service" \
    "${wants}" "Wants="
# The AtenIA services it wants are the user units of the repository (ADR-0003,
# ADR-0008), so a misspelt name, which systemd would ignore, fails here.
for unit in ${wants}; do
    [[ "${unit}" == atenia-* ]] || continue
    [[ -f "${DATA}/systemd/user/${unit}" || -f "${REPO_ROOT}/data/systemd/user/${unit}" ]] ||
        fail "atenia-session.target wants ${unit}, which is not a user unit of the repository"
done
assert_eq "/usr/lib/systemd/user/atenia-session.target" \
    "$(installed data/session/systemd/user/atenia-session.target)" "target path"

t "the background runs only within the graphical session"
bg="${DATA}/systemd/user/atenia-background.service"
assert_line "${bg}" "PartOf=graphical-session.target"
assert_line "${bg}" "After=graphical-session.target"
assert_contains "$(sed -n 's/^ExecStart=//p' "${bg}")" "/usr/bin/swaybg --mode solid_color --color #" "ExecStart="

t "the session's user units have no [Install] section (the target lists them)"
for unit in "${DATA}"/systemd/user/*; do
    assert_eq "" "$(grep -n '^\[Install\]' "${unit}" || true)" "[Install] in ${unit##*/}"
done

# --- labwc ----------------------------------------------------------------------

t "labwc's vendor files go into the directory the launcher adds to XDG_CONFIG_DIRS"
vendor_xdg="$(sed -n 's/^readonly VENDOR_XDG=\(.*\)$/\1/p' "${DATA}/atenia-session")"
assert_eq "/usr/share/atenia/xdg" "${vendor_xdg}" "VENDOR_XDG"
for file in rc.xml environment autostart shutdown; do
    assert_eq "${vendor_xdg}/labwc/${file}" "$(installed "data/session/labwc/${file}")" "${file}"
done

t "rc.xml is well-formed and keeps labwc's default key bindings"
if command -v xmllint >/dev/null 2>&1; then
    run xmllint --noout "${DATA}/labwc/rc.xml"
    assert_eq 0 "${RUN_STATUS}" "xmllint (${RUN_ERR})"
else
    skip "xmllint is not installed (it is in the dev container)"
fi
assert_contains "$(cat "${DATA}/labwc/rc.xml")" "<default />" "rc.xml"
assert_contains "$(cat "${DATA}/labwc/rc.xml")" '<action name="Execute" command="foot" />' "rc.xml"

t "Ctrl+Alt+T and Super+Return open the terminal (the VM scenarios press Ctrl+Alt+T)"
if command -v xmllint >/dev/null 2>&1; then
    for key in C-A-t W-Return; do
        run xmllint --xpath "string(/labwc_config/keyboard/keybind[@key='${key}']/action[@name='Execute']/@command)" \
            "${DATA}/labwc/rc.xml"
        assert_eq "foot" "${RUN_OUT}" "command bound to ${key}"
        run xmllint --xpath "count(/labwc_config/keyboard/keybind[@key='${key}'])" "${DATA}/labwc/rc.xml"
        assert_eq "1" "${RUN_OUT}" "bindings of ${key}"
    done
else
    skip "xmllint is not installed (it is in the dev container)"
fi

# A fake bin directory whose programs log their arguments (and, for labwc,
# the environment the launcher gives it) to ${WORK}/calls.
FAKE="${WORK}/bin"
mkdir -p "${FAKE}"
for prog in labwc dbus-update-activation-environment systemctl; do
    printf '#!/bin/sh\nprintf "%%s %%s\\n" "%s" "$*" >>"%s/calls"\n' "${prog}" "${WORK}" >"${FAKE}/${prog}"
done
cat >>"${FAKE}/labwc" <<EOF
printf 'XDG_CONFIG_DIRS=%s\nXDG_CURRENT_DESKTOP=%s\nXDG_SESSION_TYPE=%s\nXDG_SESSION_DESKTOP=%s\n' \
    "\${XDG_CONFIG_DIRS}" "\${XDG_CURRENT_DESKTOP}" "\${XDG_SESSION_TYPE}" "\${XDG_SESSION_DESKTOP}" >>"${WORK}/calls"
EOF
chmod +x "${FAKE}"/*

# launch [VAR=value...]: run the session launcher in an otherwise empty
# environment with the fakes first on PATH.
launch() {
    : >"${WORK}/calls"
    run env -i PATH="${FAKE}:/usr/bin:/bin" "$@" bash "${DATA}/atenia-session"
}

t "the launcher starts labwc with merged configuration and the vendor directory last"
launch
assert_eq 0 "${RUN_STATUS}" "exit status (${RUN_ERR})"
assert_eq "labwc --merge-config|XDG_CONFIG_DIRS=/etc/xdg:/usr/share/atenia/xdg|XDG_CURRENT_DESKTOP=labwc:wlroots|XDG_SESSION_TYPE=wayland|XDG_SESSION_DESKTOP=atenia" \
    "$(paste -sd'|' "${WORK}/calls")" "what labwc got"

t "the launcher keeps the administrator's XDG_CONFIG_DIRS first and adds the vendor directory once"
launch XDG_CONFIG_DIRS=/etc/xdg:/opt/site/xdg
assert_contains "$(cat "${WORK}/calls")" "XDG_CONFIG_DIRS=/etc/xdg:/opt/site/xdg:/usr/share/atenia/xdg" "XDG_CONFIG_DIRS"
launch XDG_CONFIG_DIRS=/etc/xdg:/usr/share/atenia/xdg
assert_contains "$(cat "${WORK}/calls")" "XDG_CONFIG_DIRS=/etc/xdg:/usr/share/atenia/xdg
" "XDG_CONFIG_DIRS already holding it"

t "the launcher keeps what the greeter set from the session file"
launch XDG_CURRENT_DESKTOP=labwc:wlroots:Extra XDG_SESSION_DESKTOP=other
assert_contains "$(cat "${WORK}/calls")" "XDG_CURRENT_DESKTOP=labwc:wlroots:Extra" "XDG_CURRENT_DESKTOP"
assert_contains "$(cat "${WORK}/calls")" "XDG_SESSION_DESKTOP=other" "XDG_SESSION_DESKTOP"

t "the session is Wayland even when greetd calls it a tty session (initial session)"
launch XDG_SESSION_TYPE=tty
assert_contains "$(cat "${WORK}/calls")" "XDG_SESSION_TYPE=wayland" "XDG_SESSION_TYPE"

t "an empty XDG_CONFIG_DIRS means the XDG default, /etc/xdg, before the vendor directory"
# The XDG Base Directory specification treats empty like unset; without the
# default, labwc would skip the administrator's /etc/xdg.
launch XDG_CONFIG_DIRS=
assert_contains "$(cat "${WORK}/calls")" "XDG_CONFIG_DIRS=/etc/xdg:/usr/share/atenia/xdg
" "XDG_CONFIG_DIRS"

t "a directory that only starts with the vendor path does not count as the vendor directory"
launch XDG_CONFIG_DIRS=/etc/xdg:/usr/share/atenia/xdg-old
assert_contains "$(cat "${WORK}/calls")" "XDG_CONFIG_DIRS=/etc/xdg:/usr/share/atenia/xdg-old:/usr/share/atenia/xdg
" "XDG_CONFIG_DIRS"
launch XDG_CONFIG_DIRS=/usr/share/atenia/xdg/sub:/etc/xdg
assert_contains "$(cat "${WORK}/calls")" "XDG_CONFIG_DIRS=/usr/share/atenia/xdg/sub:/etc/xdg:/usr/share/atenia/xdg
" "XDG_CONFIG_DIRS"

t "the launcher becomes labwc, so greetd's session lasts exactly as long as the compositor"
# greetd ends the session when the process it started exits; with exec, that
# process is labwc itself and labwc's exit status is the session's.
EXEC_FAKE="${WORK}/exec-bin"
mkdir -p "${EXEC_FAKE}"
printf '#!/bin/sh\necho "labwc=$$"\nexit 7\n' >"${EXEC_FAKE}/labwc"
chmod +x "${EXEC_FAKE}/labwc"
run env -i PATH="${EXEC_FAKE}:/usr/bin:/bin" bash -c 'echo "launcher=$$"; exec bash "$1"' _ "${DATA}/atenia-session"
assert_eq 7 "${RUN_STATUS}" "exit status (labwc's)"
launcher_pid="$(sed -n 's/^launcher=//p' <<<"${RUN_OUT}")"
assert_ne "" "${launcher_pid}" "launcher PID (${RUN_OUT})"
assert_eq "labwc=${launcher_pid}" "$(grep '^labwc=' <<<"${RUN_OUT}")" "PID labwc ran with"

t "the launcher fails when labwc is missing"
# A missing compositor is an error greetd sees, not a silent empty session.
run env -i PATH="${WORK}/empty-path" /bin/bash "${DATA}/atenia-session"
assert_ne 0 "${RUN_STATUS}" "exit status without labwc on PATH"

t "autostart imports the Wayland environment, then starts atenia-session.target without waiting"
: >"${WORK}/calls"
run env -i PATH="${FAKE}:/usr/bin:/bin" sh "${DATA}/labwc/autostart"
assert_eq 0 "${RUN_STATUS}" "exit status (${RUN_ERR})"
assert_eq "dbus-update-activation-environment --systemd WAYLAND_DISPLAY XDG_CURRENT_DESKTOP|systemctl --user --no-block start atenia-session.target" \
    "$(paste -sd'|' "${WORK}/calls")" "commands, in order"

t "shutdown stops graphical-session.target, which takes atenia-session.target with it"
: >"${WORK}/calls"
run env -i PATH="${FAKE}:/usr/bin:/bin" sh "${DATA}/labwc/shutdown"
assert_eq 0 "${RUN_STATUS}" "exit status (${RUN_ERR})"
assert_eq "systemctl --user stop graphical-session.target" "$(cat "${WORK}/calls")" "commands"

finish
