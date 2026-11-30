#!/usr/bin/env bash
# Tests of the archiso profile (iso/) and of scripts/build-iso.sh that need
# neither root, nor network, nor a built ISO: the pinned archive date, the
# staged profile, branding, the serial console, the VM guest services, and the
# licence rules for archiso's releng profile (ADR-0010).
#
# Usage: tests/iso/profile.test.sh   (on the host or in the dev container)
#
# tests/iso/image.test.sh checks a built ISO; see iso/README.md.

# Single-quoted strings with '$' are meant literally (pacman's $repo/$arch).
# shellcheck disable=SC2016

set -euo pipefail

# shellcheck source=tests/dev/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../dev/lib.sh"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

ISO="${REPO_ROOT}/iso"
DOCKERFILE="${REPO_ROOT}/tools/dev-container/Dockerfile"
DATE="$(sed -n 's/^ARG ARCHIVE_DATE=//p' "${DOCKERFILE}")"
URL="https://archive.archlinux.org/repos/${DATE}/\$repo/os/\$arch"

# make_fixture <dir>: a checkout with only what build-iso.sh reads.
make_fixture() {
    local dir="$1"
    mkdir -p "${dir}/scripts" "${dir}/tools/dev-container"
    cp "${REPO_ROOT}/scripts/build-iso.sh" "${dir}/scripts/"
    cp "${DOCKERFILE}" "${dir}/tools/dev-container/"
    cp -R "${ISO}" "${dir}/iso"
}

# stage <checkout> <dest>: run that checkout's build-iso.sh --stage.
stage() {
    run env -u ATENIA_ISO_WORK_DIR bash "$1/scripts/build-iso.sh" --stage "$2"
}

# --- the pinned archive date ------------------------------------------------

t "the Dockerfile pins one archive date (the one source of truth)"
assert_eq 1 "$(grep -c '^ARG ARCHIVE_DATE=' "${DOCKERFILE}")" "ARCHIVE_DATE lines"
[[ "${DATE}" =~ ^[0-9]{4}/[0-9]{2}/[0-9]{2}$ ]] || fail "ARCHIVE_DATE is '${DATE}'"

t "iso/ holds no second copy of an archive date"
copies="$(grep -rnE '[0-9]{4}/[0-9]{2}/[0-9]{2}|archive\.archlinux\.org/repos/[0-9]' "${ISO}" || true)"
assert_eq "" "${copies}" "dates in iso/"

t "staging writes the pinned date into the build's pacman.conf, and only it"
stage "${REPO_ROOT}" "${WORK}/staged"
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
conf="${WORK}/staged/pacman.conf"
assert_eq "[core]|[extra]|[atenia]|" "$(grep '^\[' "${conf}" | grep -v '^\[options\]' | tr '\n' '|')" \
    "repositories"
assert_eq "Server = ${URL}|Server = ${URL}|Server = file://${REPO_ROOT}/out/repo|" \
    "$(grep -E '^(Server|Include)' "${conf}" | tr '\n' '|')" "repository servers"
assert_line "${conf}" "CacheDir    = /work/pkg/${DATE//\//-}"
assert_line "${conf}" "GPGDir      = /work/gnupg"
assert_line "${conf}" "SigLevel    = Required DatabaseOptional"

t "the build accepts [atenia] only with a signed database and signed packages"
assert_eq "SigLevel    = Required" \
    "$(sed -n '/^\[atenia\]$/,/^\[/p' "${conf}" | grep '^SigLevel')" "SigLevel of [atenia]"
if command -v pacman-conf >/dev/null 2>&1; then
    # pacman-conf insists that GPGDir exists; /work/gnupg is made by the build.
    mkdir -p "${WORK}/gnupg"
    sed "s|^GPGDir .*\$|GPGDir = ${WORK}/gnupg|" "${conf}" >"${WORK}/pacman-conf-check.conf"
    assert_eq "file://${REPO_ROOT}/out/repo" \
        "$(pacman-conf --config "${WORK}/pacman-conf-check.conf" --repo atenia Server 2>&1)" \
        "[atenia] server, read by pacman-conf"
    assert_eq "PackageRequired|PackageTrustedOnly|DatabaseRequired|DatabaseTrustedOnly|" \
        "$(pacman-conf --config "${WORK}/pacman-conf-check.conf" --repo atenia SigLevel 2>&1 | tr '\n' '|')" \
        "SigLevel of [atenia], read by pacman-conf"
else
    skip "pacman-conf is not installed (it is in the dev container)"
fi

t "the live system has [atenia] on the medium, with signatures required, after Arch's repositories"
live="${ISO}/airootfs/etc/pacman.conf"
assert_eq "[options]|[core]|[extra]|[atenia]|" "$(grep '^\[' "${live}" | tr '\n' '|')" "sections"
assert_eq "Include = /etc/pacman.d/mirrorlist|Include = /etc/pacman.d/mirrorlist|Server = file:///usr/share/atenia-repo|" \
    "$(grep -E '^(Server|Include)' "${live}" | tr '\n' '|')" "repository servers"
assert_eq "SigLevel    = Required" \
    "$(sed -n '/^\[atenia\]$/,/^\[/p' "${live}" | grep '^SigLevel')" "SigLevel of [atenia]"
assert_line "${live}" "SigLevel    = Required DatabaseOptional"
assert_eq "/usr/share/atenia-repo" \
    "/$(sed -n 's/^readonly LIVE_REPO_DIR="\(.*\)"$/\1/p' "${REPO_ROOT}/scripts/build-iso.sh")" \
    "where build-iso.sh puts the repository"
if command -v pacman-conf >/dev/null 2>&1; then
    assert_eq "PackageRequired|PackageTrustedOnly|DatabaseRequired|DatabaseTrustedOnly|" \
        "$(pacman-conf --config "${live}" --repo atenia SigLevel 2>&1 | tr '\n' '|')" \
        "SigLevel of [atenia], read by pacman-conf"
fi

t "the live system installs the [atenia] packages and its keyring"
for pkg in atenia-common atenia-keyring atenia-capd atenia-taskd atenia-routerd atenia-agent atenia-agent-testkit atenia-llm atenia-llama-server atenia-session wayland-utils polkit; do
    grep -qxF "${pkg}" "${ISO}/packages.x86_64" || fail "${pkg} is not in packages.x86_64"
done

t "the live system does not install the router's mock provider (atenia-routerd-testkit)"
# Only a test installs it, from the medium's repository (T044).
assert_eq "" "$(grep -E '^[[:space:]]*atenia-routerd-testkit[[:space:]]*$' "${ISO}/packages.x86_64" || true)" \
    "atenia-routerd-testkit in packages.x86_64"

t "staging writes the same date into the live system's mirror list"
mirrors="${WORK}/staged/airootfs/etc/pacman.d/mirrorlist"
assert_eq "Server = ${URL}|" "$(grep -vE '^(#|$)' "${mirrors}" | tr '\n' '|')" "mirror list"

t "staging leaves no placeholder and keeps every other file as it is"
assert_eq "" "$(grep -rl '@[A-Z_]*@' "${WORK}/staged" || true)" "files with placeholders"
assert_eq "" "$(diff -r -x pacman.conf -x mirrorlist "${ISO}" "${WORK}/staged" || true)" \
    "differences besides the templates"

t "a new date in the Dockerfile moves the ISO with it"
make_fixture "${WORK}/moved"
sed -i 's|^ARG ARCHIVE_DATE=.*$|ARG ARCHIVE_DATE=2030/01/31|' \
    "${WORK}/moved/tools/dev-container/Dockerfile"
stage "${WORK}/moved" "${WORK}/moved-staged"
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
assert_eq 2 "$(grep -c '^Server = https://archive.archlinux.org/repos/2030/01/31/\$repo/os/\$arch$' \
    "${WORK}/moved-staged/pacman.conf")" "servers with the new date"
assert_line "${WORK}/moved-staged/airootfs/etc/pacman.d/mirrorlist" \
    'Server = https://archive.archlinux.org/repos/2030/01/31/$repo/os/$arch'

for bad in "2026-11-22" "2026/13/01" "latest" ""; do
    t "archive date '${bad}' is rejected"
    make_fixture "${WORK}/bad"
    sed -i "s|^ARG ARCHIVE_DATE=.*\$|ARG ARCHIVE_DATE=${bad}|" "${WORK}/bad/tools/dev-container/Dockerfile"
    stage "${WORK}/bad" "${WORK}/bad-staged"
    assert_ne 0 "${RUN_STATUS}" "exit status"
    assert_contains "${RUN_ERR}" "must be YYYY/MM/DD" "stderr"
    rm -rf "${WORK}/bad" "${WORK}/bad-staged"
done

t "a second ARCHIVE_DATE in the Dockerfile is rejected"
make_fixture "${WORK}/two"
printf 'ARG ARCHIVE_DATE=2030/01/31\n' >>"${WORK}/two/tools/dev-container/Dockerfile"
stage "${WORK}/two" "${WORK}/two-staged"
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "exactly once, found 2" "stderr"

t "a symbolic link in iso/ is rejected (Windows checkouts cannot keep it)"
make_fixture "${WORK}/link"
ln -s /usr/lib/os-release "${WORK}/link/iso/airootfs/etc/link"
stage "${WORK}/link" "${WORK}/link-staged"
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "must not contain symbolic links" "stderr"

t "staging takes the work directory from ATENIA_ISO_WORK_DIR"
run env ATENIA_ISO_WORK_DIR=/var/tmp/atenia-work \
    bash "${REPO_ROOT}/scripts/build-iso.sh" --stage "${WORK}/staged-work"
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
assert_line "${WORK}/staged-work/pacman.conf" "CacheDir    = /var/tmp/atenia-work/pkg/${DATE//\//-}"

t "staging refuses a work directory that pacman.conf cannot hold, and writes nothing"
for bad in "/work dir" "/a&b" "/a|b" "work"; do
    run env ATENIA_ISO_WORK_DIR="${bad}" \
        bash "${REPO_ROOT}/scripts/build-iso.sh" --stage "${WORK}/staged-bad"
    assert_ne 0 "${RUN_STATUS}" "exit status for '${bad}'"
    assert_contains "${RUN_ERR}" "ATENIA_ISO_WORK_DIR must be an absolute path" "stderr for '${bad}'"
    [[ ! -e "${WORK}/staged-bad" ]] || fail "staging wrote ${WORK}/staged-bad for '${bad}'"
done

t "stage_profile itself refuses a cache directory pacman.conf cannot hold"
run bash -c 'source "$1/scripts/build-iso.sh" && stage_profile "$1" "$2" 2026/01/01 "/a b" /repo /gnupg' \
    _ "${REPO_ROOT}" "${WORK}/staged-cache"
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "the package cache directory must be an absolute path" "stderr"
[[ ! -e "${WORK}/staged-cache" ]] || fail "stage_profile wrote ${WORK}/staged-cache"

t "stage_profile itself refuses a repository or keyring directory pacman.conf cannot hold"
for args in "/a&b /gnupg" "/repo /a|b"; do
    # shellcheck disable=SC2086 # two words on purpose
    run bash -c 'source "$1/scripts/build-iso.sh" && stage_profile "$1" "$2" 2026/01/01 /cache "$3" "$4"' \
        _ "${REPO_ROOT}" "${WORK}/staged-repo" ${args}
    assert_ne 0 "${RUN_STATUS}" "exit status for ${args}"
    assert_contains "${RUN_ERR}" "must be an absolute path" "stderr for ${args}"
    [[ ! -e "${WORK}/staged-repo" ]] || fail "stage_profile wrote ${WORK}/staged-repo"
done

t "staging refuses a work directory that is /, has a .. component or is the checkout (#21)"
for bad in "/" "/var/../tmp" "/var/./tmp" "${REPO_ROOT}" "${REPO_ROOT}/work"; do
    run env ATENIA_ISO_WORK_DIR="${bad}" \
        bash "${REPO_ROOT}/scripts/build-iso.sh" --stage "${WORK}/staged-bad"
    assert_ne 0 "${RUN_STATUS}" "exit status for '${bad}'"
    assert_contains "${RUN_ERR}" "ATENIA_ISO_WORK_DIR must" "stderr for '${bad}'"
    [[ ! -e "${WORK}/staged-bad" ]] || fail "staging wrote ${WORK}/staged-bad for '${bad}'"
done

t "staging refuses a directory that is not empty"
stage "${REPO_ROOT}" "${WORK}/staged"
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "is not empty" "stderr"

t "a build outside the dev container stops before touching anything"
run env -u ATENIA_DEV_CONTAINER bash "${REPO_ROOT}/scripts/build-iso.sh"
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "scripts/dev.sh iso" "stderr"

t "a build as a user other than root stops with a clear message"
if ((EUID == 0)); then
    skip "running as root"
else
    run env ATENIA_DEV_CONTAINER=1 bash "${REPO_ROOT}/scripts/build-iso.sh"
    assert_ne 0 "${RUN_STATUS}" "exit status"
    assert_contains "${RUN_ERR}" "needs root" "stderr"
fi

t "unknown arguments exit 2 with usage"
run bash "${REPO_ROOT}/scripts/build-iso.sh" --frobnicate
assert_eq 2 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "Usage:" "stderr"

# --- SOURCE_DATE_EPOCH ------------------------------------------------------

# epoch <checkout> [env...]: source_date_epoch of that checkout's script.
epoch() {
    local checkout="$1"
    shift
    run env -u SOURCE_DATE_EPOCH "$@" bash -c \
        'source "$1/scripts/build-iso.sh" && source_date_epoch "$1"' _ "${checkout}"
}

t "SOURCE_DATE_EPOCH from the caller is used as given"
epoch "${WORK}/moved" SOURCE_DATE_EPOCH=1700000000
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq 1700000000 "${RUN_OUT}" "epoch"

t "a SOURCE_DATE_EPOCH that is not a number is rejected"
epoch "${WORK}/moved" SOURCE_DATE_EPOCH=yesterday
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "must be a number of seconds" "stderr"

t "without SOURCE_DATE_EPOCH the commit time of HEAD is used"
git -C "${WORK}/moved" init -q
git -C "${WORK}/moved" add -A
GIT_AUTHOR_DATE="@1600000000 +0000" GIT_COMMITTER_DATE="@1600000000 +0000" \
    git -C "${WORK}/moved" -c user.name=test -c user.email=test@example.invalid \
    commit -q -m fixture
epoch "${WORK}/moved"
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq 1600000000 "${RUN_OUT}" "epoch"
assert_eq "" "${RUN_ERR}" "stderr"

t "without either, the build warns that it cannot be rebuilt"
epoch "${WORK}/two"
assert_eq 0 "${RUN_STATUS}" "exit status"
[[ "${RUN_OUT}" =~ ^[0-9]+$ ]] || fail "epoch is '${RUN_OUT}'"
assert_contains "${RUN_ERR}" "cannot be rebuilt" "stderr"

# --- profile definition -----------------------------------------------------

t "profiledef.sh names AtenIA OS and boots with BIOS and UEFI"
profile="$(SOURCE_DATE_EPOCH=1700000000 bash -c '
    set -euo pipefail
    declare -A file_permissions
    source "$1/profiledef.sh"
    printf "%s|" "${iso_name}" "${iso_label}" "${iso_version}" "${install_dir}" \
        "${arch}" "${buildmodes[*]}" "${bootmodes[*]}"' _ "${ISO}")"
assert_eq "atenia|ATENIA_202311|2023.11.14|atenia|x86_64|iso|bios.syslinux uefi.systemd-boot|" \
    "${profile}" "profile values"

t "the kernel command line has the serial console, with the screen last"
params="$(SOURCE_DATE_EPOCH=0 bash -c 'declare -A file_permissions; source "$1/profiledef.sh";
    printf "%s" "${kernel_params_x86_64}"' _ "${ISO}")"
assert_contains " ${params} " " console=ttyS0,115200 " "kernel parameters"
assert_eq "console=tty0" "$(tr ' ' '\n' <<<"${params}" | grep '^console=' | tail -n1)" \
    "last console= (the one /dev/console follows)"

t "the kernel command line keeps systemd-firstboot from blocking the consoles"
# Without it the live system stops at a time zone question on the screen and
# no getty starts (found by booting the first T006 ISO).
assert_contains " ${params} " " systemd.firstboot=off " "kernel parameters"

t "every boot entry passes the kernel parameters"
for entry in "${ISO}/syslinux/syslinux.cfg" "${ISO}"/efiboot/loader/entries/*.conf; do
    kernels="$(grep -ciE '^[[:space:]]*(linux|LINUX)[[:space:]]' "${entry}")"
    with_params="$(grep -cE '^[[:space:]]*(APPEND|options)[[:space:]].*%KERNEL_PARAMS%' "${entry}")"
    assert_eq "${kernels}" "${with_params}" "kernels with %KERNEL_PARAMS% in ${entry##*/}"
done

t "the boot CD-ROM is not handed to systemd-loop@ (failed on every UEFI boot)"
# systemd's rule is in 99-systemd.rules; ours must sort before it and clear
# the property that rule matches.
rule="${ISO}/airootfs/etc/udev/rules.d/98-atenia-live-no-cdrom-loop.rules"
if [[ -f "${rule}" ]]; then
    [[ "${rule##*/}" < "99-systemd.rules" ]] || fail "${rule##*/} sorts after 99-systemd.rules"
    assert_contains "$(cat "${rule}")" 'ENV{ID_PART_GPT_AUTO_ROOT_DISK_NEEDS_LOOP}=""' "udev rule"
else
    fail "${rule} is missing"
fi

t "the serial console logs root in, and no other console does"
assert_contains "$(cat "${ISO}/airootfs/etc/systemd/system/serial-getty@ttyS0.service.d/autologin.conf")" \
    "--autologin root" "serial getty drop-in"
# tty1 belongs to greetd (greetd.service conflicts with getty@tty1.service).
assert_eq "airootfs/etc/systemd/system/serial-getty@ttyS0.service.d/autologin.conf" \
    "$(grep -rl -- '--autologin' "${ISO}/airootfs" | sed "s|^${ISO}/||" | sort | paste -sd' ')" \
    "files that log someone in on a console"

# --- identity and branding --------------------------------------------------

t "os-release says AtenIA OS, like Arch"
osr="$(env -i bash -c 'source "$1"; printf "%s|%s|%s" "${NAME}" "${ID}" "${ID_LIKE}"' \
    _ "${ISO}/airootfs/etc/os-release")"
assert_eq "AtenIA OS|atenia|arch" "${osr}" "NAME|ID|ID_LIKE"
assert_contains "$(cat "${ISO}/airootfs/etc/os-release")" "/atenia-os/issues" "BUG_REPORT_URL"

t "boot menus, issue and hostname carry our name and not Arch's"
for file in syslinux/syslinux.cfg efiboot/loader/entries/01-atenia-live.conf \
    airootfs/etc/issue airootfs/etc/hostname; do
    text="$(cat "${ISO}/${file}")"
    assert_not_contains "${text,,}" "arch linux" "${file}"
    assert_not_contains "${text,,}" "archlinux" "${file}"
done
assert_contains "$(cat "${ISO}/syslinux/syslinux.cfg")" "AtenIA OS" "syslinux.cfg"
assert_contains "$(cat "${ISO}/efiboot/loader/entries/01-atenia-live.conf")" "AtenIA OS" "boot entry"

t "no artwork in the profile (the releng splash is the Arch logo)"
assert_eq "" "$(find "${ISO}" -type f \( -iname '*.png' -o -iname '*.svg' -o -iname '*.jpg' \) )" \
    "image files"

# --- services ---------------------------------------------------------------

hooks_dir="${ISO}/airootfs/etc/pacman.d/hooks"
hook="${hooks_dir}/zz-atenia-enable-units.hook"
hook_path="/etc/pacman.d/hooks/zz-atenia-enable-units.hook"
# The hook's Exec is: /bin/sh -c '<script>'.
hook_script="$(sed -n "s|^Exec = /bin/sh -c '\\(.*\\)'\$|\\1|p" "${hook}")"
enabled="$(sed -n 's|^/usr/bin/systemctl enable \([^;]*\);.*$|\1|p' <<<"${hook_script}")"

t "the enable hook is the profile's only pacman hook, and it runs a shell script"
assert_eq "zz-atenia-enable-units.hook" "$(find "${hooks_dir}" -type f -printf '%f\n' | sort | paste -sd' ')" \
    "hooks in airootfs"
assert_ne "" "${hook_script}" "script of the hook's Exec = /bin/sh -c '...'"
assert_ne "" "${enabled}" "units the hook enables"

# run_hook_script <systemctl exit status>: run the hook's script with
# systemctl replaced by a fake that logs its arguments and exits with that
# status, and with the hook directory moved into the work directory.
run_hook_script() {
    local root="${WORK}/hook-root"
    rm -rf "${root}"
    mkdir -p "${root}/bin" "${root}/hooks"
    cp "${hook}" "${root}/hooks/"
    printf '#!/bin/sh\nprintf "%%s\\n" "$*" >"%s/systemctl.log"\nexit %s\n' "${root}" "$1" \
        >"${root}/bin/systemctl"
    chmod +x "${root}/bin/systemctl"
    local script="${hook_script//\/usr\/bin\/systemctl/${root}/bin/systemctl}"
    script="${script//\/etc\/pacman.d\/hooks\//${root}/hooks/}"
    run sh -c "${script}"
}

t "the enable hook enables the live services and then deletes itself"
assert_contains "${hook_script}" "rm -f -- ${hook_path};" "hook script"
run_hook_script 0
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
assert_eq "enable ${enabled}" "$(cat "${WORK}/hook-root/systemctl.log" 2>/dev/null)" "systemctl arguments"
[[ ! -e "${WORK}/hook-root/hooks/zz-atenia-enable-units.hook" ]] || fail "the hook is still there"

t "the enable hook deletes itself and reports the failure when systemctl fails"
run_hook_script 3
assert_eq 3 "${RUN_STATUS}" "exit status"
[[ ! -e "${WORK}/hook-root/hooks/zz-atenia-enable-units.hook" ]] || fail "the hook is still there"

t "the keyring service runs on its own tmpfs, kept out of swap"
keyring="${ISO}/airootfs/etc/systemd/system/atenia-pacman-keyring.service"
gnupg_mount="${ISO}/airootfs/etc/systemd/system/etc-pacman.d-gnupg.mount"
assert_line "${keyring}" "RequiresMountsFor=/etc/pacman.d/gnupg"
assert_line "${keyring}" "ExecStart=/usr/bin/pacman-key --init"
assert_line "${keyring}" "ExecStart=/usr/bin/pacman-key --populate archlinux"
assert_eq "--init|--populate archlinux|--populate atenia|" \
    "$(sed -n 's|^ExecStart=/usr/bin/pacman-key ||p' "${keyring}" | tr '\n' '|')" \
    "pacman-key steps, in order (the atenia key from the atenia-keyring package)"
assert_line "${gnupg_mount}" "Where=/etc/pacman.d/gnupg"
assert_line "${gnupg_mount}" "Type=tmpfs"
assert_contains ",$(sed -n 's/^Options=//p' "${gnupg_mount}")," ",noswap," "mount options"
if command -v systemd-escape >/dev/null 2>&1; then
    assert_eq "${gnupg_mount##*/}" "$(systemd-escape --path --suffix=mount /etc/pacman.d/gnupg)" \
        "mount unit name for its Where="
else
    skip "systemd-escape is not available to check the mount unit's name"
fi

for pkg in qemu-guest-agent spice-vdagent virtualbox-guest-utils open-vm-tools; do
    t "VM guest package ${pkg} is on the medium"
    grep -qxF "${pkg}" "${ISO}/packages.x86_64" || fail "${pkg} is not in packages.x86_64"
done

# unit|condition(s) that must guard it
for spec in "vboxservice.service|oracle" "vmtoolsd.service|vmware" \
    "vmware-vmblock-fuse.service|vmware" "qemu-guest-agent.service||qemu |kvm" \
    "spice-vdagentd.service||qemu |kvm" "spice-vdagentd.socket||qemu |kvm"; do
    unit="${spec%%|*}"
    want="${spec#*|}"
    t "${unit} starts only under ${want}"
    dropin="${ISO}/airootfs/etc/systemd/system/${unit}.d/10-atenia-virt.conf"
    if [[ ! -f "${dropin}" ]]; then
        fail "${dropin} is missing"
        continue
    fi
    assert_eq "${want}" "$(sed -n 's/^ConditionVirtualization=//p' "${dropin}" | paste -sd' ')" \
        "conditions"
done

t "the hook enables the VirtualBox and VMware services and no udev-started one"
for unit in vboxservice.service vmtoolsd.service vmware-vmblock-fuse.service atenia-pacman-keyring.service; do
    assert_contains " ${enabled} " " ${unit} " "enabled units"
done
for unit in qemu-guest-agent.service spice-vdagentd.service spice-vdagentd.socket; do
    assert_not_contains " ${enabled} " " ${unit} " "enabled units"
done

t "every enabled unit has a VM condition or belongs to the base system"
for unit in ${enabled}; do
    case "${unit}" in
        atenia-pacman-keyring.service | greetd.service | systemd-*.service) ;;
        *)
            [[ -f "${ISO}/airootfs/etc/systemd/system/${unit}.d/10-atenia-virt.conf" ]] ||
                fail "${unit} is enabled without a VM condition"
            ;;
    esac
done

# --- the graphical session of the live medium (T028) -------------------------

LIVE_GREETD="${ISO}/airootfs/etc/greetd/atenia-live.toml"
VENDOR_GREETD="${REPO_ROOT}/data/session/greetd/config.toml"
LIVE_DROPIN="${ISO}/airootfs/etc/systemd/system/greetd.service.d/20-atenia-live.conf"

# toml_key <file> <table> <key>: the raw value of `key = value` in [table].
toml_key() {
    awk -v want="[$2]" -v key="$3" '
        /^[[:space:]]*\[/ { gsub(/[[:space:]]/, ""); table = $0; next }
        table == want && $0 ~ "^[[:space:]]*" key "[[:space:]]*=" {
            sub(/^[^=]*=[[:space:]]*/, ""); print; exit
        }' "$1"
}

t "the enable hook enables greetd, the display manager"
assert_contains " ${enabled} " " greetd.service " "enabled units"

t "the live greetd configuration is the package's plus an initial session for live"
assert_eq "[terminal] [default_session] [initial_session]" \
    "$(sed -n 's/^\(\[[a-z_]*\]\)$/\1/p' "${LIVE_GREETD}" | paste -sd' ')" "tables of atenia-live.toml"
for spec in terminal:vt default_session:command default_session:user; do
    assert_eq "$(toml_key "${VENDOR_GREETD}" "${spec%%:*}" "${spec#*:}")" \
        "$(toml_key "${LIVE_GREETD}" "${spec%%:*}" "${spec#*:}")" "${spec} (same as data/session/greetd/config.toml)"
done
assert_eq '"live"' "$(toml_key "${LIVE_GREETD}" initial_session user)" "initial_session user (never root)"
assert_eq '"/usr/bin/atenia-session"' "$(toml_key "${LIVE_GREETD}" initial_session command)" \
    "initial_session command"
assert_eq "atenia-live.toml" "$(find "${ISO}/airootfs/etc/greetd" -type f -printf '%f\n')" "files in /etc/greetd"

t "the live drop-in replaces the package's greetd command, and sorts after its drop-in"
assert_eq "ExecStart=|ExecStart=/usr/bin/greetd --config /etc/greetd/atenia-live.toml" \
    "$(grep '^ExecStart=' "${LIVE_DROPIN}" | paste -sd'|')" "ExecStart= lines"
assert_eq "10-atenia.conf 20-atenia-live.conf" \
    "$(printf '%s\n' 20-atenia-live.conf \
        "$(basename "$(find "${REPO_ROOT}/data/session/systemd/system/greetd.service.d" -name '*.conf')")" |
        LC_ALL=C sort | paste -sd' ')" "drop-in order (the later one wins)"

t "the live account is a regular user with its own home, in no extra group"
assert_eq 'u live 1100 "AtenIA OS live session" /home/live /bin/bash' \
    "$(grep -v '^#' "${ISO}/airootfs/etc/sysusers.d/atenia-live.conf" | sed '/^$/d')" "sysusers.d line"
assert_eq "d /home/live 0700 live live -" \
    "$(grep -v '^#' "${ISO}/airootfs/etc/tmpfiles.d/atenia-live.conf" | sed '/^$/d')" "tmpfiles.d line"
assert_eq "" "$(grep -rn '\blive\b' "${ISO}/airootfs/etc/sudoers.d" "${ISO}/airootfs/etc/group" 2>/dev/null || true)" \
    "sudo rules or groups naming live"

# --- boot entries and consoles, in more detail ------------------------------

# boot_line <file> <keyword regex>: the value of the first line with that keyword.
boot_line() {
    sed -n "s/^[[:space:]]*\\($2\\)[[:space:]]\\{1,\\}//p" "$1" | head -n1
}

t "BIOS and UEFI entries load the same kernel and initramfs and find the medium the same way"
sys="${ISO}/syslinux/syslinux.cfg"
efi="${ISO}/efiboot/loader/entries/01-atenia-live.conf"
assert_eq "/%INSTALL_DIR%/boot/%ARCH%/vmlinuz-linux" "$(boot_line "${sys}" LINUX)" "syslinux kernel"
assert_eq "/%INSTALL_DIR%/boot/%ARCH%/vmlinuz-linux" "$(boot_line "${efi}" linux)" "UEFI kernel"
assert_eq "/%INSTALL_DIR%/boot/%ARCH%/initramfs-linux.img" "$(boot_line "${sys}" INITRD)" "syslinux initramfs"
assert_eq "/%INSTALL_DIR%/boot/%ARCH%/initramfs-linux.img" "$(boot_line "${efi}" initrd)" "UEFI initramfs"
assert_eq "archisobasedir=%INSTALL_DIR% archisosearchuuid=%ARCHISO_UUID% %KERNEL_PARAMS%" \
    "$(boot_line "${sys}" 'APPEND' | grep archiso)" "syslinux kernel parameters"
assert_eq "archisobasedir=%INSTALL_DIR% archisosearchuuid=%ARCHISO_UUID% %KERNEL_PARAMS%" \
    "$(boot_line "${efi}" options)" "UEFI kernel parameters"

t "the default boot entries are the AtenIA OS ones, with a timeout"
assert_line "${sys}" "DEFAULT atenia"
assert_line "${sys}" "LABEL atenia"
assert_line "${ISO}/efiboot/loader/loader.conf" "default 01-atenia-live.conf"
[[ "$(boot_line "${sys}" TIMEOUT)" =~ ^[1-9][0-9]*$ ]] || fail "syslinux has no TIMEOUT"
[[ "$(boot_line "${ISO}/efiboot/loader/loader.conf" timeout)" =~ ^[1-9][0-9]*$ ]] ||
    fail "loader.conf has no timeout (the menu would wait for a key)"

t "the BIOS menu is on the same serial port and at the same speed as the kernel console"
assert_eq "0 115200" "$(boot_line "${sys}" SERIAL)" "SERIAL directive of syslinux.cfg"

t "the autologin drop-in clears ExecStart= before it sets it"
# A service has one ExecStart= (unless it is oneshot): without the empty line
# systemd refuses the unit and no getty starts on that console.
file="${ISO}/airootfs/etc/systemd/system/serial-getty@ttyS0.service.d/autologin.conf"
assert_eq "ExecStart=|ExecStart=-/usr/bin/agetty" \
    "$(grep '^ExecStart=' "${file}" | cut -d' ' -f1 | tr '\n' '|' | sed 's/|$//')" \
    "ExecStart= lines of the serial getty drop-in"
assert_contains "$(cat "${file}")" "--autologin root" "serial getty drop-in"
assert_contains "$(cat "${file}")" " 115200," "baud rates of the serial getty (the first is the kernel console's)"

t "the initramfs has the archiso hook, after udev"
hooks_line="$(grep '^HOOKS=' "${ISO}/airootfs/etc/mkinitcpio.conf.d/archiso.conf")"
read -r -a hooks <<<"$(sed 's/^HOOKS=(//; s/)$//' <<<"${hooks_line}")"
pos() {
    local want="$1" i
    for i in "${!hooks[@]}"; do
        [[ "${hooks[i]}" == "${want}" ]] && { printf '%s\n' "${i}"; return 0; }
    done
    printf '%s\n' -1
}
(($(pos archiso) >= 0)) || fail "no archiso hook in ${hooks_line}"
(($(pos udev) >= 0 && $(pos udev) < $(pos archiso))) || fail "udev does not come before archiso"
(($(pos archiso_loop_mnt) > $(pos archiso))) || fail "archiso_loop_mnt does not come after archiso"

t "the udev rule touches only optical drives that systemd would loop"
rule_text="$(grep -v '^#' "${rule}" | tr -d '\\\n')"
assert_contains "${rule_text}" 'ENV{ID_CDROM}=="1"' "udev rule"
assert_contains "${rule_text}" 'SUBSYSTEM=="block"' "udev rule"
assert_contains "${rule_text}" 'ENV{ID_PART_GPT_AUTO_ROOT_DISK_NEEDS_LOOP}=="1"' "udev rule"

t "the udev rule is valid for udevadm"
if command -v udevadm >/dev/null 2>&1 && udevadm verify --help >/dev/null 2>&1; then
    run udevadm verify --no-style "${rule}"
    assert_eq 0 "${RUN_STATUS}" "udevadm verify (${RUN_OUT} ${RUN_ERR})"
else
    skip "udevadm verify is not available"
fi

t "every ConditionVirtualization= value is one systemd-detect-virt knows"
if command -v systemd-detect-virt >/dev/null 2>&1 && systemd-detect-virt --list >/dev/null 2>&1; then
    known=" $(systemd-detect-virt --list | tr '\n' ' ') "
    while IFS= read -r value; do
        assert_contains "${known}" " ${value#|} " "virtualization names"
    done < <(sed -n 's/^ConditionVirtualization=//p' \
        "${ISO}"/airootfs/etc/systemd/system/*.d/10-atenia-virt.conf | sort -u)
else
    skip "systemd-detect-virt --list is not available"
fi

t "packages.x86_64 has the packages BIOS and UEFI boot needs, once each"
pkgs="$(sed 's/#.*$//; s/[[:space:]]//g; /^$/d' "${ISO}/packages.x86_64")"
assert_eq "" "$(sort <<<"${pkgs}" | uniq -d)" "packages listed twice"
for pkg in base linux mkinitcpio mkinitcpio-archiso syslinux; do
    grep -qxF "${pkg}" <<<"${pkgs}" || fail "${pkg} is not in packages.x86_64"
done

t "the live system ships no password, shadow file or SSH key of its own"
for file in etc/shadow etc/gshadow etc/passwd root/.ssh/authorized_keys; do
    [[ ! -e "${ISO}/airootfs/${file}" ]] || fail "iso/airootfs/${file} is in the profile"
done

# --- licence (ADR-0010; see "Licence" in iso/README.md) ----------------------

# archiso, and its releng profile, is GPL-3.0-or-later; this repository is
# Apache-2.0. A file that names releng as the origin of its text must say so
# with an SPDX header, and no file may be a verbatim copy of a releng file.
RELENG="/usr/share/archiso/configs/releng"
RELENG_ORIGIN='from[[:space:]]+(the[[:space:]]+)?(archiso[^[:space:]]*[[:space:]]+)?[^[:alnum:][:space:]]?releng'
GPL_SPDX='SPDX-License-Identifier: GPL-3.0-or-later'

# releng_unmarked <dir>: the files under <dir> whose text names releng as its
# origin ("copied from the archiso releng profile", "from releng") and that
# do not start with the GPL-3.0-or-later SPDX header in their first five
# lines. Comment markers and line breaks are ignored, so a claim that wraps
# onto the next comment line is found too.
releng_unmarked() {
    local dir="$1" file
    while IFS= read -r -d '' file; do
        tr '\n' ' ' <"${file}" | tr -d '#' | grep -qiE "${RELENG_ORIGIN}" || continue
        head -n5 "${file}" | grep -qF "${GPL_SPDX}" && continue
        printf '%s\n' "${file#"${dir}/"}"
    done < <(find "${dir}" -type f -print0 | sort -z)
}

# releng_copies <dir>: the files under <dir> that are byte for byte a file of
# the releng profile, as "<ours> = <releng's>".
releng_copies() {
    local dir="$1"
    awk 'NR == FNR { releng[$1] = substr($2, 3); next }
        $1 in releng { print substr($2, 3) " = " releng[$1] }' \
        <(cd "${RELENG}" && find . -type f -exec sha256sum {} +) \
        <(cd "${dir}" && find . -type f -exec sha256sum {} + | sort -k2)
}

t "the releng check finds files that name releng as their origin and lack the SPDX header"
mkdir -p "${WORK}/marks"
printf '# Copied from the archiso releng profile.\n[Unit]\n' >"${WORK}/marks/copied.service"
printf '# A live system must not suspend (from the archiso releng profile).\n' >"${WORK}/marks/paren.conf"
printf "# Adapted from archiso's\n# releng profile, with our changes.\n" >"${WORK}/marks/wrapped.conf"
printf '# Derived from `releng`.\n' >"${WORK}/marks/ticks.md"
printf '# %s\n# Copied from the archiso releng profile.\n' "${GPL_SPDX}" >"${WORK}/marks/marked.service"
printf "# Its design follows archiso's releng profile; releng masks it instead.\n" >"${WORK}/marks/mention.conf"
assert_eq "copied.service|paren.conf|ticks.md|wrapped.conf|" \
    "$(releng_unmarked "${WORK}/marks" | tr '\n' '|')" "files reported"

t "no file in iso/ names releng as its origin without the GPL-3.0-or-later SPDX header"
assert_eq "" "$(releng_unmarked "${ISO}")" "files that need the header"

t "no file in iso/ is a verbatim copy of a releng file"
if [[ -d "${RELENG}" ]]; then
    mkdir -p "${WORK}/copies/sub"
    cp "${RELENG}/profiledef.sh" "${WORK}/copies/sub/renamed.sh"
    printf 'ours\n' >"${WORK}/copies/ours.conf"
    assert_eq "sub/renamed.sh = profiledef.sh" "$(releng_copies "${WORK}/copies")" \
        "copies found in a fixture with one"
    assert_eq "" "$(releng_copies "${ISO}")" "files of iso/ identical to a releng file"
else
    skip "archiso's releng profile is not installed (${RELENG}); the dev container has it"
fi

# --- files ------------------------------------------------------------------

t "every file in iso/ has LF line endings"
assert_eq "" "$(grep -rl $'\r' "${ISO}" || true)" "files with CR"

finish
