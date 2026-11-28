#!/usr/bin/env bash
# Tests of the archiso profile (iso/) and of scripts/build-iso.sh that need
# neither root, nor network, nor a built ISO: the pinned archive date, the
# staged profile, branding, the serial console and the VM guest services.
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
assert_eq "[core]|[extra]|" "$(grep '^\[' "${conf}" | grep -v '^\[options\]' | tr '\n' '|')" \
    "repositories"
assert_eq "Server = ${URL}|Server = ${URL}|" \
    "$(grep -E '^(Server|Include)' "${conf}" | tr '\n' '|')" "repository servers"
assert_line "${conf}" "CacheDir    = /work/pkg/${DATE//\//-}"
assert_line "${conf}" "SigLevel    = Required DatabaseOptional"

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

t "the serial console logs root in"
assert_contains "$(cat "${ISO}/airootfs/etc/systemd/system/serial-getty@ttyS0.service.d/autologin.conf")" \
    "--autologin root" "serial getty drop-in"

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

hook="${ISO}/airootfs/etc/pacman.d/hooks/zz-atenia-enable-units.hook"
enabled="$(sed -n 's|^Exec = /usr/bin/systemctl enable ||p' "${hook}")"

t "the enable hook removes itself from the live system"
assert_eq "# remove from airootfs!" "$(head -n1 "${hook}")" "first line of the hook"
[[ -f "${ISO}/airootfs/etc/pacman.d/hooks/zzzz99-remove-custom-hooks-from-airootfs.hook" ]] ||
    fail "the releng hook that removes build hooks is missing"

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
for unit in vboxservice.service vmtoolsd.service vmware-vmblock-fuse.service pacman-init.service; do
    assert_contains " ${enabled} " " ${unit} " "enabled units"
done
for unit in qemu-guest-agent.service spice-vdagentd.service spice-vdagentd.socket; do
    assert_not_contains " ${enabled} " " ${unit} " "enabled units"
done

t "every enabled unit has a VM condition or belongs to the base system"
for unit in ${enabled}; do
    case "${unit}" in
        pacman-init.service | systemd-*.service) ;;
        *)
            [[ -f "${ISO}/airootfs/etc/systemd/system/${unit}.d/10-atenia-virt.conf" ]] ||
                fail "${unit} is enabled without a VM condition"
            ;;
    esac
done

# --- files ------------------------------------------------------------------

t "every file in iso/ has LF line endings"
assert_eq "" "$(grep -rl $'\r' "${ISO}" || true)" "files with CR"

finish
