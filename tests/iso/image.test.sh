#!/usr/bin/env bash
# Tests of a built AtenIA OS ISO, without booting it: boot records for BIOS
# and UEFI, boot menus, and the live root file system (os-release, the pinned
# mirror list, enabled services, no leftover build hooks).
#
# Usage, in the dev container (it needs xorriso and unsquashfs):
#   scripts/dev.sh run bash tests/iso/image.test.sh [out/atenia-*.iso]
#
# Booting the ISO is tested by the VM harness (tests/vm, ADR-0013).

# Single-quoted strings with '$' are scripts for an inner shell.
# shellcheck disable=SC2016

set -euo pipefail

# shellcheck source=tests/dev/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../dev/lib.sh"

for tool in xorriso osirrox unsquashfs sha256sum; do
    command -v "${tool}" >/dev/null 2>&1 || {
        printf 'image.test.sh: %s is missing; run this in the dev container\n' "${tool}" >&2
        exit 2
    }
done

if (($# > 0)); then
    IMAGE="$1"
else
    shopt -s nullglob
    images=("${REPO_ROOT}"/out/atenia-*.iso)
    shopt -u nullglob
    if ((${#images[@]} != 1)); then
        printf 'image.test.sh: expected one out/atenia-*.iso, found %d\n' "${#images[@]}" >&2
        exit 2
    fi
    IMAGE="${images[0]}"
fi
[[ -f "${IMAGE}" ]] || {
    printf 'image.test.sh: %s does not exist\n' "${IMAGE}" >&2
    exit 2
}

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

DATE="$(sed -n 's/^ARG ARCHIVE_DATE=//p' "${REPO_ROOT}/tools/dev-container/Dockerfile")"
INSTALL_DIR="atenia"

# Files of the ISO 9660 file system we look at.
osirrox -indev "${IMAGE}" -extract /boot/syslinux/syslinux.cfg "${WORK}/syslinux.cfg" \
    -extract /loader "${WORK}/loader" \
    -extract "/${INSTALL_DIR}/x86_64/airootfs.sfs" "${WORK}/airootfs.sfs" >/dev/null 2>&1 ||
    fail "could not extract files from ${IMAGE}"

# root_file <path>: a file of the live root file system.
root_file() {
    unsquashfs -cat "${WORK}/airootfs.sfs" "$1" 2>/dev/null
}
LISTING="$(unsquashfs -lls "${WORK}/airootfs.sfs" 2>/dev/null | sed 's|squashfs-root||')"

t "the image is named atenia-<version>-x86_64.iso and its checksum matches"
[[ "${IMAGE##*/}" =~ ^atenia-[0-9]{4}\.[0-9]{2}\.[0-9]{2}-x86_64\.iso$ ]] ||
    fail "file name is ${IMAGE##*/}"
if [[ -f "${IMAGE}.sha256" ]]; then
    (cd "$(dirname "${IMAGE}")" && sha256sum --quiet -c "${IMAGE##*/}.sha256") ||
        fail "checksum does not match"
else
    fail "${IMAGE}.sha256 is missing"
fi

t "the volume label is ATENIA_<yyyymm>"
label="$(xorriso -indev "${IMAGE}" -pvd_info 2>/dev/null | sed -n 's/^Volume Id *: *//p')"
[[ "${label}" =~ ^ATENIA_[0-9]{6}$ ]] || fail "volume label is '${label}'"

t "El Torito has a BIOS and a UEFI boot image"
torito="$(xorriso -indev "${IMAGE}" -report_el_torito plain 2>/dev/null)"
assert_contains "${torito}" " BIOS " "El Torito report"
assert_contains "${torito}" " UEFI " "El Torito report"

t "the BIOS menu boots AtenIA OS with the serial console and no Arch artwork"
menu="$(cat "${WORK}/syslinux.cfg")"
assert_contains "${menu}" "AtenIA OS live medium (x86_64, BIOS)" "syslinux.cfg"
assert_contains "${menu}" "archisobasedir=${INSTALL_DIR} " "syslinux.cfg"
assert_contains "${menu}" "console=ttyS0,115200 console=tty0" "syslinux.cfg"
assert_contains "${menu}" " systemd.firstboot=off" "syslinux.cfg"
assert_eq "" "$(grep -oE '%[A-Z_]+%' <<<"${menu}" || true)" "placeholders left in syslinux.cfg"
assert_not_contains "${menu}" "splash" "syslinux.cfg"
xorriso -indev "${IMAGE}" -find /boot/syslinux -name 'splash*' 2>/dev/null | grep -q splash &&
    fail "the ISO has a splash image"

t "the UEFI entry boots AtenIA OS with the serial console"
entry="$(cat "${WORK}/loader/entries/01-atenia-live.conf")"
assert_contains "${entry}" "AtenIA OS live medium (x86_64, UEFI)" "loader entry"
assert_contains "${entry}" "console=ttyS0,115200 console=tty0" "loader entry"
assert_contains "${entry}" " systemd.firstboot=off" "loader entry"
assert_eq "" "$(grep -oE '%[A-Z_]+%' <<<"${entry}" || true)" "placeholders left in the loader entry"

t "/etc/os-release of the live system says AtenIA OS"
os_release="$(root_file etc/os-release)"
osr="$(env -i bash -c 'source /dev/stdin; printf "%s|%s|%s|%s" "${NAME}" "${ID}" "${ID_LIKE}" "${IMAGE_ID}"' \
    <<<"${os_release}")"
assert_eq "AtenIA OS|atenia|arch|atenia" "${osr}" "NAME|ID|ID_LIKE|IMAGE_ID"
grep -qE '^-[^ ]+ +root/root +[0-9]+ [0-9-]+ [0-9:]+ /etc/os-release$' <<<"${LISTING}" ||
    fail "/etc/os-release is not a regular file owned by root"

t "the live system installs packages only from the pinned snapshot"
mirrors="$(root_file etc/pacman.d/mirrorlist | grep -vE '^(#|$)')"
assert_eq "Server = https://archive.archlinux.org/repos/${DATE}/\$repo/os/\$arch" "${mirrors}" \
    "mirror list"

t "the udev rule that keeps systemd-loop@ off the boot CD-ROM is on the live system"
assert_contains "$(root_file etc/udev/rules.d/98-atenia-live-no-cdrom-loop.rules)" \
    'ENV{ID_PART_GPT_AUTO_ROOT_DISK_NEEDS_LOOP}=""' "udev rule"

t "the build hooks are gone from the live system"
hooks="$(grep -E ' /etc/pacman.d/hooks/' <<<"${LISTING}" || true)"
assert_eq "" "${hooks}" "hooks left"

# enabled <wants dir> <unit>: the unit is enabled in that .wants directory.
enabled() {
    grep -qE " /etc/systemd/system/$1/$2 -> " <<<"${LISTING}" ||
        fail "$2 is not enabled in $1"
}

t "the live services are enabled"
enabled multi-user.target.wants pacman-init.service
enabled multi-user.target.wants systemd-networkd.service
enabled sysinit.target.wants systemd-resolved.service
enabled sysinit.target.wants systemd-timesyncd.service

t "the VirtualBox and VMware services are enabled (they run only in their VM)"
enabled multi-user.target.wants vboxservice.service
enabled multi-user.target.wants vmtoolsd.service
enabled multi-user.target.wants vmware-vmblock-fuse.service
for unit in vboxservice.service vmtoolsd.service vmware-vmblock-fuse.service \
    qemu-guest-agent.service spice-vdagentd.service spice-vdagentd.socket; do
    assert_contains "$(root_file "etc/systemd/system/${unit}.d/10-atenia-virt.conf")" \
        "ConditionVirtualization=" "${unit} drop-in"
done

t "nothing else from releng is enabled (sshd, cloud-init, iwd, ModemManager)"
for unit in sshd.service cloud-init-main.service iwd.service ModemManager.service \
    choose-mirror.service livecd-talk.service; do
    assert_not_contains "${LISTING}" "wants/${unit} -> " "enabled units"
done

t "the kernel and the archiso initramfs are on the medium"
assert_contains "$(xorriso -indev "${IMAGE}" -find "/${INSTALL_DIR}/boot/x86_64" 2>/dev/null)" \
    "initramfs-linux.img" "boot files"

printf '\nimage.test.sh: %s, %s\n' "${IMAGE##*/}" "$(du -h "${IMAGE}" | cut -f1)"
finish
