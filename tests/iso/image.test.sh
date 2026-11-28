#!/usr/bin/env bash
# Tests of a built AtenIA OS ISO, without booting it: boot records for BIOS
# and UEFI, boot menus (also the one inside the EFI boot image, which is what
# UEFI firmware reads), and the live root file system (os-release, the pinned
# mirror list, enabled services and their units, getty autologin, a locked
# root password, no leftover build hooks).
#
# Usage, in the dev container (it needs xorriso and unsquashfs; the EFI image
# checks also need mtools and are skipped without it):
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

# Our /etc/issue and mirror list are in place before pacman installs the
# packages that own them, so pacman writes the stock files next to them as
# .pacnew; mkarchiso deletes those after installing. Stock text there would
# carry Arch's branding and mirrors that are not the pinned snapshot.
t "no .pacnew, .pacsave or .pacorig file is left on the live system"
assert_eq "" "$(grep -E '\.pac(new|save|orig)$' <<<"${LISTING}" || true)" "pacman leftovers"

# enabled <wants dir> <unit>: the unit is enabled in that .wants directory.
enabled() {
    grep -qE " /etc/systemd/system/$1/$2 -> " <<<"${LISTING}" ||
        fail "$2 is not enabled in $1"
}

t "the live services are enabled"
enabled multi-user.target.wants atenia-pacman-keyring.service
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

t "systemd-networkd-wait-online is enabled and waits for one interface only"
enabled network-online.target.wants systemd-networkd-wait-online.service
wait_online="$(root_file etc/systemd/system/systemd-networkd-wait-online.service.d/10-atenia-live.conf)"
assert_eq "ExecStart=|ExecStart=/usr/lib/systemd/systemd-networkd-wait-online --any" \
    "$(grep '^ExecStart=' <<<"${wait_online}" | paste -sd'|')" "ExecStart= lines of the drop-in"

t "nothing else from releng is enabled (sshd, cloud-init, iwd, ModemManager)"
for unit in sshd.service cloud-init-main.service iwd.service ModemManager.service \
    choose-mirror.service livecd-talk.service; do
    assert_not_contains "${LISTING}" "wants/${unit} -> " "enabled units"
done

t "the kernel and the archiso initramfs are on the medium"
assert_contains "$(xorriso -indev "${IMAGE}" -find "/${INSTALL_DIR}/boot/x86_64" 2>/dev/null)" \
    "initramfs-linux.img" "boot files"

# --- what the firmware actually reads -----------------------------------------
# UEFI firmware boots from the El Torito EFI image (a FAT file system), not
# from /loader on the ISO 9660 side, so the entry there is the one that counts.

# options_of <entry text>: the kernel parameters of a boot entry.
options_of() {
    sed -n 's/^[[:space:]]*\(APPEND\|options\)[[:space:]]\{1,\}\(archisobasedir=.*\)$/\2/p' <<<"$1"
}

t "the EFI boot image has systemd-boot, its loader.conf and the AtenIA OS entry"
if command -v mtype >/dev/null 2>&1; then
    mkdir -p "${WORK}/boot-images"
    xorriso -osirrox on -indev "${IMAGE}" -extract_boot_images "${WORK}/boot-images" \
        >/dev/null 2>&1 || fail "could not extract the El Torito boot images"
    esp="${WORK}/boot-images/eltorito_img2_uefi.img"
    if [[ -f "${esp}" ]]; then
        mdir -i "${esp}" -b ::/EFI/BOOT/BOOTx64.EFI >/dev/null 2>&1 ||
            fail "EFI/BOOT/BOOTx64.EFI is missing from the EFI boot image"
        esp_conf="$(mtype -i "${esp}" ::/loader/loader.conf 2>/dev/null || true)"
        assert_contains "${esp_conf}" "default 01-atenia-live.conf" "loader.conf on the EFI image"
        esp_entry="$(mtype -i "${esp}" ::/loader/entries/01-atenia-live.conf 2>/dev/null || true)"
        assert_contains "${esp_entry}" "AtenIA OS live medium (x86_64, UEFI)" "EFI image entry"
        assert_eq "$(options_of "${entry}")" "$(options_of "${esp_entry}")" \
            "kernel parameters of the EFI image entry and of /loader"
        while IFS= read -r file; do
            mdir -i "${esp}" -b "::${file}" >/dev/null 2>&1 ||
                fail "the EFI image entry loads ${file}, which is not on the EFI image"
        done < <(sed -n 's/^[[:space:]]*\(linux\|initrd\)[[:space:]]\{1,\}//p' <<<"${esp_entry}")
    else
        fail "the ISO has no El Torito UEFI boot image"
    fi
else
    skip "mtools is not installed"
fi

t "BIOS and UEFI boot the same kernel with the same parameters"
bios_opts="$(options_of "$(sed -n '/^LABEL atenia$/,/^$/p' <<<"${menu}")")"
assert_eq "${bios_opts}" "$(options_of "${entry}")" "kernel parameters of BIOS and UEFI"
for param in "archisobasedir=${INSTALL_DIR}" "console=ttyS0,115200" "console=tty0" \
    "systemd.gpt_auto=0" "systemd.firstboot=off"; do
    assert_contains " ${bios_opts} " " ${param} " "kernel parameters"
done
[[ "${bios_opts}" =~ archisosearchuuid=[0-9-]+ ]] ||
    fail "the kernel parameters do not name the medium by UUID: ${bios_opts}"
while IFS= read -r file; do
    xorriso -indev "${IMAGE}" -find "${file}" 2>/dev/null | grep -q . ||
        fail "the BIOS entry loads ${file}, which is not on the ISO"
done < <(sed -n 's/^\(LINUX\|INITRD\)[[:space:]]\{1,\}//p' <<<"${menu}")

# --- the live root file system, in detail -------------------------------------

t "the image's version, name and volume label agree"
image_version="$(sed -n 's/^IMAGE_VERSION=//p' <<<"${os_release}")"
assert_eq "atenia-${image_version}-x86_64.iso" "${IMAGE##*/}" "file name for IMAGE_VERSION"
assert_eq "ATENIA_${image_version:0:4}${image_version:5:2}" "${label}" "volume label for IMAGE_VERSION"

t "every package of iso/packages.x86_64 is on the live system"
osirrox -indev "${IMAGE}" -extract "/${INSTALL_DIR}/pkglist.x86_64.txt" "${WORK}/pkglist" \
    >/dev/null 2>&1 || fail "the ISO has no /${INSTALL_DIR}/pkglist.x86_64.txt"
while IFS= read -r pkg; do
    grep -q "^${pkg} " "${WORK}/pkglist" 2>/dev/null || fail "${pkg} is not installed"
done < <(sed 's/#.*$//; s/[[:space:]]//g; /^$/d' "${REPO_ROOT}/iso/packages.x86_64")

t "root has no password on the live system: it is locked, not empty"
root_hash="$(root_file etc/shadow | awk -F: '$1 == "root" {print $2}')"
[[ "${root_hash}" == "*"* || "${root_hash}" == "!"* ]] ||
    fail "root's password field in /etc/shadow is '${root_hash}', not locked"
grep -qE '^-rw------- +root/root .* /etc/shadow$' <<<"${LISTING}" ||
    fail "/etc/shadow is not mode 0600 and owned by root"

t "root is logged in automatically on the serial console and on tty1, and only there"
for dropin in serial-getty@ttyS0.service.d/autologin.conf getty@tty1.service.d/autologin.conf; do
    text="$(root_file "etc/systemd/system/${dropin}")"
    assert_contains "${text}" "--autologin root" "${dropin}"
    # A drop-in must clear ExecStart= before it sets a new one, or systemd
    # refuses the unit (a service has only one ExecStart= unless oneshot).
    assert_eq "ExecStart=" "$(grep '^ExecStart=' <<<"${text}" | head -n1)" \
        "first ExecStart= of ${dropin}"
done
autologins="$(grep -E ' /etc/systemd/system/[^/]*getty[^/]*\.service\.d/' <<<"${LISTING}" |
    sed 's|^.* /etc/systemd/system/||' | sort | tr '\n' ' ')"
assert_eq "getty@tty1.service.d/autologin.conf serial-getty@ttyS0.service.d/autologin.conf " \
    "${autologins}" "getty drop-ins"

t "every enabled unit on the live system exists (no dangling .wants link)"
while read -r link target; do
    [[ "${target}" == /* ]] || target="$(dirname "${link}")/${target}"
    grep -qE "^[-l][^ ]* .* ${target}( -> .*)?$" <<<"${LISTING}" ||
        fail "${link} points to ${target}, which is not on the live system"
done < <(sed -n 's|^l.* \(/etc/systemd/system/[^ ]*\.wants/[^ ]*\) -> \(.*\)$|\1 \2|p' <<<"${LISTING}")

t "every VM condition drop-in belongs to a unit that is on the live system"
# systemd ignores a drop-in for a unit that does not exist, so a misspelt name
# would leave a guest service unguarded without any error.
for unit in vboxservice.service vmtoolsd.service vmware-vmblock-fuse.service \
    qemu-guest-agent.service spice-vdagentd.service spice-vdagentd.socket; do
    grep -qE "^-.* /usr/lib/systemd/system/${unit}$" <<<"${LISTING}" ||
        fail "/usr/lib/systemd/system/${unit} is not on the live system"
done

t "udev starts the QEMU and SPICE agents when their virtio port appears"
assert_contains "$(root_file usr/lib/udev/rules.d/99-qemu-guest-agent.rules)" \
    'SYSTEMD_WANTS}="qemu-guest-agent.service"' "99-qemu-guest-agent.rules"
assert_contains "$(root_file usr/lib/udev/rules.d/70-spice-vdagentd.rules)" \
    'SYSTEMD_WANTS}="spice-vdagentd.socket"' "70-spice-vdagentd.rules"

t "our udev rule runs before the rule that asks for systemd-loop@ on the CD-ROM"
assert_contains "$(root_file usr/lib/udev/rules.d/99-systemd.rules)" \
    'ENV{ID_PART_GPT_AUTO_ROOT_DISK_NEEDS_LOOP}=="1"' "systemd's 99-systemd.rules"
ours="$(sed -n 's|^-.* /etc/udev/rules.d/\([^/]*no-cdrom-loop[^/]*\.rules\)$|\1|p' <<<"${LISTING}")"
[[ -n "${ours}" && "${ours}" < "99-systemd.rules" ]] ||
    fail "the rule that clears the loop request is '${ours}', which does not sort before 99-systemd.rules"

t "no SSH server and no authorized keys on the live system"
assert_eq "" "$(grep -E ' /usr/(s?bin|lib/systemd/system)/sshd(\.service)?$' <<<"${LISTING}" || true)" \
    "sshd on the live system"
assert_eq "" "$(grep -E ' /root/\.ssh/.+' <<<"${LISTING}" || true)" "files in /root/.ssh"

printf '\nimage.test.sh: %s, %s\n' "${IMAGE##*/}" "$(du -h "${IMAGE}" | cut -f1)"
finish
