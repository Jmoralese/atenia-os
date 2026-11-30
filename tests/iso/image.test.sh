#!/usr/bin/env bash
# Tests of a built AtenIA OS ISO, without booting it: boot records for BIOS
# and UEFI, boot menus (also the one inside the EFI boot image, which is what
# UEFI firmware reads), and the live root file system (os-release, the pinned
# mirror list, the signed [atenia] repository and its key, no private key
# material, enabled services and their units, getty autologin, a locked root
# password, no leftover build hooks).
#
# Usage, in the dev container (it needs xorriso, unsquashfs, pacman and gpg;
# the EFI image checks also need mtools and are skipped without it):
#   scripts/dev.sh run bash tests/iso/image.test.sh [out/atenia-*.iso]
#
# Booting the ISO is tested by the VM harness (tests/vm, ADR-0013).

# Single-quoted strings with '$' are scripts for an inner shell.
# shellcheck disable=SC2016

set -euo pipefail

# shellcheck source=tests/dev/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../dev/lib.sh"

for tool in xorriso osirrox unsquashfs sha256sum pacman gpg gpgconf; do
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
trap 'gpgconf --homedir "${WORK}/gnupg" --kill all >/dev/null 2>&1 || true; rm -rf "${WORK}"' EXIT
export GNUPGHOME="${WORK}/gnupg-test"
mkdir -m 700 "${GNUPGHOME}"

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

# --- the [atenia] repository and its key ---------------------------------------

LIVE_REPO="usr/share/atenia-repo"

t "the live system's pacman.conf has [atenia] on the medium, with signatures required"
live_conf="$(root_file etc/pacman.conf)"
assert_eq "[options]|[core]|[extra]|[atenia]|" "$(grep '^\[' <<<"${live_conf}" | tr '\n' '|')" \
    "sections of /etc/pacman.conf"
assert_eq "SigLevel    = Required|Server = file:///${LIVE_REPO}|" \
    "$(sed -n '/^\[atenia\]$/,$p' <<<"${live_conf}" | grep -E '^(SigLevel|Server)' | tr '\n' '|')" \
    "[atenia] in /etc/pacman.conf"

t "the medium carries the [atenia] repository: a signed database and signed packages"
repo_files="$(sed -n "s|^-.* /${LIVE_REPO}/\\([^/]*\\)\$|\\1|p" <<<"${LISTING}" | sort)"
for file in atenia.db atenia.db.sig atenia.files atenia.files.sig; do
    grep -qxF "${file}" <<<"${repo_files}" || fail "/${LIVE_REPO}/${file} is missing"
done
mapfile -t live_packages < <(grep '\.pkg\.tar\.zst$' <<<"${repo_files}")
((${#live_packages[@]} > 0)) || fail "/${LIVE_REPO} holds no package"
for pkg in "${live_packages[@]}"; do
    grep -qxF "${pkg}.sig" <<<"${repo_files}" || fail "${pkg} has no signature on the medium"
done

t "the atenia keyring is installed where pacman-key --populate atenia reads it"
for file in atenia.gpg atenia-trusted atenia-revoked; do
    grep -qE "^-.* /usr/share/pacman/keyrings/${file}\$" <<<"${LISTING}" ||
        fail "/usr/share/pacman/keyrings/${file} is missing"
done
assert_contains "$(root_file etc/systemd/system/atenia-pacman-keyring.service)" \
    "ExecStart=/usr/bin/pacman-key --populate atenia" "keyring service"

# The repository and the key as the live system has them.
unsquashfs -q -d "${WORK}/root" "${WORK}/airootfs.sfs" "${LIVE_REPO}" \
    usr/share/pacman/keyrings/atenia.gpg usr/share/pacman/keyrings/atenia-trusted \
    usr/share/pacman/keyrings/atenia-revoked >/dev/null 2>&1 ||
    fail "could not extract the repository and the keyring from the live system"
KEYRINGS="${WORK}/root/usr/share/pacman/keyrings"

# live_pacman_conf <file> <repo dir>: the live system's [atenia] section,
# pointing at <repo dir>, with the keyring made below.
live_pacman_conf() {
    printf '[options]\nArchitecture = auto\nGPGDir = %s\nSigLevel = Required DatabaseOptional\n\n' \
        "${WORK}/gnupg" >"$1"
    sed -n '/^\[atenia\]$/,$p' <<<"${live_conf}" | sed "s|^Server = .*\$|Server = file://$2|" >>"$1"
}

t "pacman verifies the medium's repository with the key the medium trusts"
if pacman_keyring "${WORK}/gnupg" "${KEYRINGS}" atenia; then
    live_pacman_conf "${WORK}/live.conf" "${WORK}/root/${LIVE_REPO}"
    mkdir -p "${WORK}/db" "${WORK}/cache"
    run pacman --config "${WORK}/live.conf" --dbpath "${WORK}/db" --cachedir "${WORK}/cache" \
        --logfile "${WORK}/pacman.log" --noconfirm -Sy
    assert_eq 0 "${RUN_STATUS}" "pacman -Sy of [atenia] (${RUN_OUT} ${RUN_ERR})"
    mapfile -t names < <(printf '%s\n' "${live_packages[@]}" | sed 's/-[^-]*-[^-]*-[^-]*\.pkg\.tar\.zst$//')
    run pacman --config "${WORK}/live.conf" --dbpath "${WORK}/db" --cachedir "${WORK}/cache" \
        --logfile "${WORK}/pacman.log" --noconfirm -Swdd "${names[@]}"
    assert_eq 0 "${RUN_STATUS}" "pacman -Sw ${names[*]} (${RUN_OUT} ${RUN_ERR})"
    assert_contains "${RUN_OUT}" "checking package integrity" "pacman -Sw"
else
    fail "could not make a keyring from the medium's atenia keyring"
fi

t "pacman refuses the medium's repository once its database is changed"
cp -R "${WORK}/root/${LIVE_REPO}" "${WORK}/tampered"
printf 'x' >>"${WORK}/tampered/atenia.db"
live_pacman_conf "${WORK}/tampered.conf" "${WORK}/tampered"
mkdir -p "${WORK}/db-tampered" "${WORK}/cache-tampered"
run pacman --config "${WORK}/tampered.conf" --dbpath "${WORK}/db-tampered" \
    --cachedir "${WORK}/cache-tampered" --logfile "${WORK}/pacman.log" --noconfirm -Sy
assert_ne 0 "${RUN_STATUS}" "pacman -Sy of a changed database"
assert_contains "${RUN_ERR}" "invalid or corrupted database (PGP signature)" "stderr"

t "the medium's key is a public development key"
packets="$(gpg --batch --list-packets "${KEYRINGS}/atenia.gpg" 2>&1)"
assert_contains "${packets}" ":public key packet:" "packets of atenia.gpg"
assert_not_contains "${packets}" "secret" "packets of atenia.gpg"
assert_contains "${packets}" "DEVELOPMENT ONLY" "user ID of the key"

t "no private key material is on the live system"
# The pacman keyring is made at boot on a tmpfs; the image has none.
assert_eq "" "$(grep -E ' /etc/pacman\.d/gnupg/.+' <<<"${LISTING}" || true)" "files in /etc/pacman.d/gnupg"
assert_eq "" "$(grep -E '/(private-keys-v1\.d|secring\.gpg|pubring\.kbx|trustdb\.gpg)(/|$)' <<<"${LISTING}" || true)" \
    "GnuPG homes on the live system"
mkdir -p "${WORK}/full"
# The armor line and the patterns are assembled here so that this file does
# not contain them: any PEM or OpenSSH private key, and GnuPG's own format
# for the keys in private-keys-v1.d.
armor="-----BEGIN PGP PRIVATE"" KEY BLOCK-----"
PRIVATE_PATTERNS=("-----BEGIN [A-Z0-9 ]*PRIVATE"" KEY( BLOCK)?-----" "\\((protected-|shadowed-)?private""-key *\\(")
if unsquashfs -q -d "${WORK}/full/root" "${WORK}/airootfs.sfs" >/dev/null 2>&1; then
    assert_eq "" "$(grep -rlIxF -e "${armor}" "${WORK}/full/root" 2>/dev/null || true)" \
        "text files with an armored PGP private key"
    # The shared MIME database recognises key files by these same header
    # lines (<magic> rules), so it names them without holding a key.
    for pattern in "${PRIVATE_PATTERNS[@]}"; do
        assert_eq "" "$(grep -rlIE -e "${pattern}" "${WORK}/full/root" 2>/dev/null |
            grep -vxF "${WORK}/full/root/usr/share/mime/packages/freedesktop.org.xml" || true)" \
            "text files on the live system matching '${pattern}'"
    done
    # Every key file pacman can be told to trust, read by gpg itself.
    mkdir -m 700 "${WORK}/gnupg-scan"
    for file in "${WORK}/full/root/usr/share/pacman/keyrings/"*; do
        gpg --homedir "${WORK}/gnupg-scan" --batch --quiet --import "${file}" >/dev/null 2>&1 || true
    done
    assert_eq "" "$(gpg --homedir "${WORK}/gnupg-scan" --batch --with-colons --list-secret-keys 2>/dev/null)" \
        "secret keys in /usr/share/pacman/keyrings"
    gpgconf --homedir "${WORK}/gnupg-scan" --kill all >/dev/null 2>&1 || true
    rm -rf "${WORK}/full"
else
    fail "could not extract the live root file system"
fi

t "no private key material is on the ISO outside the live root file system"
# The boot loaders, kernels, initramfs and the EFI image are on the ISO 9660
# side, next to airootfs.sfs; the build's keyring must not be there either.
iso_files="$(xorriso -indev "${IMAGE}" -find / -type f 2>/dev/null | tr -d "'")"
assert_ne "" "${iso_files}" "files on the ISO (the listing worked)"
assert_eq "" "$(grep -E '(private-keys-v1\.d|secring\.gpg|pubring\.kbx|trustdb\.gpg|gnupg|\.key$|\.asc$)' <<<"${iso_files}" || true)" \
    "key files on the ISO"
mkdir -p "${WORK}/iso9660"
osirrox -indev "${IMAGE}" -extract / "${WORK}/iso9660" >/dev/null 2>&1 ||
    fail "could not extract the ISO 9660 file system"
# The ISO's directories are read-only; make the copy deletable.
chmod -R u+w "${WORK}/iso9660"
rm -f "${WORK}/iso9660/${INSTALL_DIR}/x86_64/airootfs.sfs"
assert_eq "" "$(grep -rlIxF -e "${armor}" "${WORK}/iso9660" 2>/dev/null || true)" \
    "text files on the ISO with an armored PGP private key"
for pattern in "${PRIVATE_PATTERNS[@]}"; do
    assert_eq "" "$(grep -rlIE -e "${pattern}" "${WORK}/iso9660" 2>/dev/null || true)" \
        "text files on the ISO matching '${pattern}'"
done
rm -rf "${WORK}/iso9660"

t "every package in the image was installed with its signature checked, ours included"
# pacman records in the local database every check it made on each package
# (%VALIDATION%, one per line: sha256, pgp, ...); a build that skipped
# signature checks would leave no pgp line.
mapfile -t local_descs < <(sed -n 's|^-.* /\(var/lib/pacman/local/[^/]*/desc\)$|\1|p' <<<"${LISTING}")
((${#local_descs[@]} > 0)) || fail "no package in /var/lib/pacman/local"
unsquashfs -q -d "${WORK}/localdb" "${WORK}/airootfs.sfs" var/lib/pacman/local >/dev/null 2>&1 ||
    fail "could not extract /var/lib/pacman/local"
not_pgp=""
for desc in "${local_descs[@]}"; do
    validation="$(sed -n '/^%VALIDATION%$/,/^$/{/^%/d;/^$/d;p;}' "${WORK}/localdb/${desc}" 2>/dev/null | paste -sd,)"
    [[ ",${validation}," == *,pgp,* ]] || not_pgp+=" ${desc#var/lib/pacman/local/}(${validation:-none})"
done
assert_eq "" "${not_pgp}" "packages not validated by signature"
for pkg in atenia-common atenia-keyring atenia-capd atenia-taskd atenia-routerd atenia-agent atenia-agent-testkit atenia-llm atenia-llama-server; do
    grep -qE "^var/lib/pacman/local/${pkg}-[^/-]+-[^/-]+/desc$" < <(printf '%s\n' "${local_descs[@]}") ||
        fail "${pkg} is not in the image's local database"
done

t "atenia-routerd's binary, user unit, activation file and interface are on the live system"
for path in /usr/bin/atenia-routerd /usr/lib/systemd/user/atenia-routerd.service \
    /usr/share/dbus-1/services/org.atenia.Router1.service \
    /usr/share/dbus-1/interfaces/org.atenia.Router1.xml; do
    grep -qE " ${path}$" <<<"${LISTING}" || fail "${path} is not in the image"
done
assert_contains "$(root_file usr/share/dbus-1/services/org.atenia.Router1.service)" \
    "SystemdService=atenia-routerd.service" "org.atenia.Router1.service in the image"

t "the router's mock provider is not on the live system, only in the medium's repository"
# atenia-routerd-testkit is built and signed like every package, so that a
# test can install it (tests/vm/scenarios/routerd.toml); the image itself
# must not have it installed (T044).
assert_eq "" "$(grep -E '^var/lib/pacman/local/atenia-routerd-testkit-' < <(printf '%s\n' "${local_descs[@]}") || true)" \
    "atenia-routerd-testkit in the image's local database"
assert_eq "" "$(grep -E ' /usr/(lib|share)/atenia/test/(atenia-test-routerd|routerd)(/|$)' <<<"${LISTING}" || true)" \
    "files of atenia-routerd-testkit in the image"
grep -qE ' /usr/share/atenia-repo/atenia-routerd-testkit-[^/]+\.pkg\.tar\.zst$' <<<"${LISTING}" ||
    fail "atenia-routerd-testkit is not in the medium's repository"

t "atenia-taskd's binary, user unit and D-Bus activation files are on the live system"
for path in /usr/bin/atenia-taskd /usr/lib/systemd/user/atenia-taskd.service \
    /usr/share/dbus-1/services/org.atenia.Tasks1.service \
    /usr/share/dbus-1/services/org.atenia.Decisions1.service; do
    grep -qE " ${path}$" <<<"${LISTING}" || fail "${path} is not in the image"
done
assert_contains "$(root_file usr/lib/systemd/user/atenia-taskd.service)" "Type=notify" \
    "atenia-taskd.service in the image"

t "the agent program and its test stand-in are on the live system"
for path in /usr/lib/atenia/atenia-agent /usr/lib/atenia/test/atenia-agent-drive \
    /usr/share/atenia/test/agent/agent-a.json; do
    grep -qE " ${path}$" <<<"${LISTING}" || fail "${path} is not in the image"
done

# pacman takes a package from the first repository in pacman.conf that has
# its name, [core] and [extra] before [atenia]: an [atenia] package whose
# name Arch also uses is silently replaced by Arch's (T016 met it with
# llama-cpp). Every [atenia] package that is installed must be the version
# the medium carries.
t "every installed package of [atenia] is the one the medium carries, not an Arch package of the same name"
shadowed=""
for pkg in "${live_packages[@]}"; do
    nvr="${pkg%-*.pkg.tar.zst}"
    name="${nvr%-*-*}"
    installed="$(sed -n "s|^var/lib/pacman/local/\\(${name}-[^/-]*-[^/-]*\\)/desc\$|\\1|p" < <(printf '%s\n' "${local_descs[@]}"))"
    [[ -z "${installed}" || "${installed}" == "${nvr}" ]] || shadowed+=" ${name}(${installed}, not ${nvr})"
done
assert_eq "" "${shadowed}" "[atenia] packages replaced by another repository's"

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

t "root is logged in automatically on the serial console, and only there"
dropin="serial-getty@ttyS0.service.d/autologin.conf"
text="$(root_file "etc/systemd/system/${dropin}")"
assert_contains "${text}" "--autologin root" "${dropin}"
# A drop-in must clear ExecStart= before it sets a new one, or systemd
# refuses the unit (a service has only one ExecStart= unless oneshot).
assert_eq "ExecStart=" "$(grep '^ExecStart=' <<<"${text}" | head -n1)" \
    "first ExecStart= of ${dropin}"
autologins="$(grep -E ' /etc/systemd/system/[^/]*getty[^/]*\.service\.d/' <<<"${LISTING}" |
    sed 's|^.* /etc/systemd/system/||' | sort | tr '\n' ' ')"
assert_eq "serial-getty@ttyS0.service.d/autologin.conf " "${autologins}" "getty drop-ins"

t "greetd is the display manager and starts with the live configuration"
assert_contains "${LISTING}" " /etc/systemd/system/display-manager.service -> /usr/lib/systemd/system/greetd.service" \
    "display-manager.service link"
default_target="$(sed -n 's|^l.* /etc/systemd/system/default.target -> ||p' <<<"${LISTING}")"
[[ -z "${default_target}" || "${default_target}" == */graphical.target ]] ||
    fail "default.target points to ${default_target}, not graphical.target"
assert_eq "ExecStart=|ExecStart=/usr/bin/greetd --config /usr/share/atenia/greetd/config.toml" \
    "$(root_file usr/lib/systemd/system/greetd.service.d/10-atenia.conf | grep '^ExecStart=' | paste -sd'|')" \
    "the package's greetd drop-in"
assert_eq "ExecStart=|ExecStart=/usr/bin/greetd --config /etc/greetd/atenia-live.toml" \
    "$(root_file etc/systemd/system/greetd.service.d/20-atenia-live.conf | grep '^ExecStart=' | paste -sd'|')" \
    "the live greetd drop-in"
assert_eq "" "$(root_file usr/share/atenia/greetd/config.toml | grep '^\[initial_session\]' || true)" \
    "[initial_session] in the package's greetd configuration (installed systems)"
assert_line <(root_file etc/greetd/atenia-live.toml) '[initial_session]' "/etc/greetd/atenia-live.toml"

t "the live account exists only as an unprivileged account with a locked password"
assert_eq "live:x:1100:1100:AtenIA OS live session:/home/live:/bin/bash" \
    "$(root_file etc/passwd | grep '^live:' || true)" "passwd entry"
live_hash="$(root_file etc/shadow | awk -F: '$1 == "live" {print $2}')"
[[ "${live_hash}" == "!"* || "${live_hash}" == "*"* ]] ||
    fail "live's password field in /etc/shadow is '${live_hash}', not locked"
assert_eq "" "$(root_file etc/group | awk -F: '$4 ~ /(^|,)live(,|$)/' || true)" \
    "groups that list live as a member"

# The greeter starts a session for any account PAM accepts, and Arch's
# pam_unix accepts an empty password (nullok); so on the live medium, after a
# logout, nobody can log in from it only if no account has a usable password
# (docs/user/desktop-session.md). An "x" in /etc/passwd sends pam_unix to
# /etc/shadow, where "!" or "*" first locks the account.
t "every account of the live system has a locked password, none an empty one"
assert_eq "" "$(root_file etc/passwd | awk -F: '$2 != "x" { print $1 ": " $2 }')" \
    "passwd entries whose password is not in /etc/shadow"
shadow="$(root_file etc/shadow)"
while IFS=: read -r name _; do
    hash="$(awk -F: -v u="${name}" '$1 == u { print $2; found = 1 } END { if (!found) print "(no entry)" }' <<<"${shadow}")"
    [[ "${hash}" == "!"* || "${hash}" == "*"* ]] ||
        fail "${name}'s password field in /etc/shadow is '${hash}', not locked"
done < <(root_file etc/passwd)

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
