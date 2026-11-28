#!/usr/bin/env bash
# Boot AtenIA OS in a QEMU virtual machine, in a window: the live ISO, or a
# disk image with AtenIA OS installed on it.
#
# It runs on the host, not in the dev container: from WSL2 on Windows, where
# the window opens through WSLg, and on Linux with a graphical session. UEFI
# through OVMF (or BIOS through SeaBIOS), virtio-gpu, KVM when /dev/kvm is
# usable. On Debian and Ubuntu (WSL's default distribution) it installs the
# packages it needs with apt-get when they are missing, and says so first.
#
# Started as root (as WSL often is), QEMU opens its files and devices as root
# and then runs as `nobody`. The guest reaches the Internet but not services
# that listen only on the host's loopback (passt with --no-map-gw), unless
# another --net is chosen.
#
# See docs/user/virtual-machines.md.

# QEMU option values are comma-separated lists, not mistaken array syntax.
# shellcheck disable=SC2054

set -euo pipefail

readonly QEMU="qemu-system-x86_64"
readonly PASST="passt"
# Where WSLg keeps its Wayland socket (WSLg's own layout).
readonly WSLG_WAYLAND="/mnt/wslg/runtime-dir/wayland-0"
# The unprivileged user QEMU runs as when started as root.
readonly RUN_AS="nobody"
# Where passt's socket goes, started as root, when RUN_AS may not enter
# TMPDIR: the directory every user may enter for temporary files (FHS).
readonly SHARED_TMP="/tmp"

# OVMF code and variable-store templates, as distributions install them:
# Debian and Ubuntu (ovmf), Arch (edk2-ovmf), Fedora (edk2-ovmf), openSUSE
# (qemu-ovmf-x86_64). The plain images, not the Secure Boot ones: the live
# medium is not signed for Secure Boot.
readonly -a OVMF_PAIRS=(
    /usr/share/OVMF/OVMF_CODE_4M.fd /usr/share/OVMF/OVMF_VARS_4M.fd
    /usr/share/edk2/x64/OVMF_CODE.4m.fd /usr/share/edk2/x64/OVMF_VARS.4m.fd
    /usr/share/edk2/ovmf/OVMF_CODE.fd /usr/share/edk2/ovmf/OVMF_VARS.fd
    /usr/share/qemu/ovmf-x86_64-4m-code.bin /usr/share/qemu/ovmf-x86_64-4m-vars.bin
)

usage() {
    cat <<'EOF'
Usage: scripts/run-vm.sh [options] [IMAGE]

Boot AtenIA OS in a QEMU virtual machine with a window.

IMAGE is the live ISO (booted as a read-only CD) or a disk image with
AtenIA OS installed (.qcow2, or .raw/.img for raw images). Default: the
newest out/atenia-*.iso of this checkout (scripts/dev.sh iso builds it).

Options:
  --memory MIB       Guest memory in MiB. Default: 4096, or half of the
                     host's memory if that is less.
  --cpus N           Virtual CPUs. Default: half of the host's CPUs, at most 4.
  --firmware F       uefi (default, OVMF) or bios (SeaBIOS).
  --display D        gtk (default): a window, through WSLg on Windows.
                     none: no window; the serial console is this terminal
                     (Ctrl-a x quits, Ctrl-a c is the QEMU monitor).
  --net N            nat (default): the Internet through passt; services
                     listening only on the host's loopback are not reachable.
                     isolated: an address by DHCP, nothing reachable.
                     none: no network card.
  --disk PATH        Also attach this disk image (.qcow2, .raw or .img), for
                     example to install on. May be repeated.
  --snapshot         Do not write to disk images: changes are discarded when
                     the VM stops.
  --accel A          auto (default: KVM if /dev/kvm is usable, else TCG),
                     kvm or tcg.
  --no-install       Do not install missing packages; say what is missing
                     and stop.
  --dry-run          Print the commands that would run, and stop.
  -h, --help         Show this help.

Environment:
  ATENIA_OVMF_CODE, ATENIA_OVMF_VARS
                     OVMF code image and variable-store template to use
                     instead of the distribution's (both or neither).

The VM stops when its window is closed. See docs/user/virtual-machines.md.
EOF
}

die() {
    printf 'run-vm.sh: %s\n' "$*" >&2
    exit 1
}

note() {
    printf 'run-vm.sh: %s\n' "$*" >&2
}

usage_error() {
    printf 'run-vm.sh: %s\n\n' "$*" >&2
    usage >&2
    exit 2
}

# Absolute path of the checkout this script belongs to.
repo_root() {
    cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P
}

# QEMU quotes a comma in an option value by doubling it.
qemu_path() {
    printf '%s\n' "${1//,/,,}"
}

# Format of a disk image, from its file name.
disk_format() {
    case "${1,,}" in
        *.qcow2) printf 'qcow2\n' ;;
        *.raw | *.img) printf 'raw\n' ;;
        *) die "cannot tell the format of $1 from its name: use .qcow2, .raw or .img" ;;
    esac
}

# The newest out/atenia-*.iso of the checkout, or nothing.
default_image() {
    local newest="" iso
    for iso in "$(repo_root)"/out/atenia-*.iso; do
        [[ -f "${iso}" ]] || continue
        if [[ -z "${newest}" || "${iso}" -nt "${newest}" ]]; then
            newest="${iso}"
        fi
    done
    printf '%s\n' "${newest}"
}

host_memory_mib() {
    local key value _
    while read -r key value _; do
        if [[ "${key}" == MemTotal: ]]; then
            printf '%s\n' "$((value / 1024))"
            return 0
        fi
    done </proc/meminfo
    die "cannot read the host's memory from /proc/meminfo"
}

# Sets OVMF_CODE and OVMF_VARS_TEMPLATE, or returns 1 if no firmware is found.
find_ovmf() {
    local i
    if [[ -n "${ATENIA_OVMF_CODE:-}" || -n "${ATENIA_OVMF_VARS:-}" ]]; then
        [[ -n "${ATENIA_OVMF_CODE:-}" && -n "${ATENIA_OVMF_VARS:-}" ]] ||
            die "set both ATENIA_OVMF_CODE and ATENIA_OVMF_VARS, or neither"
        [[ -f "${ATENIA_OVMF_CODE}" ]] || die "ATENIA_OVMF_CODE: ${ATENIA_OVMF_CODE} is not a file"
        [[ -f "${ATENIA_OVMF_VARS}" ]] || die "ATENIA_OVMF_VARS: ${ATENIA_OVMF_VARS} is not a file"
        OVMF_CODE="${ATENIA_OVMF_CODE}"
        OVMF_VARS_TEMPLATE="${ATENIA_OVMF_VARS}"
        return 0
    fi
    for ((i = 0; i < ${#OVMF_PAIRS[@]}; i += 2)); do
        if [[ -f "${OVMF_PAIRS[i]}" && -f "${OVMF_PAIRS[i + 1]}" ]]; then
            OVMF_CODE="${OVMF_PAIRS[i]}"
            OVMF_VARS_TEMPLATE="${OVMF_PAIRS[i + 1]}"
            return 0
        fi
    done
    return 1
}

qemu_has_gtk() {
    "${QEMU}" -display help 2>/dev/null | grep -qx gtk
}

# Sets MISSING (what is missing, for people) and MISSING_DEBS (the Debian and
# Ubuntu packages that provide it).
check_requirements() {
    MISSING=()
    MISSING_DEBS=()
    if ! command -v "${QEMU}" >/dev/null 2>&1; then
        MISSING+=("QEMU (${QEMU})")
        MISSING_DEBS+=(qemu-system-x86)
        if [[ "${display}" == gtk ]]; then
            MISSING_DEBS+=(qemu-system-gui)
        fi
    elif [[ "${display}" == gtk ]] && ! qemu_has_gtk; then
        MISSING+=("the GTK display of QEMU")
        MISSING_DEBS+=(qemu-system-gui)
    fi
    if [[ "${firmware}" == uefi ]] && ! find_ovmf; then
        MISSING+=("the UEFI firmware OVMF")
        MISSING_DEBS+=(ovmf)
    fi
    if [[ "${net}" == nat ]] && ! command -v "${PASST}" >/dev/null 2>&1; then
        MISSING+=("passt (the guest's network)")
        MISSING_DEBS+=(passt)
    fi
    if [[ "${net}" == nat && "$(id -u)" == 0 ]] && ! command -v setpriv >/dev/null 2>&1; then
        MISSING+=("setpriv (to check that passt, as ${RUN_AS}, can reach its socket)")
        MISSING_DEBS+=(util-linux)
    fi
}

# Whether RUN_AS, with its own group and no other, may enter the directory
# $1 and every directory on the way to it: what passt needs, once it has
# become RUN_AS, to reach its socket. Asked of the kernel as that user, so
# ACLs and every other rule count.
run_as_can_enter() {
    local gid _
    IFS=: read -r _ _ _ gid _ < <(getent passwd "${RUN_AS}") || return 1
    [[ -n "${gid}" ]] || return 1
    setpriv --reuid="${RUN_AS}" --regid="${gid}" --clear-groups -- test -x "$1" 2>/dev/null
}

# Installs MISSING_DEBS with apt-get, or stops and says what to install.
install_requirements() {
    local missing
    missing="$(printf '%s, ' "${MISSING[@]}")"
    missing="${missing%, }"
    if ((no_install || dry_run)) || ! command -v apt-get >/dev/null 2>&1; then
        if command -v apt-get >/dev/null 2>&1; then
            die "missing: ${missing}. Install them with: apt-get install --no-install-recommends ${MISSING_DEBS[*]}"
        fi
        die "missing: ${missing}. Install them with your package manager, for example
  Arch:   pacman -S qemu-desktop edk2-ovmf passt
  Fedora: dnf install qemu-kvm qemu-ui-gtk edk2-ovmf passt"
    fi
    local -a sudo=()
    if [[ "$(id -u)" != 0 ]]; then
        command -v sudo >/dev/null 2>&1 ||
            die "missing: ${missing}. Install them as root with: apt-get install --no-install-recommends ${MISSING_DEBS[*]}"
        sudo=(sudo)
    fi
    note "missing: ${missing}."
    note "installing ${MISSING_DEBS[*]} from your distribution with apt-get (--no-install stops here instead)"
    ${sudo[@]+"${sudo[@]}"} env DEBIAN_FRONTEND=noninteractive apt-get update ||
        die "apt-get update failed"
    ${sudo[@]+"${sudo[@]}"} env DEBIAN_FRONTEND=noninteractive \
        apt-get install -y --no-install-recommends "${MISSING_DEBS[@]}" ||
        die "apt-get install ${MISSING_DEBS[*]} failed"
    check_requirements
    if ((${#MISSING[@]} > 0)); then
        missing="$(printf '%s, ' "${MISSING[@]}")"
        die "still missing after installing: ${missing%, }"
    fi
}

# Sets the environment for GTK and DISPLAY_NOTE, or stops when there is no
# graphical session to open a window in.
setup_window() {
    local socket=""
    if [[ -n "${WAYLAND_DISPLAY:-}" ]]; then
        if [[ "${WAYLAND_DISPLAY}" == /* ]]; then
            socket="${WAYLAND_DISPLAY}"
        elif [[ -n "${XDG_RUNTIME_DIR:-}" ]]; then
            socket="${XDG_RUNTIME_DIR%/}/${WAYLAND_DISPLAY}"
        fi
    fi
    if [[ -n "${socket}" && -S "${socket}" ]]; then
        DISPLAY_NOTE="a window on the Wayland display ${socket}"
        return 0
    fi
    # WSLg: with systemd enabled, the session's XDG_RUNTIME_DIR (/run/user/0)
    # and /tmp/.X11-unix are systemd's, so neither the Wayland nor the X11
    # socket of WSLg is where WAYLAND_DISPLAY and DISPLAY say. WSLg's Wayland
    # socket is still in its own directory; Wayland clients take an absolute
    # path in WAYLAND_DISPLAY.
    if [[ -S "${WSLG_WAYLAND}" ]]; then
        export WAYLAND_DISPLAY="${WSLG_WAYLAND}"
        export GDK_BACKEND=wayland
        DISPLAY_NOTE="a window through WSLg (${WSLG_WAYLAND})"
        return 0
    fi
    if [[ -n "${DISPLAY:-}" ]]; then
        DISPLAY_NOTE="a window on the X11 display ${DISPLAY}"
        return 0
    fi
    die "no graphical session to open a window in (neither WAYLAND_DISPLAY nor DISPLAY works, and there is no WSLg). On Windows, WSLg comes with WSL 2: run 'wsl --update' in Windows and restart WSL. Under sudo, run this as your own user instead. Or use --display none for the serial console in this terminal."
}

# Path of the persistent UEFI variable store of a disk image.
vars_for_disk() {
    local disk="$1" state digest
    state="${XDG_STATE_HOME:-${HOME:?HOME is not set}/.local/state}/atenia-os/run-vm"
    digest="$(printf '%s' "${disk}" | sha256sum)"
    printf '%s/%s.OVMF_VARS.fd\n' "${state}" "${digest:0:16}"
}

PASST_PID=""
RUN_DIR=""
PASST_DIR=""
cleanup() {
    if [[ -n "${PASST_PID}" ]]; then
        kill "${PASST_PID}" 2>/dev/null || true
        wait "${PASST_PID}" 2>/dev/null || true
    fi
    local dir
    for dir in "${RUN_DIR}" "${PASST_DIR}"; do
        if [[ -n "${dir}" ]]; then
            rm -rf -- "${dir}"
        fi
    done
}

# Prints a command, shell-quoted, on one line.
show_command() {
    local arg line=""
    for arg in "$@"; do
        line+="$(printf '%q' "${arg}") "
    done
    printf '%s\n' "${line% }"
}

main() {
    local memory="" cpus="" firmware=uefi display=gtk net=nat accel=auto
    local snapshot=0 no_install=0 dry_run=0 image=""
    local -a disks=()

    while (($# > 0)); do
        case "$1" in
            -h | --help)
                usage
                return 0
                ;;
            --memory | --cpus | --firmware | --display | --net | --disk | --accel)
                (($# >= 2)) || usage_error "$1 needs a value"
                case "$1" in
                    --memory) memory="$2" ;;
                    --cpus) cpus="$2" ;;
                    --firmware) firmware="$2" ;;
                    --display) display="$2" ;;
                    --net) net="$2" ;;
                    --disk) disks+=("$2") ;;
                    --accel) accel="$2" ;;
                esac
                shift 2
                ;;
            --snapshot)
                snapshot=1
                shift
                ;;
            --no-install)
                no_install=1
                shift
                ;;
            --dry-run)
                dry_run=1
                shift
                ;;
            --)
                shift
                break
                ;;
            -*)
                usage_error "unknown option '$1'"
                ;;
            *)
                [[ -z "${image}" ]] || usage_error "only one IMAGE can be booted; attach others with --disk"
                image="$1"
                shift
                ;;
        esac
    done
    if (($# > 0)); then
        [[ -z "${image}" && $# -eq 1 ]] || usage_error "only one IMAGE can be booted; attach others with --disk"
        image="$1"
    fi

    case "${firmware}" in uefi | bios) ;; *) usage_error "--firmware must be uefi or bios, not '${firmware}'" ;; esac
    case "${display}" in gtk | none) ;; *) usage_error "--display must be gtk or none, not '${display}'" ;; esac
    case "${net}" in nat | isolated | none) ;; *) usage_error "--net must be nat, isolated or none, not '${net}'" ;; esac
    case "${accel}" in auto | kvm | tcg) ;; *) usage_error "--accel must be auto, kvm or tcg, not '${accel}'" ;; esac

    local host_mib host_cpus
    host_mib="$(host_memory_mib)"
    host_cpus="$(nproc)"
    if [[ -z "${memory}" ]]; then
        memory=$((host_mib / 2 < 4096 ? host_mib / 2 : 4096))
    elif ! [[ "${memory}" =~ ^[1-9][0-9]{0,6}$ ]] || ((memory < 512 || memory > host_mib)); then
        usage_error "--memory must be a number of MiB from 512 to the host's ${host_mib}, not '${memory}'"
    fi
    if [[ -z "${cpus}" ]]; then
        cpus=$((host_cpus / 2))
        ((cpus >= 1)) || cpus=1
        ((cpus <= 4)) || cpus=4
    elif ! [[ "${cpus}" =~ ^[1-9][0-9]{0,3}$ ]] || ((cpus > host_cpus)); then
        usage_error "--cpus must be a number from 1 to the host's ${host_cpus}, not '${cpus}'"
    fi

    # The image to boot and the disks to attach, as absolute paths.
    if [[ -z "${image}" ]]; then
        image="$(default_image)"
        [[ -n "${image}" ]] ||
            die "no out/atenia-*.iso in $(repo_root): build it with 'scripts/dev.sh packages && scripts/dev.sh iso', or give the path of an image"
    fi
    [[ -f "${image}" ]] || die "${image} does not exist or is not a file"
    image="$(realpath -e -- "${image}")"
    local is_iso=0 image_format=""
    if [[ "${image,,}" == *.iso ]]; then
        is_iso=1
    else
        image_format="$(disk_format "${image}")"
    fi
    local -a disk_paths=() disk_formats=()
    local disk
    for disk in ${disks[@]+"${disks[@]}"}; do
        [[ -f "${disk}" ]] || die "--disk ${disk} does not exist or is not a file (create one with: qemu-img create -f qcow2 ${disk} 32G)"
        disk_formats+=("$(disk_format "${disk}")")
        disk="$(realpath -e -- "${disk}")"
        [[ "${disk}" != "${image}" ]] || die "--disk ${disk} is the image being booted"
        disk_paths+=("${disk}")
    done

    check_requirements
    if ((${#MISSING[@]} > 0)); then
        install_requirements
    fi
    local qemu_help
    qemu_help="$("${QEMU}" -help 2>/dev/null)" || die "${QEMU} -help failed"

    local accel_note
    case "${accel}" in
        kvm)
            [[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]] ||
                die "--accel kvm: /dev/kvm is missing or you may not open it (add yourself to the kvm group, or use --accel tcg)"
            ;;
        auto)
            if [[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]]; then
                accel=kvm
            else
                accel=tcg
                note "/dev/kvm is missing or you may not open it: emulating the CPU in software (TCG), which is much slower. Add yourself to the kvm group, or enable nested virtualisation, to use KVM."
            fi
            ;;
    esac
    if [[ "${accel}" == kvm ]]; then
        accel_note="KVM"
    else
        accel_note="TCG (software emulation)"
    fi

    DISPLAY_NOTE=""
    if [[ "${display}" == gtk ]]; then
        setup_window
    else
        DISPLAY_NOTE="no window; the serial console is this terminal (Ctrl-a x quits)"
    fi

    RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/atenia-run-vm.XXXXXXXX")"
    trap cleanup EXIT
    chmod 700 "${RUN_DIR}"

    local -a args=(
        -name "AtenIA OS"
        -machine q35 -nodefaults -no-user-config
        -m "${memory}" -smp "${cpus}"
        -qmp "unix:$(qemu_path "${RUN_DIR}/qmp.sock"),server=on,wait=off"
        -device virtio-rng-pci
    )
    if [[ "${accel}" == kvm ]]; then
        args+=(-accel kvm -cpu host)
    else
        args+=(-accel tcg -cpu max)
    fi

    # Confine QEMU: no obsolete system calls, no new processes, no changes
    # to its own scheduling or resources (QEMU's seccomp filter). When it
    # starts as root it opens every file and device first, then becomes
    # nobody; the filter then must let it change its user id once.
    local user_note
    if [[ "$(id -u)" == 0 ]]; then
        local nobody_ok=0
        if getent passwd "${RUN_AS}" >/dev/null 2>&1; then
            nobody_ok=1
        fi
        ((nobody_ok)) || die "started as root, but there is no '${RUN_AS}' user to run QEMU as"
        if grep -q -- '-run-with.*user=' <<<"${qemu_help}"; then
            args+=(-run-with "user=${RUN_AS}")
        elif grep -q -- '^-runas' <<<"${qemu_help}"; then
            args+=(-runas "${RUN_AS}")
        else
            die "${QEMU} can neither -run-with user= nor -runas: it would run the guest as root"
        fi
        user_note="as ${RUN_AS} (started as root)"
        if grep -q -- '^-sandbox' <<<"${qemu_help}"; then
            args+=(-sandbox "on,obsolete=deny,elevateprivileges=allow,spawn=deny,resourcecontrol=deny")
        fi
    else
        user_note="as $(id -un)"
        if grep -q -- '^-sandbox' <<<"${qemu_help}"; then
            args+=(-sandbox "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny")
        fi
    fi
    if ! grep -q -- '^-sandbox' <<<"${qemu_help}"; then
        note "this QEMU has no seccomp sandbox (-sandbox): the guest runs without that confinement"
    fi

    # Firmware. The variable store of a disk is kept between runs, so boot
    # entries an installed system writes survive; with the ISO alone, or
    # with --snapshot, each run starts from a fresh copy.
    local vars="" vars_note=""
    if [[ "${firmware}" == uefi ]]; then
        local key=""
        if ((!snapshot)); then
            if ((!is_iso)); then
                key="${image}"
            elif ((${#disk_paths[@]} > 0)); then
                key="${disk_paths[0]}"
            fi
        fi
        if [[ -n "${key}" ]]; then
            vars="$(vars_for_disk "${key}")"
            vars_note="UEFI variables kept in ${vars}"
            if ((!dry_run)) && [[ ! -f "${vars}" ]]; then
                mkdir -p "$(dirname "${vars}")"
                chmod 700 "$(dirname "${vars}")"
                cp -- "${OVMF_VARS_TEMPLATE}" "${vars}"
                chmod 600 "${vars}"
            fi
        else
            vars="${RUN_DIR}/OVMF_VARS.fd"
            vars_note="fresh UEFI variables"
            cp -- "${OVMF_VARS_TEMPLATE}" "${vars}"
            chmod 600 "${vars}"
        fi
        args+=(
            -drive "if=pflash,format=raw,unit=0,readonly=on,file=$(qemu_path "${OVMF_CODE}")"
            -drive "if=pflash,format=raw,unit=1,file=$(qemu_path "${vars}")"
        )
    fi

    # What the guest boots, then the other disks.
    local snap=""
    if ((snapshot)); then
        snap=",snapshot=on"
    fi
    if ((is_iso)); then
        args+=(
            -drive "if=none,id=cd0,media=cdrom,readonly=on,format=raw,file=$(qemu_path "${image}")"
            -device ide-cd,drive=cd0,bootindex=0
        )
    else
        args+=(
            -drive "if=none,id=disk0,format=${image_format},discard=unmap${snap},file=$(qemu_path "${image}")"
            -device virtio-blk-pci,drive=disk0,bootindex=0
        )
    fi
    local i
    for i in "${!disk_paths[@]}"; do
        args+=(
            -drive "if=none,id=disk$((i + 1)),format=${disk_formats[i]},discard=unmap${snap},file=$(qemu_path "${disk_paths[i]}")"
            -device "virtio-blk-pci,drive=disk$((i + 1)),bootindex=$((i + 1))"
        )
    done

    # Screen, keyboard and pointer. virtio-vga is virtio-gpu with a VGA mode,
    # so the firmware and the boot menus show too.
    if [[ "${display}" == gtk ]]; then
        args+=(
            -display gtk,gl=off
            -device virtio-vga
            -device qemu-xhci,id=xhci -device usb-tablet,bus=xhci.0
            -serial vc
        )
    else
        args+=(-display none -device virtio-vga -serial mon:stdio)
    fi

    # Network.
    local net_note
    local -a passt_cmd=()
    case "${net}" in
        nat)
            # passt refuses to run as root and becomes nobody before it
            # creates its socket, so the socket lives in a directory of its
            # own that only that user (and root) may enter. nobody must also
            # be able to reach that directory: passt stops at once when it
            # cannot. A TMPDIR that nobody may not enter is passed over for
            # SHARED_TMP.
            local passt_parent="${TMPDIR:-/tmp}"
            if [[ "$(id -u)" == 0 ]] && ! run_as_can_enter "${passt_parent}"; then
                if [[ "${passt_parent}" == "${SHARED_TMP}" ]]; then
                    die "passt runs as ${RUN_AS}, who may not enter ${SHARED_TMP}, where its socket would go: let every user enter it (chmod o+x on it and on the directories above it), or use --net isolated or --net none"
                fi
                run_as_can_enter "${SHARED_TMP}" ||
                    die "passt runs as ${RUN_AS}, who may enter neither TMPDIR (${passt_parent}) nor ${SHARED_TMP}, where its socket would go: set TMPDIR to a directory every user may enter, or use --net isolated or --net none"
                note "passt runs as ${RUN_AS}, who may not enter TMPDIR (${passt_parent}): its socket goes in ${SHARED_TMP} instead"
                passt_parent="${SHARED_TMP}"
            fi
            PASST_DIR="$(mktemp -d "${passt_parent}/atenia-run-vm-net.XXXXXXXX")"
            chmod 700 "${PASST_DIR}"
            if [[ "$(id -u)" == 0 ]]; then
                chown "${RUN_AS}" "${PASST_DIR}"
            fi
            # --no-map-gw: the gateway address is not the host's loopback.
            # --tcp-ports/--udp-ports none: no host port leads into the guest.
            # --one-off: passt stops when QEMU disconnects.
            passt_cmd=(
                "${PASST}" --foreground --one-off --quiet
                --socket "${PASST_DIR}/passt.sock"
                --no-map-gw --tcp-ports none --udp-ports none
            )
            args+=(
                -netdev "stream,id=net0,server=off,addr.type=unix,addr.path=$(qemu_path "${PASST_DIR}/passt.sock")"
                -device virtio-net-pci,netdev=net0,romfile=
            )
            net_note="Internet through passt; the host's loopback is not reachable"
            ;;
        isolated)
            args+=(
                -netdev user,id=net0,restrict=on
                -device virtio-net-pci,netdev=net0,romfile=
            )
            net_note="isolated (an address, nothing reachable)"
            ;;
        none)
            net_note="none"
            ;;
    esac

    local what="live ISO, read-only"
    ((is_iso)) || what="disk image, ${image_format}"
    ((!snapshot)) || what+=", changes discarded"
    note "booting ${image} (${what})"
    if ((${#disk_paths[@]} > 0)); then
        note "also attached: ${disk_paths[*]}"
    fi
    note "${firmware^^}${vars_note:+ (${vars_note})}, ${accel_note}, ${memory} MiB, ${cpus} CPUs, network: ${net_note}"
    note "QEMU runs ${user_note}; ${DISPLAY_NOTE}"

    if ((dry_run)); then
        if ((${#passt_cmd[@]} > 0)); then
            show_command "${passt_cmd[@]}"
        fi
        show_command "${QEMU}" "${args[@]}"
        return 0
    fi

    if ((${#passt_cmd[@]} > 0)); then
        "${passt_cmd[@]}" >"${RUN_DIR}/passt.log" 2>&1 &
        PASST_PID=$!
        local tries
        for ((tries = 0; tries < 100; tries++)); do
            [[ -S "${PASST_DIR}/passt.sock" ]] && break
            kill -0 "${PASST_PID}" 2>/dev/null ||
                die "passt stopped before it was ready: $(cat "${RUN_DIR}/passt.log")"
            sleep 0.1
        done
        [[ -S "${PASST_DIR}/passt.sock" ]] || die "passt did not create its socket within 10 seconds"
    fi
    note "QMP socket: ${RUN_DIR}/qmp.sock (removed when the VM stops)"

    local status=0
    "${QEMU}" "${args[@]}" || status=$?
    return "${status}"
}

main "$@"
