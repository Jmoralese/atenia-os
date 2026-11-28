#!/usr/bin/env bash
# Tests of scripts/run-vm.sh with fake QEMU, passt, apt-get, sudo, id and
# chown: option checks, the default image, the QEMU command line for each
# firmware, display, network and disk choice, dropping root, the seccomp
# sandbox, the UEFI variable stores, installing missing packages, passt's
# lifetime and the clean-up.
#
# Every test runs the script with a PATH that holds only the fakes and links
# to the few host tools the script may use, so a new dependency of the script
# shows up here. Nothing is booted and nothing is installed.
#
# Needs python3 (the fake passt and the fake Wayland display are UNIX
# sockets).
#
# Usage: tests/dev/run-vm.test.sh   (from the host, for example WSL)

# Single-quoted strings with '$' are meant literally: they are scripts for
# the fakes.
# shellcheck disable=SC2016

set -euo pipefail

# shellcheck source=tests/dev/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

if ! command -v python3 >/dev/null 2>&1; then
    t "run-vm.sh"
    skip "needs python3 for the fake sockets"
    finish
    exit
fi

WORK="$(mktemp -d)"
trap 'pkill -f "^python3 -I ${WORK}/" 2>/dev/null || true; rm -rf "${WORK}"' EXIT

# --- fixture and fakes -------------------------------------------------------

CHECKOUT="${WORK}/checkout"
mkdir -p "${CHECKOUT}/scripts" "${CHECKOUT}/out"
cp "${REPO_ROOT}/scripts/run-vm.sh" "${CHECKOUT}/scripts/run-vm.sh"
ISO="${CHECKOUT}/out/atenia-2026.11.28-x86_64.iso"
printf 'iso\n' >"${ISO}"

FIRMWARE="${WORK}/firmware"
mkdir -p "${FIRMWARE}"
printf 'code\n' >"${FIRMWARE}/CODE.fd"
printf 'vars template\n' >"${FIRMWARE}/VARS.fd"

# Host tools the script may use: linked into every PATH the tests give it.
TOOLS="${WORK}/tools"
mkdir -p "${TOOLS}"
for tool in bash cat chmod cp dirname env getent grep mkdir mktemp nproc realpath rm sha256sum sleep; do
    ln -s "$(command -v "${tool}")" "${TOOLS}/${tool}"
done

# python3 for the fakes only, under a name the script does not use.
ln -s "$(command -v python3)" "${WORK}/py"

# bind_socket <path>: a UNIX socket that stays bound while the process lives.
cat >"${WORK}/bind.py" <<'EOF'
import os, signal, socket, sys, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sys.argv[1])
s.listen(1)
if len(sys.argv) > 2:
    with open(sys.argv[2], "w") as f:
        f.write(str(os.getpid()))
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
while True:
    time.sleep(1)
EOF

FAKES="${WORK}/fakes"
mkdir -p "${FAKES}"

# Fake QEMU. `-help` and `-display help` answer as FAKE_QEMU_HELP and
# FAKE_QEMU_GTK say; any other call records its arguments (one per line),
# the display environment and whether passt's socket exists, then exits with
# FAKE_QEMU_STATUS.
cat >"${FAKES}/qemu-system-x86_64" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == -help ]]; then
    case "${FAKE_QEMU_HELP:-runas}" in
        runas) printf '%s\n' '-runas user     change to user id user just before starting the VM' \
                   '-sandbox on[,obsolete=allow|deny][,elevateprivileges=allow|deny|children]' \
                   '-run-with [async-teardown=on|off][,chroot=dir]' ;;
        run-with) printf '%s\n' '-sandbox on[,obsolete=allow|deny]' \
                   '-run-with [async-teardown=on|off][,chroot=dir][user=username|uid:gid]' ;;
        nosandbox) printf '%s\n' '-runas user     change to user id user just before starting the VM' ;;
        neither) printf '%s\n' '-sandbox on[,obsolete=allow|deny]' ;;
    esac
    exit 0
fi
if [[ "$1" == -display && "$2" == help ]]; then
    printf 'Available display backend types:\nnone\n'
    [[ "${FAKE_QEMU_GTK:-1}" == 1 ]] && printf 'gtk\n'
    exit 0
fi
printf '%s\n' "$@" >"${FAKE_LOG}/qemu.args"
printf 'WAYLAND_DISPLAY=%s\nGDK_BACKEND=%s\n' "${WAYLAND_DISPLAY:-}" "${GDK_BACKEND:-}" >"${FAKE_LOG}/qemu.env"
for arg in "$@"; do
    if [[ "${arg}" == stream,*addr.path=* ]]; then
        sock="${arg##*addr.path=}"
        if [[ -S "${sock}" ]]; then echo present; else echo absent; fi >"${FAKE_LOG}/passt-socket"
    fi
done
exit "${FAKE_QEMU_STATUS:-0}"
EOF

# Fake passt: records its arguments, then binds the socket it was given and
# waits to be stopped, or fails at once when FAKE_PASST_FAIL=1.
cat >"${FAKES}/passt" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$@" >"\${FAKE_LOG}/passt.args"
if [[ "\${FAKE_PASST_FAIL:-0}" == 1 ]]; then
    echo "passt: cannot bind" >&2
    exit 1
fi
while (( \$# > 0 )); do
    if [[ "\$1" == --socket ]]; then sock="\$2"; fi
    shift
done
exec "${WORK}/py" -I "${WORK}/bind.py" "\${sock}" "\${FAKE_LOG}/passt.pid"
EOF

# Fake id: the user id is FAKE_UID.
cat >"${FAKES}/id" <<'EOF'
#!/usr/bin/env bash
case "$1" in
    -u) printf '%s\n' "${FAKE_UID}" ;;
    -un) printf 'tester\n' ;;
    *) exit 1 ;;
esac
EOF

# Fake chown: records its arguments.
cat >"${FAKES}/chown" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"${FAKE_LOG}/chown"
EOF
chmod 755 "${FAKES}"/*
# What the fake apt-get "installs".
cp "${FAKES}/qemu-system-x86_64" "${WORK}/qemu-pristine"

# Fake apt-get and sudo, linked into a PATH only by the tests that want them.
# apt-get records each call; `install` copies the fake QEMU into place when
# FAKE_APT_INSTALLS=1.
APT="${WORK}/apt"
mkdir -p "${APT}"
cat >"${APT}/apt-get" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"\${FAKE_LOG}/apt-get"
printf 'DEBIAN_FRONTEND=%s\n' "\${DEBIAN_FRONTEND:-}" >>"\${FAKE_LOG}/apt-get"
if [[ "\$1" == install && "\${FAKE_APT_INSTALLS:-0}" == 1 ]]; then
    cp "${WORK}/qemu-pristine" "\${FAKE_INSTALL_DIR}/qemu-system-x86_64"
fi
EOF
cat >"${APT}/sudo" <<'EOF'
#!/usr/bin/env bash
printf 'sudo %s\n' "$*" >>"${FAKE_LOG}/sudo"
exec "$@"
EOF
chmod 755 "${APT}"/*

# A fake Wayland display.
WAYLAND_SOCKET="${WORK}/wayland-test"
"${WORK}/py" -I "${WORK}/bind.py" "${WAYLAND_SOCKET}" &
for _ in $(seq 50); do
    [[ -S "${WAYLAND_SOCKET}" ]] && break
    sleep 0.1
done

HOST_MIB="$(awk '/^MemTotal:/ { print int($2 / 1024) }' /proc/meminfo)"
HOST_CPUS="$(nproc)"

# vm [args...]: run the fixture's run-vm.sh with the fakes, as FAKE_UID
# (default 0), with a fresh call log in LOG, a private TMPDIR and state
# directory, and the variables in EXTRA_ENV.
vm() {
    LOG="$(mktemp -d "${WORK}/log.XXXXXX")"
    RUNTMP="${LOG}/tmp"
    STATE="${LOG}/state"
    mkdir -p "${RUNTMP}" "${STATE}" "${LOG}/install"
    run env -i HOME="${LOG}" PATH="${FAKES}:${LOG}/install:${TOOLS}" \
        FAKE_LOG="${LOG}" FAKE_UID="${FAKE_UID:-0}" FAKE_INSTALL_DIR="${LOG}/install" \
        TMPDIR="${RUNTMP}" XDG_STATE_HOME="${STATE}" \
        ATENIA_OVMF_CODE="${FIRMWARE}/CODE.fd" ATENIA_OVMF_VARS="${FIRMWARE}/VARS.fd" \
        WAYLAND_DISPLAY="${WAYLAND_SOCKET}" \
        ${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"} \
        bash "${CHECKOUT}/scripts/run-vm.sh" "$@"
}

# The value that follows <option> in the recorded QEMU arguments, every time
# it occurs, one per line.
qemu_opt() {
    awk -v opt="$1" 'prev == opt { print } { prev = $0 }' "${LOG}/qemu.args"
}

qemu_args() {
    cat "${LOG}/qemu.args" 2>/dev/null || true
}

assert_no_run_dirs() {
    local left
    left="$(find "${RUNTMP}" -mindepth 1 -maxdepth 1 2>/dev/null)"
    assert_eq "" "${left}" "directories left in TMPDIR"
}

EXTRA_ENV=()

# --- options -----------------------------------------------------------------

t "--help prints the usage and exits 0"
vm --help
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_OUT}" "Usage: scripts/run-vm.sh [options] [IMAGE]"
assert_contains "${RUN_OUT}" "--net N"

for bad in "--bogus" "--firmware efi" "--display sdl" "--net bridge" "--accel hvf" \
    "--memory 100" "--memory 4G" "--memory $((HOST_MIB + 1))" "--cpus 0" \
    "--cpus $((HOST_CPUS + 1))" "--cpus two" "--memory" "a.iso b.iso"; do
    t "a wrong command line exits 2 before anything runs: ${bad}"
    # shellcheck disable=SC2086
    vm ${bad}
    assert_eq 2 "${RUN_STATUS}" "exit status"
    assert_contains "${RUN_ERR}" "Usage:" "stderr"
    [[ ! -e "${LOG}/qemu.args" ]] || fail "QEMU ran"
done

# --- images ------------------------------------------------------------------

t "without IMAGE, the newest out/atenia-*.iso is booted read-only from a CD"
OLD_ISO="${CHECKOUT}/out/atenia-2026.01.01-x86_64.iso"
printf 'old\n' >"${OLD_ISO}"
touch -d '2026-01-01' "${OLD_ISO}"
vm --accel tcg
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "if=none,id=cd0,media=cdrom,readonly=on,format=raw,file=${ISO}" \
    "$(qemu_opt -drive | grep 'id=cd0')" "CD drive"
assert_contains "$(qemu_opt -device)" "ide-cd,drive=cd0,bootindex=0" "devices"
assert_contains "${RUN_ERR}" "booting ${ISO} (live ISO, read-only)" "stderr"
rm -f "${OLD_ISO}"

t "without IMAGE and without a built ISO, it says how to build one"
mv "${ISO}" "${WORK}/iso.away"
vm
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "scripts/dev.sh packages && scripts/dev.sh iso" "stderr"
mv "${WORK}/iso.away" "${ISO}"

t "an image that does not exist is refused"
vm "${WORK}/missing.iso"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "does not exist" "stderr"

t "a disk image whose format the name does not tell is refused"
printf 'disk\n' >"${WORK}/disk.vdi"
vm "${WORK}/disk.vdi"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "cannot tell the format" "stderr"
[[ ! -e "${LOG}/qemu.args" ]] || fail "QEMU ran"

t "a qcow2 disk boots from virtio with its format given, and keeps UEFI variables between runs"
DISK="${WORK}/installed.qcow2"
printf 'disk\n' >"${DISK}"
vm --accel tcg "${DISK}"
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "if=none,id=disk0,format=qcow2,discard=unmap,file=${DISK}" \
    "$(qemu_opt -drive | grep 'id=disk0')" "disk drive"
assert_contains "$(qemu_opt -device)" "virtio-blk-pci,drive=disk0,bootindex=0" "devices"
VARS="$(qemu_opt -drive | sed -n 's/^if=pflash,format=raw,unit=1,file=//p')"
assert_eq "${STATE}/atenia-os/run-vm" "$(dirname "${VARS}")" "variable store directory"
assert_eq "vars template" "$(cat "${VARS}" 2>/dev/null)" "new variable store"
assert_eq 600 "$(stat -c %a "${VARS}")" "variable store mode"
assert_eq 700 "$(stat -c %a "${STATE}/atenia-os/run-vm")" "state directory mode"
# A second run with the same state finds the store the guest changed.
printf 'changed by the guest\n' >"${VARS}"
SAVED_STATE="${STATE}"
EXTRA_ENV=(XDG_STATE_HOME="${SAVED_STATE}")
vm --accel tcg "${DISK}"
EXTRA_ENV=()
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "${VARS}" "$(qemu_opt -drive | sed -n 's/^if=pflash,format=raw,unit=1,file=//p')" "same store"
assert_eq "changed by the guest" "$(cat "${VARS}")" "variable store kept"

t "--snapshot discards disk writes and uses fresh UEFI variables"
vm --accel tcg --snapshot "${DISK}"
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_contains "$(qemu_opt -drive | grep 'id=disk0')" ",snapshot=on," "disk drive"
assert_contains "$(qemu_opt -drive | grep 'unit=1')" "${RUNTMP}/atenia-run-vm." "variable store"
assert_eq "" "$(find "${STATE}" -type f)" "persistent stores"
assert_contains "${RUN_ERR}" "changes discarded" "stderr"

t "--disk attaches disks after the ISO, and the first keeps the UEFI variables"
printf 'raw\n' >"${WORK}/target.raw"
printf 'img\n' >"${WORK}/second.img"
vm --accel tcg --disk "${WORK}/target.raw" --disk "${WORK}/second.img"
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "if=none,id=disk1,format=raw,discard=unmap,file=${WORK}/target.raw" \
    "$(qemu_opt -drive | grep 'id=disk1')" "first disk"
assert_eq "if=none,id=disk2,format=raw,discard=unmap,file=${WORK}/second.img" \
    "$(qemu_opt -drive | grep 'id=disk2')" "second disk"
assert_contains "$(qemu_opt -device)" "virtio-blk-pci,drive=disk1,bootindex=1" "devices"
assert_contains "$(qemu_opt -device)" "virtio-blk-pci,drive=disk2,bootindex=2" "devices"
assert_contains "$(qemu_opt -drive | grep 'unit=1')" "${STATE}/atenia-os/run-vm/" "variable store"

t "--disk that does not exist is refused with a way to create one"
vm --disk "${WORK}/new.qcow2"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "qemu-img create -f qcow2" "stderr"

t "the booted image cannot also be attached with --disk"
vm --disk "${DISK}" "${DISK}"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "is the image being booted" "stderr"

t "commas in paths are doubled for QEMU"
COMMA_DIR="${WORK}/a,b"
mkdir -p "${COMMA_DIR}"
printf 'iso\n' >"${COMMA_DIR}/x.iso"
vm --accel tcg "${COMMA_DIR}/x.iso"
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_contains "$(qemu_opt -drive | grep 'id=cd0')" "file=${WORK}/a,,b/x.iso" "CD drive"

# --- machine, firmware, defaults ---------------------------------------------

t "defaults: q35 with no default devices, UEFI, half the host's memory up to 4096 MiB, half its CPUs up to 4"
vm --accel tcg
assert_eq 0 "${RUN_STATUS}" "exit status"
expected_mib=$((HOST_MIB / 2 < 4096 ? HOST_MIB / 2 : 4096))
expected_cpus=$((HOST_CPUS / 2))
((expected_cpus >= 1)) || expected_cpus=1
((expected_cpus <= 4)) || expected_cpus=4
assert_eq "${expected_mib}" "$(qemu_opt -m)" "memory"
assert_eq "${expected_cpus}" "$(qemu_opt -smp)" "CPUs"
assert_eq "q35" "$(qemu_opt -machine)" "machine"
assert_contains "$(qemu_args)" "-nodefaults" "arguments"
assert_contains "$(qemu_args)" "-no-user-config" "arguments"
assert_eq "AtenIA OS" "$(qemu_opt -name)" "name"
assert_eq "if=pflash,format=raw,unit=0,readonly=on,file=${FIRMWARE}/CODE.fd" \
    "$(qemu_opt -drive | grep 'unit=0')" "OVMF code"
assert_contains "$(qemu_opt -device)" "virtio-rng-pci" "devices"
assert_eq "tcg" "$(qemu_opt -accel)" "accelerator"
assert_eq "max" "$(qemu_opt -cpu)" "CPU model"

t "--memory and --cpus are passed on"
vm --accel tcg --memory 2048 --cpus 1
assert_eq "2048" "$(qemu_opt -m)" "memory"
assert_eq "1" "$(qemu_opt -smp)" "CPUs"

t "--firmware bios boots SeaBIOS: no flash drives"
vm --accel tcg --firmware bios
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "" "$(qemu_opt -drive | grep pflash || true)" "flash drives"

t "the ISO alone gets a fresh copy of the UEFI variable template, deleted afterwards"
vm --accel tcg
assert_contains "$(qemu_opt -drive | grep 'unit=1')" "${RUNTMP}/atenia-run-vm." "variable store"
assert_no_run_dirs

t "ATENIA_OVMF_CODE without ATENIA_OVMF_VARS is refused"
EXTRA_ENV=(ATENIA_OVMF_VARS=)
vm --accel tcg
EXTRA_ENV=()
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "set both ATENIA_OVMF_CODE and ATENIA_OVMF_VARS" "stderr"

t "--accel kvm uses the host CPU model when /dev/kvm is usable"
if [[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]]; then
    vm --accel kvm
    assert_eq 0 "${RUN_STATUS}" "exit status"
    assert_eq "kvm" "$(qemu_opt -accel)" "accelerator"
    assert_eq "host" "$(qemu_opt -cpu)" "CPU model"
else
    vm --accel kvm
    assert_eq 1 "${RUN_STATUS}" "exit status"
    assert_contains "${RUN_ERR}" "/dev/kvm" "stderr"
fi

t "QEMU's exit status is the script's, and nothing is left behind"
EXTRA_ENV=(FAKE_QEMU_STATUS=3)
vm --accel tcg
EXTRA_ENV=()
assert_eq 3 "${RUN_STATUS}" "exit status"
assert_no_run_dirs

# --- privileges and sandbox --------------------------------------------------

t "started as root, QEMU becomes nobody (-runas) under a seccomp filter that lets it do so once"
vm --accel tcg
assert_eq "nobody" "$(qemu_opt -runas)" "-runas"
assert_eq "on,obsolete=deny,elevateprivileges=allow,spawn=deny,resourcecontrol=deny" \
    "$(qemu_opt -sandbox)" "-sandbox"
assert_contains "${RUN_ERR}" "QEMU runs as nobody (started as root)" "stderr"

t "started as root with a QEMU that has -run-with user=, that is used instead of -runas"
EXTRA_ENV=(FAKE_QEMU_HELP=run-with)
vm --accel tcg
EXTRA_ENV=()
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "user=nobody" "$(qemu_opt -run-with)" "-run-with"
assert_eq "" "$(qemu_opt -runas)" "-runas"

t "started as root with a QEMU that cannot drop root, it refuses to boot"
EXTRA_ENV=(FAKE_QEMU_HELP=neither)
vm --accel tcg
EXTRA_ENV=()
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "it would run the guest as root" "stderr"
[[ ! -e "${LOG}/qemu.args" ]] || fail "QEMU ran"
assert_no_run_dirs

t "as another user, QEMU keeps that user and may not change user ids at all"
FAKE_UID=1000 vm --accel tcg
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "" "$(qemu_opt -runas)" "-runas"
assert_eq "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny" \
    "$(qemu_opt -sandbox)" "-sandbox"
assert_contains "${RUN_ERR}" "QEMU runs as tester" "stderr"

t "a QEMU without -sandbox is named in a warning"
EXTRA_ENV=(FAKE_QEMU_HELP=nosandbox)
vm --accel tcg
EXTRA_ENV=()
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "" "$(qemu_opt -sandbox)" "-sandbox"
assert_contains "${RUN_ERR}" "no seccomp sandbox" "stderr"

# --- display -----------------------------------------------------------------

t "gtk: a window on the session's Wayland display, virtio-vga, a tablet and the serial console in a tab"
vm --accel tcg
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "gtk,gl=off" "$(qemu_opt -display)" "display"
assert_contains "$(qemu_opt -device)" "virtio-vga" "devices"
assert_contains "$(qemu_opt -device)" "usb-tablet,bus=xhci.0" "devices"
assert_eq "vc" "$(qemu_opt -serial)" "serial"
assert_line "${LOG}/qemu.env" "WAYLAND_DISPLAY=${WAYLAND_SOCKET}"
assert_line "${LOG}/qemu.env" "GDK_BACKEND="

t "gtk: a relative WAYLAND_DISPLAY is looked up in XDG_RUNTIME_DIR"
EXTRA_ENV=(WAYLAND_DISPLAY="$(basename "${WAYLAND_SOCKET}")" XDG_RUNTIME_DIR="${WORK}")
vm --accel tcg
EXTRA_ENV=()
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "a window on the Wayland display ${WAYLAND_SOCKET}" "stderr"

t "gtk: a QEMU without its GTK display counts as missing"
EXTRA_ENV=(FAKE_QEMU_GTK=0 PATH="${FAKES}:${APT}:${TOOLS}")
vm --accel tcg --no-install
EXTRA_ENV=()
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "the GTK display of QEMU" "stderr"
assert_contains "${RUN_ERR}" "qemu-system-gui" "stderr"

t "gtk: with no working Wayland or X11 display, WSLg's Wayland socket is used, else it stops and says why"
EXTRA_ENV=(WAYLAND_DISPLAY=wayland-0 XDG_RUNTIME_DIR="${WORK}/nowhere")
vm --accel tcg
EXTRA_ENV=()
if [[ -S /mnt/wslg/runtime-dir/wayland-0 ]]; then
    assert_eq 0 "${RUN_STATUS}" "exit status"
    assert_line "${LOG}/qemu.env" "WAYLAND_DISPLAY=/mnt/wslg/runtime-dir/wayland-0"
    assert_line "${LOG}/qemu.env" "GDK_BACKEND=wayland"
    assert_contains "${RUN_ERR}" "a window through WSLg" "stderr"
else
    assert_eq 1 "${RUN_STATUS}" "exit status"
    assert_contains "${RUN_ERR}" "no graphical session" "stderr"
    assert_contains "${RUN_ERR}" "--display none" "stderr"
    [[ ! -e "${LOG}/qemu.args" ]] || fail "QEMU ran"
fi

t "gtk: an X11 DISPLAY is used when there is no Wayland socket and no WSLg"
if [[ -S /mnt/wslg/runtime-dir/wayland-0 ]]; then
    skip "WSLg is present here, and it comes first"
else
    EXTRA_ENV=(WAYLAND_DISPLAY= DISPLAY=:7)
    vm --accel tcg
    EXTRA_ENV=()
    assert_eq 0 "${RUN_STATUS}" "exit status"
    assert_contains "${RUN_ERR}" "X11 display :7" "stderr"
fi

t "none: no window, the serial console and the monitor on the terminal"
EXTRA_ENV=(WAYLAND_DISPLAY=)
vm --accel tcg --display none
EXTRA_ENV=()
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "none" "$(qemu_opt -display)" "display"
assert_eq "mon:stdio" "$(qemu_opt -serial)" "serial"
assert_contains "$(qemu_opt -device)" "virtio-vga" "devices"

# --- network -----------------------------------------------------------------

t "nat: passt, with no host loopback and no forwarded ports, is ready before QEMU and stopped after"
vm --accel tcg
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "present" "$(cat "${LOG}/passt-socket" 2>/dev/null)" "passt socket when QEMU started"
for flag in --foreground --one-off --no-map-gw; do
    assert_line "${LOG}/passt.args" "${flag}"
done
assert_eq "none none" "$(awk 'prev == "--tcp-ports" || prev == "--udp-ports" { printf "%s%s", sep, $0; sep = " " } { prev = $0 }' "${LOG}/passt.args")" "forwarded ports"
assert_contains "$(qemu_opt -device)" "virtio-net-pci,netdev=net0,romfile=" "devices"
assert_contains "$(qemu_opt -netdev)" "stream,id=net0,server=off,addr.type=unix,addr.path=${RUNTMP}/atenia-run-vm-net." "netdev"
if kill -0 "$(cat "${LOG}/passt.pid")" 2>/dev/null; then
    fail "passt still runs after QEMU stopped"
fi
assert_no_run_dirs

t "nat as root: passt's directory belongs to nobody, because passt drops root before binding"
assert_contains "$(cat "${LOG}/chown")" "nobody ${RUNTMP}/atenia-run-vm-net." "chown"

t "nat: passt that stops early stops the script, with its message, and QEMU never starts"
EXTRA_ENV=(FAKE_PASST_FAIL=1)
vm --accel tcg
EXTRA_ENV=()
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "passt stopped before it was ready: passt: cannot bind" "stderr"
[[ ! -e "${LOG}/qemu.args" ]] || fail "QEMU ran"
assert_no_run_dirs

t "isolated: QEMU user networking with restrict=on, no passt"
vm --accel tcg --net isolated
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "user,id=net0,restrict=on" "$(qemu_opt -netdev)" "netdev"
[[ ! -e "${LOG}/passt.args" ]] || fail "passt ran"

t "none: no network card"
vm --accel tcg --net none
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "" "$(qemu_opt -netdev)" "netdev"
assert_not_contains "$(qemu_opt -device)" "virtio-net" "devices"

# --- missing packages --------------------------------------------------------

# QEMU is missing from these runs: the fake is moved away.
mv "${FAKES}/qemu-system-x86_64" "${WORK}/qemu.away"

t "--no-install: missing QEMU is named with the apt-get command, nothing is installed"
EXTRA_ENV=(PATH="${FAKES}:${APT}:${TOOLS}")
vm --no-install
EXTRA_ENV=()
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "missing: QEMU (qemu-system-x86_64)" "stderr"
assert_contains "${RUN_ERR}" "apt-get install --no-install-recommends qemu-system-x86 qemu-system-gui" "stderr"
[[ ! -e "${LOG}/apt-get" ]] || fail "apt-get ran"

t "--dry-run never installs"
EXTRA_ENV=(PATH="${FAKES}:${APT}:${TOOLS}")
vm --dry-run
EXTRA_ENV=()
assert_eq 1 "${RUN_STATUS}" "exit status"
[[ ! -e "${LOG}/apt-get" ]] || fail "apt-get ran"

t "without apt-get, it names the packages of other distributions"
vm
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "pacman -S qemu-desktop edk2-ovmf passt" "stderr"

t "as root with apt-get, it says what it installs, installs it and boots"
vm_install() {
    LOG="$(mktemp -d "${WORK}/log.XXXXXX")"
    RUNTMP="${LOG}/tmp"
    mkdir -p "${RUNTMP}" "${LOG}/install"
    run env -i HOME="${LOG}" PATH="${FAKES}:${APT}:${LOG}/install:${TOOLS}" \
        FAKE_LOG="${LOG}" FAKE_UID="${FAKE_UID:-0}" FAKE_INSTALL_DIR="${LOG}/install" \
        FAKE_APT_INSTALLS="${FAKE_APT_INSTALLS:-1}" TMPDIR="${RUNTMP}" \
        ATENIA_OVMF_CODE="${FIRMWARE}/CODE.fd" ATENIA_OVMF_VARS="${FIRMWARE}/VARS.fd" \
        WAYLAND_DISPLAY="${WAYLAND_SOCKET}" \
        bash "${CHECKOUT}/scripts/run-vm.sh" "$@"
}
FAKE_APT_INSTALLS="1" vm_install --accel tcg
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "update
DEBIAN_FRONTEND=noninteractive
install -y --no-install-recommends qemu-system-x86 qemu-system-gui
DEBIAN_FRONTEND=noninteractive" "$(cat "${LOG}/apt-get")" "apt-get calls"
assert_contains "${RUN_ERR}" "installing qemu-system-x86 qemu-system-gui from your distribution with apt-get" "stderr"
[[ ! -e "${LOG}/sudo" ]] || fail "sudo ran as root"
[[ -e "${LOG}/qemu.args" ]] || fail "QEMU did not run after the install"

t "as another user, it installs through sudo"
FAKE_UID=1000 FAKE_APT_INSTALLS="1" vm_install --accel tcg
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_contains "$(cat "${LOG}/sudo")" "sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends qemu-system-x86 qemu-system-gui" "sudo"

t "when the install does not provide what was missing, it stops and says so"
FAKE_APT_INSTALLS="0" vm_install --accel tcg
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "still missing after installing: QEMU (qemu-system-x86_64)" "stderr"
[[ ! -e "${LOG}/qemu.args" ]] || fail "QEMU ran"

mv "${WORK}/qemu.away" "${FAKES}/qemu-system-x86_64"

t "missing passt with --net nat is installed as passt; --net isolated does not need it"
mv "${FAKES}/passt" "${WORK}/passt.away"
EXTRA_ENV=(PATH="${FAKES}:${APT}:${TOOLS}")
vm --no-install
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "missing: passt (the guest's network)" "stderr"
assert_contains "${RUN_ERR}" "--no-install-recommends passt" "stderr"
vm --accel tcg --no-install --net isolated
EXTRA_ENV=()
assert_eq 0 "${RUN_STATUS}" "exit status"
mv "${WORK}/passt.away" "${FAKES}/passt"

# --- dry run -----------------------------------------------------------------

t "--dry-run prints passt's and QEMU's command lines and starts neither"
vm --accel tcg --dry-run
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_OUT}" "passt --foreground --one-off" "stdout"
assert_contains "${RUN_OUT}" "qemu-system-x86_64 -name AtenIA\\ OS" "stdout"
[[ ! -e "${LOG}/qemu.args" ]] || fail "QEMU ran"
[[ ! -e "${LOG}/passt.args" ]] || fail "passt ran"
assert_no_run_dirs

t "--dry-run does not create the persistent UEFI variable store"
vm --accel tcg --dry-run "${DISK}"
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "" "$(find "${STATE}" -type f)" "persistent stores"

finish
