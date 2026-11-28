#!/usr/bin/env bash
# Tests of scripts/run-vm.sh with fake QEMU, passt, apt-get, sudo, id, chown
# and setpriv: option checks, the default image, the QEMU command line for each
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
# The fake sockets run as "${WORK}/py -I ...": stop every one still bound,
# or the fake Wayland display outlives the tests and holds their output open.
trap 'pkill -f "^${WORK}/py -I " 2>/dev/null || true; rm -rf "${WORK}"' EXIT

# --- fixture and fakes -------------------------------------------------------

CHECKOUT="${WORK}/checkout"
mkdir -p "${CHECKOUT}/scripts" "${CHECKOUT}/out"
cp "${REPO_ROOT}/scripts/run-vm.sh" "${CHECKOUT}/scripts/run-vm.sh"
# WSLg's socket is a fixed path; the copy under test looks for it in WORK
# instead, so the WSLg cases do not depend on the host having WSLg.
WSLG_SOCKET="${WORK}/wslg/runtime-dir/wayland-0"
mkdir -p "$(dirname "${WSLG_SOCKET}")"
sed -i "s|\"/mnt/wslg/runtime-dir/wayland-0\"|\"${WSLG_SOCKET}\"|" "${CHECKOUT}/scripts/run-vm.sh"
WSLG_PATCHED="$(grep -c -F "\"${WSLG_SOCKET}\"" "${CHECKOUT}/scripts/run-vm.sh" || true)"
# Likewise /tmp, where passt's socket goes when nobody may not enter TMPDIR.
SHARED_TMP="${WORK}/shared"
mkdir -p "${SHARED_TMP}"
sed -i "s|^readonly SHARED_TMP=\"/tmp\"$|readonly SHARED_TMP=\"${SHARED_TMP}\"|" "${CHECKOUT}/scripts/run-vm.sh"
SHARED_PATCHED="$(grep -c -F "readonly SHARED_TMP=\"${SHARED_TMP}\"" "${CHECKOUT}/scripts/run-vm.sh" || true)"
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

# fg.py <command...>: runs it as a terminal runs its foreground job: in a
# process group of its own, with SIGINT and SIGQUIT at their defaults (a
# background job of a non-interactive shell starts with both ignored, and
# a shell cannot undo that).
cat >"${WORK}/fg.py" <<'EOF'
import os, signal, sys
signal.signal(signal.SIGINT, signal.SIG_DFL)
signal.signal(signal.SIGQUIT, signal.SIG_DFL)
os.setpgid(0, 0)
os.execvp(sys.argv[1], sys.argv[1:])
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
        "${FAKE_STAT}" -c %a "${sock%/*}" >"${FAKE_LOG}/passt-dir-mode" 2>/dev/null
    fi
    # The modes of the QMP socket's directory and of the UEFI variable store
    # while the VM runs. FAKE_GUEST_WRITE=1: the guest changes its variables.
    if [[ "${arg}" == unix:*,server=on,wait=off ]]; then
        qmp="${arg#unix:}"
        qmp="${qmp%,server=on,wait=off}"
        "${FAKE_STAT}" -c %a "${qmp%/*}" >"${FAKE_LOG}/qmp-dir-mode" 2>/dev/null
    fi
    if [[ "${arg}" == if=pflash,*unit=1,*file=* ]]; then
        vars="${arg##*file=}"
        "${FAKE_STAT}" -c %a "${vars}" >"${FAKE_LOG}/vars-mode" 2>/dev/null
        if [[ "${FAKE_GUEST_WRITE:-0}" == 1 ]]; then
            printf 'written by the guest\n' >"${vars}"
        fi
    fi
done
# FAKE_QEMU_SLEEP: the VM keeps running that many seconds.
if [[ -n "${FAKE_QEMU_SLEEP:-}" ]]; then
    exec sleep "${FAKE_QEMU_SLEEP}"
fi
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

# Fake setpriv: records its arguments. The command it would run as the other
# user, `test -x <dir>`, fails for a directory that matches one of the
# colon-separated patterns in FAKE_NO_ENTER, and succeeds for any other.
cat >"${FAKES}/setpriv" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"${FAKE_LOG}/setpriv"
dir="${!#}"
IFS=: read -r -a closed <<<"${FAKE_NO_ENTER:-}"
for pattern in ${closed[@]+"${closed[@]}"}; do
    # shellcheck disable=SC2053
    [[ "${dir}" == ${pattern} ]] && exit 1
done
exit 0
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

STAT="$(command -v stat)"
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
        FAKE_STAT="${STAT}" \
        TMPDIR="${RUNTMP}" XDG_STATE_HOME="${STATE}" \
        ATENIA_OVMF_CODE="${FIRMWARE}/CODE.fd" ATENIA_OVMF_VARS="${FIRMWARE}/VARS.fd" \
        WAYLAND_DISPLAY="${WAYLAND_SOCKET}" \
        ${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"} \
        bash "${CHECKOUT}/scripts/run-vm.sh" "$@"
}

# vm_bg [args...]: like vm, but in the background, in a process group of its
# own (as a terminal's foreground job is), with the fake VM running for
# FAKE_QEMU_SLEEP seconds (default 30). Sets BG_PID and BG_LOG, and TMPDIR
# is BG_TMP when that is set. bg_wait collects the exit status.
vm_bg() {
    BG_LOG="$(mktemp -d "${WORK}/log.XXXXXX")"
    local tmp="${BG_TMP:-${BG_LOG}/tmp}"
    mkdir -p "${tmp}" "${BG_LOG}/state"
    "${WORK}/py" -I "${WORK}/fg.py" env -i HOME="${BG_LOG}" PATH="${FAKES}:${TOOLS}" \
        FAKE_LOG="${BG_LOG}" FAKE_UID=0 FAKE_STAT="${STAT}" \
        FAKE_QEMU_SLEEP="${FAKE_QEMU_SLEEP:-30}" \
        TMPDIR="${tmp}" XDG_STATE_HOME="${BG_LOG}/state" \
        ATENIA_OVMF_CODE="${FIRMWARE}/CODE.fd" ATENIA_OVMF_VARS="${FIRMWARE}/VARS.fd" \
        WAYLAND_DISPLAY="${WAYLAND_SOCKET}" \
        bash "${CHECKOUT}/scripts/run-vm.sh" "$@" \
        </dev/null >"${BG_LOG}/stdout" 2>"${BG_LOG}/stderr" &
    BG_PID=$!
}

# wait_for_file <file>: up to 10 seconds.
wait_for_file() {
    local _
    for _ in $(seq 100); do
        [[ -e "$1" ]] && return 0
        sleep 0.1
    done
    return 1
}

# bg_wait <pid>: up to 10 seconds for it to stop; sets BG_STATUS (or
# "running" when it did not stop).
bg_wait() {
    local _
    for _ in $(seq 100); do
        if ! kill -0 "$1" 2>/dev/null; then
            BG_STATUS=0
            # 2>/dev/null: the shell's note that the job died of a signal.
            wait "$1" 2>/dev/null || BG_STATUS=$?
            return 0
        fi
        sleep 0.1
    done
    BG_STATUS=running
}

# QEMU's argument after <option> in the arguments recorded in <log dir>.
bg_qemu_opt() {
    awk -v opt="$2" 'prev == opt { print } { prev = $0 }' "$1/qemu.args"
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

t "a TMPDIR with a comma: the QMP and passt socket paths are doubled for QEMU, not for passt"
COMMA_TMP="${WORK}/t,mp"
mkdir -p "${COMMA_TMP}"
EXTRA_ENV=(TMPDIR="${COMMA_TMP}")
vm --accel tcg
EXTRA_ENV=()
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_contains "$(qemu_opt -qmp)" "unix:${WORK}/t,,mp/atenia-run-vm." "QMP socket"
assert_contains "$(qemu_opt -netdev)" "addr.path=${WORK}/t,,mp/atenia-run-vm-net." "netdev"
assert_contains "$(awk 'prev == "--socket" { print } { prev = $0 }' "${LOG}/passt.args")" \
    "${WORK}/t,mp/atenia-run-vm-net." "passt --socket"
assert_eq "" "$(find "${COMMA_TMP}" -mindepth 1 -maxdepth 1)" "directories left in TMPDIR"

t "paths with spaces reach QEMU as one argument"
mkdir -p "${WORK}/my images"
printf 'iso\n' >"${WORK}/my images/a b.iso"
vm --accel tcg "${WORK}/my images/a b.iso"
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "if=none,id=cd0,media=cdrom,readonly=on,format=raw,file=${WORK}/my images/a b.iso" \
    "$(qemu_opt -drive | grep 'id=cd0')" "CD drive"

t "extensions are matched without regard to case: .ISO is a CD, .QCOW2 is qcow2"
printf 'iso\n' >"${WORK}/UPPER.ISO"
vm --accel tcg "${WORK}/UPPER.ISO"
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_contains "$(qemu_opt -drive | grep 'id=cd0')" "media=cdrom,readonly=on" "CD drive"
printf 'disk\n' >"${WORK}/UPPER.QCOW2"
vm --accel tcg --snapshot "${WORK}/UPPER.QCOW2"
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_contains "$(qemu_opt -drive | grep 'id=disk0')" "format=qcow2" "disk drive"

t "after --, an image whose name starts with a dash is booted"
printf 'iso\n' >"${WORK}/-dash.iso"
cd "${WORK}"
vm --accel tcg -- -dash.iso
cd - >/dev/null
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_contains "$(qemu_opt -drive | grep 'id=cd0')" "file=${WORK}/-dash.iso" "CD drive"

t "a --disk that is a symbolic link to the booted image is refused too"
ln -s "${DISK}" "${WORK}/link.qcow2"
vm --accel tcg --disk "${WORK}/link.qcow2" "${DISK}"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "is the image being booted" "stderr"
[[ ! -e "${LOG}/qemu.args" ]] || fail "QEMU ran"

t "UEFI store: installing from the ISO onto --disk, then booting that disk, uses the same store"
INSTALL_STATE="$(mktemp -d "${WORK}/state.XXXXXX")"
printf 'disk\n' >"${WORK}/target.qcow2"
EXTRA_ENV=(XDG_STATE_HOME="${INSTALL_STATE}" FAKE_GUEST_WRITE=1)
vm --accel tcg --disk "${WORK}/target.qcow2"
assert_eq 0 "${RUN_STATUS}" "exit status (install)"
INSTALL_VARS="$(qemu_opt -drive | sed -n 's/^if=pflash,format=raw,unit=1,file=//p')"
EXTRA_ENV=(XDG_STATE_HOME="${INSTALL_STATE}")
vm --accel tcg "${WORK}/target.qcow2"
assert_eq 0 "${RUN_STATUS}" "exit status (installed system)"
assert_eq "${INSTALL_VARS}" "$(qemu_opt -drive | sed -n 's/^if=pflash,format=raw,unit=1,file=//p')" "store"
assert_eq "written by the guest" "$(cat "${INSTALL_VARS}")" "boot entries the installer wrote"

t "UEFI store: the same disk through a symbolic link keeps its store; another disk gets its own"
ln -s "${WORK}/target.qcow2" "${WORK}/target-link.qcow2"
vm --accel tcg "${WORK}/target-link.qcow2"
assert_eq "${INSTALL_VARS}" "$(qemu_opt -drive | sed -n 's/^if=pflash,format=raw,unit=1,file=//p')" "store through the link"
vm --accel tcg "${DISK}"
OTHER_VARS="$(qemu_opt -drive | sed -n 's/^if=pflash,format=raw,unit=1,file=//p')"
EXTRA_ENV=()
assert_ne "${INSTALL_VARS}" "${OTHER_VARS}" "store of another disk"
assert_eq "vars template" "$(cat "${OTHER_VARS}")" "store of another disk"

t "UEFI: what the guest writes never reaches the OVMF template, and the ISO's next run starts fresh"
EXTRA_ENV=(FAKE_GUEST_WRITE=1)
vm --accel tcg
EXTRA_ENV=()
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "vars template" "$(cat "${FIRMWARE}/VARS.fd")" "OVMF variable template"
assert_no_run_dirs
assert_eq "" "$(find "${STATE}" -type f)" "persistent stores"

t "while the VM runs, its QMP directory is 700, the fresh UEFI store 600 and passt's directory 700"
vm --accel tcg
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq 700 "$(cat "${LOG}/qmp-dir-mode" 2>/dev/null)" "QMP directory mode"
assert_eq 600 "$(cat "${LOG}/vars-mode" 2>/dev/null)" "UEFI store mode"
assert_eq 700 "$(cat "${LOG}/passt-dir-mode" 2>/dev/null)" "passt directory mode"

t "with --disk and --snapshot, every disk is a snapshot and the UEFI store is fresh"
vm --accel tcg --snapshot --disk "${WORK}/target.qcow2"
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_contains "$(qemu_opt -drive | grep 'id=disk1')" ",snapshot=on," "disk drive"
assert_contains "$(qemu_opt -drive | grep 'unit=1')" "${RUNTMP}/atenia-run-vm." "variable store"
assert_eq "" "$(find "${STATE}" -type f)" "persistent stores"

t "an ATENIA_OVMF_CODE that is not a file is refused before QEMU runs"
EXTRA_ENV=(ATENIA_OVMF_CODE="${WORK}/no-such-code.fd")
vm --accel tcg
EXTRA_ENV=()
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "ATENIA_OVMF_CODE: ${WORK}/no-such-code.fd is not a file" "stderr"
[[ ! -e "${LOG}/qemu.args" ]] || fail "QEMU ran"

t "a disk image with neither HOME nor XDG_STATE_HOME stops with a message, and leaves nothing behind"
EXTRA_ENV=(HOME= XDG_STATE_HOME=)
vm --accel tcg "${DISK}"
EXTRA_ENV=()
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "HOME is not set" "stderr"
[[ ! -e "${LOG}/qemu.args" ]] || fail "QEMU ran"
assert_no_run_dirs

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

t "boundaries: --memory 512 and all of the host's memory, --cpus all of the host's CPUs, are accepted"
vm --accel tcg --memory 512
assert_eq 0 "${RUN_STATUS}" "exit status (512)"
assert_eq "512" "$(qemu_opt -m)" "memory"
vm --accel tcg --memory "${HOST_MIB}" --cpus "${HOST_CPUS}"
assert_eq 0 "${RUN_STATUS}" "exit status (host's memory and CPUs)"
assert_eq "${HOST_MIB}" "$(qemu_opt -m)" "memory"
assert_eq "${HOST_CPUS}" "$(qemu_opt -smp)" "CPUs"

for bad in "--memory 511" "--memory 0512" "--memory -1" "--memory 99999999" "--cpus -1" "--cpus 1.5"; do
    t "boundaries: ${bad} is refused"
    # shellcheck disable=SC2086
    vm --accel tcg ${bad}
    assert_eq 2 "${RUN_STATUS}" "exit status"
    [[ ! -e "${LOG}/qemu.args" ]] || fail "QEMU ran"
done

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

t "started as root on a system without a nobody user, it refuses to boot"
NOGETENT="${WORK}/no-getent"
mkdir -p "${NOGETENT}"
printf '#!/usr/bin/env bash\nexit 2\n' >"${NOGETENT}/getent"
chmod 755 "${NOGETENT}/getent"
EXTRA_ENV=(PATH="${NOGETENT}:${FAKES}:${TOOLS}")
vm --accel tcg
EXTRA_ENV=()
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "there is no 'nobody' user" "stderr"
[[ ! -e "${LOG}/qemu.args" ]] || fail "QEMU ran"
[[ ! -e "${LOG}/passt.args" ]] || fail "passt ran"
assert_no_run_dirs

t "started as root with -run-with user= available, the sandbox still lets QEMU drop root once"
EXTRA_ENV=(FAKE_QEMU_HELP=run-with)
vm --accel tcg
EXTRA_ENV=()
assert_eq "on,obsolete=deny,elevateprivileges=allow,spawn=deny,resourcecontrol=deny" \
    "$(qemu_opt -sandbox)" "-sandbox"

t "as another user, QEMU keeps that user and may not change user ids at all"
FAKE_UID=1000 vm --accel tcg
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "" "$(qemu_opt -runas)" "-runas"
assert_eq "" "$(qemu_opt -run-with)" "-run-with"
[[ ! -e "${LOG}/chown" ]] || fail "chown ran as another user: $(cat "${LOG}/chown")"
[[ ! -e "${LOG}/setpriv" ]] || fail "setpriv ran as another user: $(cat "${LOG}/setpriv")"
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

t "the copy under test looks for WSLg's socket in the fixture (exactly one place)"
assert_eq 1 "${WSLG_PATCHED}" "patched WSLg paths"

t "gtk, WSL with systemd: WAYLAND_DISPLAY and DISPLAY name hidden sockets, so WSLg's own Wayland socket is used"
"${WORK}/py" -I "${WORK}/bind.py" "${WSLG_SOCKET}" "${WORK}/wslg.pid" &
wait_for_file "${WSLG_SOCKET}" || fail "the fake WSLg socket did not appear"
mkdir -p "${WORK}/run-user-0"
EXTRA_ENV=(WAYLAND_DISPLAY=wayland-0 XDG_RUNTIME_DIR="${WORK}/run-user-0" DISPLAY=:0)
vm --accel tcg
EXTRA_ENV=()
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_line "${LOG}/qemu.env" "WAYLAND_DISPLAY=${WSLG_SOCKET}"
assert_line "${LOG}/qemu.env" "GDK_BACKEND=wayland"
assert_contains "${RUN_ERR}" "a window through WSLg (${WSLG_SOCKET})" "stderr"
assert_not_contains "${RUN_ERR}" "X11" "stderr"

t "gtk: a WAYLAND_DISPLAY that is a regular file, not a socket, is not used"
printf 'not a socket\n' >"${WORK}/wayland-file"
EXTRA_ENV=(WAYLAND_DISPLAY="${WORK}/wayland-file")
vm --accel tcg
EXTRA_ENV=()
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_line "${LOG}/qemu.env" "WAYLAND_DISPLAY=${WSLG_SOCKET}"

t "gtk: a working session Wayland display comes before WSLg"
vm --accel tcg
assert_line "${LOG}/qemu.env" "WAYLAND_DISPLAY=${WAYLAND_SOCKET}"
assert_line "${LOG}/qemu.env" "GDK_BACKEND="
kill "$(cat "${WORK}/wslg.pid")" 2>/dev/null || true
for _ in $(seq 50); do
    kill -0 "$(cat "${WORK}/wslg.pid")" 2>/dev/null || break
    sleep 0.1
done
rm -f "${WSLG_SOCKET}"

t "gtk: an X11 DISPLAY is used when there is no Wayland socket and no WSLg"
EXTRA_ENV=(WAYLAND_DISPLAY= DISPLAY=:7)
vm --accel tcg
EXTRA_ENV=()
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "X11 display :7" "stderr"

t "gtk: with no Wayland socket, no WSLg and no DISPLAY, it stops, says why and leaves nothing behind"
EXTRA_ENV=(WAYLAND_DISPLAY=wayland-0 XDG_RUNTIME_DIR="${WORK}/nowhere")
vm --accel tcg
EXTRA_ENV=()
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "no graphical session" "stderr"
assert_contains "${RUN_ERR}" "wsl --update" "stderr"
assert_contains "${RUN_ERR}" "--display none" "stderr"
[[ ! -e "${LOG}/qemu.args" ]] || fail "QEMU ran"
[[ ! -e "${LOG}/passt.args" ]] || fail "passt ran"
assert_no_run_dirs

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

t "nat as root: whether nobody, with its own group only, may enter TMPDIR is asked as nobody"
NOBODY_GID="$(getent passwd nobody | awk -F: '{ print $4 }')"
assert_eq "--reuid=nobody --regid=${NOBODY_GID} --clear-groups -- test -x ${RUNTMP}" \
    "$(cat "${LOG}/setpriv" 2>/dev/null)" "setpriv calls"
assert_eq "" "$(find "${SHARED_TMP}" -mindepth 1 -maxdepth 1)" "directories in the shared /tmp"

t "the copy under test uses the fixture's shared /tmp (exactly one place)"
assert_eq 1 "${SHARED_PATCHED}" "patched shared /tmp paths"

t "nat as root with a TMPDIR nobody may not enter: passt's socket goes in /tmp instead, it says so, and nothing is left"
EXTRA_ENV=(FAKE_NO_ENTER="${WORK}/log.*/tmp")
vm --accel tcg
EXTRA_ENV=()
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "passt runs as nobody, who may not enter TMPDIR (${RUNTMP}): its socket goes in ${SHARED_TMP} instead" "stderr"
assert_contains "$(qemu_opt -netdev)" "addr.path=${SHARED_TMP}/atenia-run-vm-net." "netdev"
assert_contains "$(awk 'prev == "--socket" { print } { prev = $0 }' "${LOG}/passt.args")" \
    "${SHARED_TMP}/atenia-run-vm-net." "passt --socket"
assert_eq "present" "$(cat "${LOG}/passt-socket" 2>/dev/null)" "passt socket when QEMU started"
assert_eq 700 "$(cat "${LOG}/passt-dir-mode" 2>/dev/null)" "passt directory mode"
assert_contains "$(cat "${LOG}/chown")" "nobody ${SHARED_TMP}/atenia-run-vm-net." "chown"
assert_contains "$(qemu_opt -qmp)" "unix:${RUNTMP}/atenia-run-vm." "QMP socket (root's own, still in TMPDIR)"
assert_eq "--reuid=nobody --regid=${NOBODY_GID} --clear-groups -- test -x ${RUNTMP}
--reuid=nobody --regid=${NOBODY_GID} --clear-groups -- test -x ${SHARED_TMP}" \
    "$(cat "${LOG}/setpriv" 2>/dev/null)" "setpriv calls"
assert_no_run_dirs
assert_eq "" "$(find "${SHARED_TMP}" -mindepth 1 -maxdepth 1)" "directories left in the shared /tmp"

t "nat as root when nobody may enter neither TMPDIR nor /tmp: it stops, says why, starts neither passt nor QEMU and leaves nothing"
EXTRA_ENV=(FAKE_NO_ENTER="${WORK}/log.*/tmp:${SHARED_TMP}")
vm --accel tcg
EXTRA_ENV=()
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "passt runs as nobody, who may enter neither TMPDIR (${RUNTMP}) nor ${SHARED_TMP}" "stderr"
assert_contains "${RUN_ERR}" "--net isolated" "stderr"
[[ ! -e "${LOG}/passt.args" ]] || fail "passt ran"
[[ ! -e "${LOG}/qemu.args" ]] || fail "QEMU ran"
assert_no_run_dirs
assert_eq "" "$(find "${SHARED_TMP}" -mindepth 1 -maxdepth 1)" "directories left in the shared /tmp"

t "nat as root with TMPDIR the shared /tmp, which nobody may not enter: it stops and says why"
EXTRA_ENV=(TMPDIR="${SHARED_TMP}" FAKE_NO_ENTER="${SHARED_TMP}")
vm --accel tcg
EXTRA_ENV=()
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "passt runs as nobody, who may not enter ${SHARED_TMP}, where its socket would go" "stderr"
assert_eq "--reuid=nobody --regid=${NOBODY_GID} --clear-groups -- test -x ${SHARED_TMP}" \
    "$(cat "${LOG}/setpriv" 2>/dev/null)" "setpriv calls (the same directory is not asked twice)"
[[ ! -e "${LOG}/passt.args" ]] || fail "passt ran"
[[ ! -e "${LOG}/qemu.args" ]] || fail "QEMU ran"
assert_eq "" "$(find "${SHARED_TMP}" -mindepth 1 -maxdepth 1)" "directories left in the shared /tmp"

t "as root with --net isolated there is no passt, so TMPDIR is not checked"
vm --accel tcg --net isolated
assert_eq 0 "${RUN_STATUS}" "exit status"
[[ ! -e "${LOG}/setpriv" ]] || fail "setpriv ran: $(cat "${LOG}/setpriv")"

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
        FAKE_APT_INSTALLS="${FAKE_APT_INSTALLS:-1}" TMPDIR="${RUNTMP}" FAKE_STAT="${STAT}" \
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

t "missing setpriv as root with --net nat is installed as util-linux; other users and --net isolated do not need it"
mv "${FAKES}/setpriv" "${WORK}/setpriv.away"
EXTRA_ENV=(PATH="${FAKES}:${APT}:${TOOLS}")
vm --no-install
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "missing: setpriv (to check that passt, as nobody, can reach its socket)" "stderr"
assert_contains "${RUN_ERR}" "--no-install-recommends util-linux" "stderr"
[[ ! -e "${LOG}/passt.args" ]] || fail "passt ran"
vm --accel tcg --no-install --net isolated
assert_eq 0 "${RUN_STATUS}" "exit status (isolated)"
FAKE_UID=1000 vm --accel tcg --no-install
assert_eq 0 "${RUN_STATUS}" "exit status (another user)"
EXTRA_ENV=()
mv "${WORK}/setpriv.away" "${FAKES}/setpriv"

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

# The command lines --dry-run prints, as shell words, against the ones a real
# run uses with the same options; only the random part of the temporary
# directories differs.
same_command() {
    local printed="$1" recorded="$2" what="$3"
    local -a words=()
    eval "words=(${printed})"
    local normalise='s/atenia-run-vm\.[A-Za-z0-9]\{8\}/atenia-run-vm.X/g; s/atenia-run-vm-net\.[A-Za-z0-9]\{8\}/atenia-run-vm-net.X/g'
    assert_eq "$(sed "${normalise}" "${recorded}")" \
        "$(printf '%s\n' "${words[@]:1}" | sed "${normalise}")" "${what}"
}

for opts in "--accel tcg" "--accel tcg --net isolated --display none --firmware bios" \
    "--accel tcg --snapshot --disk ${WORK}/target.qcow2"; do
    t "--dry-run prints exactly the passt and QEMU commands a run uses: ${opts}"
    # shellcheck disable=SC2086
    vm --dry-run ${opts}
    DRY_OUT="${RUN_OUT}"
    DRY_RUNTMP="${RUNTMP}"
    # shellcheck disable=SC2086
    vm ${opts}
    assert_eq 0 "${RUN_STATUS}" "exit status"
    same_command "$(grep '^qemu-system-x86_64 ' <<<"${DRY_OUT}" | sed "s|${DRY_RUNTMP}|${RUNTMP}|g")" \
        "${LOG}/qemu.args" "QEMU command"
    if [[ -e "${LOG}/passt.args" ]]; then
        same_command "$(grep '^passt ' <<<"${DRY_OUT}" | sed "s|${DRY_RUNTMP}|${RUNTMP}|g")" \
            "${LOG}/passt.args" "passt command"
    else
        assert_eq "" "$(grep '^passt ' <<<"${DRY_OUT}" || true)" "passt in the dry run"
    fi
done

# --- stopping and running side by side ---------------------------------------

{
    for sig in INT HUP TERM; do
        t "SIG${sig} to the terminal's job while the VM runs (Ctrl-C, a closed window, a stop): passt stops and nothing is left"
        vm_bg --accel tcg
        wait_for_file "${BG_LOG}/qemu.args" || fail "QEMU did not start"
        kill -"${sig}" -- "-${BG_PID}" 2>/dev/null || fail "could not signal the job"
        bg_wait "${BG_PID}"
        assert_ne running "${BG_STATUS}" "run-vm.sh after SIG${sig}"
        assert_ne 0 "${BG_STATUS}" "exit status"
        passt_pid="$(cat "${BG_LOG}/passt.pid" 2>/dev/null || true)"
        if [[ -n "${passt_pid}" ]] && kill -0 "${passt_pid}" 2>/dev/null; then
            fail "passt still runs after SIG${sig}"
        fi
        assert_eq "" "$(find "${BG_LOG}/tmp" -mindepth 1 -maxdepth 1)" "directories left in TMPDIR"
    done

    t "two VMs at once each get their own QMP and passt directories, and both clean up"
    BG_TMP="$(mktemp -d "${WORK}/shared-tmp.XXXXXX")"
    FAKE_QEMU_SLEEP=2 vm_bg --accel tcg
    first_pid="${BG_PID}" first_log="${BG_LOG}"
    FAKE_QEMU_SLEEP=2 vm_bg --accel tcg
    second_pid="${BG_PID}" second_log="${BG_LOG}"
    unset BG_TMP
    bg_wait "${first_pid}"
    assert_eq 0 "${BG_STATUS}" "first exit status"
    bg_wait "${second_pid}"
    assert_eq 0 "${BG_STATUS}" "second exit status"
    assert_ne "$(bg_qemu_opt "${first_log}" -qmp)" "$(bg_qemu_opt "${second_log}" -qmp)" "QMP sockets"
    assert_ne "$(bg_qemu_opt "${first_log}" -netdev)" "$(bg_qemu_opt "${second_log}" -netdev)" "passt sockets"
    assert_eq "present" "$(cat "${second_log}/passt-socket" 2>/dev/null)" "second passt socket"
    assert_eq "" "$(find "${WORK}"/shared-tmp.* -mindepth 1 -maxdepth 1)" "directories left in TMPDIR"
}

finish
