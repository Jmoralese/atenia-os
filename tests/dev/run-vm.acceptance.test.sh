#!/usr/bin/env bash
# Acceptance checks of scripts/run-vm.sh (T038) with the real QEMU, passt and
# OVMF and a built ISO, on the host (WSL 2 or Linux), with KVM:
#
#   * the live system boots to a root shell on the serial console and
#     systemd reports it running;
#   * QEMU and passt do not keep root: started as root, both run as nobody
#     with no capabilities, and QEMU under its seccomp filter with
#     no_new_privs;
#   * the network: with --net nat the guest cannot reach a service bound to
#     the host's loopback through its gateway, and reaches the Internet;
#     with --net isolated it reaches neither;
#   * QMP quit stops the VM, passt with it, and nothing is left behind;
#   * root with a TMPDIR that nobody cannot enter still gets a network;
#   * the acceptance check itself: a window opens (on Windows, a window
#     titled "QEMU (AtenIA OS)" through WSLg) and the live system in it
#     takes keyboard input: Ctrl+Alt+T opens a terminal in the live
#     desktop session, and a command typed into it checks the hostname and
#     that systemd is running, then powers the guest off.
#
# The window check opens a window on the desktop for about two minutes;
# ATENIA_TEST_WINDOW=0 skips it. The Internet check needs the network; it is
# skipped when the host itself cannot reach archive.archlinux.org.
#
# Needs python3. The ISO is ATENIA_ISO, or the newest out/atenia-*.iso.
# Missing QEMU, passt, OVMF, /dev/kvm or the ISO skip every check, and say
# which; nothing is installed (--no-install).
#
# Usage: tests/dev/run-vm.acceptance.test.sh   (from the host, for example WSL)

# Single-quoted strings with '$' are meant literally: commands for the guest's
# shell and for PowerShell.
# shellcheck disable=SC2016

set -euo pipefail

# shellcheck source=tests/dev/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

RUN_VM="${REPO_ROOT}/scripts/run-vm.sh"
BOOT_TIMEOUT="${ATENIA_TEST_BOOT_TIMEOUT:-300}"

skip_all() {
    t "run-vm.sh with the real QEMU"
    skip "$1"
    finish
    exit
}

command -v python3 >/dev/null 2>&1 || skip_all "needs python3"
[[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]] ||
    skip_all "needs a usable /dev/kvm (booting with TCG would take too long)"
ISO="${ATENIA_ISO:-}"
if [[ -z "${ISO}" ]]; then
    for candidate in "${REPO_ROOT}"/out/atenia-*.iso; do
        [[ -f "${candidate}" ]] || continue
        if [[ -z "${ISO}" || "${candidate}" -nt "${ISO}" ]]; then
            ISO="${candidate}"
        fi
    done
fi
[[ -n "${ISO}" && -f "${ISO}" ]] || skip_all "no ISO: build one with scripts/dev.sh iso, or set ATENIA_ISO"
if ! dry_err="$(bash "${RUN_VM}" --dry-run --no-install --display none "${ISO}" 2>&1 >/dev/null)"; then
    if [[ "${dry_err}" == *"run-vm.sh: missing: "* ]]; then
        skip_all "this host lacks what run-vm.sh needs: ${dry_err}"
    fi
    t "run-vm.sh --dry-run with the real tools"
    fail "${dry_err}"
    finish
    exit
fi

WORK="$(mktemp -d)"
chmod 711 "${WORK}"
VM_PIDS=()
LISTENER_PID=""
cleanup_all() {
    local pid
    for pid in ${VM_PIDS[@]+"${VM_PIDS[@]}"}; do
        if kill -0 "${pid}" 2>/dev/null; then
            kill "${pid}" 2>/dev/null || true
            wait "${pid}" 2>/dev/null || true
        fi
    done
    if [[ -n "${LISTENER_PID}" ]]; then
        kill "${LISTENER_PID}" 2>/dev/null || true
    fi
    rm -rf "${WORK}"
}
trap cleanup_all EXIT

# --- helpers -----------------------------------------------------------------

# QMP client: qmp.py <socket> quit | screendump <file> | type <text> |
# chord <keys>. `type` sends each character as key presses (US layout), as a
# person typing into the window would; `chord` presses QEMU key codes
# together, for example ctrl-alt-t.
cat >"${WORK}/qmp.py" <<'EOF'
import json, socket, sys, time

def command(f, name, **arguments):
    message = {"execute": name}
    if arguments:
        message["arguments"] = arguments
    f.write(json.dumps(message) + "\n")
    f.flush()
    while True:
        reply = json.loads(f.readline())
        if "event" in reply:
            continue
        if "error" in reply:
            sys.exit("qmp %s: %s" % (name, reply["error"]))
        return reply["return"]

SPECIAL = {" ": ["spc"], "-": ["minus"], "/": ["slash"], ".": ["dot"],
           ";": ["semicolon"], "\n": ["ret"], "|": ["shift", "backslash"],
           "&": ["shift", "7"], "=": ["equal"]}

def keys(ch):
    if ch.isdigit() or (ch.isalpha() and ch.islower()):
        return [ch]
    return SPECIAL[ch]

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
f = s.makefile("rw")
json.loads(f.readline())
command(f, "qmp_capabilities")
if sys.argv[2] == "quit":
    command(f, "quit")
elif sys.argv[2] == "screendump":
    command(f, "screendump", filename=sys.argv[3])
elif sys.argv[2] == "type":
    for ch in sys.argv[3]:
        command(f, "send-key", keys=[{"type": "qcode", "data": k} for k in keys(ch)])
        time.sleep(0.05)
elif sys.argv[2] == "chord":
    command(f, "send-key", keys=[{"type": "qcode", "data": k} for k in sys.argv[3].split("-")])
EOF

# A TCP listener on the host's loopback: writes its port to <dir>/port and
# appends a line to <dir>/connections for every connection it accepts.
cat >"${WORK}/listen.py" <<'EOF'
import os, socket, sys
d = sys.argv[1]
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
s.listen(8)
with open(os.path.join(d, "port.tmp"), "w") as f:
    f.write(str(s.getsockname()[1]))
os.rename(os.path.join(d, "port.tmp"), os.path.join(d, "port"))
while True:
    c, peer = s.accept()
    with open(os.path.join(d, "connections"), "a") as f:
        f.write("%s:%d\n" % peer)
    c.close()
EOF

# A PPM screen dump shows something when it has more than one colour.
# (QEMU writes "P6\n<width> <height>\n255\n" and the pixels.)
cat >"${WORK}/ppm.py" <<'EOF'
import sys
data = open(sys.argv[1], "rb").read()
header = data.split(b"\n", 3)
w, h = (int(x) for x in header[1].split())
pixels = header[3][: w * h * 3]
print("%dx%d %d" % (w, h, len(set(pixels[i:i + 3] for i in range(0, len(pixels), 3 * 97)))))
EOF

# Every window title on the Windows desktop that names the VM (only those:
# the other titles are the person's business). Windows PowerShell through WSL
# interop.
WINDOW_PS='Add-Type -TypeDefinition @"
using System; using System.Text; using System.Collections.Generic; using System.Runtime.InteropServices;
public static class AteniaWindows {
    public delegate bool Visit(IntPtr window, IntPtr data);
    [DllImport("user32.dll")] public static extern bool EnumWindows(Visit visit, IntPtr data);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(IntPtr window, StringBuilder text, int size);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr window);
    public static List<string> Titles() {
        var titles = new List<string>();
        EnumWindows((window, data) => {
            if (IsWindowVisible(window)) {
                var text = new StringBuilder(512);
                GetWindowText(window, text, 512);
                if (text.Length > 0) { titles.Add(text.ToString()); }
            }
            return true;
        }, IntPtr.Zero);
        return titles;
    }
}
"@
[AteniaWindows]::Titles() | Where-Object { $_ -like "*QEMU (AtenIA OS)*" }'
windows_titles() {
    local encoded
    encoded="$(printf '%s' "${WINDOW_PS}" | iconv -f UTF-8 -t UTF-16LE | base64 -w0)"
    powershell.exe -NoProfile -NonInteractive -EncodedCommand "${encoded}" </dev/null 2>/dev/null | tr -d '\r'
}

# boot <name> [run-vm.sh options...]: starts run-vm.sh in the background
# with the ISO, the serial console on <dir>/serial and its input from a FIFO
# on file descriptor VM_IN. Sets VM_DIR, VM_PID and VM_QMP (once QEMU has
# started; empty if it did not within 30 seconds).
boot() {
    VM_DIR="${WORK}/$1"
    shift
    mkdir -p "${VM_DIR}"
    mkfifo "${VM_DIR}/in"
    exec {VM_IN}<>"${VM_DIR}/in"
    bash "${RUN_VM}" --no-install "$@" "${ISO}" \
        <"${VM_DIR}/in" >"${VM_DIR}/serial" 2>"${VM_DIR}/stderr" &
    VM_PID=$!
    VM_PIDS+=("${VM_PID}")
    VM_QMP=""
    local _
    for _ in $(seq 300); do
        VM_QMP="$(sed -n 's/^run-vm\.sh: QMP socket: \(.*\) (removed when the VM stops)$/\1/p' "${VM_DIR}/stderr")"
        [[ -z "${VM_QMP}" ]] || return 0
        kill -0 "${VM_PID}" 2>/dev/null || return 0
        sleep 0.1
    done
}

# wait_serial <pattern> <seconds>: the serial console shows the fixed string.
wait_serial() {
    local _
    for _ in $(seq "$(($2 * 2))"); do
        grep -aqF -- "$1" "${VM_DIR}/serial" 2>/dev/null && return 0
        kill -0 "${VM_PID}" 2>/dev/null || return 1
        sleep 0.5
    done
    return 1
}

# guest <command>: typed on the serial console.
guest() {
    printf '%s\r' "$1" >&"${VM_IN}"
}

# wait_exit <seconds>: run-vm.sh has stopped; sets VM_STATUS ("running" if not).
wait_exit() {
    local _
    for _ in $(seq "$(($1 * 10))"); do
        if ! kill -0 "${VM_PID}" 2>/dev/null; then
            VM_STATUS=0
            wait "${VM_PID}" || VM_STATUS=$?
            return 0
        fi
        sleep 0.1
    done
    VM_STATUS=running
}

# stop_vm: QMP quit, then the checks every run must pass afterwards.
stop_vm() {
    local run_dir passt_pid="$1"
    run_dir="$(dirname "${VM_QMP}")"
    python3 -I "${WORK}/qmp.py" "${VM_QMP}" quit >/dev/null 2>&1 || fail "QMP quit failed"
    wait_exit 30
    assert_eq 0 "${VM_STATUS}" "run-vm.sh exit status after QMP quit"
    [[ ! -e "${run_dir}" ]] || fail "the QMP directory ${run_dir} is left behind"
    if [[ -n "${passt_pid}" ]] && kill -0 "${passt_pid}" 2>/dev/null; then
        fail "passt (${passt_pid}) still runs after the VM stopped"
    fi
    exec {VM_IN}>&-
}

# The passt that run-vm.sh started. By its arguments, not its name: on x86
# with AVX2, Debian's and Ubuntu's passt re-executes itself as passt.avx2.
passt_of() {
    pgrep -P "$1" -f -- '--socket .*/passt\.sock' | head -1 || true
}

# The uid fields (real, effective, saved, file system) of a process.
uids() {
    awk '/^Uid:/ { print $2, $3, $4, $5 }' "/proc/$1/status"
}

status_field() {
    awk -v key="$2:" '$1 == key { print $2 }' "/proc/$1/status"
}

IS_ROOT=0
[[ "$(id -u)" != 0 ]] || IS_ROOT=1
NOBODY_UID="$(getent passwd nobody | cut -d: -f3)"

mkdir -p "${WORK}/listener"
python3 -I "${WORK}/listen.py" "${WORK}/listener" &
LISTENER_PID=$!
for _ in $(seq 50); do
    [[ -s "${WORK}/listener/port" ]] && break
    sleep 0.1
done
PORT="$(cat "${WORK}/listener/port")"

HOST_ONLINE=0
if timeout 10 bash -c 'exec 3<>/dev/tcp/archive.archlinux.org/443' 2>/dev/null; then
    HOST_ONLINE=1
fi

# --- headless, default network -----------------------------------------------

t "nat: the live system boots to a root shell on the serial console and systemd reports running"
BOOT_START="${SECONDS}"
boot nat --display none --memory 1024 --cpus 2
[[ -n "${VM_QMP}" ]] || fail "QEMU did not start: $(cat "${VM_DIR}/stderr")"
if wait_serial "root@atenia" "${BOOT_TIMEOUT}"; then
    BOOT_SECONDS=$((SECONDS - BOOT_START))
    printf 'booted to a root shell in %d s\n' "${BOOT_SECONDS}"
    guest 'echo "SY""STEM=$(systemctl is-system-running --wait)"'
    wait_serial "SYSTEM=" 120 || true
    assert_contains "$(grep -ao 'SYSTEM=[a-z-]*' "${VM_DIR}/serial" | head -1)" "SYSTEM=running" "systemd state"
else
    BOOT_SECONDS="${BOOT_TIMEOUT}"
    fail "no root shell on the serial console within ${BOOT_TIMEOUT} s: $(tail -c 600 "${VM_DIR}/serial" | tr -cd '[:print:]\n')"
fi
QEMU_PID="$(pgrep -P "${VM_PID}" -f '^qemu-system-x86_64 ' | head -1 || true)"
PASST_PID="$(passt_of "${VM_PID}")"

t "QEMU does not keep root: it runs as nobody (or the user who started it), with no capabilities, no_new_privs and seccomp"
if [[ -z "${QEMU_PID}" ]]; then
    fail "no QEMU process under run-vm.sh"
else
    if ((IS_ROOT)); then
        assert_eq "${NOBODY_UID} ${NOBODY_UID} ${NOBODY_UID} ${NOBODY_UID}" "$(uids "${QEMU_PID}")" "QEMU uids"
    else
        assert_eq "$(id -u) $(id -u) $(id -u) $(id -u)" "$(uids "${QEMU_PID}")" "QEMU uids"
    fi
    assert_eq 0000000000000000 "$(status_field "${QEMU_PID}" CapEff)" "QEMU effective capabilities"
    assert_eq 0000000000000000 "$(status_field "${QEMU_PID}" CapPrm)" "QEMU permitted capabilities"
    assert_eq 1 "$(status_field "${QEMU_PID}" NoNewPrivs)" "QEMU no_new_privs"
    assert_eq 2 "$(status_field "${QEMU_PID}" Seccomp)" "QEMU seccomp mode (2: filter)"
fi

t "passt does not keep root either"
if [[ -z "${PASST_PID}" ]]; then
    fail "no passt process under run-vm.sh"
elif ((IS_ROOT)); then
    assert_eq "${NOBODY_UID} ${NOBODY_UID} ${NOBODY_UID} ${NOBODY_UID}" "$(uids "${PASST_PID}")" "passt uids"
    assert_eq 0000000000000000 "$(status_field "${PASST_PID}" CapEff)" "passt effective capabilities"
else
    assert_eq "$(id -u) $(id -u) $(id -u) $(id -u)" "$(uids "${PASST_PID}")" "passt uids"
fi

t "nat: a service bound to the host's loopback cannot be reached through the guest's gateway"
guest "gw=\$(command ip -color=never -4 route show default | awk '{ print \$3; exit }'); echo \"GA\"\"TEWAY=\$gw\"; if timeout 5 bash -c \"exec 3<>/dev/tcp/\$gw/${PORT}\"; then echo \"LO\"\"OPBACK=open\"; else echo \"LO\"\"OPBACK=closed\"; fi"
if wait_serial "LOOPBACK=" 30; then
    assert_contains "$(grep -ao 'LOOPBACK=[a-z]*' "${VM_DIR}/serial" | head -1)" "LOOPBACK=closed" "guest to gateway:${PORT}"
    assert_ne "GATEWAY=" "$(grep -ao 'GATEWAY=[0-9.]*' "${VM_DIR}/serial" | head -1)" "the guest's default gateway"
else
    fail "the loopback probe gave no answer"
fi
assert_eq "" "$(cat "${WORK}/listener/connections" 2>/dev/null)" "connections the host's loopback listener accepted"

t "nat: the guest reaches the Internet"
if ((!HOST_ONLINE)); then
    skip "the host itself cannot reach archive.archlinux.org:443"
else
    guest 'if timeout 15 bash -c "exec 3<>/dev/tcp/archive.archlinux.org/443"; then echo "IN""TERNET=open"; else echo "IN""TERNET=closed"; fi'
    wait_serial "INTERNET=" 40 || true
    assert_contains "$(grep -ao 'INTERNET=[a-z]*' "${VM_DIR}/serial" | head -1)" "INTERNET=open" "guest to archive.archlinux.org:443"
fi

t "QMP quit stops the VM and passt, removes the QMP directory, and run-vm.sh exits 0"
stop_vm "${PASST_PID}"

# --- headless, isolated network ----------------------------------------------

t "isolated: the guest gets an address, but neither the host's loopback (10.0.2.2) nor the Internet"
boot isolated --display none --memory 1024 --cpus 2 --net isolated
[[ -n "${VM_QMP}" ]] || fail "QEMU did not start: $(cat "${VM_DIR}/stderr")"
if wait_serial "root@atenia" "${BOOT_TIMEOUT}"; then
    [[ -z "$(passt_of "${VM_PID}")" ]] || fail "passt runs with --net isolated"
    guest "command ip -color=never -4 -o addr show scope global | grep -q 10.0.2. && echo \"AD\"\"DRESS=yes\" || echo \"AD\"\"DRESS=no\"; if timeout 5 bash -c \"exec 3<>/dev/tcp/10.0.2.2/${PORT}\"; then echo \"LO\"\"OPBACK=open\"; else echo \"LO\"\"OPBACK=closed\"; fi; if timeout 5 bash -c \"exec 3<>/dev/tcp/1.1.1.1/443\"; then echo \"OUT\"\"SIDE=open\"; else echo \"OUT\"\"SIDE=closed\"; fi"
    if wait_serial "OUTSIDE=" 60; then
        assert_contains "$(grep -ao 'ADDRESS=[a-z]*' "${VM_DIR}/serial" | head -1)" "ADDRESS=yes" "address by DHCP"
        assert_contains "$(grep -ao 'LOOPBACK=[a-z]*' "${VM_DIR}/serial" | head -1)" "LOOPBACK=closed" "guest to 10.0.2.2:${PORT}"
        assert_contains "$(grep -ao 'OUTSIDE=[a-z]*' "${VM_DIR}/serial" | head -1)" "OUTSIDE=closed" "guest to 1.1.1.1:443"
    else
        fail "the isolation probe gave no answer"
    fi
else
    fail "no root shell on the serial console within ${BOOT_TIMEOUT} s"
fi
assert_eq "" "$(cat "${WORK}/listener/connections" 2>/dev/null)" "connections the host's loopback listener accepted"
[[ -z "${VM_QMP}" ]] || stop_vm ""

# --- root with a private TMPDIR ----------------------------------------------

t "as root with a TMPDIR only root may enter, passt still starts and the VM boots with its network"
if ((!IS_ROOT)); then
    skip "not root"
else
    PRIVATE_TMP="$(mktemp -d "${WORK}/private-tmp.XXXXXX")"
    chmod 700 "${PRIVATE_TMP}"
    TMPDIR="${PRIVATE_TMP}" boot private-tmp --display none --memory 1024 --cpus 1
    if [[ -n "${VM_QMP}" ]]; then
        assert_contains "$(cat "${VM_DIR}/stderr")" \
            "passt runs as nobody, who may not enter TMPDIR (${PRIVATE_TMP}): its socket goes in /tmp instead" "stderr"
        private_passt="$(passt_of "${VM_PID}")"
        passt_sock=""
        if [[ -n "${private_passt}" ]]; then
            passt_sock="$(tr '\0' '\n' <"/proc/${private_passt}/cmdline" | awk 'prev == "--socket" { print } { prev = $0 }')"
            assert_contains "${passt_sock}" "/tmp/atenia-run-vm-net." "passt --socket"
        else
            fail "no passt process under run-vm.sh"
        fi
        # The network works: the guest gets its address and default route
        # from passt's DHCP.
        if wait_serial "root@atenia" "${BOOT_TIMEOUT}"; then
            guest 'systemctl is-system-running --wait >/dev/null; echo "GA""TEWAY=$(command ip -color=never -4 route show default | awk "{ print \$3; exit }")"'
            wait_serial "GATEWAY=" 120 || true
            assert_ne "GATEWAY=" "$(grep -ao 'GATEWAY=[0-9.]*' "${VM_DIR}/serial" | head -1)" "the guest's default gateway"
        else
            fail "no root shell on the serial console within ${BOOT_TIMEOUT} s"
        fi
        stop_vm "${private_passt}"
        if [[ -n "${passt_sock}" && -e "$(dirname "${passt_sock}")" ]]; then
            fail "passt's directory $(dirname "${passt_sock}") is left behind"
        fi
    else
        wait_exit 10
        fail "the VM did not start (exit status ${VM_STATUS}): $(tr '\n' ' ' <"${VM_DIR}/stderr" | cut -c1-400)"
        exec {VM_IN}>&-
    fi
fi

# --- the window: T038's acceptance check -------------------------------------

t "a window opens with the live system, and the live system takes input typed into it"
if [[ "${ATENIA_TEST_WINDOW:-1}" == 0 ]]; then
    skip "ATENIA_TEST_WINDOW=0"
elif [[ ! -S /mnt/wslg/runtime-dir/wayland-0 && -z "${WAYLAND_DISPLAY:-}" && -z "${DISPLAY:-}" ]]; then
    skip "no graphical session (no WSLg, WAYLAND_DISPLAY or DISPLAY)"
else
    boot window --memory 2048 --cpus 2 --net none
    if [[ -z "${VM_QMP}" ]]; then
        fail "QEMU did not start: $(cat "${VM_DIR}/stderr")"
    else
        assert_contains "$(cat "${VM_DIR}/stderr")" "a window" "what run-vm.sh says about the display"
        # The firmware, the boot menu and the boot, then some slack: what
        # is typed before the shell is up lands in the boot menu.
        settle=$((BOOT_SECONDS * 2 + 30))
        printf 'waiting %d s for the live system in the window\n' "${settle}"
        for _ in $(seq "${settle}"); do
            kill -0 "${VM_PID}" 2>/dev/null || break
            sleep 1
        done
        if ! kill -0 "${VM_PID}" 2>/dev/null; then
            wait_exit 1
            fail "QEMU stopped by itself (status ${VM_STATUS}): $(cat "${VM_DIR}/stderr")"
        else
            if command -v powershell.exe >/dev/null 2>&1 && [[ -S /mnt/wslg/runtime-dir/wayland-0 ]]; then
                assert_contains "$(windows_titles)" "QEMU (AtenIA OS)" "Windows desktop window titles"
            else
                skip "not WSL with Windows interop: the window title on the desktop is not checked"
            fi
            # The live desktop session is on the screen (greetd, T028);
            # labwc opens a terminal on Ctrl+Alt+T. The bare background is a
            # single colour, so the dump below is taken with the terminal
            # open.
            python3 -I "${WORK}/qmp.py" "${VM_QMP}" chord ctrl-alt-t ||
                fail "pressing Ctrl+Alt+T in the window failed"
            sleep 5
            # QEMU runs as nobody when started as root: it writes the dump
            # into a directory anyone may write to.
            mkdir -p "${WORK}/dump"
            chmod 1777 "${WORK}/dump"
            python3 -I "${WORK}/qmp.py" "${VM_QMP}" screendump "${WORK}/dump/screen.ppm" ||
                fail "QMP screendump failed"
            if [[ -s "${WORK}/dump/screen.ppm" ]]; then
                read -r size colours <<<"$(python3 -I "${WORK}/ppm.py" "${WORK}/dump/screen.ppm")"
                printf 'screen %s, %s colours sampled\n' "${size}" "${colours}"
                ((colours > 1)) || fail "the screen is a single colour (${size})"
            else
                fail "no screen dump"
            fi
            # Only the live system, in its desktop session and fully
            # started, turns the VM off with this; the boot menu or an
            # emergency shell does not. The live account may power off from
            # its active session (logind's polkit rules); -i, because root is
            # logged in on the serial console too.
            python3 -I "${WORK}/qmp.py" "${VM_QMP}" type \
                "grep -qx atenia /etc/hostname && systemctl is-system-running --wait | grep -qx running && systemctl poweroff -i
" || fail "typing into the window failed"
            wait_exit 120
            assert_eq 0 "${VM_STATUS}" "run-vm.sh exit status after the guest powered off"
            if [[ "${VM_STATUS}" == running ]]; then
                python3 -I "${WORK}/qmp.py" "${VM_QMP}" quit >/dev/null 2>&1 || true
                wait_exit 30
            fi
            [[ ! -e "$(dirname "${VM_QMP}")" ]] || fail "the QMP directory is left behind"
        fi
    fi
    exec {VM_IN}>&-
fi

finish
