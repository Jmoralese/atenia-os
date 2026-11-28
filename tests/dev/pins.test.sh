#!/usr/bin/env bash
# Tests that the dev container image is built from pinned inputs only, and
# that the image it produces matches those pins (acceptance check of T004:
# "The image build is reproducible from pinned inputs").
#
# The first part reads the pins from the repository. The second part looks
# inside the built image, with no network, and needs Docker and the image
# (`scripts/dev.sh image`); without them it is skipped, and says so.
#
# Usage: tests/dev/pins.test.sh   (from the host, for example WSL)

# Single-quoted strings with '$' are meant literally: Dockerfile text, or
# scripts for an inner shell in the container.
# shellcheck disable=SC2016

set -euo pipefail

# shellcheck source=tests/dev/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

DOCKERFILE="${REPO_ROOT}/tools/dev-container/Dockerfile"

# Default value of a Dockerfile ARG.
dockerfile_arg() {
    sed -n "s/^ARG $1=\(.*\)\$/\1/p" "${DOCKERFILE}"
}

ARCH_IMAGE="$(dockerfile_arg ARCH_IMAGE)"
ARCHIVE_DATE="$(dockerfile_arg ARCHIVE_DATE)"
CHANNEL="$(sed -n 's/^channel = "\(.*\)"$/\1/p' "${REPO_ROOT}/rust-toolchain.toml")"

# --- pins in the repository -------------------------------------------------

t "base image is pinned by an archlinux:base-devel dated tag and a sha256 digest"
TAG_RE='^archlinux:base-devel-([0-9]{8})\.0\.([0-9]+)@sha256:[0-9a-f]{64}$'
if [[ "${ARCH_IMAGE}" =~ ${TAG_RE} ]]; then
    TAG_DATE="${BASH_REMATCH[1]}"
    TAG_VERSION="${BASH_REMATCH[1]}.0.${BASH_REMATCH[2]}"
else
    fail "ARCH_IMAGE is '${ARCH_IMAGE}'"
    TAG_DATE=""
    TAG_VERSION=""
fi

t "the Dockerfile has exactly one FROM, and it uses ARCH_IMAGE"
assert_eq 'FROM ${ARCH_IMAGE}' "$(grep -E '^[[:space:]]*FROM[[:space:]]' "${DOCKERFILE}")" "FROM lines"

t "the Arch Linux Archive date is the date of the base image tag"
if [[ "${ARCHIVE_DATE}" =~ ^[0-9]{4}/[0-9]{2}/[0-9]{2}$ ]]; then
    assert_eq "${TAG_DATE}" "${ARCHIVE_DATE//\//}" "archive date vs tag date"
    date -u -d "${ARCHIVE_DATE}" >/dev/null 2>&1 || fail "'${ARCHIVE_DATE}' is not a date"
else
    fail "ARCHIVE_DATE is '${ARCHIVE_DATE}', expected YYYY/MM/DD"
fi

t "packages come from the archive snapshot only"
assert_contains "$(cat "${DOCKERFILE}")" 'https://archive.archlinux.org/repos/%s/$repo/os/$arch' "Dockerfile"
assert_contains "$(cat "${DOCKERFILE}")" "pacman -Syyuu" "Dockerfile"
if grep -nE '(curl|wget)[^|]*\|[[:space:]]*(ba)?sh|:latest|pacman -Sy[[:space:]]' "${DOCKERFILE}"; then
    fail "the Dockerfile fetches something outside the pins"
fi

t "rust-toolchain.toml pins an exact stable version with rustfmt and clippy"
[[ "${CHANNEL}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "channel is '${CHANNEL}'"
assert_eq 1 "$(grep -c '^channel = ' "${REPO_ROOT}/rust-toolchain.toml")" "channel lines"
components="$(sed -n 's/^components = \(.*\)$/\1/p' "${REPO_ROOT}/rust-toolchain.toml")"
assert_contains "${components}" '"rustfmt"' "components"
assert_contains "${components}" '"clippy"' "components"

t "the workspace MSRV is not newer than the pinned toolchain"
msrv="$(sed -n 's/^rust-version = "\(.*\)"$/\1/p' "${REPO_ROOT}/Cargo.toml")"
if [[ "${msrv}" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]]; then
    lowest="$(printf '%s\n%s\n' "${msrv}" "${CHANNEL}" | sort -V | head -n1)"
    assert_eq "${msrv}" "${lowest}" "lower of MSRV ${msrv} and toolchain ${CHANNEL}"
else
    fail "rust-version in Cargo.toml is '${msrv}'"
fi

t "crates are pinned: Cargo.lock is committed"
if ! git -C "${REPO_ROOT}" rev-parse --git-dir >/dev/null 2>&1; then
    # For example a worktree created by Git for Windows, read from WSL.
    skip "git cannot read the repository at ${REPO_ROOT} from here"
elif ! git -C "${REPO_ROOT}" ls-files --error-unmatch Cargo.lock >/dev/null 2>&1; then
    fail "Cargo.lock is not tracked by Git"
fi

# --- the built image ---------------------------------------------------------

IMAGE="$(expected_image_ref "${REPO_ROOT}")"
if ! command -v docker >/dev/null 2>&1 || ! docker image inspect "${IMAGE}" >/dev/null 2>&1; then
    t "the built image matches the pins"
    skip "needs Docker and the image ${IMAGE} (run scripts/dev.sh image)"
    finish
    exit
fi

label() {
    docker image inspect --format "{{ index .Config.Labels \"$1\" }}" "${IMAGE}"
}

# in_image <script>: run a script in the image, with no network, as the
# calling user, from an empty directory.
in_image() {
    run docker run --rm --network none --user "$(id -u):$(id -g)" --workdir /tmp \
        "${IMAGE}" bash -c "$1"
}

t "image labels record the pinned inputs"
assert_eq "${CHANNEL}" "$(label org.atenia.rust-toolchain)" "org.atenia.rust-toolchain"
assert_eq "${ARCHIVE_DATE}" "$(label org.atenia.archive-date)" "org.atenia.archive-date"
# Set by the Arch Linux base image itself: proves which base it was built on.
assert_eq "${TAG_VERSION}" "$(label org.opencontainers.image.version)" "base image version"

t "the image has the pinned toolchain and only that one"
in_image 'rustc --version; cargo --version; rustup toolchain list'
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
assert_contains "${RUN_OUT}" "rustc ${CHANNEL} " "rustc --version"
assert_contains "${RUN_OUT}" "cargo ${CHANNEL} " "cargo --version"
assert_eq 1 "$(printf '%s\n' "${RUN_OUT}" | grep -c -- '-unknown-linux-gnu')" "installed toolchains"
assert_contains "${RUN_OUT}" "${CHANNEL}-x86_64-unknown-linux-gnu" "rustup toolchain list"

t "the image has rustfmt and clippy for that toolchain"
in_image 'cargo fmt --version && cargo clippy --version'
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"

t "another toolchain fails instead of being installed"
in_image 'mkdir -p /tmp/other && cd /tmp/other &&
    printf "[toolchain]\nchannel = \"1.80.0\"\n" > rust-toolchain.toml &&
    if cargo --version; then exit 10; fi; rustup toolchain list'
assert_eq 0 "${RUN_STATUS}" "exit status (10: cargo ran with an unpinned toolchain)"
assert_contains "${RUN_ERR}" "not installed" "stderr"
assert_not_contains "${RUN_ERR}" "syncing channel" "stderr"
assert_not_contains "${RUN_ERR}" "downloading" "stderr"
assert_eq 1 "$(printf '%s\n' "${RUN_OUT}" | grep -c -- '-unknown-linux-gnu')" "installed toolchains afterwards"

t "pacman points at the archive snapshot of ARCHIVE_DATE only"
in_image "grep -vE '^[[:space:]]*(#|\$)' /etc/pacman.d/mirrorlist"
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "Server = https://archive.archlinux.org/repos/${ARCHIVE_DATE}/\$repo/os/\$arch" \
    "${RUN_OUT}" "mirrorlist"

t "no installed package was built after the archive date"
in_image 'LC_ALL=C pacman -Qi 2>/dev/null | sed -n "s/^Build Date *: //p" |
    while read -r d; do date -u -d "$d" +%s; done | sort -n | tail -n1'
assert_eq 0 "${RUN_STATUS}" "exit status"
newest="${RUN_OUT}"
limit="$(date -u -d "${ARCHIVE_DATE} 23:59:59" +%s)"
if [[ ! "${newest}" =~ ^[0-9]+$ ]]; then
    fail "could not read build dates: '${newest}'"
elif ((newest > limit)); then
    fail "newest package built $(date -u -d "@${newest}"), after ${ARCHIVE_DATE}"
fi

t "every package the task lists is installed"
in_image 'pacman -Q archiso cargo-deny dbus edk2-ovmf git gtk4 gtk4-layer-shell namcap python qemu-base qemu-hw-display-virtio-gpu qemu-hw-display-virtio-vga rustup shellcheck sqlite systemd-libs 2>&1'
assert_eq 0 "${RUN_STATUS}" "exit status (output: ${RUN_OUT})"

t "the tools the gates, the ISO and the VM tests need run"
in_image 'set -e
    cargo deny --version
    shellcheck --version >/dev/null
    command -v mkarchiso
    qemu-system-x86_64 --version >/dev/null
    qemu-system-x86_64 -device help | grep -q "name \"virtio-vga\""
    test -f /usr/share/edk2/x64/OVMF_CODE.4m.fd
    test -f /usr/share/edk2/x64/OVMF_VARS.4m.fd
    pkg-config --exists gtk4 gtk4-layer-shell-0 libsystemd dbus-1 sqlite3
    python3 --version
    git --version'
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"

t "the image environment is the one scripts/dev.sh relies on"
in_image 'printf "%s|%s|%s|%s|%s|%s" "${RUSTUP_HOME}" "${CARGO_HOME}" "${CARGO_TARGET_DIR}" "${RUSTUP_AUTO_INSTALL}" "${ATENIA_DEV_CONTAINER}" "${HOME}"'
assert_eq "/opt/rustup|/cargo|/target|0|1|/home/dev" "${RUN_OUT}" "environment"

t "mount points that any uid writes to are world-writable and sticky"
in_image 'stat -c "%n %a" /cargo /target /home/dev /work'
assert_eq "/cargo 1777
/target 1777
/home/dev 1777
/work 1777" "${RUN_OUT}" "modes"

t "the toolchain is readable but not writable by an unprivileged user"
run docker run --rm --network none --user 65534:65534 "${IMAGE}" \
    bash -c 'rustc --version >/dev/null && ! touch /opt/rustup/probe 2>/dev/null'
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"

finish
