#!/usr/bin/env bash
# Host-side tests of scripts/dev.sh: command dispatch, the image tag derived
# from the pinned inputs, the image build arguments and the `docker run`
# arguments of every subcommand.
#
# Docker is replaced by a fake that records its arguments, so these tests need
# neither Docker nor network and never touch real images or volumes. Each test
# runs a copy of scripts/dev.sh inside a throwaway fixture that holds only the
# files the script reads.
#
# Usage: tests/dev/dev-sh.test.sh   (from the host, for example WSL)

# Single-quoted strings with '$' are meant literally: they are arguments under
# test or scripts for an inner shell.
# shellcheck disable=SC2016

set -euo pipefail

# shellcheck source=tests/dev/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

FAKE_BIN="${WORK}/fake-bin"
mkdir -p "${FAKE_BIN}"
# The fake docker writes each call to its own file in FAKE_DOCKER_LOG, one
# argument per line, and reports the image as present only when
# FAKE_IMAGE_EXISTS=1.
cat >"${FAKE_BIN}/docker" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
n="$(find "${FAKE_DOCKER_LOG}" -type f | wc -l)"
printf '%s\n' "$@" >"${FAKE_DOCKER_LOG}/$(printf '%03d' "${n}")"
if [[ "${1:-}" == image && "${2:-}" == inspect ]]; then
    [[ "${FAKE_IMAGE_EXISTS:-0}" == 1 ]]
fi
EOF
chmod +x "${FAKE_BIN}/docker"

# make_fixture <dir>: a minimal checkout with the files dev.sh reads.
make_fixture() {
    local dir="$1"
    mkdir -p "${dir}/scripts" "${dir}/tools/dev-container"
    cp "${REPO_ROOT}/scripts/dev.sh" "${dir}/scripts/dev.sh"
    cp "${REPO_ROOT}/tools/dev-container/Dockerfile" \
        "${REPO_ROOT}/tools/dev-container/README.md" "${dir}/tools/dev-container/"
    cp "${REPO_ROOT}/rust-toolchain.toml" "${dir}/rust-toolchain.toml"
}

# dev <fixture> [args...]: run the fixture's dev.sh on the host with the fake
# docker, from an unrelated working directory, and a fresh call log.
dev() {
    local fixture="$1"
    shift
    LOG="$(mktemp -d "${WORK}/log.XXXXXX")"
    run env -u ATENIA_DEV_CONTAINER -u ATENIA_DEV_REBUILD -u SOURCE_DATE_EPOCH \
        FAKE_DOCKER_LOG="${LOG}" PATH="${FAKE_BIN}:${PATH}" \
        ${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"} \
        bash -c 'cd / && exec bash "$0" "$@"' "${fixture}/scripts/dev.sh" "$@"
}
EXTRA_ENV=()

# Number of docker calls of the last `dev` run.
calls() {
    find "${LOG}" -type f | wc -l
}

# Path of the call of the last `dev` run whose first argument is $1 (the
# first one if there are several), or nothing.
call_of() {
    local f
    for f in "${LOG}"/*; do
        [[ -f "${f}" ]] || continue
        if [[ "$(head -n1 "${f}")" == "$1" ]]; then
            printf '%s\n' "${f}"
            return 0
        fi
    done
}

# Arguments of a call joined by single spaces, for substring checks.
joined() {
    tr '\n' ' ' <"$1"
}

# Arguments of a call after the image reference: the command run in it.
command_after_image() {
    local file="$1" image="$2"
    awk -v img="${image}" 'found { print } $0 == img { found = 1 }' "${file}"
}

FIX="${WORK}/checkout"
make_fixture "${FIX}"
FIX_ROOT="$(cd "${FIX}" && pwd -P)"
IMAGE="$(expected_image_ref "${FIX_ROOT}")"
ID="$(checkout_id "${FIX_ROOT}")"
TOOLCHAIN="$(sed -n 's/^channel = "\(.*\)"$/\1/p' "${FIX_ROOT}/rust-toolchain.toml")"

# --- dispatch ---------------------------------------------------------------

for arg in help -h --help ""; do
    t "help ('${arg}') prints usage, exits 0, calls no docker"
    if [[ -n "${arg}" ]]; then dev "${FIX}" "${arg}"; else dev "${FIX}"; fi
    assert_eq 0 "${RUN_STATUS}" "exit status"
    assert_contains "${RUN_OUT}" "Usage: scripts/dev.sh" "stdout"
    for sub in shell check build test packages iso vm run image; do
        assert_contains "${RUN_OUT}" "  ${sub}" "usage"
    done
    assert_eq 0 "$(calls)" "docker calls"
done

for arg in frobnicate CHECK "check;id" --check; do
    t "unknown command '${arg}' exits 2 with usage on stderr, calls no docker"
    dev "${FIX}" "${arg}"
    assert_eq 2 "${RUN_STATUS}" "exit status"
    assert_contains "${RUN_ERR}" "unknown command '${arg}'" "stderr"
    assert_contains "${RUN_ERR}" "Usage: scripts/dev.sh" "stderr"
    assert_eq "" "${RUN_OUT}" "stdout"
    assert_eq 0 "$(calls)" "docker calls"
done

t "docker missing: check fails with a clear message"
NO_DOCKER_BIN="${WORK}/no-docker-bin"
mkdir -p "${NO_DOCKER_BIN}"
for tool in bash env dirname cat sha256sum cut sed id stat; do
    ln -sf "$(command -v "${tool}")" "${NO_DOCKER_BIN}/${tool}"
done
run env -u ATENIA_DEV_CONTAINER PATH="${NO_DOCKER_BIN}" bash "${FIX}/scripts/dev.sh" check
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "docker is not installed" "stderr"

# --- image tag and build ----------------------------------------------------

t "image missing: build with the pinned toolchain, tagged by the input hash"
dev "${FIX}" image
assert_eq 0 "${RUN_STATUS}" "exit status"
inspect="$(call_of image)"
build="$(call_of build)"
if [[ -z "${inspect}" || -z "${build}" ]]; then
    fail "expected an 'image inspect' and a 'build' call, got $(calls) calls"
else
    assert_eq "image inspect ${IMAGE} " "$(joined "${inspect}")" "inspect call"
    assert_eq "build --build-arg RUST_TOOLCHAIN=${TOOLCHAIN} --tag ${IMAGE} ${FIX_ROOT}/tools/dev-container " \
        "$(joined "${build}")" "build call"
fi
assert_contains "${RUN_ERR}" "building ${IMAGE}" "stderr"

t "image present: no build"
EXTRA_ENV=(FAKE_IMAGE_EXISTS=1)
dev "${FIX}" image
EXTRA_ENV=()
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "" "$(call_of build)" "build call"

t "ATENIA_DEV_REBUILD=1 rebuilds without the layer cache even if the image exists"
EXTRA_ENV=(FAKE_IMAGE_EXISTS=1 ATENIA_DEV_REBUILD=1)
dev "${FIX}" image
EXTRA_ENV=()
build="$(call_of build)"
if [[ -z "${build}" ]]; then
    fail "no build call"
else
    assert_contains "$(joined "${build}")" "build --no-cache " "build call"
    assert_contains "$(joined "${build}")" "--tag ${IMAGE} " "build call"
fi

# tag_of <fixture>: the tag dev.sh builds for that fixture.
tag_of() {
    dev "$1" image
    local build
    build="$(call_of build)"
    [[ -n "${build}" ]] || return 0
    grep -A1 -x -- --tag "${build}" | tail -n1
}

t "image tag covers the Dockerfile and rust-toolchain.toml, and nothing else"
TAG_FIX="${WORK}/tag-checkout"
make_fixture "${TAG_FIX}"
base_tag="$(tag_of "${TAG_FIX}")"
assert_eq "$(expected_image_ref "$(cd "${TAG_FIX}" && pwd -P)")" "${base_tag}" "tag"
assert_eq "${base_tag}" "$(tag_of "${TAG_FIX}")" "tag on a second run"
# The checkout path is not an input of the image.
assert_eq "${IMAGE}" "${base_tag}" "tag of another checkout with the same inputs"
printf '\nMore documentation.\n' >>"${TAG_FIX}/tools/dev-container/README.md"
assert_eq "${base_tag}" "$(tag_of "${TAG_FIX}")" "tag after a README change"
cp "${TAG_FIX}/tools/dev-container/Dockerfile" "${WORK}/Dockerfile.orig"
printf '# a comment\n' >>"${TAG_FIX}/tools/dev-container/Dockerfile"
assert_ne "${base_tag}" "$(tag_of "${TAG_FIX}")" "tag after a Dockerfile change"
cp "${WORK}/Dockerfile.orig" "${TAG_FIX}/tools/dev-container/Dockerfile"
assert_eq "${base_tag}" "$(tag_of "${TAG_FIX}")" "tag after reverting the Dockerfile"
sed -i 's/^channel = ".*"$/channel = "1.100.0"/' "${TAG_FIX}/rust-toolchain.toml"
assert_ne "${base_tag}" "$(tag_of "${TAG_FIX}")" "tag after a toolchain change"
dev "${TAG_FIX}" image
assert_line "$(call_of build)" "RUST_TOOLCHAIN=1.100.0" "build call after a toolchain change"

for channel in stable 1.100 "1.100.1-beta.1" "nightly-2026-11-01" "1.100.1 " ""; do
    t "toolchain channel '${channel}' is rejected before any build"
    bad="$(mktemp -d "${WORK}/bad.XXXXXX")"
    make_fixture "${bad}"
    sed -i "s/^channel = \".*\"\$/channel = \"${channel}\"/" "${bad}/rust-toolchain.toml"
    dev "${bad}" check
    assert_ne 0 "${RUN_STATUS}" "exit status"
    assert_contains "${RUN_ERR}" "must pin an exact version" "stderr"
    build="$(call_of build)"
    if [[ -n "${build}" ]]; then
        fail "a docker build started anyway: $(joined "${build}")"
    fi
    assert_eq "" "$(call_of run)" "run call"
    # The pin is checked even when an image with that tag already exists.
    EXTRA_ENV=(FAKE_IMAGE_EXISTS=1)
    dev "${bad}" check
    EXTRA_ENV=()
    assert_ne 0 "${RUN_STATUS}" "exit status (image present)"
    assert_contains "${RUN_ERR}" "must pin an exact version" "stderr (image present)"
    assert_eq 0 "$(calls)" "docker calls (image present)"
done

t "toolchain file without a channel is rejected"
make_fixture "${WORK}/no-channel"
sed -i '/^channel = /d' "${WORK}/no-channel/rust-toolchain.toml"
dev "${WORK}/no-channel" image
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "must pin an exact version" "stderr"
assert_eq "" "$(call_of build)" "build call"

# --- docker run arguments ---------------------------------------------------

KVM_GID=""
if [[ -c /dev/kvm ]]; then
    KVM_GID="$(stat -c %g /dev/kvm)"
fi
MY_UID="$(id -u)"

# check_user_mode <run call>: the options every unprivileged subcommand gets.
check_user_mode() {
    local args
    args="$(joined "$1")"
    assert_contains "${args}" "run --rm --init " "run call"
    assert_line "$1" "${FIX_ROOT}:/src" "run call"
    # Cargo home and build output are the calling user's own volumes.
    assert_line "$1" "atenia-cargo-home-${MY_UID}:/cargo" "run call"
    assert_line "$1" "atenia-target-${ID}-${MY_UID}:/target" "run call"
    assert_eq 3 "$(grep -c -x -- '--volume' "$1")" "volumes in the run call (/src, /cargo, /target)"
    assert_contains "${args}" "--workdir /src " "run call"
    assert_contains "${args}" "--user $(id -u):$(id -g) " "run call"
    assert_no_line "$1" "--privileged" "run call"
    assert_no_line "$1" "--interactive" "run call (no terminal)"
    assert_no_line "$1" "--tty" "run call (no terminal)"
    if [[ -n "${KVM_GID}" ]]; then
        assert_contains "${args}" "--device /dev/kvm --group-add ${KVM_GID} " "run call"
    else
        assert_no_line "$1" "/dev/kvm" "run call (host has no /dev/kvm)"
    fi
}

for sub in check build test vm; do
    t "${sub}: runs dev.sh ${sub} in the container as the calling user"
    EXTRA_ENV=(FAKE_IMAGE_EXISTS=1)
    dev "${FIX}" "${sub}"
    EXTRA_ENV=()
    assert_eq 0 "${RUN_STATUS}" "exit status of the fake run"
    runcall="$(call_of run)"
    if [[ -z "${runcall}" ]]; then
        fail "no run call"
        continue
    fi
    check_user_mode "${runcall}"
    assert_eq "bash|/src/scripts/dev.sh|${sub}|" \
        "$(command_after_image "${runcall}" "${IMAGE}" | tr '\n' '|')" "command in the container"
done

t "arguments reach the container unchanged, one by one"
EXTRA_ENV=(FAKE_IMAGE_EXISTS=1)
dev "${FIX}" test --release -- --nocapture "two words" '$HOME' '*'
EXTRA_ENV=()
assert_eq 'bash|/src/scripts/dev.sh|test|--release|--|--nocapture|two words|$HOME|*|' \
    "$(command_after_image "$(call_of run)" "${IMAGE}" | tr '\n' '|')" "command in the container"

t "shell: an interactive login shell as the calling user"
EXTRA_ENV=(FAKE_IMAGE_EXISTS=1)
dev "${FIX}" shell
EXTRA_ENV=()
check_user_mode "$(call_of run)"
assert_eq "bash|-l|" "$(command_after_image "$(call_of run)" "${IMAGE}" | tr '\n' '|')" \
    "command in the container"

t "iso: root, privileged, with the per-checkout work volume and root's own caches"
EXTRA_ENV=(FAKE_IMAGE_EXISTS=1)
dev "${FIX}" iso --flag
EXTRA_ENV=()
runcall="$(call_of run)"
args="$(joined "${runcall}")"
assert_line "${runcall}" "--privileged" "run call"
assert_line "${runcall}" "atenia-work-${ID}:/work" "run call"
assert_line "${runcall}" "${FIX_ROOT}:/src" "run call"
# Root writes only to volumes of uid 0, never to the calling user's.
assert_line "${runcall}" "atenia-cargo-home-0:/cargo" "run call"
assert_line "${runcall}" "atenia-target-${ID}-0:/target" "run call"
assert_eq 4 "$(grep -c -x -- '--volume' "${runcall}")" "volumes in the run call (/src, /cargo, /target, /work)"
assert_not_contains "${args}" "--user " "run call"
assert_eq "bash|/src/scripts/dev.sh|iso|--flag|" \
    "$(command_after_image "${runcall}" "${IMAGE}" | tr '\n' '|')" "command in the container"
# The fixture is not a Git checkout: no commit time to pass on.
assert_not_contains "${args}" "SOURCE_DATE_EPOCH" "run call outside a Git checkout"

t "iso: SOURCE_DATE_EPOCH is the commit time of HEAD (ADR-0011)"
GIT_FIX="${WORK}/git-checkout"
make_fixture "${GIT_FIX}"
git -C "${GIT_FIX}" init -q
git -C "${GIT_FIX}" add -A
GIT_AUTHOR_DATE="@1700000000 +0000" GIT_COMMITTER_DATE="@1700000000 +0000" \
    git -C "${GIT_FIX}" -c user.name=test -c user.email=test@example.invalid \
    commit -q -m fixture
EXTRA_ENV=(FAKE_IMAGE_EXISTS=1)
dev "${GIT_FIX}" iso
EXTRA_ENV=()
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_contains "$(joined "$(call_of run)")" "--env SOURCE_DATE_EPOCH=1700000000 " "run call"

t "iso: a SOURCE_DATE_EPOCH set by the caller wins over the commit time"
EXTRA_ENV=(FAKE_IMAGE_EXISTS=1 SOURCE_DATE_EPOCH=1234567890)
dev "${GIT_FIX}" iso
EXTRA_ENV=()
assert_contains "$(joined "$(call_of run)")" "--env SOURCE_DATE_EPOCH=1234567890 " "run call"

# A worktree made by Git for Windows, seen from WSL: its .git file names the
# Git directory by a Windows path, which Git here cannot follow. A fake
# wslpath maps C:/ to ${WORK}/c (where the main checkout is).
WIN_C="${WORK}/c"
mkdir -p "${WIN_C}"
make_fixture "${WIN_C}/main"
git -C "${WIN_C}/main" init -q
git -C "${WIN_C}/main" add -A
GIT_AUTHOR_DATE="@1650000000 +0000" GIT_COMMITTER_DATE="@1650000000 +0000" \
    git -C "${WIN_C}/main" -c user.name=test -c user.email=test@example.invalid \
    commit -q -m fixture
git -C "${WIN_C}/main" worktree add -q "${WIN_C}/wt" -b wt 2>/dev/null
printf 'gitdir: C:/main/.git/worktrees/wt\n' >"${WIN_C}/wt/.git"
FAKE_WSL_BIN="${WORK}/fake-wsl-bin"
mkdir -p "${FAKE_WSL_BIN}"
cat >"${FAKE_WSL_BIN}/wslpath" <<'EOF'
#!/usr/bin/env bash
[[ "$1" == -u && "$2" == C:/* ]] || exit 1
printf '%s/%s\n' "${FAKE_C}" "${2#C:/}"
EOF
chmod +x "${FAKE_WSL_BIN}/wslpath"

t "iso: in a worktree made by Git for Windows, the commit time is read through wslpath"
if git -C "${WIN_C}/wt" log -1 >/dev/null 2>&1; then
    fail "the fixture is wrong: Git can read the worktree without wslpath"
fi
EXTRA_ENV=(FAKE_IMAGE_EXISTS=1 FAKE_C="${WIN_C}" PATH="${FAKE_WSL_BIN}:${FAKE_BIN}:${PATH}")
dev "${WIN_C}/wt" iso
EXTRA_ENV=()
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
assert_contains "$(joined "$(call_of run)")" "--env SOURCE_DATE_EPOCH=1650000000 " "run call"

t "iso: a Windows Git directory that wslpath cannot translate passes no commit time"
printf 'gitdir: D:/elsewhere/.git/worktrees/wt\n' >"${WIN_C}/wt/.git"
EXTRA_ENV=(FAKE_IMAGE_EXISTS=1 FAKE_C="${WIN_C}" PATH="${FAKE_WSL_BIN}:${FAKE_BIN}:${PATH}")
dev "${WIN_C}/wt" iso
EXTRA_ENV=()
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
assert_not_contains "$(joined "$(call_of run)")" "SOURCE_DATE_EPOCH" "run call"

t "SOURCE_DATE_EPOCH reaches only the iso and packages containers"
EXTRA_ENV=(FAKE_IMAGE_EXISTS=1 SOURCE_DATE_EPOCH=1234567890)
dev "${GIT_FIX}" check
EXTRA_ENV=()
assert_not_contains "$(joined "$(call_of run)")" "SOURCE_DATE_EPOCH" "check run call"

t "cargo home and build output volumes are keyed by the user id the container runs as"
# A fake id(1), so this does not depend on who runs the tests.
FAKE_ID_BIN="${WORK}/fake-id-bin"
mkdir -p "${FAKE_ID_BIN}"
cat >"${FAKE_ID_BIN}/id" <<'EOF'
#!/usr/bin/env bash
case "$1" in
    -u) printf '%s\n' "${FAKE_UID}" ;;
    -g) printf '%s\n' "${FAKE_GID}" ;;
    *) exit 1 ;;
esac
EOF
chmod +x "${FAKE_ID_BIN}/id"
for ids in 1234:2345 0:0; do
    fake_uid="${ids%%:*}"
    EXTRA_ENV=(FAKE_IMAGE_EXISTS=1 FAKE_UID="${fake_uid}" FAKE_GID="${ids##*:}"
        PATH="${FAKE_ID_BIN}:${FAKE_BIN}:${PATH}")
    dev "${FIX}" check
    EXTRA_ENV=()
    runcall="$(call_of run)"
    assert_contains "$(joined "${runcall}")" "--user ${ids} " "run call as uid ${fake_uid}"
    assert_line "${runcall}" "atenia-cargo-home-${fake_uid}:/cargo" "run call as uid ${fake_uid}"
    assert_line "${runcall}" "atenia-target-${ID}-${fake_uid}:/target" "run call as uid ${fake_uid}"
done
# A host user who is root shares its volumes with iso, which runs as root too;
# any other user never does.
EXTRA_ENV=(FAKE_IMAGE_EXISTS=1 FAKE_UID=1234 FAKE_GID=2345 PATH="${FAKE_ID_BIN}:${FAKE_BIN}:${PATH}")
dev "${FIX}" iso
EXTRA_ENV=()
runcall="$(call_of run)"
assert_line "${runcall}" "atenia-cargo-home-0:/cargo" "iso run call of uid 1234"
assert_line "${runcall}" "atenia-target-${ID}-0:/target" "iso run call of uid 1234"
assert_no_line "${runcall}" "atenia-cargo-home-1234:/cargo" "iso run call of uid 1234"

t "packages: as the calling user, unprivileged, with the commit time of HEAD (ADR-0011)"
EXTRA_ENV=(FAKE_IMAGE_EXISTS=1 FAKE_UID=1234 FAKE_GID=2345 PATH="${FAKE_ID_BIN}:${FAKE_BIN}:${PATH}")
dev "${GIT_FIX}" packages
EXTRA_ENV=()
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
runcall="$(call_of run)"
args="$(joined "${runcall}")"
assert_contains "${args}" "--user 1234:2345 " "run call"
assert_no_line "${runcall}" "--privileged" "run call"
assert_line "${runcall}" "atenia-cargo-home-1234:/cargo" "run call"
assert_eq 3 "$(grep -c -x -- '--volume' "${runcall}")" "volumes in the run call (/src, /cargo, /target)"
assert_contains "${args}" "--env SOURCE_DATE_EPOCH=1700000000 " "run call"
GIT_ROOT="$(cd "${GIT_FIX}" && pwd -P)"
assert_eq "bash|/src/scripts/dev.sh|packages|" \
    "$(command_after_image "${runcall}" "$(expected_image_ref "${GIT_ROOT}")" | tr '\n' '|')" \
    "command in the container"

t "packages: a host user who is root builds as nobody, because makepkg refuses root"
EXTRA_ENV=(FAKE_IMAGE_EXISTS=1 FAKE_UID=0 FAKE_GID=0 PATH="${FAKE_ID_BIN}:${FAKE_BIN}:${PATH}")
dev "${FIX}" packages
EXTRA_ENV=()
runcall="$(call_of run)"
assert_contains "$(joined "${runcall}")" "--user 65534:65534 " "run call as root"
assert_line "${runcall}" "atenia-cargo-home-65534:/cargo" "run call as root"
assert_line "${runcall}" "atenia-target-${ID}-65534:/target" "run call as root"
assert_no_line "${runcall}" "--privileged" "run call as root"

t "only packages maps root to nobody; check still runs as root for a root host user"
EXTRA_ENV=(FAKE_IMAGE_EXISTS=1 FAKE_UID=0 FAKE_GID=0 PATH="${FAKE_ID_BIN}:${FAKE_BIN}:${PATH}")
dev "${FIX}" check
EXTRA_ENV=()
assert_contains "$(joined "$(call_of run)")" "--user 0:0 " "check run call as root"

t "each checkout has its own target volume and shares the user's cargo home"
OTHER="${WORK}/dir with spaces/checkout"
make_fixture "${OTHER}"
OTHER_ROOT="$(cd "${OTHER}" && pwd -P)"
OTHER_ID="$(checkout_id "${OTHER_ROOT}")"
assert_ne "${ID}" "${OTHER_ID}" "checkout ids"
EXTRA_ENV=(FAKE_IMAGE_EXISTS=1)
dev "${OTHER}" check
EXTRA_ENV=()
runcall="$(call_of run)"
assert_line "${runcall}" "${OTHER_ROOT}:/src" "run call (path with spaces is one argument)"
assert_line "${runcall}" "atenia-target-${OTHER_ID}-${MY_UID}:/target" "run call"
assert_line "${runcall}" "atenia-cargo-home-${MY_UID}:/cargo" "run call"
assert_no_line "${runcall}" "atenia-target-${ID}-${MY_UID}:/target" "run call"

t "the checkout is found from the script's location, not the working directory"
# dev() already runs from /; run it from inside another checkout as well.
LOG="$(mktemp -d "${WORK}/log.XXXXXX")"
run env -u ATENIA_DEV_CONTAINER FAKE_DOCKER_LOG="${LOG}" FAKE_IMAGE_EXISTS=1 \
    PATH="${FAKE_BIN}:${PATH}" bash -c 'cd "$1" && exec bash "$0" check' \
    "${FIX}/scripts/dev.sh" "${OTHER}"
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_line "$(call_of run)" "${FIX_ROOT}:/src" "run call"

finish
