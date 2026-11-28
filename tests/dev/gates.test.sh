#!/usr/bin/env bash
# Tests of scripts/dev.sh as it runs inside the dev container: the gates that
# `check` runs and how it reports them, which files reach shellcheck, and the
# in-container subcommands. Then, end to end from the host, what a command run
# through dev.sh sees in the container.
#
# The in-container part runs a copy of scripts/dev.sh in a throwaway fixture
# mounted at /src, with fake cargo and shellcheck that record their arguments
# and fail on request, in the real dev container image with no network. It
# proves how `check` behaves without depending on the code of the workspace.
#
# Needs Docker and the dev container image (`scripts/dev.sh image`); without
# them every test is skipped, and says so.
#
# Usage: tests/dev/gates.test.sh   (from the host, for example WSL)

# Single-quoted strings with '$' are meant literally: they are scripts for an
# inner shell in the container.
# shellcheck disable=SC2016

set -euo pipefail

# shellcheck source=tests/dev/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

IMAGE="$(expected_image_ref "${REPO_ROOT}")"
if ! command -v docker >/dev/null 2>&1 || ! docker image inspect "${IMAGE}" >/dev/null 2>&1; then
    t "gates inside the dev container"
    skip "needs Docker and the image ${IMAGE} (run scripts/dev.sh image)"
    finish
    exit
fi

WORK="$(mktemp -d)"
VOLUMES=()
cleanup() {
    if ((${#VOLUMES[@]} > 0)); then
        docker volume rm "${VOLUMES[@]}" >/dev/null 2>&1 || true
    fi
    rm -rf "${WORK}"
}
trap cleanup EXIT
chmod 755 "${WORK}"

SRC="${WORK}/src"
FAKE="${WORK}/fake"
LOGDIR="${WORK}/log"
mkdir -p "${SRC}/scripts" "${FAKE}" "${LOGDIR}"
chmod 777 "${LOGDIR}"
cp "${REPO_ROOT}/scripts/dev.sh" "${SRC}/scripts/dev.sh"

# Fake cargo and shellcheck: append the call to /log/calls and fail when the
# tool's name (cargo subcommand, or "shellcheck") is listed in FAKE_FAIL.
cat >"${FAKE}/cargo" <<'EOF'
#!/usr/bin/env bash
printf 'cargo %s\n' "$*" >>/log/calls
[[ " ${FAKE_FAIL:-} " != *" $1 "* ]]
EOF
cat >"${FAKE}/shellcheck" <<'EOF'
#!/usr/bin/env bash
printf 'shellcheck\n' >>/log/calls
printf '%s\n' "$@" >/log/shellcheck-args
[[ " ${FAKE_FAIL:-} " != *" shellcheck "* ]]
EOF
chmod 755 "${FAKE}/cargo" "${FAKE}/shellcheck"
# Fake ISO profile tests in the fixture: the iso-tests gate runs this file.
mkdir -p "${SRC}/tests/iso"
cat >"${SRC}/tests/iso/run.sh" <<'EOF2'
#!/usr/bin/env bash
printf 'iso-tests %s\n' "$*" >>/log/calls
[[ " ${FAKE_FAIL:-} " != *" iso "* ]]
EOF2
chmod 755 "${SRC}/tests/iso/run.sh"
# Fake D-Bus introspection check in the fixture: the dbus-xml gate runs it.
mkdir -p "${SRC}/tests/dbus"
cat >"${SRC}/tests/dbus/run.sh" <<'EOF2'
#!/usr/bin/env bash
printf 'dbus-xml %s
' "$*" >>/log/calls
[[ " ${FAKE_FAIL:-} " != *" dbus "* ]]
EOF2
chmod 755 "${SRC}/tests/dbus/run.sh"

# Fake packaging tests in the fixture: the packaging-tests gate runs this file.
mkdir -p "${SRC}/tests/packaging"
cat >"${SRC}/tests/packaging/run.sh" <<'EOF2'
#!/usr/bin/env bash
printf 'packaging-tests %s
' "$*" >>/log/calls
[[ " ${FAKE_FAIL:-} " != *" packaging "* ]]
EOF2
chmod 755 "${SRC}/tests/packaging/run.sh"

# in_container [FAKE_FAIL] -- <dev.sh args...>: run the fixture's dev.sh in
# the dev container image, as the calling user, with no network.
in_container() {
    local fail_list="$1"
    shift 2
    rm -f "${LOGDIR}/calls" "${LOGDIR}/shellcheck-args"
    : >"${LOGDIR}/calls"
    chmod 666 "${LOGDIR}/calls"
    run docker run --rm --network none --user "$(id -u):$(id -g)" \
        --volume "${SRC}:/src" --volume "${FAKE}:/fake:ro" --volume "${LOGDIR}:/log" \
        --env FAKE_FAIL="${fail_list}" \
        "${IMAGE}" bash -c 'PATH="/fake:${PATH}"; exec bash /src/scripts/dev.sh "$@"' dev.sh "$@"
}

# The fake tests/iso/run.sh, tests/dbus/run.sh and tests/packaging/run.sh log
# their arguments after their names; the gates pass none, hence the trailing
# spaces (written as printf arguments, so that no line of this file ends in a
# space).
GATE_CALLS="$(printf '%s
'     "cargo fmt --all --check"     "cargo clippy --workspace --all-targets --locked -- -D warnings"     "cargo test --workspace --locked"     "cargo deny --locked check"     "shellcheck"     "iso-tests "     "dbus-xml "     "packaging-tests ")"

GATES="rustfmt clippy tests cargo-deny shellcheck iso-tests dbus-xml packaging-tests"

# --- check: gates and reporting --------------------------------------------

t "check runs every gate of ENGINEERING.md, in order, and exits 0 when all pass"
in_container "" -- check
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "${GATE_CALLS}" "$(cat "${LOGDIR}/calls")" "gate commands"
assert_contains "${RUN_OUT}" "dev.sh check: all gates passed" "stdout"
for gate in ${GATES}; do
    assert_contains "${RUN_OUT}" "==> ${gate}: passed" "stdout"
done
assert_not_contains "${RUN_ERR}" "FAILED" "stderr"

# fake name of each gate, as FAKE_FAIL takes it.
declare -A FAKE_NAME=([rustfmt]=fmt [clippy]=clippy [tests]=test [cargo-deny]=deny [shellcheck]=shellcheck [iso-tests]=iso [dbus-xml]=dbus [packaging-tests]=packaging)

for gate in ${GATES}; do
    t "check: a failing ${gate} gate fails check, is named, and every other gate still runs"
    in_container "${FAKE_NAME[${gate}]}" -- check
    assert_eq 1 "${RUN_STATUS}" "exit status"
    assert_eq "${GATE_CALLS}" "$(cat "${LOGDIR}/calls")" "gate commands"
    assert_contains "${RUN_ERR}" "==> ${gate}: FAILED" "stderr"
    assert_contains "${RUN_ERR}" "dev.sh check: FAILED gates: ${gate}" "stderr"
    assert_not_contains "${RUN_OUT}" "all gates passed" "stdout"
done

t "check: several failing gates are all named, in gate order"
in_container "deny fmt" -- check
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "FAILED gates: rustfmt cargo-deny" "stderr"
in_container "fmt clippy test deny shellcheck iso dbus packaging" -- check
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "FAILED gates: ${GATES}" "stderr"
assert_eq "${GATE_CALLS}" "$(cat "${LOGDIR}/calls")" "gate commands"

t "check takes no arguments and then runs no gate"
in_container "" -- check --fix
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "check takes no arguments" "stderr"
assert_eq "" "$(cat "${LOGDIR}/calls")" "gate commands"

# --- which files reach shellcheck ------------------------------------------

t "shellcheck gets every shell script and nothing else"
mkdir -p "${SRC}/bin" "${SRC}/sub/target" "${SRC}/.worktrees/T999/scripts" \
    "${SRC}/target/debug" "${SRC}/out" "${SRC}/work" "${SRC}/.git/hooks"
printf '#!/usr/bin/env bash\n' >"${SRC}/bin/tool"
printf '#!/bin/sh\n' >"${SRC}/bin/posix"
printf '#!/usr/bin/env sh\n' >"${SRC}/bin/env-sh"
printf '#!/bin/bash -e\n' >"${SRC}/bin/bash-flag"
printf '#!/usr/bin/env -S bash -eu\n' >"${SRC}/bin/env-split"
printf 'echo no shebang\n' >"${SRC}/a.sh"
printf '#!/usr/bin/env bash\n' >"${SRC}/has space.sh"
printf '#!/usr/bin/env bash\n' >"${SRC}/sub/target/nested.sh"
printf '#!/usr/bin/env python3\n' >"${SRC}/bin/py"
printf '#!/usr/bin/zsh\n' >"${SRC}/bin/zsh"
printf '#!/usr/bin/env fish\n' >"${SRC}/bin/fish"
printf '# bash\n' >"${SRC}/bin/comment-bash"
printf 'not a script\n' >"${SRC}/README"
: >"${SRC}/empty"
printf '\0\1\2#!/bin/sh\n' >"${SRC}/binary"
for excluded in .worktrees/T999/scripts/dev.sh target/debug/build.sh out/x.sh work/x.sh .git/hooks/pre-commit.sh; do
    printf '#!/usr/bin/env bash\n' >"${SRC}/${excluded}"
done
in_container "" -- check
assert_eq 0 "${RUN_STATUS}" "exit status"
expected="./a.sh
./bin/bash-flag
./bin/env-sh
./bin/env-split
./bin/posix
./bin/tool
./has space.sh
./scripts/dev.sh
./sub/target/nested.sh
./tests/dbus/run.sh
./tests/iso/run.sh
./tests/packaging/run.sh"
actual="$(grep -v '^--' "${LOGDIR}/shellcheck-args" | sort)"
assert_eq "${expected}" "${actual}" "files given to shellcheck"
assert_line "${LOGDIR}/shellcheck-args" "--external-sources" "shellcheck arguments"

# --- other subcommands inside the container ---------------------------------

t "build and test run cargo on the whole workspace with the given arguments"
in_container "" -- build --release
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "cargo build --workspace --all-targets --release" "$(cat "${LOGDIR}/calls")" "cargo call"
in_container "" -- test -p atenia-common -- --nocapture
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "cargo test --workspace -p atenia-common -- --nocapture" "$(cat "${LOGDIR}/calls")" "cargo call"
in_container "test" -- test
assert_eq 1 "${RUN_STATUS}" "exit status of a failing cargo test"

t "run executes the command and returns its exit status"
in_container "" -- run printf '%s|' one "two words"
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "one|two words|" "${RUN_OUT}" "stdout"
in_container "" -- run bash -c 'exit 7'
assert_eq 7 "${RUN_STATUS}" "exit status"
in_container "" -- run
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "run needs a command" "stderr"

t "shell and image refuse to run inside the container"
in_container "" -- shell
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "already inside the dev container" "stderr"
in_container "" -- image
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "built from the host" "stderr"

t "iso and vm stop with a clear error until their scripts exist"
in_container "" -- iso
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "scripts/build-iso.sh does not exist yet" "stderr"
in_container "" -- vm
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "tests/vm/run.sh does not exist yet" "stderr"

t "iso and vm run their scripts with the given arguments once they exist"
mkdir -p "${SRC}/tests/vm"
printf '#!/usr/bin/env bash\nprintf "iso:%%s|" "$@"\nexit 3\n' >"${SRC}/scripts/build-iso.sh"
printf '#!/usr/bin/env bash\nprintf "vm:%%s|" "$@"\n' >"${SRC}/tests/vm/run.sh"
in_container "" -- iso --profile "a b"
assert_eq 3 "${RUN_STATUS}" "exit status of build-iso.sh"
assert_eq "iso:--profile|iso:a b|" "${RUN_OUT}" "stdout"
in_container "" -- vm scenario-1
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "vm:scenario-1|" "${RUN_OUT}" "stdout"

t "packages runs scripts/build-packages.sh with the given arguments"
printf '#!/usr/bin/env bash\nprintf "packages:%%s|" "$@"\nexit 4\n' >"${SRC}/scripts/build-packages.sh"
in_container "" -- packages --help
assert_eq 4 "${RUN_STATUS}" "exit status of build-packages.sh"
assert_eq "packages:--help|" "${RUN_OUT}" "stdout"

# --- end to end from the host -----------------------------------------------

# A checkout with the same image inputs, so dev.sh reuses the image.
E2E="${WORK}/e2e"
mkdir -p "${E2E}/scripts" "${E2E}/tools/dev-container"
cp "${REPO_ROOT}/scripts/dev.sh" "${E2E}/scripts/"
cp "${REPO_ROOT}/tools/dev-container/Dockerfile" "${E2E}/tools/dev-container/"
cp "${REPO_ROOT}/rust-toolchain.toml" "${E2E}/"
chmod -R a+rwX "${E2E}"
E2E_ROOT="$(cd "${E2E}" && pwd -P)"
E2E_ID="$(checkout_id "${E2E_ROOT}")"
VOLUMES+=("atenia-target-${E2E_ID}-$(id -u)")

e2e() {
    run env -u ATENIA_DEV_CONTAINER -u ATENIA_DEV_REBUILD bash "${E2E}/scripts/dev.sh" run "$@"
}

t "e2e: the command runs in /src as the calling user, with the documented environment"
e2e sh -c 'printf "%s|%s|%s|%s|%s|%s" "$(id -u)" "$(id -g)" "$(pwd)" "${CARGO_HOME}" "${CARGO_TARGET_DIR}" "${RUSTUP_AUTO_INSTALL}"'
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_eq "$(id -u)|$(id -g)|/src|/cargo|/target|0" "${RUN_OUT}" "environment"
assert_not_contains "${RUN_ERR}" "building" "stderr (image must be reused)"

t "e2e: files written in /src belong to the calling user"
e2e touch /src/written-in-container
if [[ -f "${E2E}/written-in-container" ]]; then
    assert_eq "$(id -u):$(id -g)" "$(stat -c %u:%g "${E2E}/written-in-container")" "owner"
else
    fail "the file written in /src is not in the checkout"
fi

t "e2e: cargo home, build output and HOME are writable"
e2e sh -c 'touch /cargo/.atenia-test-probe /target/.atenia-test-probe "${HOME}/.atenia-test-probe" && rm -f /cargo/.atenia-test-probe /target/.atenia-test-probe "${HOME}/.atenia-test-probe"'
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"

t "e2e: /dev/kvm is usable in the container when the host has it"
if [[ -c /dev/kvm ]]; then
    e2e sh -c 'test -c /dev/kvm && test -r /dev/kvm && test -w /dev/kvm'
    assert_eq 0 "${RUN_STATUS}" "exit status"
else
    skip "the host has no /dev/kvm"
fi

t "e2e: what root writes to the cargo home and build output (as iso does) never locks out the calling user"
# `dev.sh iso` runs as root. Whatever it leaves in /cargo and /target must not
# stop the unprivileged commands that follow from writing there: root's files
# must not reach the user's volumes at all.
if (($(id -u) == 0)); then
    skip "running as root, which can write anywhere; run as an unprivileged user"
else
    probe=".atenia-test-root-$$"
    VOLUMES+=("atenia-target-${E2E_ID}-0" "atenia-work-${E2E_ID}")
    # A stand-in for the ISO build: as root, with the default umask, it
    # creates a directory in the cargo home and in the build output.
    printf '#!/usr/bin/env bash\nset -eu\nmkdir -p "/cargo/$1" "/target/$1"\nprintf "%%s|" "$(id -u)" "$(stat -c %%u:%%a "/cargo/$1")" "$(stat -c %%u:%%a "/target/$1")"\n' \
        >"${E2E}/scripts/build-iso.sh"
    run env -u ATENIA_DEV_CONTAINER -u ATENIA_DEV_REBUILD bash "${E2E}/scripts/dev.sh" iso "${probe}"
    assert_eq 0 "${RUN_STATUS}" "exit status of the root run (stderr: ${RUN_ERR})"
    assert_eq "0|0:755|0:755|" "${RUN_OUT}" "uid of the root run and owner:mode of what it created"
    # The user can create that same path and write inside it in both places,
    # which a directory owned by root with mode 755 would forbid.
    e2e sh -c 'for d in /cargo /target; do mkdir "${d}/$1" && touch "${d}/$1/written-by-user" && rm -r "${d:?}/$1" || exit 1; done' \
        sh "${probe}"
    assert_eq 0 "${RUN_STATUS}" "exit status of writing as uid $(id -u) (stderr: ${RUN_ERR})"
    rm -f "${E2E}/scripts/build-iso.sh"
    docker run --rm --network none --user 0:0 --volume atenia-cargo-home-0:/cargo \
        "${IMAGE}" rm -rf "/cargo/${probe}" >/dev/null 2>&1 || true
fi

t "e2e: the exit status of the command reaches the host"
e2e sh -c 'exit 42'
assert_eq 42 "${RUN_STATUS}" "exit status"

finish
