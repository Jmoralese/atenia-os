# Helpers shared by the tests of the development tooling (tests/dev/*.test.sh).
# Sourced, not run. Every helper records a failure instead of exiting, so one
# run reports every broken check; `finish` sets the exit status.

# shellcheck shell=bash
# The variables set here are read by the scripts that source this file.
# shellcheck disable=SC2034

TESTS_RUN=0
TESTS_FAILED=0
TESTS_SKIPPED=0
CURRENT_TEST=""

# Absolute path of the repository (or worktree) the tests belong to.
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
readonly REPO_ROOT

# Start a named test case.
t() {
    CURRENT_TEST="$1"
    TESTS_RUN=$((TESTS_RUN + 1))
    printf -- '--- %s\n' "${CURRENT_TEST}"
}

fail() {
    TESTS_FAILED=$((TESTS_FAILED + 1))
    printf 'FAIL [%s]: %s\n' "${CURRENT_TEST}" "$*" >&2
}

skip() {
    TESTS_SKIPPED=$((TESTS_SKIPPED + 1))
    printf 'SKIP [%s]: %s\n' "${CURRENT_TEST}" "$*"
}

assert_eq() {
    local expected="$1" actual="$2" what="${3:-value}"
    if [[ "${expected}" != "${actual}" ]]; then
        fail "${what}: expected '${expected}', got '${actual}'"
    fi
}

assert_ne() {
    local unexpected="$1" actual="$2" what="${3:-value}"
    if [[ "${unexpected}" == "${actual}" ]]; then
        fail "${what}: expected anything but '${unexpected}'"
    fi
}

# assert_contains <haystack> <needle> [what]
assert_contains() {
    local haystack="$1" needle="$2" what="${3:-output}"
    if [[ "${haystack}" != *"${needle}"* ]]; then
        fail "${what} does not contain '${needle}'; it was: ${haystack}"
    fi
}

assert_not_contains() {
    local haystack="$1" needle="$2" what="${3:-output}"
    if [[ "${haystack}" == *"${needle}"* ]]; then
        fail "${what} contains '${needle}'; it was: ${haystack}"
    fi
}

# assert_line <file> <exact line> [what]
assert_line() {
    local file="$1" line="$2" what="${3:-$1}"
    if ! grep -qxF -- "${line}" "${file}"; then
        fail "${what} has no line '${line}'; it has: $(tr '\n' '|' <"${file}")"
    fi
}

assert_no_line() {
    local file="$1" line="$2" what="${3:-$1}"
    if grep -qxF -- "${line}" "${file}"; then
        fail "${what} has the line '${line}'"
    fi
}

# Run a command, capturing stdout, stderr and the exit status into
# RUN_OUT, RUN_ERR and RUN_STATUS. Standard input is /dev/null, so the
# command never sees a terminal.
run() {
    local out err
    out="$(mktemp)"
    err="$(mktemp)"
    RUN_STATUS=0
    "$@" </dev/null >"${out}" 2>"${err}" || RUN_STATUS=$?
    RUN_OUT="$(cat "${out}")"
    RUN_ERR="$(cat "${err}")"
    rm -f "${out}" "${err}"
}

# The image reference tools/dev-container/README.md documents: atenia-dev:
# plus the first 16 hex digits of the SHA-256 of the Dockerfile followed by
# rust-toolchain.toml. Computed independently of scripts/dev.sh on purpose.
expected_image_ref() {
    local root="$1"
    printf 'atenia-dev:%s\n' "$(cat "${root}/tools/dev-container/Dockerfile" \
        "${root}/rust-toolchain.toml" | sha256sum | cut -c1-16)"
}

# The per-checkout id scripts/dev.sh uses in volume names.
checkout_id() {
    printf '%s' "$1" | sha256sum | cut -c1-12
}

finish() {
    printf '\n%s: %d run, %d failed, %d skipped\n' \
        "$(basename "$0")" "${TESTS_RUN}" "${TESTS_FAILED}" "${TESTS_SKIPPED}"
    ((TESTS_FAILED == 0))
}
