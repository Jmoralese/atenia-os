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

# pacman_keyring <dir> <keyring dir> <name>: a GnuPG home in <dir> that
# trusts the keys of keyring <name> in <keyring dir> as `pacman-key --init`
# followed by `pacman-key --populate-from <keyring dir> --populate <name>`
# does (pacman-key(8)): a new local master key with ultimate owner trust
# signs every key listed in <name>-trusted locally, and each gets the owner
# trust given there. pacman-key runs only as root; this needs no root. A
# keyring with revoked keys is refused, because this does not disable them.
# Kill the agent with `gpgconf --homedir <dir> --kill all` before deleting
# <dir>.
pacman_keyring() {
    local dir="$1" keys="$2" name="$3" master fpr trust rest
    local -a gpg=(gpg --homedir "${dir}" --batch --quiet --no-permission-warning)
    [[ ! -s "${keys}/${name}-revoked" ]] || {
        printf 'pacman_keyring: %s lists revoked keys, which this does not handle\n' "${keys}/${name}-revoked" >&2
        return 1
    }
    mkdir -p "${dir}"
    chmod 700 "${dir}"
    "${gpg[@]}" --pinentry-mode loopback --passphrase '' \
        --quick-generate-key "Pacman Keyring Master Key <pacman@localhost>" ed25519 cert never || return 1
    master="$("${gpg[@]}" --with-colons --list-secret-keys | awk -F: '$1 == "fpr" { print $10; exit }')"
    printf '%s:6:\n' "${master}" | "${gpg[@]}" --import-ownertrust || return 1
    "${gpg[@]}" --import "${keys}/${name}.gpg" || return 1
    while IFS=: read -r fpr trust rest; do
        [[ -n "${fpr}" ]] || continue
        "${gpg[@]}" --yes --local-user "${master}" --quick-lsign-key "${fpr}" >/dev/null 2>&1 || return 1
        printf '%s:%s:\n' "${fpr}" "${trust}" | "${gpg[@]}" --import-ownertrust || return 1
    done <"${keys}/${name}-trusted"
    "${gpg[@]}" --check-trustdb 2>/dev/null
}

finish() {
    printf '\n%s: %d run, %d failed, %d skipped\n' \
        "$(basename "$0")" "${TESTS_RUN}" "${TESTS_FAILED}" "${TESTS_SKIPPED}"
    ((TESTS_FAILED == 0))
}
