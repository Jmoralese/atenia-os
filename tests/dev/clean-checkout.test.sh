#!/usr/bin/env bash
# Acceptance check of T004: `scripts/dev.sh check` exits 0 on a clean checkout.
#
# Clones the committed HEAD of this repository into a temporary directory, runs
# `scripts/dev.sh check` there, and verifies that the checkout is still clean
# afterwards (build output and caches stay on Docker volumes, never in the
# source tree). The clone's build-output volume is removed at the end.
#
# Unlike the other tests in tests/dev/, this one needs network access:
# `cargo deny` fetches the RustSec advisory database on purpose. It also needs
# Docker, and builds the dev container image if it is missing.
#
# Usage: tests/dev/clean-checkout.test.sh   (from the host, for example WSL)

set -euo pipefail

# shellcheck source=tests/dev/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

t "scripts/dev.sh check exits 0 on a clean checkout of HEAD"
if ! command -v docker >/dev/null 2>&1; then
    skip "needs Docker"
    finish
    exit
fi
if ! git -C "${REPO_ROOT}" rev-parse --git-dir >/dev/null 2>&1; then
    # For example a worktree created by Git for Windows, read from WSL: run
    # this test from a clone made inside WSL instead.
    skip "git cannot read the repository at ${REPO_ROOT} from here"
    finish
    exit
fi

WORK="$(mktemp -d)"
CLONE="${WORK}/atenia-os"
cleanup() {
    if [[ -d "${CLONE}" ]]; then
        docker volume rm "atenia-target-$(checkout_id "$(cd "${CLONE}" && pwd -P)")-$(id -u)" \
            >/dev/null 2>&1 || true
    fi
    rm -rf "${WORK}"
}
trap cleanup EXIT

git clone --quiet --no-hardlinks "${REPO_ROOT}" "${CLONE}"
git -C "${CLONE}" checkout --quiet --detach "$(git -C "${REPO_ROOT}" rev-parse HEAD)"
printf 'checking %s\n' "$(git -C "${CLONE}" log -1 --format='%h %s')"

run bash "${CLONE}/scripts/dev.sh" check
printf '%s\n' "${RUN_OUT}"
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
assert_contains "${RUN_OUT}" "dev.sh check: all gates passed" "stdout"

t "check leaves the checkout clean"
assert_eq "" "$(git -C "${CLONE}" status --porcelain --ignored)" "git status"

finish
