#!/usr/bin/env bash
# Run the tests of the development tooling (scripts/dev.sh and the dev
# container image) from the host. Each file runs on its own; this script runs
# them all and fails if any of them failed.
#
#   tests/dev/run.sh                 deterministic tests, no network
#   tests/dev/run.sh --acceptance    also the acceptance checks that need
<<<<<<< HEAD
#                                    network or the host's own tools: the
#                                    clean checkout (cargo deny), the CI run
#                                    and action pins on GitHub, and booting
#                                    the ISO with scripts/run-vm.sh (real
#                                    QEMU and KVM; opens a window unless
#                                    ATENIA_TEST_WINDOW=0)
=======
#                                    network: the clean checkout (cargo deny)
#                                    and the CI runs and action pins on GitHub
#                                    (main-ci-remote.test.sh passes only on a
#                                    commit of main whose Main run finished)
>>>>>>> b94700c (ci: build packages and the ISO and boot it in QEMU on main (T009))

set -euo pipefail

dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
<<<<<<< HEAD
suites=(dev-sh.test.sh pins.test.sh gates.test.sh ci.test.sh run-vm.test.sh)

case "${1:-}" in
    "") ;;
    --acceptance) suites+=(clean-checkout.test.sh ci-remote.test.sh run-vm.acceptance.test.sh) ;;
=======
suites=(dev-sh.test.sh pins.test.sh gates.test.sh ci.test.sh main-ci.test.sh)

case "${1:-}" in
    "") ;;
    --acceptance) suites+=(clean-checkout.test.sh ci-remote.test.sh main-ci-remote.test.sh) ;;
>>>>>>> b94700c (ci: build packages and the ISO and boot it in QEMU on main (T009))
    *)
        printf 'usage: tests/dev/run.sh [--acceptance]\n' >&2
        exit 2
        ;;
esac

failed=()
for suite in "${suites[@]}"; do
    printf '\n=== %s\n' "${suite}"
    bash "${dir}/${suite}" || failed+=("${suite}")
done

printf '\n'
if ((${#failed[@]} > 0)); then
    printf 'tests/dev: FAILED: %s\n' "${failed[*]}" >&2
    exit 1
fi
printf 'tests/dev: all suites passed\n'
