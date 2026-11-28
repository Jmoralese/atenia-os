#!/usr/bin/env bash
# Run the tests of packaging/ and scripts/build-packages.sh. Each file runs on
# its own; this script runs them all and fails if any of them failed.
#
#   tests/packaging/run.sh           the PKGBUILDs, the session files and the
#                                    build path with fakes: no network, no
#                                    real package
#   tests/packaging/run.sh --built   also the checks of the real packages in
#                                    out/repo/ (in the dev container, after
#                                    scripts/dev.sh packages)

set -euo pipefail

dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
suites=(build.test.sh session.test.sh)

case "${1:-}" in
    "") ;;
    --built) suites+=(packages.test.sh) ;;
    *)
        printf 'usage: tests/packaging/run.sh [--built]\n' >&2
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
    printf 'tests/packaging: FAILED: %s\n' "${failed[*]}" >&2
    exit 1
fi
printf 'tests/packaging: all suites passed\n'
