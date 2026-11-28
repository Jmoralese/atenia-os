#!/usr/bin/env bash
# Run the tests of the ISO profile and of scripts/build-iso.sh. Each file runs
# on its own; this script runs them all and fails if any of them failed.
#
#   tests/iso/run.sh            profile and build tests: no root, no network,
#                               no ISO needed (on the host or in the container)
#   tests/iso/run.sh --image    also the checks of the built out/atenia-*.iso
#                               (in the dev container: it needs xorriso,
#                               unsquashfs and mtools)
#
# Booting the ISO is tested by the VM harness (tests/vm, ADR-0013).

set -euo pipefail

dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
suites=(profile.test.sh build.test.sh)

case "${1:-}" in
    "") ;;
    --image) suites+=(image.test.sh) ;;
    *)
        printf 'usage: tests/iso/run.sh [--image]\n' >&2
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
    printf 'tests/iso: FAILED: %s\n' "${failed[*]}" >&2
    exit 1
fi
printf 'tests/iso: all suites passed\n'
