#!/usr/bin/env bash
# Run VM test scenarios with the harness in tests/vm/harness (ADR-0013).
#
#   tests/vm/run.sh                          every scenario in tests/vm/scenarios/
#   tests/vm/run.sh <scenario.toml>...       the given scenarios
#   tests/vm/run.sh [options] [scenario...]  options go to atenia-vmtest:
#                                            --accel auto|kvm|tcg, --image <file>,
#                                            --out-dir <dir>, --check
#
# Run it in the dev container, which has QEMU, OVMF and /dev/kvm:
#   scripts/dev.sh vm tests/vm/scenarios/boot-smoke.toml
# It builds the harness, then runs it from the top of the repository, so a
# scenario's image (out/atenia-*.iso) and the results (out/vm/<scenario>/)
# are found there. Relative paths given here are taken from the directory it
# was started in. Exit status: the harness's (0 passed, 1 a scenario failed,
# 2 bad arguments or scenario file).
#
# See tests/vm/README.md.

set -euo pipefail

die() {
    printf 'tests/vm/run.sh: %s\n' "$*" >&2
    exit 2
}

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"

# Absolute path of a path given relative to the starting directory.
absolute() {
    if [[ "$1" == /* ]]; then
        printf '%s\n' "$1"
    else
        printf '%s/%s\n' "${PWD}" "$1"
    fi
}

args=()
scenarios=0
while (($# > 0)); do
    case "$1" in
        --image | --out-dir)
            (($# >= 2)) || die "$1 needs a value"
            args+=("$1" "$(absolute "$2")")
            shift 2
            ;;
        --accel)
            (($# >= 2)) || die "$1 needs a value"
            args+=("$1" "$2")
            shift 2
            ;;
        -*)
            args+=("$1")
            shift
            ;;
        *)
            args+=("$(absolute "$1")")
            scenarios=$((scenarios + 1))
            shift
            ;;
    esac
done

cd "${root}"
if ((scenarios == 0)); then
    shopt -s nullglob
    all=(tests/vm/scenarios/*.toml)
    shopt -u nullglob
    ((${#all[@]} > 0)) || die "no scenarios in tests/vm/scenarios"
    args+=("${all[@]}")
fi

cargo build --locked --quiet -p atenia-vmtest
exec "${CARGO_TARGET_DIR:-${root}/target}/debug/atenia-vmtest" "${args[@]}"
