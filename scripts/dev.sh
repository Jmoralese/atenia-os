#!/usr/bin/env bash
# Run AtenIA OS development commands inside the pinned dev container.
#
# On the host, every subcommand builds the image if needed (its tag is derived
# from the pinned inputs) and runs inside it with the repository mounted at
# /src and the cargo home and build output on Docker volumes (one set for each
# user id the container runs as). Inside the
# container (ATENIA_DEV_CONTAINER=1) the same subcommands run directly, so
# `scripts/dev.sh check` works from `scripts/dev.sh shell` too.
#
# See tools/dev-container/README.md.

set -euo pipefail

readonly IMAGE_NAME="atenia-dev"
readonly CARGO_VOLUME_PREFIX="atenia-cargo-home"

usage() {
    cat <<'EOF'
Usage: scripts/dev.sh <command> [args...]

Commands:
  shell          Interactive shell in the dev container.
  check          Every local gate: rustfmt, clippy (-D warnings), tests,
                 cargo-deny, shellcheck, the ISO profile tests
                 (tests/iso/run.sh), the D-Bus introspection files against
                 the DTD (tests/dbus/run.sh), the packaging tests
                 (tests/packaging/run.sh). Exits non-zero if any gate
                 fails.
  build [args]   cargo build --workspace --all-targets [args].
  test [args]    cargo test --workspace [args].
  packages       Build the signed [atenia] repository into out/repo/ with
                 scripts/build-packages.sh (as you, never as root).
  iso [args]     Build the ISO with scripts/build-iso.sh (root, privileged);
                 it needs the repository that packages builds.
  vm [args]      Run the VM test harness tests/vm/run.sh (with /dev/kvm).
  run <cmd...>   Run any command in the dev container.
  image          Build the dev container image if it does not exist.
  help           Show this help.

Environment:
  ATENIA_DEV_REBUILD=1   Rebuild the image from scratch (no layer cache).
  SOURCE_DATE_EPOCH      Timestamps of the packages and the ISO (packages,
                         iso); default: the commit time of HEAD.
EOF
}

die() {
    printf 'dev.sh: %s\n' "$*" >&2
    exit 1
}

# Absolute path of the repository (or worktree) this script belongs to.
repo_root() {
    local dir
    dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
    printf '%s\n' "${dir}"
}

# Commit time of HEAD of the checkout <root>, in seconds; fails if it cannot
# be read. A worktree made by Git for Windows has a .git file that points to
# its Git directory by a Windows path ("gitdir: C:/..."), which Git in WSL
# cannot follow; there the path is translated with wslpath and Git is pointed
# at it. The worktree's Git directory names the shared one by a relative path
# (its commondir file), so the translated directory is all Git needs.
head_commit_time() {
    local root="$1" gitdir epoch
    if epoch="$(git -C "${root}" log -1 --format=%ct 2>/dev/null)" && [[ "${epoch}" =~ ^[0-9]+$ ]]; then
        printf '%s\n' "${epoch}"
        return 0
    fi
    [[ -f "${root}/.git" ]] || return 1
    gitdir="$(sed -n 's/^gitdir: //p' "${root}/.git")"
    gitdir="${gitdir%$'\r'}"
    [[ "${gitdir}" =~ ^[A-Za-z]:[/\\] ]] || return 1
    command -v wslpath >/dev/null 2>&1 || return 1
    gitdir="$(wslpath -u "${gitdir}" 2>/dev/null)" || return 1
    epoch="$(git --git-dir="${gitdir}" log -1 --format=%ct 2>/dev/null)" || return 1
    [[ "${epoch}" =~ ^[0-9]+$ ]] || return 1
    printf '%s\n' "${epoch}"
}

# SHA-256 of standard input, as hex followed by " -".
sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum
    else
        shasum -a 256
    fi
}

# The exact toolchain version, read from the single place it is pinned.
rust_toolchain() {
    local root="$1" channel
    channel="$(sed -n 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"\([^"]*\)".*$/\1/p' \
        "${root}/rust-toolchain.toml")"
    [[ "${channel}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
        die "rust-toolchain.toml must pin an exact version (x.y.z), found '${channel}'"
    printf '%s\n' "${channel}"
}

# Image tag: a hash of every input of the image, so changing an input always
# yields a new image and an unchanged input always reuses the cached one.
image_ref() {
    local root="$1" hash
    hash="$(cat "${root}/tools/dev-container/Dockerfile" "${root}/rust-toolchain.toml" |
        sha256_of | cut -c1-16)"
    printf '%s:%s\n' "${IMAGE_NAME}" "${hash}"
}

ensure_image() {
    local root="$1" image="$2" toolchain
    local -a extra=()
    # Validate the pin even when the image exists, and outside the docker
    # command line: `die` in a command substitution only leaves the subshell.
    toolchain="$(rust_toolchain "${root}")"
    if [[ "${ATENIA_DEV_REBUILD:-0}" == "1" ]]; then
        extra+=(--no-cache)
    elif docker image inspect "${image}" >/dev/null 2>&1; then
        return 0
    fi
    printf 'dev.sh: building %s\n' "${image}" >&2
    docker build "${extra[@]}" \
        --build-arg "RUST_TOOLCHAIN=${toolchain}" \
        --tag "${image}" \
        "${root}/tools/dev-container"
}

# Set by the subcommands whose output carries timestamps (packages, iso):
# container_run then passes SOURCE_DATE_EPOCH into the container.
PASS_SOURCE_DATE_EPOCH=0

# Run a command in the container. The first argument selects the mode:
#   user        as the calling user's uid and gid (files it writes are yours);
#   builder     the same, except that a calling user who is root runs as
#               nobody (65534:65534), because makepkg refuses to run as root;
#   privileged  as root with --privileged (needed by mkarchiso).
container_run() {
    local mode="$1"
    shift
    command -v docker >/dev/null 2>&1 || die "docker is not installed or not on PATH"

    local root image worktree_id uid gid kvm_gid
    root="$(repo_root)"
    image="$(image_ref "${root}")"
    ensure_image "${root}" "${image}"
    # One build-output volume per checkout, so parallel worktrees do not
    # invalidate each other's incremental builds.
    worktree_id="$(printf '%s' "${root}" | sha256_of | cut -c1-12)"

    # The user id the command runs as inside the container.
    local -a mode_args=()
    case "${mode}" in
        user | builder)
            uid="$(id -u)"
            gid="$(id -g)"
            if [[ "${mode}" == builder && "${uid}" == 0 ]]; then
                uid=65534
                gid=65534
            fi
            mode_args+=(--user "${uid}:${gid}")
            if [[ -c /dev/kvm ]]; then
                kvm_gid="$(stat -c %g /dev/kvm)"
                mode_args+=(--device /dev/kvm --group-add "${kvm_gid}")
            fi
            ;;
        privileged)
            uid=0
            mode_args+=(--privileged --volume "atenia-work-${worktree_id}:/work")
            ;;
        *)
            die "internal error: unknown container mode '${mode}'"
            ;;
    esac
    if [[ "${PASS_SOURCE_DATE_EPOCH}" == 1 && -n "${SOURCE_DATE_EPOCH:-}" ]]; then
        mode_args+=(--env "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}")
    fi

    # The cargo home and the build output are cached on volumes of their own
    # for each user id, so every file in a volume belongs to the one user that
    # writes there. A volume shared with root (`iso`, or a host user who is
    # root) would end up holding files the calling user cannot change, and
    # cargo or cargo-deny would then fail to take their locks.
    local -a args=(
        run --rm --init
        --volume "${root}:/src"
        --volume "${CARGO_VOLUME_PREFIX}-${uid}:/cargo"
        --volume "atenia-target-${worktree_id}-${uid}:/target"
        --workdir /src
    )
    if [[ -t 0 && -t 1 ]]; then
        args+=(--interactive --tty)
    fi
    exec docker "${args[@]}" "${mode_args[@]}" "${image}" "$@"
}

# Shell scripts of the repository: *.sh files and files with a sh/bash shebang,
# outside Git metadata, other worktrees and the build output directories that
# .gitignore lists at the top level.
shell_scripts() {
    local file first
    while IFS= read -r -d '' file; do
        if [[ "${file}" == *.sh ]]; then
            printf '%s\0' "${file}"
            continue
        fi
        first=""
        IFS= read -r first <"${file}" || true
        if [[ "${first}" =~ ^#!.*[/[:space:]](ba)?sh([[:space:]]|$) ]]; then
            printf '%s\0' "${file}"
        fi
    done < <(find . \
        \( -name .git -o -path ./.worktrees -o -path ./target -o -path ./out -o -path ./work \) \
        -prune -o -type f -print0 | sort -z)
}

run_gates() {
    local -a failed=()
    local -a scripts=()
    local script

    gate() {
        local name="$1"
        shift
        printf '\n==> %s: %s\n' "${name}" "$*"
        if "$@"; then
            printf '==> %s: passed\n' "${name}"
        else
            printf '==> %s: FAILED\n' "${name}" >&2
            failed+=("${name}")
        fi
    }

    while IFS= read -r -d '' script; do
        scripts+=("${script}")
    done < <(shell_scripts)

    gate rustfmt cargo fmt --all --check
    gate clippy cargo clippy --workspace --all-targets --locked -- -D warnings
    gate tests cargo test --workspace --locked
    gate cargo-deny cargo deny --locked check
    gate shellcheck shellcheck --external-sources "${scripts[@]}"
    # The tests of iso/ and scripts/build-iso.sh that need no root, no network
    # and no built ISO; checks of a built ISO are tests/iso/run.sh --image.
    gate iso-tests bash tests/iso/run.sh
    # The D-Bus introspection files in data/dbus/ against the D-Bus DTD.
    gate dbus-xml bash tests/dbus/run.sh
    # The tests of packaging/ and scripts/build-packages.sh that build no
    # real package; checks of built packages are tests/packaging/run.sh --built.
    gate packaging-tests bash tests/packaging/run.sh

    printf '\n'
    if ((${#failed[@]} > 0)); then
        printf 'dev.sh check: FAILED gates: %s\n' "${failed[*]}" >&2
        return 1
    fi
    printf 'dev.sh check: all gates passed\n'
}

# Subcommands as they run inside the container.
in_container() {
    local cmd="$1"
    shift
    cd /src
    case "${cmd}" in
        shell)
            die "already inside the dev container"
            ;;
        image)
            die "the image is built from the host"
            ;;
        check)
            (($# == 0)) || die "check takes no arguments"
            run_gates
            ;;
        build)
            exec cargo build --workspace --all-targets "$@"
            ;;
        test)
            exec cargo test --workspace "$@"
            ;;
        packages)
            exec bash scripts/build-packages.sh "$@"
            ;;
        iso)
            [[ -f scripts/build-iso.sh ]] || die "scripts/build-iso.sh does not exist yet"
            exec bash scripts/build-iso.sh "$@"
            ;;
        vm)
            [[ -f tests/vm/run.sh ]] || die "tests/vm/run.sh does not exist yet"
            exec bash tests/vm/run.sh "$@"
            ;;
        run)
            (($# > 0)) || die "run needs a command"
            exec "$@"
            ;;
        *)
            usage >&2
            exit 2
            ;;
    esac
}

main() {
    local cmd="${1:-help}"
    if (($# > 0)); then
        shift
    fi

    case "${cmd}" in
        help | -h | --help)
            usage
            return 0
            ;;
        shell | check | build | test | packages | iso | vm | run | image) ;;
        *)
            printf 'dev.sh: unknown command %s\n\n' "'${cmd}'" >&2
            usage >&2
            exit 2
            ;;
    esac

    if [[ "${ATENIA_DEV_CONTAINER:-}" == "1" ]]; then
        in_container "${cmd}" "$@"
        return
    fi

    case "${cmd}" in
        image)
            local root image
            root="$(repo_root)"
            image="$(image_ref "${root}")"
            ensure_image "${root}" "${image}"
            ;;
        shell)
            container_run user bash -l
            ;;
        packages | iso)
            # Package and ISO timestamps come from the commit time of HEAD
            # (ADR-0011), read here because the container cannot always read
            # the Git metadata (a worktree's .git may point to a host path).
            if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
                SOURCE_DATE_EPOCH="$(head_commit_time "$(repo_root)")" ||
                    SOURCE_DATE_EPOCH=""
            fi
            PASS_SOURCE_DATE_EPOCH=1
            if [[ "${cmd}" == iso ]]; then
                container_run privileged bash /src/scripts/dev.sh iso "$@"
            else
                container_run builder bash /src/scripts/dev.sh packages "$@"
            fi
            ;;
        *)
            container_run user bash /src/scripts/dev.sh "${cmd}" "$@"
            ;;
    esac
}

main "$@"
