#!/usr/bin/env bash
# Build the AtenIA OS packages and their signed [atenia] pacman repository.
#
# Run it through `scripts/dev.sh packages`, which runs it in the dev container
# as the calling user, or as nobody when that user is root (makepkg refuses
# to run as root). It:
#
#   1. generates a new DEVELOPMENT signing key (ed25519, no passphrase) in a
#      GnuPG home made for this run under the container's $HOME, which is not
#      a mounted volume and disappears with the container; the private key is
#      never exported, and the home is deleted when the script exits, also on
#      failure;
#   2. writes the public key in pacman-key(8)'s keyring format, which
#      packaging/arch/atenia-keyring packages, and packs the checkout (without
#      Git metadata and build output) as the source of packaging/arch/atenia;
#   3. builds every packaging/arch/*/PKGBUILD with makepkg, signed with that
#      key, except the optional ones (OPTIONAL_PKGBUILDS) that --with does
#      not name, and stops if namcap reports an error on a PKGBUILD or a
#      package;
#   4. creates the signed repository database with repo-add, which first
#      verifies the signature of every package;
#   5. replaces out/repo/ (the repository) and out/keyring/ (the public key,
#      which scripts/build-iso.sh needs to verify the repository).
#
# Usage:
#   scripts/build-packages.sh [--with <optional PKGBUILD directory>]...
#
# Environment:
#   SOURCE_DATE_EPOCH   timestamps in the packages (default: commit time of
#                       HEAD; scripts/dev.sh passes it in from the host)
#
# See packaging/README.md and docs/process/package-signing.md.

set -euo pipefail

readonly REPO_NAME="atenia"
readonly KEY_USER_ID="AtenIA OS development signing key (DEVELOPMENT ONLY, generated for one build, not a release key) <development-signing@atenia.invalid>"
readonly PACKAGER_ID="AtenIA OS development build <development-signing@atenia.invalid>"
# PKGBUILD directories of packaging/arch built only when --with names them:
# llama-cpp-cuda needs the CUDA toolkit, which the dev container does not
# have (packaging/README.md).
readonly OPTIONAL_PKGBUILDS=(llama-cpp-cuda)

die() {
    printf 'build-packages.sh: %s\n' "$*" >&2
    exit 1
}

warn() {
    printf 'build-packages.sh: warning: %s\n' "$*" >&2
}

usage() {
    cat <<'EOF'
Usage:
  scripts/build-packages.sh [--with <dir>]...
                               build out/repo/ (the signed [atenia] repository)
                               and out/keyring/ (its public key), in the dev
                               container as a normal user: use
                               scripts/dev.sh packages

Options:
  --with <dir>                 also build the optional PKGBUILD in
                               packaging/arch/<dir> (llama-cpp-cuda)
EOF
}

# Absolute path of the repository (or worktree) this script belongs to.
repo_root() {
    local dir
    dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
    printf '%s\n' "${dir}"
}

# SOURCE_DATE_EPOCH for the packages: the caller's, or the commit time of
# HEAD (ADR-0011); the current time, with a warning, when neither is known.
source_date_epoch() {
    local root="$1" epoch
    if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
        [[ "${SOURCE_DATE_EPOCH}" =~ ^[0-9]+$ ]] ||
            die "SOURCE_DATE_EPOCH must be a number of seconds, found '${SOURCE_DATE_EPOCH}'"
        printf '%s\n' "${SOURCE_DATE_EPOCH}"
        return 0
    fi
    if epoch="$(git -c safe.directory="${root}" -C "${root}" log -1 --format=%ct 2>/dev/null)" &&
        [[ "${epoch}" =~ ^[0-9]+$ ]]; then
        printf '%s\n' "${epoch}"
        return 0
    fi
    warn "cannot read the commit time of HEAD and SOURCE_DATE_EPOCH is not set;"
    warn "using the current time, so these packages cannot be rebuilt bit for bit later"
    date +%s
}

# is_optional <dir name>: whether it is one of OPTIONAL_PKGBUILDS.
is_optional() {
    local name
    for name in "${OPTIONAL_PKGBUILDS[@]}"; do
        [[ "$1" != "${name}" ]] || return 0
    done
    return 1
}

# pkgbuild_dirs <root> [optional dir name...]: the PKGBUILD directories to
# build, one per line, in a fixed order: every one but the optional ones not
# named.
pkgbuild_dirs() {
    local root="$1" file dir name wanted
    shift
    while IFS= read -r -d '' file; do
        dir="${file%/PKGBUILD}"
        if is_optional "${dir##*/}"; then
            wanted=0
            for name in "$@"; do
                [[ "${name}" != "${dir##*/}" ]] || wanted=1
            done
            ((wanted == 1)) || continue
        fi
        printf '%s\n' "${dir}"
    done < <(find "${root}/packaging/arch" -mindepth 2 -maxdepth 2 -name PKGBUILD -print0 | sort -z)
}

# The GnuPG home of this run. It must be inside the container's own $HOME:
# never in the checkout, which is the host's directory mounted at /src, so
# the private key cannot land on the host.
signing_home() {
    local root="$1" home="${HOME:-}"
    [[ "${home}" == /* && -d "${home}" && -w "${home}" ]] ||
        die "HOME must be a writable absolute directory in the container, found '${home}'"
    home="$(cd "${home}" && pwd -P)"
    case "${home}/" in
        "${root}/"* | /src/*) die "HOME (${home}) is inside the checkout; the signing key must stay out of it" ;;
    esac
    mktemp -d "${home}/.atenia-development-gnupg.XXXXXX"
}

# generate_key <gnupg home>: a new signing-only key without a passphrase;
# prints its fingerprint.
generate_key() {
    local gnupg="$1" fpr
    chmod 700 "${gnupg}"
    GNUPGHOME="${gnupg}" gpg --batch --quiet --pinentry-mode loopback --passphrase '' \
        --quick-generate-key "${KEY_USER_ID}" ed25519 sign never ||
        die "gpg could not generate the development signing key"
    fpr="$(GNUPGHOME="${gnupg}" gpg --batch --with-colons --list-secret-keys |
        awk -F: '$1 == "fpr" { print $10; exit }')"
    [[ "${fpr}" =~ ^[0-9A-F]{40}$ ]] || die "could not read the fingerprint of the new key: '${fpr}'"
    printf '%s\n' "${fpr}"
}

# export_keyring <gnupg home> <fingerprint> <dir>: the public key in the
# layout pacman-key --populate reads: <repo>.gpg, <repo>-trusted (the key is
# trusted fully, owner trust 4) and an empty <repo>-revoked.
export_keyring() {
    local gnupg="$1" fpr="$2" dir="$3"
    mkdir -p "${dir}"
    GNUPGHOME="${gnupg}" gpg --batch --armor --export-options export-minimal \
        --export "${fpr}" >"${dir}/${REPO_NAME}.gpg"
    grep -qx -- '-----BEGIN PGP PUBLIC KEY BLOCK-----' "${dir}/${REPO_NAME}.gpg" ||
        die "the exported key is not an armored public key"
    printf '%s:4:\n' "${fpr}" >"${dir}/${REPO_NAME}-trusted"
    : >"${dir}/${REPO_NAME}-revoked"
}

# pack_workspace <root> <epoch> <file>: the checkout as the source tarball
# packaging/arch/atenia/PKGBUILD builds from, under the top directory
# atenia-workspace/. Everything is in it except Git metadata, other worktrees
# and build output; the file names are sorted and the times, owners and
# groups fixed, so the same tree gives the same tarball.
pack_workspace() {
    local root="$1" epoch="$2" file="$3"
    tar --create --file "${file}" --directory "${root}" \
        --exclude=./.git --exclude=./.worktrees --exclude=./target --exclude=./out --exclude=./work \
        --sort=name --mtime="@${epoch}" --owner=0 --group=0 --numeric-owner \
        --transform='s|^\.|atenia-workspace|' . ||
        die "could not pack the checkout into ${file}"
}

# namcap_errors <file>: run namcap on a PKGBUILD or a package, show its
# report, and fail if it has an error (a line with " E: "; warnings pass).
namcap_errors() {
    local file="$1" report errors warnings
    report="$(namcap "${file}" 2>&1)" || die "namcap failed on ${file}: ${report}"
    if [[ -n "${report}" ]]; then
        printf '%s\n' "${report}"
    fi
    errors="$(grep -c ' E: ' <<<"${report}" || true)"
    warnings="$(grep -c ' W: ' <<<"${report}" || true)"
    printf 'build-packages.sh: namcap %s: %s errors, %s warnings\n' "${file}" "${errors}" "${warnings}"
    ((errors == 0)) || die "namcap reports errors for ${file##*/}"
}

# What cleanup deletes when the script exits: the GnuPG home with the private
# key (after stopping the gpg-agent that holds it in memory) and the build
# directory.
CLEANUP_GNUPG=""
CLEANUP_TMP=""
cleanup() {
    if [[ -n "${CLEANUP_GNUPG}" ]]; then
        gpgconf --homedir "${CLEANUP_GNUPG}" --kill all >/dev/null 2>&1 || true
        rm -rf "${CLEANUP_GNUPG}"
    fi
    if [[ -n "${CLEANUP_TMP}" ]]; then
        rm -rf "${CLEANUP_TMP}"
    fi
}

# build_one <PKGBUILD dir> <tmp> <gnupg home> <fingerprint> <epoch>
build_one() {
    local dir="$1" tmp="$2" gnupg="$3" fpr="$4" epoch="$5"
    printf 'build-packages.sh: building %s\n' "${dir##*/}"
    namcap_errors "${dir}/PKGBUILD"
    # makepkg writes into BUILDDIR, PKGDEST, SRCDEST and LOGDEST only, so the
    # checkout gets no src/ or pkg/ directory; a PKGBUILD's local sources are
    # found in SRCDEST, where the keyring files are.
    (
        cd "${dir}"
        BUILDDIR="${tmp}/build" PKGDEST="${tmp}/packages" SRCDEST="${tmp}/sources" \
            SRCPKGDEST="${tmp}/srcpackages" LOGDEST="${tmp}/logs" \
            GNUPGHOME="${gnupg}" GPGKEY="${fpr}" PACKAGER="${PACKAGER_ID}" \
            SOURCE_DATE_EPOCH="${epoch}" \
            makepkg --sign --cleanbuild --clean --noconfirm --noprogressbar
    ) || die "makepkg failed for ${dir##*/}"
}

# build <root> [optional dir name...]
build() {
    local root="$1" out tmp gnupg fpr epoch dir pkg
    local -a dirs packages
    shift
    [[ "${ATENIA_DEV_CONTAINER:-}" == "1" ]] ||
        die "run this through 'scripts/dev.sh packages', inside the dev container"
    # id(1) rather than $EUID, so the tests can pretend to be root.
    [[ "$(id -u)" != 0 ]] || die "makepkg refuses to run as root; run 'scripts/dev.sh packages'"
    for pkg in makepkg repo-add namcap gpg gpgconf; do
        command -v "${pkg}" >/dev/null 2>&1 || die "${pkg} is not installed"
    done

    out="${root}/out"
    for dir in "$@"; do
        is_optional "${dir}" && [[ -f "${root}/packaging/arch/${dir}/PKGBUILD" ]] ||
            die "--with ${dir}: not an optional PKGBUILD of packaging/arch (${OPTIONAL_PKGBUILDS[*]})"
    done
    mapfile -t dirs < <(pkgbuild_dirs "${root}" "$@")
    ((${#dirs[@]} > 0)) || die "no PKGBUILD in packaging/arch/"
    epoch="$(source_date_epoch "${root}")"

    # The private key exists only from here to the end of the script.
    trap cleanup EXIT
    gnupg="$(signing_home "${root}")"
    CLEANUP_GNUPG="${gnupg}"
    tmp="$(mktemp -d)"
    CLEANUP_TMP="${tmp}"
    fpr="$(generate_key "${gnupg}")"
    printf 'build-packages.sh: development signing key %s (destroyed when this build ends)\n' "${fpr}"
    printf 'build-packages.sh: SOURCE_DATE_EPOCH %s\n' "${epoch}"
    export_keyring "${gnupg}" "${fpr}" "${tmp}/keyring"
    mkdir -p "${tmp}/sources" "${tmp}/packages" "${tmp}/repo"
    cp "${tmp}/keyring/"* "${tmp}/sources/"
    pack_workspace "${root}" "${epoch}" "${tmp}/sources/atenia-workspace.tar"

    for dir in "${dirs[@]}"; do
        build_one "${dir}" "${tmp}" "${gnupg}" "${fpr}" "${epoch}"
    done

    mapfile -t packages < <(find "${tmp}/packages" -maxdepth 1 -name '*.pkg.tar.zst' -printf '%f\n' | sort)
    ((${#packages[@]} > 0)) || die "makepkg produced no package"
    for pkg in "${packages[@]}"; do
        [[ -f "${tmp}/packages/${pkg}.sig" ]] || die "${pkg} has no signature"
        namcap_errors "${tmp}/packages/${pkg}"
        cp "${tmp}/packages/${pkg}" "${tmp}/packages/${pkg}.sig" "${tmp}/repo/"
    done
    # --verify checks every package's signature before adding it; --sign
    # signs the database.
    (
        cd "${tmp}/repo"
        GNUPGHOME="${gnupg}" repo-add --quiet --verify --sign --key "${fpr}" \
            "${REPO_NAME}.db.tar.gz" "${packages[@]}"
    ) || die "repo-add failed"

    # repo-add makes <repo>.db and <repo>.files symbolic links; pacman only
    # needs the files, and out/ may be on a file system without links.
    rm -rf "${out}/repo" "${out}/keyring"
    mkdir -p "${out}/repo"
    cp -L "${tmp}/repo/"* "${out}/repo/"
    cp -R "${tmp}/keyring" "${out}/keyring"
    printf 'build-packages.sh: built %s with %d packages: %s\n' \
        "${out}/repo" "${#packages[@]}" "${packages[*]}"
}

main() {
    local -a with=()
    while (($# > 0)); do
        case "$1" in
            --with)
                (($# >= 2)) || {
                    usage >&2
                    exit 2
                }
                with+=("$2")
                shift 2
                ;;
            -h | --help)
                usage
                return 0
                ;;
            *)
                usage >&2
                exit 2
                ;;
        esac
    done
    build "$(repo_root)" "${with[@]}"
}

# Tests source this file to call its functions one by one.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
