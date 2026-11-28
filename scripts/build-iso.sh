#!/usr/bin/env bash
# Build the AtenIA OS live ISO from the archiso profile in iso/.
#
# Run it through `scripts/dev.sh iso`, which runs it as root in a privileged
# dev container (mkarchiso mounts file systems and needs both). It:
#
#   1. reads the Arch Linux Archive date pinned in tools/dev-container/Dockerfile
#      (ADR-0011: one date, one place) and writes it into a staged copy of the
#      profile, so the build and the live system use only that snapshot;
#   2. downloads the packages into a cache kept per archive date, retrying,
#      because the Archive throttles and sometimes stalls;
#   3. runs mkarchiso in a fresh work directory and writes
#      out/atenia-<version>-x86_64.iso and its .sha256 file.
#
# Usage:
#   scripts/build-iso.sh                 build the ISO
#   scripts/build-iso.sh --stage <dir>   only stage the profile into <dir> (an
#                                        empty or missing directory) and stop;
#                                        needs neither root nor network
#
# Environment:
#   SOURCE_DATE_EPOCH     timestamps in the ISO (default: commit time of HEAD;
#                         scripts/dev.sh passes it in from the host)
#   ATENIA_ISO_WORK_DIR   work directory (default: /work, a Docker volume); an
#                         absolute path of letters, digits and . _ + - / only,
#                         because pacman.conf splits CacheDir at spaces
#   ATENIA_ISO_OUT_DIR    output directory (default: out/ in the checkout)
#
# See iso/README.md.

set -euo pipefail

readonly ARCHIVE_URL="https://archive.archlinux.org/repos"

die() {
    printf 'build-iso.sh: %s\n' "$*" >&2
    exit 1
}

warn() {
    printf 'build-iso.sh: warning: %s\n' "$*" >&2
}

usage() {
    cat <<'EOF'
Usage:
  scripts/build-iso.sh                 build out/atenia-<version>-x86_64.iso
                                       (as root in the dev container: use
                                       scripts/dev.sh iso)
  scripts/build-iso.sh --stage <dir>   only stage the profile into <dir>
EOF
}

# pacman_path <what> <path>: stop unless <path> can be written into pacman.conf
# as it is. pacman splits CacheDir at spaces, so "/a b" would become two cache
# directories, and the staging step writes the path with sed, where & and |
# are special. An absolute path of letters, digits and . _ + - / has none of
# these problems.
pacman_path() {
    local what="$1" path="$2"
    [[ "${path}" =~ ^/[A-Za-z0-9._+/-]*$ ]] ||
        die "${what} must be an absolute path of letters, digits and . _ + - / only (pacman.conf splits CacheDir at spaces), found '${path}'"
}

# The work directory: ATENIA_ISO_WORK_DIR, or /work.
work_dir() {
    local work="${ATENIA_ISO_WORK_DIR:-/work}"
    pacman_path ATENIA_ISO_WORK_DIR "${work}"
    printf '%s\n' "${work}"
}

# The package cache for one archive date, under the work directory.
cache_dir() {
    local work="$1" date="$2"
    printf '%s/pkg/%s\n' "${work}" "${date//\//-}"
}

# Absolute path of the repository (or worktree) this script belongs to.
repo_root() {
    local dir
    dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
    printf '%s\n' "${dir}"
}

# The archive date pinned in the dev container's Dockerfile, as YYYY/MM/DD.
# It must be defined exactly once, so there is no doubt which date is used.
archive_date() {
    local root="$1" dockerfile dates count
    dockerfile="${root}/tools/dev-container/Dockerfile"
    [[ -f "${dockerfile}" ]] || die "${dockerfile} does not exist"
    dates="$(sed -n 's/^ARG[[:space:]]\{1,\}ARCHIVE_DATE=\([^[:space:]]*\)[[:space:]]*$/\1/p' \
        "${dockerfile}")"
    count="$(grep -c '^ARG[[:space:]]\{1,\}ARCHIVE_DATE=' "${dockerfile}" || true)"
    [[ "${count}" == 1 ]] ||
        die "tools/dev-container/Dockerfile must set ARG ARCHIVE_DATE=YYYY/MM/DD exactly once, found ${count}"
    [[ "${dates}" =~ ^[0-9]{4}/(0[1-9]|1[0-2])/(0[1-9]|[12][0-9]|3[01])$ ]] ||
        die "ARCHIVE_DATE in tools/dev-container/Dockerfile must be YYYY/MM/DD, found '${dates}'"
    printf '%s\n' "${dates}"
}

# SOURCE_DATE_EPOCH for the build: the caller's, or the commit time of HEAD
# (ADR-0011). Without either the build still works, but it is not rebuildable,
# and the warning says so.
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
    warn "using the current time, so this ISO cannot be rebuilt bit for bit later"
    date +%s
}

# Package names of the profile: one per line, '#' starts a comment.
profile_packages() {
    sed 's/#.*$//; s/[[:space:]]//g; /^$/d' "$1/packages.x86_64"
}

# stage_profile <root> <dest> <archive date> <cache dir>: copy iso/ to <dest>
# and fill in the placeholders.
stage_profile() {
    local root="$1" dest="$2" date="$3" cache="$4" links leftovers file
    local -a templates=(pacman.conf airootfs/etc/pacman.d/mirrorlist)

    [[ -f "${root}/iso/profiledef.sh" ]] || die "${root}/iso/profiledef.sh does not exist"
    pacman_path "the package cache directory" "${cache}"
    # A Windows checkout turns symbolic links into small text files, so the
    # profile must not rely on them (iso/README.md says how units are enabled).
    links="$(find "${root}/iso" -type l)"
    [[ -z "${links}" ]] || die "iso/ must not contain symbolic links: ${links//$'\n'/ }"
    if [[ -e "${dest}" ]] && [[ -n "$(find "${dest}" -mindepth 1 -maxdepth 1)" ]]; then
        die "staging directory ${dest} is not empty"
    fi

    mkdir -p "${dest}"
    cp -R "${root}/iso/." "${dest}/"
    for file in "${templates[@]}"; do
        [[ -f "${dest}/${file}" ]] || die "iso/${file} does not exist"
        sed -i "s|@ARCHIVE_DATE@|${date}|g; s|@CACHE_DIR@|${cache}|g" "${dest}/${file}"
    done
    leftovers="$(grep -rl -e '@ARCHIVE_DATE@' -e '@CACHE_DIR@' "${dest}" || true)"
    [[ -z "${leftovers}" ]] ||
        die "placeholders left in the staged profile: ${leftovers//$'\n'/ }"
}

# download_packages <staged profile> <cache dir>: fetch every package (and
# dependency) of the profile into the cache, so mkarchiso finds them there.
download_packages() {
    local profile="$1" cache="$2" db attempt
    local -a packages
    mapfile -t packages < <(profile_packages "${profile}")
    ((${#packages[@]} > 0)) || die "iso/packages.x86_64 lists no packages"
    db="$(mktemp -d)"
    mkdir -p "${cache}"
    for attempt in 1 2 3 4; do
        if pacman --config "${profile}/pacman.conf" --dbpath "${db}" --noconfirm \
            -Syw "${packages[@]}"; then
            rm -rf "${db}"
            return 0
        fi
        ((attempt < 4)) || break
        warn "downloading packages failed (attempt ${attempt}), retrying"
        sleep $((attempt * 15))
    done
    rm -rf "${db}"
    die "could not download the packages from ${ARCHIVE_URL}"
}

build() {
    local root="$1" work out date epoch cache profile iso owner
    [[ "${ATENIA_DEV_CONTAINER:-}" == "1" ]] ||
        die "run this through 'scripts/dev.sh iso', inside the dev container"
    # id(1) rather than $EUID, so the tests can run the build path as any user
    # with a fake id on PATH (a user namespace is not always available).
    [[ "$(id -u)" == 0 ]] || die "mkarchiso needs root; run 'scripts/dev.sh iso'"
    command -v mkarchiso >/dev/null 2>&1 || die "mkarchiso is not installed"

    # Checked before anything under it is deleted.
    work="$(work_dir)"
    out="${ATENIA_ISO_OUT_DIR:-${root}/out}"
    date="$(archive_date "${root}")"
    epoch="$(source_date_epoch "${root}")"
    export SOURCE_DATE_EPOCH="${epoch}"

    # One package cache per archive date; caches of other dates are stale.
    cache="$(cache_dir "${work}" "${date}")"
    if [[ -d "${work}/pkg" ]]; then
        find "${work}/pkg" -mindepth 1 -maxdepth 1 ! -path "${cache}" -exec rm -rf {} +
    fi
    # mkarchiso skips steps it finds already done in its work directory, so
    # every build starts from an empty one.
    profile="${work}/profile"
    rm -rf "${profile}" "${work}/build"

    printf 'build-iso.sh: archive date %s, SOURCE_DATE_EPOCH %s\n' "${date}" "${epoch}"
    stage_profile "${root}" "${profile}" "${date}" "${cache}"
    download_packages "${profile}" "${cache}"

    mkdir -p "${out}"
    rm -f "${out}"/atenia-*.iso "${out}"/atenia-*.iso.sha256
    mkarchiso -v -r -w "${work}/build" -o "${out}" "${profile}"

    iso="$(find "${out}" -maxdepth 1 -name 'atenia-*.iso' -print)"
    [[ -n "${iso}" && "${iso}" != *$'\n'* ]] || die "expected one ISO in ${out}, found: ${iso:-none}"
    (cd "${out}" && sha256sum "${iso##*/}" >"${iso##*/}.sha256")
    # The container runs as root; hand the output to whoever owns the checkout.
    owner="$(stat -c %u:%g "${root}")"
    chown "${owner}" "${out}" "${iso}" "${iso}.sha256"
    printf 'build-iso.sh: built %s\n' "${iso}"
}

main() {
    local root date work
    root="$(repo_root)"
    case "${1:-}" in
        "")
            build "${root}"
            ;;
        --stage)
            (($# == 2)) || die "--stage needs exactly one directory"
            date="$(archive_date "${root}")"
            work="$(work_dir)"
            stage_profile "${root}" "$2" "${date}" "$(cache_dir "${work}" "${date}")"
            ;;
        -h | --help)
            usage
            ;;
        *)
            usage >&2
            exit 2
            ;;
    esac
}

# Tests source this file to call its functions one by one.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
