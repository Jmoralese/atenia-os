#!/usr/bin/env bash
# Build the AtenIA OS live ISO from the archiso profile in iso/.
#
# Run it through `scripts/dev.sh iso`, which runs it as root in a privileged
# dev container (mkarchiso mounts file systems and needs both). It:
#
#   1. reads the Arch Linux Archive date pinned in tools/dev-container/Dockerfile
#      (ADR-0011: one date, one place) and writes it into a staged copy of the
#      profile, so the build and the live system use only that snapshot;
#   2. puts the signed [atenia] repository that scripts/build-packages.sh
#      built (out/repo/) into the staged profile, and creates a throwaway
#      pacman keyring for the build that trusts Arch's keys and the
#      repository's public key (out/keyring/), so every package, Arch's and
#      ours, is installed only with a valid signature;
#   3. downloads the packages into a cache kept per archive date, retrying,
#      because the Archive throttles and sometimes stalls;
#   4. runs mkarchiso in a fresh work directory and writes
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
#                         because pacman.conf splits CacheDir at spaces,
#                         without . or .. components, neither inside the
#                         checkout nor containing it (the build deletes
#                         directories in it as root)
#   ATENIA_ISO_OUT_DIR    output directory (default: out/ in the checkout);
#                         the same rules, except that it may be in the
#                         checkout, and it must be apart from the work
#                         directory
#
# See iso/README.md.

set -euo pipefail

readonly ARCHIVE_URL="https://archive.archlinux.org/repos"
readonly REPO_NAME="atenia"
# Where the live system finds the [atenia] repository; the [atenia] section
# of iso/airootfs/etc/pacman.conf names the same directory.
readonly LIVE_REPO_DIR="usr/share/atenia-repo"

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
                                       scripts/dev.sh iso), from the signed
                                       repository in out/repo and out/keyring
                                       (build it with scripts/dev.sh packages)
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

# within <a> <b>: <a> is <b> or lies inside it (both absolute and resolved).
within() {
    [[ "$1" == "$2" || "$1" == "${2%/}/"* ]]
}

# plain_dir <what> <path>: stop unless <path> passes pacman_path and has no
# "." or ".." component; print it resolved (symbolic links followed as far as
# it exists), for comparisons.
plain_dir() {
    local what="$1" path="$2"
    pacman_path "${what}" "${path}"
    case "${path}/" in
        */./* | */../*) die "${what} must not have . or .. components, found '${path}'" ;;
    esac
    realpath -m -- "${path}"
}

# work_dir <root>: the work directory, ATENIA_ISO_WORK_DIR or /work. The
# build deletes directories in it as root, so it may not be the checkout
# <root>, lie inside it, or contain it (as / does).
work_dir() {
    local root="$1" work="${ATENIA_ISO_WORK_DIR:-/work}" resolved
    resolved="$(plain_dir ATENIA_ISO_WORK_DIR "${work}")" || exit 1
    if within "${resolved}" "${root}" || within "${root}" "${resolved}"; then
        die "ATENIA_ISO_WORK_DIR must be outside the checkout ${root} and not contain it, found '${work}'"
    fi
    printf '%s\n' "${work}"
}

# out_dir <root> <work>: the output directory, ATENIA_ISO_OUT_DIR or out/ in
# the checkout. The build deletes the ISOs of earlier builds there, so it may
# not be /, and it must be apart from the work directory: neither inside it
# nor containing it.
out_dir() {
    local root="$1" work="$2" out="${ATENIA_ISO_OUT_DIR:-${1}/out}" resolved resolved_work
    resolved="$(plain_dir ATENIA_ISO_OUT_DIR "${out}")" || exit 1
    [[ "${resolved}" != / ]] || die "ATENIA_ISO_OUT_DIR must not be /"
    resolved_work="$(realpath -m -- "${work}")"
    if within "${resolved}" "${resolved_work}" || within "${resolved_work}" "${resolved}"; then
        die "ATENIA_ISO_OUT_DIR must be apart from the work directory ${work}, found '${out}'"
    fi
    printf '%s\n' "${out}"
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

# The package cache for one archive date, the build's pacman keyring and the
# [atenia] repository with its public key, from the work directory <work> and
# the checkout <root>.
build_keyring_dir() {
    printf '%s/gnupg\n' "$1"
}
repo_dir() {
    printf '%s/out/repo\n' "$1"
}
repo_keys_dir() {
    printf '%s/out/keyring\n' "$1"
}

# check_repo <repo dir> <keyring dir>: stop unless <repo dir> holds a signed
# [atenia] repository as scripts/build-packages.sh writes it and nothing else,
# and <keyring dir> its public key in pacman-key's keyring format. Nothing in
# either may be a symbolic link, and the key file must be an armored public
# key: these are copied into the ISO, which must carry no private key.
check_repo() {
    local repo="$1" keys="$2" file name links packages=0 hint
    hint="run 'scripts/dev.sh packages' first"
    [[ -d "${repo}" ]] || die "there is no [${REPO_NAME}] repository in ${repo}; ${hint}"
    [[ -d "${keys}" ]] || die "there is no public key of the [${REPO_NAME}] repository in ${keys}; ${hint}"
    pacman_path "the [${REPO_NAME}] repository directory" "${repo}"
    links="$(find "${repo}" "${keys}" -type l)"
    [[ -z "${links}" ]] || die "the repository must not contain symbolic links: ${links//$'\n'/ }"
    for file in "${REPO_NAME}.db" "${REPO_NAME}.db.sig"; do
        [[ -f "${repo}/${file}" ]] || die "${repo}/${file} is missing; ${hint}"
    done
    while IFS= read -r -d '' file; do
        name="${file##*/}"
        case "${name}" in
            "${REPO_NAME}".db | "${REPO_NAME}".db.sig | "${REPO_NAME}".db.tar.gz | "${REPO_NAME}".db.tar.gz.sig) ;;
            "${REPO_NAME}".files | "${REPO_NAME}".files.sig | "${REPO_NAME}".files.tar.gz | "${REPO_NAME}".files.tar.gz.sig) ;;
            *.pkg.tar.zst)
                [[ -f "${file}.sig" ]] || die "${name} in ${repo} has no signature"
                packages=$((packages + 1))
                ;;
            *.pkg.tar.zst.sig) ;;
            *) die "${repo} holds ${name}, which is not part of a pacman repository" ;;
        esac
    done < <(find "${repo}" -mindepth 1 -print0)
    ((packages > 0)) || die "${repo} holds no package; ${hint}"
    for file in "${REPO_NAME}.gpg" "${REPO_NAME}-trusted" "${REPO_NAME}-revoked"; do
        [[ -f "${keys}/${file}" ]] || die "${keys}/${file} is missing; ${hint}"
    done
    head -n1 "${keys}/${REPO_NAME}.gpg" | grep -qx -- '-----BEGIN PGP PUBLIC KEY BLOCK-----' ||
        die "${keys}/${REPO_NAME}.gpg is not an armored public key"
    ! grep -q 'PRIVATE KEY' "${keys}/${REPO_NAME}.gpg" ||
        die "${keys}/${REPO_NAME}.gpg holds a private key"
    if ! grep -qxE '[0-9A-F]{40}:4:' "${keys}/${REPO_NAME}-trusted" ||
        grep -qvxE '[0-9A-F]{40}:4:' "${keys}/${REPO_NAME}-trusted"; then
        die "${keys}/${REPO_NAME}-trusted must list fingerprints as <40 hex digits>:4:, one per line"
    fi
}

# make_build_keyring <dir> <keyring dir>: a new pacman keyring in <dir> for
# this build only, trusting the keys of the archlinux-keyring package of the
# container and those of the [atenia] repository. mkarchiso installs with
# pacstrap -G, so this keyring is not copied into the ISO; the live system
# makes its own at boot (atenia-pacman-keyring.service).
make_build_keyring() {
    local dir="$1" keys="$2"
    rm -rf "${dir}"
    mkdir -p "${dir}"
    chmod 700 "${dir}"
    pacman-key --gpgdir "${dir}" --init
    pacman-key --gpgdir "${dir}" --populate archlinux
    pacman-key --gpgdir "${dir}" --populate-from "${keys}" --populate "${REPO_NAME}"
}

# remove_keyring <dir>: stop the agent of a keyring made by
# make_build_keyring and delete it (it holds the keyring's local master key).
remove_keyring() {
    local dir="$1"
    [[ -d "${dir}" ]] || return 0
    gpgconf --homedir "${dir}" --kill all >/dev/null 2>&1 || true
    rm -rf "${dir}"
}

# add_repo <staged profile> <repo dir>: copy the repository into the live
# system, where /etc/pacman.conf points at it.
add_repo() {
    local profile="$1" repo="$2"
    mkdir -p "${profile}/airootfs/${LIVE_REPO_DIR}"
    cp "${repo}/"* "${profile}/airootfs/${LIVE_REPO_DIR}/"
}

# forget_cached_repo_packages <cache dir> <repo dir>: delete from the cache
# the files of packages the repository has. Every build signs them with a new
# key, so a copy cached by an earlier build has the same name as the new one
# but not its checksum, and pacman would refuse it instead of fetching the
# new one.
forget_cached_repo_packages() {
    local cache="$1" repo="$2" file
    while IFS= read -r -d '' file; do
        rm -f "${cache}/${file##*/}" "${cache}/${file##*/}.sig"
    done < <(find "${repo}" -maxdepth 1 -name '*.pkg.tar.zst' -print0)
}

# stage_profile <root> <dest> <archive date> <cache dir> <repo dir> <keyring
# dir>: copy iso/ to <dest> and fill in the placeholders.
stage_profile() {
    local root="$1" dest="$2" date="$3" cache="$4" repo="$5" keyring="$6" links leftovers file
    local -a templates=(pacman.conf airootfs/etc/pacman.d/mirrorlist)

    [[ -f "${root}/iso/profiledef.sh" ]] || die "${root}/iso/profiledef.sh does not exist"
    pacman_path "the package cache directory" "${cache}"
    pacman_path "the [${REPO_NAME}] repository directory" "${repo}"
    pacman_path "the build's pacman keyring directory" "${keyring}"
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
        sed -i "s|@ARCHIVE_DATE@|${date}|g; s|@CACHE_DIR@|${cache}|g; s|@REPO_DIR@|${repo}|g; s|@GPG_DIR@|${keyring}|g" \
            "${dest}/${file}"
    done
    leftovers="$(grep -rl -e '@ARCHIVE_DATE@' -e '@CACHE_DIR@' -e '@REPO_DIR@' -e '@GPG_DIR@' "${dest}" || true)"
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

# The build's keyring, deleted when the script exits (also on failure).
CLEANUP_KEYRING=""
cleanup() {
    if [[ -n "${CLEANUP_KEYRING}" ]]; then
        remove_keyring "${CLEANUP_KEYRING}"
    fi
}

build() {
    local root="$1" work out date epoch cache profile iso owner repo keys keyring
    [[ "${ATENIA_DEV_CONTAINER:-}" == "1" ]] ||
        die "run this through 'scripts/dev.sh iso', inside the dev container"
    # id(1) rather than $EUID, so the tests can run the build path as any user
    # with a fake id on PATH (a user namespace is not always available).
    [[ "$(id -u)" == 0 ]] || die "mkarchiso needs root; run 'scripts/dev.sh iso'"
    command -v mkarchiso >/dev/null 2>&1 || die "mkarchiso is not installed"

    # Checked before anything under them is deleted.
    work="$(work_dir "${root}")"
    out="$(out_dir "${root}" "${work}")"
    repo="$(repo_dir "${root}")"
    keys="$(repo_keys_dir "${root}")"
    check_repo "${repo}" "${keys}"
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
    keyring="$(build_keyring_dir "${work}")"
    rm -rf "${profile}" "${work}/build"
    trap cleanup EXIT
    CLEANUP_KEYRING="${keyring}"
    remove_keyring "${keyring}"

    printf 'build-iso.sh: archive date %s, SOURCE_DATE_EPOCH %s\n' "${date}" "${epoch}"
    stage_profile "${root}" "${profile}" "${date}" "${cache}" "${repo}" "${keyring}"
    add_repo "${profile}" "${repo}"
    make_build_keyring "${keyring}" "${keys}"
    forget_cached_repo_packages "${cache}" "${repo}"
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
            work="$(work_dir "${root}")"
            stage_profile "${root}" "$2" "${date}" "$(cache_dir "${work}" "${date}")" \
                "$(repo_dir "${root}")" "$(build_keyring_dir "${work}")"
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
