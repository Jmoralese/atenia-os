#!/usr/bin/env bash
# Tests of the build path of scripts/build-iso.sh (what `scripts/dev.sh iso`
# runs in the container), with fake id, pacman, mkarchiso, sleep and chown on
# PATH: no root, no network, no mounts, no real ISO. They check the order of
# the steps, what each step is given, and what is left in out/ and in the work
# directory, on success and on every failure the script handles.
#
# Usage: tests/iso/build.test.sh   (on the host or in the dev container; it is
# part of `scripts/dev.sh check` through tests/iso/run.sh)
#
# The script insists on running as root. The fake id says uid 0 (or
# FAKE_UID), so these tests run as any user, also where user namespaces are
# not allowed (an unprivileged container, as in CI).
# tests/iso/image.test.sh checks a real ISO.

# Single-quoted strings with '$' are scripts for an inner shell.
# shellcheck disable=SC2016

set -euo pipefail

# shellcheck source=tests/dev/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../dev/lib.sh"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

DOCKERFILE="${REPO_ROOT}/tools/dev-container/Dockerfile"
DATE="$(sed -n 's/^ARG ARCHIVE_DATE=//p' "${DOCKERFILE}")"
EPOCH=1700000000

# --- fakes ------------------------------------------------------------------

FAKE_BIN="${WORK}/bin"
mkdir -p "${FAKE_BIN}"

# id: `id -u` prints FAKE_UID (default 0); build-iso.sh asks nothing else.
cat >"${FAKE_BIN}/id" <<'EOF'
#!/usr/bin/env bash
[[ "$*" == "-u" ]] || { printf 'fake id: unexpected arguments: %s\n' "$*" >&2; exit 1; }
printf '%s\n' "${FAKE_UID:-0}"
EOF

# pacman: records each call; fails the first FAKE_PACMAN_FAILS calls.
cat >"${FAKE_BIN}/pacman" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
n=$(($(cat "${FAKE_LOG}/pacman.count" 2>/dev/null || echo 0) + 1))
printf '%s\n' "${n}" >"${FAKE_LOG}/pacman.count"
printf '%s\n' "$@" >"${FAKE_LOG}/pacman.${n}.args"
((n > ${FAKE_PACMAN_FAILS:-0}))
EOF

# mkarchiso: records its arguments, environment and inputs, then writes
# FAKE_ISO_COUNT ISOs into its -o directory and exits FAKE_MKARCHISO_STATUS.
cat >"${FAKE_BIN}/mkarchiso" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$@" >"${FAKE_LOG}/mkarchiso.args"
printf '%s\n' "${SOURCE_DATE_EPOCH:-unset}" >"${FAKE_LOG}/mkarchiso.epoch"
out="" work=""
while (($# > 1)); do
    case "$1" in
        -o) out="$2"; shift ;;
        -w) work="$2"; shift ;;
    esac
    shift
done
profile="$1"
cp "${profile}/pacman.conf" "${FAKE_LOG}/mkarchiso.pacman.conf"
cp "${profile}/airootfs/etc/pacman.d/mirrorlist" "${FAKE_LOG}/mkarchiso.mirrorlist"
find "${work}" "${profile}" -name stale >"${FAKE_LOG}/mkarchiso.stale" 2>/dev/null || true
for i in $(seq 1 "${FAKE_ISO_COUNT:-1}"); do
    printf 'fake iso %s\n' "${i}" >"${out}/atenia-2023.11.1${i}-x86_64.iso"
done
exit "${FAKE_MKARCHISO_STATUS:-0}"
EOF

cat >"${FAKE_BIN}/sleep" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"${FAKE_LOG}/sleep"
EOF

cat >"${FAKE_BIN}/chown" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$@" >"${FAKE_LOG}/chown.args"
EOF

chmod +x "${FAKE_BIN}"/*

# make_fixture <dir>: a checkout with only what build-iso.sh reads.
make_fixture() {
    local dir="$1"
    mkdir -p "${dir}/scripts" "${dir}/tools/dev-container"
    cp "${REPO_ROOT}/scripts/build-iso.sh" "${dir}/scripts/"
    cp "${DOCKERFILE}" "${dir}/tools/dev-container/"
    cp -R "${REPO_ROOT}/iso" "${dir}/iso"
}

FIX="${WORK}/checkout"
make_fixture "${FIX}"

# build [env...]: a fresh fake log, then the build of ${CHECKOUT:-FIX} with
# its work directory ${BW} and output directory ${BO}.
BW="${WORK}/work"
BO="${WORK}/out"
build() {
    local -a epoch=(SOURCE_DATE_EPOCH="${EPOCH}")
    [[ -n "${EPOCH}" ]] || epoch=()
    FAKE_LOG="$(mktemp -d "${WORK}/log.XXXXXX")"
    run env -u ATENIA_ISO_WORK_DIR -u ATENIA_ISO_OUT_DIR -u SOURCE_DATE_EPOCH \
        ATENIA_DEV_CONTAINER=1 ${epoch[@]+"${epoch[@]}"} \
        ATENIA_ISO_WORK_DIR="${BW}" ATENIA_ISO_OUT_DIR="${BO}" \
        FAKE_LOG="${FAKE_LOG}" PATH="${FAKE_BIN}:${PATH}" "$@" \
        bash "${CHECKOUT:-${FIX}}/scripts/build-iso.sh"
}

# isos: the ISO files in the output directory, one per line.
isos() {
    find "${BO}" -maxdepth 1 -name 'atenia-*.iso' -printf '%f\n' 2>/dev/null | sort
}

reset_dirs() {
    rm -rf "${BW}" "${BO}"
}

# --- the build path ---------------------------------------------------------

t "a build downloads the packages, runs mkarchiso and writes the ISO with its checksum"
reset_dirs
build
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
assert_contains "${RUN_OUT}" "archive date ${DATE}, SOURCE_DATE_EPOCH ${EPOCH}" "stdout"
assert_contains "${RUN_OUT}" "built ${BO}/atenia-2023.11.11-x86_64.iso" "stdout"
assert_eq "atenia-2023.11.11-x86_64.iso" "$(isos)" "ISOs in out/"
if [[ -f "${BO}/atenia-2023.11.11-x86_64.iso.sha256" ]]; then
    (cd "${BO}" && sha256sum --quiet -c atenia-2023.11.11-x86_64.iso.sha256) ||
        fail "the .sha256 file does not match the ISO"
    assert_eq "atenia-2023.11.11-x86_64.iso" \
        "$(awk '{print $2}' "${BO}/atenia-2023.11.11-x86_64.iso.sha256")" \
        "file name in the .sha256 (relative, so it checks next to the ISO)"
else
    fail "no .sha256 next to the ISO"
fi

t "the packages are downloaded once, with the staged pacman.conf, into a throwaway database"
assert_eq 1 "$(cat "${FAKE_LOG}/pacman.count")" "pacman calls"
args="$(cat "${FAKE_LOG}/pacman.1.args")"
assert_contains "|$(tr '\n' '|' <<<"${args}")" "|--config|${BW}/profile/pacman.conf|" "pacman arguments"
assert_contains "|$(tr '\n' '|' <<<"${args}")" "|-Syw|" "pacman arguments"
assert_contains "|$(tr '\n' '|' <<<"${args}")" "|--noconfirm|" "pacman arguments"
dbpath="$(sed -n '/^--dbpath$/{n;p;}' <<<"${args}")"
[[ -n "${dbpath}" && "${dbpath}" != /var/lib/pacman* ]] ||
    fail "pacman --dbpath is '${dbpath}', not a throwaway directory"
[[ ! -e "${dbpath}" ]] || fail "the throwaway pacman database ${dbpath} was left behind"
want="$(sed 's/#.*$//; s/[[:space:]]//g; /^$/d' "${REPO_ROOT}/iso/packages.x86_64")"
assert_eq "${want}" "$(sed '1,/^-Syw$/d' <<<"${args}")" \
    "packages after -Syw (every line of iso/packages.x86_64, in order)"

t "mkarchiso gets a fresh work directory, out/ and the staged profile"
assert_eq "-v|-r|-w|${BW}/build|-o|${BO}|${BW}/profile|" \
    "$(tr '\n' '|' <"${FAKE_LOG}/mkarchiso.args")" "mkarchiso arguments"

t "mkarchiso runs with SOURCE_DATE_EPOCH from the caller"
assert_eq "${EPOCH}" "$(cat "${FAKE_LOG}/mkarchiso.epoch")" "SOURCE_DATE_EPOCH seen by mkarchiso"

t "mkarchiso sees the profile with the pinned date and the cache of that date"
url="https://archive.archlinux.org/repos/${DATE}/\$repo/os/\$arch"
assert_eq "Server = ${url}|Server = ${url}|" \
    "$(grep -E '^(Server|Include)' "${FAKE_LOG}/mkarchiso.pacman.conf" | tr '\n' '|')" \
    "servers in the pacman.conf mkarchiso used"
assert_line "${FAKE_LOG}/mkarchiso.pacman.conf" "CacheDir    = ${BW}/pkg/${DATE//\//-}"
assert_eq "Server = ${url}" "$(grep -vE '^(#|$)' "${FAKE_LOG}/mkarchiso.mirrorlist")" \
    "mirror list mkarchiso put on the live system"

t "without SOURCE_DATE_EPOCH, mkarchiso runs with the commit time of HEAD (ADR-0011)"
GITFIX="${WORK}/git-checkout"
make_fixture "${GITFIX}"
git -C "${GITFIX}" init -q
git -C "${GITFIX}" add -A
GIT_AUTHOR_DATE="@1600000000 +0000" GIT_COMMITTER_DATE="@1600000000 +0000" \
    git -C "${GITFIX}" -c user.name=test -c user.email=test@example.invalid \
    commit -q -m fixture
reset_dirs
EPOCH="" CHECKOUT="${GITFIX}" build
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
assert_eq 1600000000 "$(cat "${FAKE_LOG}/mkarchiso.epoch")" "SOURCE_DATE_EPOCH seen by mkarchiso"
assert_not_contains "${RUN_ERR}" "cannot be rebuilt" "stderr"

t "the output is handed to the owner of the checkout"
reset_dirs
build
owner="$(stat -c %u:%g "${FIX}")"
assert_eq "${owner}|${BO}|${BO}/atenia-2023.11.11-x86_64.iso|${BO}/atenia-2023.11.11-x86_64.iso.sha256|" \
    "$(tr '\n' '|' <"${FAKE_LOG}/chown.args")" "chown arguments"

t "ISOs of earlier builds are removed from out/, other files are kept"
reset_dirs
mkdir -p "${BO}"
printf 'old\n' >"${BO}/atenia-2000.01.01-x86_64.iso"
printf 'old\n' >"${BO}/atenia-2000.01.01-x86_64.iso.sha256"
printf 'mine\n' >"${BO}/notes.txt"
build
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
assert_eq "atenia-2023.11.11-x86_64.iso" "$(isos)" "ISOs in out/"
[[ ! -e "${BO}/atenia-2000.01.01-x86_64.iso.sha256" ]] || fail "the old .sha256 is still there"
[[ -f "${BO}/notes.txt" ]] || fail "a file that is not an ISO was deleted from out/"

t "package caches of other archive dates are deleted, the pinned date's is kept"
reset_dirs
mkdir -p "${BW}/pkg/2020-01-01" "${BW}/pkg/${DATE//\//-}"
: >"${BW}/pkg/2020-01-01/old.pkg.tar.zst"
: >"${BW}/pkg/${DATE//\//-}/kept.pkg.tar.zst"
build
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
[[ ! -e "${BW}/pkg/2020-01-01" ]] || fail "the cache of 2020/01/01 was kept"
[[ -f "${BW}/pkg/${DATE//\//-}/kept.pkg.tar.zst" ]] || fail "the cache of ${DATE} was emptied"

t "a profile and a build directory left by an earlier build are cleared first"
reset_dirs
mkdir -p "${BW}/profile" "${BW}/build"
: >"${BW}/profile/stale"
: >"${BW}/build/stale"
build
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
assert_eq "" "$(cat "${FAKE_LOG}/mkarchiso.stale" 2>/dev/null)" \
    "files of the earlier build that mkarchiso saw"

# --- failures ---------------------------------------------------------------

t "a failed download is retried with growing pauses"
reset_dirs
build FAKE_PACMAN_FAILS=3
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
assert_eq 4 "$(cat "${FAKE_LOG}/pacman.count")" "pacman calls"
assert_eq "15|30|45|" "$(tr '\n' '|' <"${FAKE_LOG}/sleep")" "pauses"
assert_contains "${RUN_ERR}" "attempt 3), retrying" "stderr"
assert_eq "atenia-2023.11.11-x86_64.iso" "$(isos)" "ISOs in out/"

t "four failed downloads stop the build before mkarchiso and keep the last ISO"
reset_dirs
mkdir -p "${BO}"
printf 'old\n' >"${BO}/atenia-2000.01.01-x86_64.iso"
build FAKE_PACMAN_FAILS=4
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_eq 4 "$(cat "${FAKE_LOG}/pacman.count")" "pacman calls"
assert_eq "15|30|45|" "$(tr '\n' '|' <"${FAKE_LOG}/sleep")" "pauses (none after the last attempt)"
assert_contains "${RUN_ERR}" "could not download the packages" "stderr"
[[ ! -e "${FAKE_LOG}/mkarchiso.args" ]] || fail "mkarchiso ran without the packages"
assert_eq "atenia-2000.01.01-x86_64.iso" "$(isos)" "ISOs in out/"

t "a failing mkarchiso fails the build and writes no checksum"
reset_dirs
build FAKE_MKARCHISO_STATUS=1
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_eq "" "$(find "${BO}" -name '*.sha256' 2>/dev/null)" "checksum files"
assert_not_contains "${RUN_OUT}" "built " "stdout"

t "more than one ISO from mkarchiso is an error"
reset_dirs
build FAKE_ISO_COUNT=2
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "expected one ISO in ${BO}" "stderr"
assert_eq "" "$(find "${BO}" -name '*.sha256' 2>/dev/null)" "checksum files"

t "a malformed archive date stops the build before it downloads or deletes anything"
reset_dirs
BAD="${WORK}/bad-date"
make_fixture "${BAD}"
sed -i 's|^ARG ARCHIVE_DATE=.*$|ARG ARCHIVE_DATE=latest|' "${BAD}/tools/dev-container/Dockerfile"
mkdir -p "${BO}" "${BW}/pkg/2020-01-01"
printf 'old\n' >"${BO}/atenia-2000.01.01-x86_64.iso"
CHECKOUT="${BAD}" build
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "must be YYYY/MM/DD" "stderr"
[[ ! -e "${FAKE_LOG}/pacman.count" ]] || fail "pacman ran"
[[ ! -e "${FAKE_LOG}/mkarchiso.args" ]] || fail "mkarchiso ran"
assert_eq "atenia-2000.01.01-x86_64.iso" "$(isos)" "ISOs in out/"
[[ -d "${BW}/pkg/2020-01-01" ]] || fail "a package cache was deleted"

t "a malformed SOURCE_DATE_EPOCH stops the build before it downloads anything"
reset_dirs
build SOURCE_DATE_EPOCH=yesterday
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "must be a number of seconds" "stderr"
[[ ! -e "${FAKE_LOG}/pacman.count" ]] || fail "pacman ran"
[[ ! -e "${FAKE_LOG}/mkarchiso.args" ]] || fail "mkarchiso ran"

t "a symbolic link in iso/ stops the build before it downloads anything"
reset_dirs
LINKED="${WORK}/linked"
make_fixture "${LINKED}"
ln -s ../usr/lib/os-release "${LINKED}/iso/airootfs/etc/os-release.link"
CHECKOUT="${LINKED}" build
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "must not contain symbolic links" "stderr"
[[ ! -e "${FAKE_LOG}/pacman.count" ]] || fail "pacman ran"

t "an empty package list stops the build before mkarchiso"
reset_dirs
EMPTY="${WORK}/empty-list"
make_fixture "${EMPTY}"
printf '# nothing\n\n' >"${EMPTY}/iso/packages.x86_64"
CHECKOUT="${EMPTY}" build
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "lists no packages" "stderr"
[[ ! -e "${FAKE_LOG}/mkarchiso.args" ]] || fail "mkarchiso ran"

t "a build as a user other than root stops before it downloads or deletes anything"
reset_dirs
mkdir -p "${BO}" "${BW}/pkg/2020-01-01"
printf 'old\n' >"${BO}/atenia-2000.01.01-x86_64.iso"
build FAKE_UID=1000
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "mkarchiso needs root; run 'scripts/dev.sh iso'" "stderr"
[[ ! -e "${FAKE_LOG}/pacman.count" ]] || fail "pacman ran"
[[ ! -e "${FAKE_LOG}/mkarchiso.args" ]] || fail "mkarchiso ran"
assert_eq "atenia-2000.01.01-x86_64.iso" "$(isos)" "ISOs in out/"
[[ -d "${BW}/pkg/2020-01-01" ]] || fail "a package cache was deleted"

t "the staged pacman.conf has exactly the one package cache, as pacman reads it"
if command -v pacman-conf >/dev/null 2>&1; then
    reset_dirs
    build
    assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
    assert_eq "${BW}/pkg/${DATE//\//-}" \
        "$(pacman-conf --config "${FAKE_LOG}/mkarchiso.pacman.conf" CacheDir 2>&1)" \
        "CacheDir of the staged pacman.conf, read by pacman-conf"
else
    skip "pacman-conf is not installed (it is in the dev container)"
fi

# pacman splits CacheDir at spaces ("/a b" is the two cache directories "/a"
# and "b"), and staging writes the path with sed, where & and | are special.
for bad in "${WORK}/work dir" "${WORK}/a&b" "${WORK}/a|b" "${WORK}/tab"$'\t'"dir"; do
    t "work directory '${bad}' is rejected before anything is downloaded or deleted"
    reset_dirs
    BW="${bad}"
    mkdir -p "${BO}" "${BW}/pkg/2020-01-01"
    printf 'old\n' >"${BO}/atenia-2000.01.01-x86_64.iso"
    build
    assert_ne 0 "${RUN_STATUS}" "exit status"
    assert_contains "${RUN_ERR}" "ATENIA_ISO_WORK_DIR must be an absolute path of letters, digits and . _ + - / only" "stderr"
    assert_contains "${RUN_ERR}" "found '${bad}'" "stderr"
    [[ ! -e "${FAKE_LOG}/pacman.count" ]] || fail "pacman ran"
    [[ ! -e "${FAKE_LOG}/mkarchiso.args" ]] || fail "mkarchiso ran"
    assert_eq "atenia-2000.01.01-x86_64.iso" "$(isos)" "ISOs in out/"
    [[ -d "${BW}/pkg/2020-01-01" ]] || fail "a package cache was deleted"
    rm -rf "${BW}"
    BW="${WORK}/work"
done

t "a relative work directory is rejected"
reset_dirs
BW="relative/work"
build
BW="${WORK}/work"
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "must be an absolute path" "stderr"
assert_contains "${RUN_ERR}" "found 'relative/work'" "stderr"
[[ ! -e "${FAKE_LOG}/pacman.count" ]] || fail "pacman ran"

finish
