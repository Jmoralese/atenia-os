#!/usr/bin/env bash
# Tests of packaging/ and scripts/build-packages.sh that build no real
# package: the PKGBUILDs as files, the keyring's install script, and the
# build path of build-packages.sh with fake makepkg, namcap and id on PATH
# but real gpg and repo-add, so the signing key, the signatures and the
# repository database are real. No network, no cargo, no root.
#
# Usage: tests/packaging/build.test.sh   (in the dev container; it is part of
# `scripts/dev.sh check` through tests/packaging/run.sh). Where gpg, repo-add
# or bsdtar are missing (outside the container), the build-path tests skip.
#
# tests/packaging/packages.test.sh checks the real packages in out/repo/.

# Single-quoted strings with '$' are scripts for an inner shell.
# shellcheck disable=SC2016

set -euo pipefail

# shellcheck source=tests/dev/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../dev/lib.sh"

WORK="$(mktemp -d)"
trap 'gpgconf --homedir "${WORK}/test-gnupg" --kill all >/dev/null 2>&1 || true; rm -rf "${WORK}"' EXIT

ARCH_DIR="${REPO_ROOT}/packaging/arch"
WORKSPACE_PKGBUILD="${ARCH_DIR}/atenia/PKGBUILD"
KEYRING_PKGBUILD="${ARCH_DIR}/atenia-keyring/PKGBUILD"
INSTALL_SCRIPT="${ARCH_DIR}/atenia-keyring/atenia-keyring.install"

# pkgbuild_value <PKGBUILD> <bash expression>: the value of an expression
# after sourcing the PKGBUILD in a clean shell (our own files only).
pkgbuild_value() {
    env -i bash -c 'set -euo pipefail; source "$1"; eval "printf %s \"$2\""' _ "$1" "$2"
}

# --- the PKGBUILDs ----------------------------------------------------------

t "every PKGBUILD in packaging/arch parses with bash"
for file in "${ARCH_DIR}"/*/PKGBUILD; do
    bash -n "${file}" || fail "${file} does not parse"
done

t "the workspace PKGBUILD has the version of the Cargo workspace"
cargo_version="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' "${REPO_ROOT}/Cargo.toml")"
assert_ne "" "${cargo_version}" "workspace version in Cargo.toml"
assert_eq "${cargo_version}" "$(pkgbuild_value "${WORKSPACE_PKGBUILD}" '${pkgver}')" "pkgver"

t "the workspace PKGBUILD splits into atenia-common, builds the local checkout, and checks it"
assert_eq "atenia" "$(pkgbuild_value "${WORKSPACE_PKGBUILD}" '${pkgbase}')" "pkgbase"
assert_eq "atenia-common" "$(pkgbuild_value "${WORKSPACE_PKGBUILD}" '${pkgname[*]}')" "pkgname"
assert_eq "atenia-workspace.tar" "$(pkgbuild_value "${WORKSPACE_PKGBUILD}" '${source[*]}')" "source"
assert_eq "Apache-2.0" "$(pkgbuild_value "${WORKSPACE_PKGBUILD}" '${license[*]}')" "license"
for fn in prepare build check package_atenia-common; do
    grep -q "^${fn}() {" "${WORKSPACE_PKGBUILD}" || fail "the workspace PKGBUILD has no ${fn}()"
done
assert_contains "$(cat "${WORKSPACE_PKGBUILD}")" "cargo fetch --locked" "prepare()"
assert_contains "$(cat "${WORKSPACE_PKGBUILD}")" "cargo build --frozen --release --workspace" "build()"
assert_contains "$(cat "${WORKSPACE_PKGBUILD}")" "cargo test --frozen --release --workspace" "check()"
# namcap reports $startdir as an error: the PKGBUILD must use its source.
assert_not_contains "$(grep -v '^#' "${WORKSPACE_PKGBUILD}")" 'startdir' "workspace PKGBUILD"

t "every package function installs only files the workspace has"
while IFS= read -r src; do
    [[ -f "${REPO_ROOT}/${src}" ]] || fail "package_atenia-common installs ${src}, which does not exist"
done < <(sed -n 's/^[[:space:]]*install -Dm644 \([^ ]*\) .*$/\1/p' "${WORKSPACE_PKGBUILD}")

t "the keyring PKGBUILD ships the three files pacman-key --populate atenia reads"
assert_eq "atenia-keyring" "$(pkgbuild_value "${KEYRING_PKGBUILD}" '${pkgname}')" "pkgname"
assert_eq "atenia.gpg atenia-trusted atenia-revoked" \
    "$(pkgbuild_value "${KEYRING_PKGBUILD}" '${source[*]}')" "source"
assert_eq "any" "$(pkgbuild_value "${KEYRING_PKGBUILD}" '${arch[*]}')" "arch"
assert_eq "atenia-keyring.install" "$(pkgbuild_value "${KEYRING_PKGBUILD}" '${install}')" "install"
assert_contains "$(cat "${KEYRING_PKGBUILD}")" '"${pkgdir}/usr/share/pacman/keyrings/"' "package()"
assert_contains "$(pkgbuild_value "${KEYRING_PKGBUILD}" '${pkgdesc}')" "DEVELOPMENT" "pkgdesc"

t "the PKGBUILDs and the install script pass shellcheck"
if command -v shellcheck >/dev/null 2>&1; then
    # SC2034: makepkg reads the variables; SC2154: makepkg sets srcdir and
    # pkgdir; SC2164: makepkg runs each function with errexit, so a failed
    # cd stops the build. All three are expected in a PKGBUILD.
    run shellcheck --shell=bash --exclude=SC2034,SC2154,SC2164 "${ARCH_DIR}"/*/PKGBUILD
    assert_eq 0 "${RUN_STATUS}" "shellcheck of the PKGBUILDs (${RUN_OUT})"
    run shellcheck --shell=sh "${INSTALL_SCRIPT}"
    assert_eq 0 "${RUN_STATUS}" "shellcheck of the install script (${RUN_OUT})"
else
    skip "shellcheck is not installed (it is in the dev container)"
fi

t "namcap reports no error on the PKGBUILDs"
if command -v namcap >/dev/null 2>&1; then
    for file in "${ARCH_DIR}"/*/PKGBUILD; do
        report="$(namcap "${file}" 2>&1)"
        assert_eq "" "$(grep ' E: ' <<<"${report}" || true)" "namcap errors for ${file#"${REPO_ROOT}/"}"
    done
else
    skip "namcap is not installed (it is in the dev container)"
fi

# --- the keyring's install script --------------------------------------------

# run_install <function> <pacman-key -l status>: run the install script's
# function in a fake root whose usr/bin/pacman-key logs its arguments.
run_install() {
    local root="${WORK}/install-root"
    rm -rf "${root}"
    mkdir -p "${root}/usr/bin"
    printf '#!/bin/sh\nprintf "%%s\\n" "$*" >>"%s/calls"\n[ "$1" != -l ] || exit %s\n' \
        "${root}" "$2" >"${root}/usr/bin/pacman-key"
    chmod +x "${root}/usr/bin/pacman-key"
    : >"${root}/calls"
    run sh -c 'cd "$1" && . "$2" && "$3"' _ "${root}" "${INSTALL_SCRIPT}" "$1"
}

for fn in post_install post_upgrade; do
    t "${fn} trusts the atenia keys when the system has a pacman keyring"
    run_install "${fn}" 0
    assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
    assert_eq "-l|--populate atenia|--updatedb|" "$(tr '\n' '|' <"${WORK}/install-root/calls")" \
        "pacman-key calls"

    t "${fn} does nothing in a root without a pacman keyring (mkarchiso, pacstrap)"
    run_install "${fn}" 1
    assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
    assert_eq "-l|" "$(tr '\n' '|' <"${WORK}/install-root/calls")" "pacman-key calls"
done

# --- the build path, with fakes ----------------------------------------------

missing=""
for tool in gpg gpgconf gpgv repo-add bsdtar zstd tar; do
    command -v "${tool}" >/dev/null 2>&1 || missing+=" ${tool}"
done
if [[ -n "${missing}" ]]; then
    t "the build path of build-packages.sh"
    skip "missing${missing} (all are in the dev container)"
    finish
    exit
fi

# The gpg calls of these tests use a home of their own, never the caller's.
export GNUPGHOME="${WORK}/test-gnupg"
mkdir -m 700 "${GNUPGHOME}"

FAKE_BIN="${WORK}/bin"
mkdir -p "${FAKE_BIN}"

# id: `id -u` prints FAKE_UID (default 1000).
cat >"${FAKE_BIN}/id" <<'EOF'
#!/usr/bin/env bash
[[ "$*" == "-u" ]] || { printf 'fake id: unexpected arguments: %s\n' "$*" >&2; exit 1; }
printf '%s\n' "${FAKE_UID:-1000}"
EOF

# namcap: records its argument; reports an error for a file whose name
# contains FAKE_NAMCAP_ERROR, a warning otherwise.
cat >"${FAKE_BIN}/namcap" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$1" >>"${FAKE_LOG}/namcap"
name="${1##*/}"
if [[ -n "${FAKE_NAMCAP_ERROR:-}" && "$1" == *"${FAKE_NAMCAP_ERROR}"* ]]; then
    printf '%s E: fake-error\n' "${name}"
fi
printf '%s W: fake-warning\n' "${name}"
EOF

# makepkg: what makepkg --sign does, for the packages a PKGBUILD names: it
# writes <name>-<pkgver>-<pkgrel>-any.pkg.tar.zst with a .PKGINFO into
# PKGDEST and signs it with GPGKEY from GNUPGHOME. It records its arguments,
# its environment and what it found, and fails for the PKGBUILD directories
# listed in FAKE_MAKEPKG_FAIL. FAKE_BAD_SIGNATURE=<name> signs that package
# and then changes it, so its signature no longer matches.
cat >"${FAKE_BIN}/makepkg" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
dir="${PWD##*/}"
log="${FAKE_LOG}/makepkg.${dir}"
printf '%s\n' "$@" >"${log}.args"
for var in BUILDDIR PKGDEST SRCDEST SRCPKGDEST LOGDEST GNUPGHOME GPGKEY PACKAGER SOURCE_DATE_EPOCH; do
    printf '%s=%s\n' "${var}" "${!var:-}"
done >"${log}.env"
ls "${SRCDEST}" >"${log}.srcdest"
if [[ -f "${SRCDEST}/atenia-workspace.tar" ]]; then
    tar -tvf "${SRCDEST}/atenia-workspace.tar" --full-time >"${log}.tar"
fi
GNUPGHOME="${GNUPGHOME}" gpg --batch --list-secret-keys --with-colons "${GPGKEY}" >"${log}.secret"
[[ " ${FAKE_MAKEPKG_FAIL:-} " != *" ${dir} "* ]] || exit 4
names="$(env -i bash -c 'source ./PKGBUILD; printf "%s\n" "${pkgname[@]}"')"
version="$(env -i bash -c 'source ./PKGBUILD; printf "%s-%s" "${pkgver}" "${pkgrel}"')"
mkdir -p "${PKGDEST}"
while IFS= read -r name; do
    stage="$(mktemp -d)"
    printf 'pkgname = %s\npkgbase = %s\npkgver = %s\npkgdesc = fake\narch = any\n' \
        "${name}" "${name}" "${version}" >"${stage}/.PKGINFO"
    mkdir -p "${stage}/usr/share/doc/${name}"
    printf 'fake\n' >"${stage}/usr/share/doc/${name}/README"
    file="${PKGDEST}/${name}-${version}-any.pkg.tar.zst"
    bsdtar --zstd -cf "${file}" -C "${stage}" .PKGINFO usr
    rm -rf "${stage}"
    GNUPGHOME="${GNUPGHOME}" gpg --batch --quiet --detach-sign --no-armor -u "${GPGKEY}" \
        -o "${file}.sig" "${file}"
    if [[ "${FAKE_BAD_SIGNATURE:-}" == "${name}" ]]; then
        printf 'x' >>"${file}"
    fi
done <<<"${names}"
EOF
chmod +x "${FAKE_BIN}"/*

# make_fixture <dir>: a checkout with what build-packages.sh reads, plus the
# directories it must leave out of the source tarball and an earlier build's
# output.
make_fixture() {
    local dir="$1"
    mkdir -p "${dir}/scripts" "${dir}/crates/atenia-common/src" "${dir}/docs/reference"
    cp "${REPO_ROOT}/scripts/build-packages.sh" "${dir}/scripts/"
    cp -R "${REPO_ROOT}/packaging" "${dir}/packaging"
    cp "${REPO_ROOT}/Cargo.toml" "${REPO_ROOT}/NOTICE" "${dir}/"
    printf '//! fake\n' >"${dir}/crates/atenia-common/src/lib.rs"
    for skipped in .git .worktrees/T999 target out/repo out/keyring work; do
        mkdir -p "${dir}/${skipped}"
        printf 'leave me\n' >"${dir}/${skipped}/marker"
    done
}

FIX="${WORK}/checkout"
make_fixture "${FIX}"
FAKE_HOME="${WORK}/home"
EPOCH=1700000000

# build [env...]: a fresh fake log and HOME, then build-packages.sh of
# ${CHECKOUT:-FIX}.
build() {
    FAKE_LOG="$(mktemp -d "${WORK}/log.XXXXXX")"
    rm -rf "${FAKE_HOME}"
    mkdir -p "${FAKE_HOME}"
    run env -u SOURCE_DATE_EPOCH -u GNUPGHOME ATENIA_DEV_CONTAINER=1 HOME="${FAKE_HOME}" \
        SOURCE_DATE_EPOCH="${EPOCH}" FAKE_LOG="${FAKE_LOG}" PATH="${FAKE_BIN}:${PATH}" "$@" \
        bash "${CHECKOUT:-${FIX}}/scripts/build-packages.sh"
}

# reset_out: out/ of the fixture as an earlier build left it.
reset_out() {
    rm -rf "${FIX}/out"
    mkdir -p "${FIX}/out/repo" "${FIX}/out/keyring"
    printf 'old\n' >"${FIX}/out/repo/marker"
    printf 'old\n' >"${FIX}/out/keyring/marker"
}

# home_left: what the build left in its HOME (the GnuPG home must be gone).
home_left() {
    find "${FAKE_HOME}" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort
}

# kept_old_output: the earlier build's out/ is still there, untouched.
kept_old_output() {
    assert_eq "old" "$(cat "${FIX}/out/repo/marker" 2>/dev/null)" "out/repo of the earlier build"
    assert_eq "marker" "$(find "${FIX}/out/repo" -mindepth 1 -printf '%f\n')" "files in out/repo"
}

t "a build writes a signed repository and its public key, and destroys the key"
reset_out
build
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
BUILD_OUT="${RUN_OUT}"
REPO="${FIX}/out/repo"
KEYS="${FIX}/out/keyring"
assert_eq "atenia-common-0.0.0-1-any.pkg.tar.zst|atenia-common-0.0.0-1-any.pkg.tar.zst.sig|atenia-keyring-0.0.0-1-any.pkg.tar.zst|atenia-keyring-0.0.0-1-any.pkg.tar.zst.sig|atenia.db|atenia.db.sig|atenia.db.tar.gz|atenia.db.tar.gz.sig|atenia.files|atenia.files.sig|atenia.files.tar.gz|atenia.files.tar.gz.sig|" \
    "$(find "${REPO}" -mindepth 1 -printf '%f\n' | LC_ALL=C sort | tr '\n' '|')" "files in out/repo"
assert_eq "" "$(find "${REPO}" "${KEYS}" -type l)" "symbolic links in out/ (copies, not links)"
assert_eq "atenia-revoked|atenia-trusted|atenia.gpg|" \
    "$(find "${KEYS}" -mindepth 1 -printf '%f\n' | LC_ALL=C sort | tr '\n' '|')" "files in out/keyring"
assert_eq "" "$(home_left)" "files left in HOME (the GnuPG home with the private key)"
FPR="$(sed -n 's/^GPGKEY=//p' "${FAKE_LOG}/makepkg.atenia.env")"
[[ "${FPR}" =~ ^[0-9A-F]{40}$ ]] || fail "makepkg got GPGKEY='${FPR}', not a fingerprint"
assert_contains "${BUILD_OUT}" "development signing key ${FPR} (destroyed when this build ends)" "stdout"

t "the database lists every package and is signed by the key out/keyring trusts"
assert_eq "atenia-common-0.0.0-1|atenia-keyring-0.0.0-1|" \
    "$(bsdtar -tf "${REPO}/atenia.db" | sed -n 's|/desc$||p' | sort | tr '\n' '|')" "database entries"
assert_eq "${FPR}:4:" "$(cat "${KEYS}/atenia-trusted")" "atenia-trusted"
assert_eq "" "$(cat "${KEYS}/atenia-revoked")" "atenia-revoked"
gpg --batch --quiet --dearmor <"${KEYS}/atenia.gpg" >"${WORK}/atenia.keyring"
for file in atenia.db atenia.files atenia-common-0.0.0-1-any.pkg.tar.zst atenia-keyring-0.0.0-1-any.pkg.tar.zst; do
    run gpgv --keyring "${WORK}/atenia.keyring" "${REPO}/${file}.sig" "${REPO}/${file}"
    assert_eq 0 "${RUN_STATUS}" "gpgv of ${file} against out/keyring/atenia.gpg (${RUN_ERR})"
done
assert_contains "$(gpg --batch --show-keys --with-colons "${KEYS}/atenia.gpg")" ":${FPR}:" \
    "fingerprint in atenia.gpg"

t "out/keyring holds public key material only, named as a development key"
packets="$(gpg --batch --list-packets "${KEYS}/atenia.gpg" 2>&1)"
assert_contains "${packets}" ":public key packet:" "packets of atenia.gpg"
assert_not_contains "${packets}" "secret" "packets of atenia.gpg"
assert_contains "${packets}" "DEVELOPMENT ONLY" "user ID in atenia.gpg"
assert_eq "" "$(grep -rl 'PRIVATE KEY' "${FIX}/out" || true)" "files in out/ with a private key block"

t "makepkg signs with the new key from a GnuPG home in HOME, never in the checkout"
for dir in atenia atenia-keyring; do
    env_file="${FAKE_LOG}/makepkg.${dir}.env"
    assert_line "${FAKE_LOG}/makepkg.${dir}.args" "--sign"
    assert_line "${env_file}" "GPGKEY=${FPR}"
    assert_line "${env_file}" "SOURCE_DATE_EPOCH=${EPOCH}"
    home="$(sed -n 's/^GNUPGHOME=//p' "${env_file}")"
    [[ "${home}" == "${FAKE_HOME}/.atenia-development-gnupg."* ]] ||
        fail "GNUPGHOME for ${dir} is '${home}', not a directory made in HOME"
    assert_contains "$(cat "${FAKE_LOG}/makepkg.${dir}.secret")" "${FPR}" "secret key seen by makepkg"
    for var in BUILDDIR PKGDEST SRCDEST SRCPKGDEST LOGDEST; do
        value="$(sed -n "s/^${var}=//p" "${env_file}")"
        [[ -n "${value}" && "${value}" != "${FIX}"* ]] ||
            fail "${var} for ${dir} is '${value}', not a directory outside the checkout"
    done
done
assert_contains "$(cat "${FAKE_LOG}/makepkg.atenia.env")" "PACKAGER=AtenIA OS development build" "PACKAGER"
assert_eq "" "$(find "${FIX}/packaging" -mindepth 2 \( -name src -o -name pkg -o -name '*.pkg.tar*' \))" \
    "makepkg output in the checkout"

t "the keyring files are in makepkg's source directory, with the workspace tarball"
assert_eq "atenia-revoked|atenia-trusted|atenia-workspace.tar|atenia.gpg|" \
    "$(LC_ALL=C sort "${FAKE_LOG}/makepkg.atenia-keyring.srcdest" | tr '\n' '|')" "SRCDEST"

t "the workspace tarball holds the checkout, without Git metadata, worktrees or build output"
listing="$(awk '{print $NF}' "${FAKE_LOG}/makepkg.atenia.tar")"
for want in atenia-workspace/Cargo.toml atenia-workspace/NOTICE atenia-workspace/crates/atenia-common/src/lib.rs \
    atenia-workspace/packaging/arch/atenia/PKGBUILD; do
    grep -qxF "${want}" <<<"${listing}" || fail "${want} is not in the tarball"
done
for skipped in .git .worktrees target out work; do
    assert_eq "" "$(grep -E "^atenia-workspace/${skipped}(/|$)" <<<"${listing}" || true)" \
        "${skipped} in the tarball"
done
assert_eq "" "$(grep -v '^atenia-workspace' <<<"${listing}" || true)" "entries outside atenia-workspace/"

t "the tarball's times and owners are fixed, so the same tree packs the same"
assert_eq "" "$(grep -v ' 0/0 ' "${FAKE_LOG}/makepkg.atenia.tar" || true)" "entries not owned by 0/0"
assert_eq "" "$(grep -v " $(date -u -d "@${EPOCH}" '+%Y-%m-%d %H:%M:%S') " "${FAKE_LOG}/makepkg.atenia.tar" |
    grep -v " $(date -d "@${EPOCH}" '+%Y-%m-%d %H:%M:%S') " || true)" "entries not dated SOURCE_DATE_EPOCH"

t "namcap checks every PKGBUILD and every package"
assert_eq "${FIX}/packaging/arch/atenia-keyring/PKGBUILD|${FIX}/packaging/arch/atenia/PKGBUILD|" \
    "$(grep '/PKGBUILD$' "${FAKE_LOG}/namcap" | LC_ALL=C sort | tr '\n' '|')" "PKGBUILDs given to namcap"
assert_eq "atenia-common-0.0.0-1-any.pkg.tar.zst|atenia-keyring-0.0.0-1-any.pkg.tar.zst|" \
    "$(grep '\.pkg\.tar\.zst$' "${FAKE_LOG}/namcap" | sed 's|.*/||' | sort | tr '\n' '|')" \
    "packages given to namcap"
assert_contains "${BUILD_OUT}" "PKGBUILD: 0 errors, 1 warnings" "stdout (namcap summary)"
assert_contains "${BUILD_OUT}" "fake-warning" "stdout (namcap warnings are shown)"

t "every build generates a new key"
first="${FPR}"
build
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
second="$(sed -n 's/^GPGKEY=//p' "${FAKE_LOG}/makepkg.atenia.env")"
assert_ne "${first}" "${second}" "fingerprint of the second build"
assert_eq "${second}:4:" "$(cat "${KEYS}/atenia-trusted")" "atenia-trusted after the second build"

t "without SOURCE_DATE_EPOCH, the packages get the commit time of HEAD (ADR-0011)"
GITFIX="${WORK}/git-checkout"
make_fixture "${GITFIX}"
rm -rf "${GITFIX}/.git"
git -C "${GITFIX}" init -q
git -C "${GITFIX}" add -A
GIT_AUTHOR_DATE="@1600000000 +0000" GIT_COMMITTER_DATE="@1600000000 +0000" \
    git -C "${GITFIX}" -c user.name=test -c user.email=test@example.invalid commit -q -m fixture
EPOCH="" CHECKOUT="${GITFIX}" build
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
assert_line "${FAKE_LOG}/makepkg.atenia.env" "SOURCE_DATE_EPOCH=1600000000"

# --- failures ---------------------------------------------------------------

# no_key_left: the failed build left no GnuPG home behind.
no_key_left() {
    assert_eq "" "$(home_left)" "files left in HOME (the GnuPG home with the private key)"
}

t "a namcap error on a PKGBUILD stops the build, keeps the earlier output and destroys the key"
reset_out
build FAKE_NAMCAP_ERROR=atenia-keyring/PKGBUILD
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "namcap reports errors for PKGBUILD" "stderr"
[[ ! -e "${FAKE_LOG}/makepkg.atenia-keyring.args" ]] || fail "makepkg ran for a PKGBUILD with a namcap error"
kept_old_output
no_key_left

t "a namcap error on a package stops the build before the repository is written"
reset_out
build FAKE_NAMCAP_ERROR=atenia-common-0.0.0
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "namcap reports errors for atenia-common-0.0.0-1-any.pkg.tar.zst" "stderr"
kept_old_output
no_key_left

t "a failing makepkg stops the build, keeps the earlier output and destroys the key"
reset_out
build FAKE_MAKEPKG_FAIL=atenia
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "makepkg failed for atenia" "stderr"
kept_old_output
no_key_left

t "a package whose signature does not match stops repo-add"
reset_out
build FAKE_BAD_SIGNATURE=atenia-common
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "repo-add failed" "stderr"
kept_old_output
no_key_left

t "a build outside the dev container stops before it generates a key"
reset_out
build ATENIA_DEV_CONTAINER=0
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "scripts/dev.sh packages" "stderr"
[[ ! -e "${FAKE_LOG}/makepkg.atenia.args" ]] || fail "makepkg ran"
kept_old_output
no_key_left

t "a build as root stops with a clear message (makepkg refuses root)"
reset_out
build FAKE_UID=0
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "makepkg refuses to run as root" "stderr"
kept_old_output
no_key_left

t "a HOME inside the checkout is refused, so the key cannot land there"
reset_out
FAKE_LOG="$(mktemp -d "${WORK}/log.XXXXXX")"
mkdir -p "${FIX}/home"
run env -u SOURCE_DATE_EPOCH ATENIA_DEV_CONTAINER=1 HOME="${FIX}/home" SOURCE_DATE_EPOCH="${EPOCH}" \
    FAKE_LOG="${FAKE_LOG}" PATH="${FAKE_BIN}:${PATH}" bash "${FIX}/scripts/build-packages.sh"
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "is inside the checkout" "stderr"
assert_eq "" "$(find "${FIX}/home" -mindepth 1)" "files in the HOME inside the checkout"
rm -rf "${FIX:?}/home"
kept_old_output

t "a malformed SOURCE_DATE_EPOCH stops the build before it generates a key"
reset_out
build SOURCE_DATE_EPOCH=yesterday
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "must be a number of seconds" "stderr"
kept_old_output
no_key_left

t "a checkout without PKGBUILDs stops the build"
EMPTY="${WORK}/empty"
make_fixture "${EMPTY}"
rm -rf "${EMPTY:?}/packaging/arch/"*
CHECKOUT="${EMPTY}" build
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "no PKGBUILD in packaging/arch/" "stderr"

t "unknown arguments exit 2 with usage"
run bash "${REPO_ROOT}/scripts/build-packages.sh" --frobnicate
assert_eq 2 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "Usage:" "stderr"

# --- no private key in the repository ----------------------------------------

t "no private key material is in the repository"
# The armor line is assembled here so that this file does not contain it.
armor="-----BEGIN PGP PRIVATE"" KEY BLOCK-----"
found="$(grep -rlxF --exclude-dir=.git --exclude-dir=.worktrees --exclude-dir=target \
    --exclude-dir=out --exclude-dir=work -e "${armor}" "${REPO_ROOT}" || true)"
assert_eq "" "${found}" "files with an armored PGP private key"
found="$(find "${REPO_ROOT}" \( -name .git -o -name .worktrees -o -path "${REPO_ROOT}/target" \
    -o -path "${REPO_ROOT}/out" -o -path "${REPO_ROOT}/work" \) -prune -o \
    \( -name 'private-keys-v1.d' -o -name 'secring.gpg' -o -name '*.key' -o -name 'pubring.kbx' \) -print)"
assert_eq "" "${found}" "GnuPG homes or key files"
for pattern in '*.gpg' '*.key' '/out/'; do
    grep -qxF -- "${pattern}" "${REPO_ROOT}/.gitignore" || fail ".gitignore does not ignore ${pattern}"
done

finish
