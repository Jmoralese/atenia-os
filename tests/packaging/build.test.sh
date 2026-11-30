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

t "the workspace PKGBUILD splits into atenia-common, atenia-capd, atenia-taskd, atenia-routerd, atenia-llm, atenia-toolhost, atenia-tools, atenia-agent and their testkits, builds the local checkout, and checks it"
assert_eq "atenia" "$(pkgbuild_value "${WORKSPACE_PKGBUILD}" '${pkgbase}')" "pkgbase"
assert_eq "atenia-common atenia-capd atenia-taskd atenia-routerd atenia-routerd-testkit atenia-llm atenia-toolhost atenia-toolhost-testkit atenia-tools atenia-tools-testkit atenia-agent atenia-agent-testkit atenia-taskd-testkit" "$(pkgbuild_value "${WORKSPACE_PKGBUILD}" '${pkgname[*]}')" "pkgname"
assert_eq "atenia-workspace.tar" "$(pkgbuild_value "${WORKSPACE_PKGBUILD}" '${source[*]}')" "source"
assert_eq "Apache-2.0" "$(pkgbuild_value "${WORKSPACE_PKGBUILD}" '${license[*]}')" "license"
for fn in prepare build check package_atenia-common package_atenia-capd package_atenia-taskd package_atenia-routerd package_atenia-routerd-testkit package_atenia-llm package_atenia-toolhost package_atenia-toolhost-testkit package_atenia-tools package_atenia-tools-testkit package_atenia-agent package_atenia-agent-testkit package_atenia-taskd-testkit; do
    grep -q "^${fn}() {" "${WORKSPACE_PKGBUILD}" || fail "the workspace PKGBUILD has no ${fn}()"
done
assert_contains "$(cat "${WORKSPACE_PKGBUILD}")" "cargo fetch --locked" "prepare()"
assert_contains "$(cat "${WORKSPACE_PKGBUILD}")" "cargo build --frozen --release --workspace" "build()"
assert_contains "$(cat "${WORKSPACE_PKGBUILD}")" "cargo test --frozen --release --workspace" "check()"
t "the workspace PKGBUILD builds and tests the product crates, not the workspace members outside crates/"
# Members are "crates/*" (the product) and directories such as
# tests/vm/harness (developer tools no package ships).
members="$(sed -n 's/^members = \[\(.*\)\]$/\1/p' "${REPO_ROOT}/Cargo.toml" | tr -d '" ' | tr ',' '\n')"
assert_contains "${members}" "crates/*" "workspace members"
tools=0
while IFS= read -r member; do
    [[ -n "${member}" && "${member}" != "crates/*" ]] || continue
    [[ -f "${REPO_ROOT}/${member}/Cargo.toml" ]] || fail "workspace member ${member} has no Cargo.toml"
    name="$(sed -n '/^\[package\]/,/^\[/s/^name = "\(.*\)"$/\1/p' "${REPO_ROOT}/${member}/Cargo.toml")"
    assert_ne "" "${name}" "package name of ${member}"
    for cmd in "cargo build --frozen --release --workspace" "cargo test --frozen --release --workspace"; do
        line="$(grep -F "${cmd}" "${WORKSPACE_PKGBUILD}" | grep -v '^[[:space:]]*#' || true)"
        assert_contains "${line}" "--exclude ${name}" "${cmd} in the workspace PKGBUILD"
    done
    tools=$((tools + 1))
done <<<"${members}"
# atenia-vmtest exists today, so the loop above must have checked something.
assert_ne "0" "${tools}" "workspace members outside crates/"
# namcap reports $startdir as an error: the PKGBUILD must use its source.
assert_not_contains "$(grep -v '^#' "${WORKSPACE_PKGBUILD}")" 'startdir' "workspace PKGBUILD"

t "every package function installs only files the workspace has"
while IFS= read -r src; do
    [[ -f "${REPO_ROOT}/${src}" ]] || fail "the workspace PKGBUILD installs ${src}, which does not exist"
done < <(sed -n 's/^[[:space:]]*install -Dm644 \([^ ]*\) .*$/\1/p' "${WORKSPACE_PKGBUILD}")

t "atenia-taskd ships its binary, its user unit and its D-Bus activation files"
taskd_fn="$(sed -n '/^package_atenia-taskd() {$/,/^}$/p' "${WORKSPACE_PKGBUILD}")"
for dest in /usr/bin/atenia-taskd /usr/lib/systemd/user/atenia-taskd.service \
    /usr/share/dbus-1/services/org.atenia.Tasks1.service \
    /usr/share/dbus-1/services/org.atenia.Decisions1.service; do
    assert_contains "${taskd_fn}" "\"\${pkgdir}${dest}\"" "package_atenia-taskd()"
done
for name in Tasks1 Decisions1; do
    file="${REPO_ROOT}/data/dbus/services/org.atenia.${name}.service"
    assert_contains "$(cat "${file}")" "Name=org.atenia.${name}" "${file}"
    assert_contains "$(cat "${file}")" "SystemdService=atenia-taskd.service" "${file}"
done
unit="$(cat "${REPO_ROOT}/data/systemd/user/atenia-taskd.service")"
for line in Type=notify ExecStart=/usr/bin/atenia-taskd Slice=app.slice NoNewPrivileges=yes; do
    assert_contains "${unit}" "${line}" "atenia-taskd.service"
done

t "atenia-routerd ships its binary, its user unit, its D-Bus activation file and its interface"
routerd_fn="$(sed -n '/^package_atenia-routerd() {$/,/^}$/p' "${WORKSPACE_PKGBUILD}")"
for dest in /usr/bin/atenia-routerd /usr/lib/systemd/user/atenia-routerd.service \
    /usr/share/dbus-1/services/org.atenia.Router1.service \
    /usr/share/dbus-1/interfaces/org.atenia.Router1.xml /usr/share/doc/atenia/routerd.md; do
    assert_contains "${routerd_fn}" "\"\${pkgdir}${dest}\"" "package_atenia-routerd()"
done
file="${REPO_ROOT}/data/dbus/services/org.atenia.Router1.service"
assert_contains "$(cat "${file}")" "Name=org.atenia.Router1" "${file}"
assert_contains "$(cat "${file}")" "SystemdService=atenia-routerd.service" "${file}"
unit="$(cat "${REPO_ROOT}/data/systemd/user/atenia-routerd.service")"
for line in Type=notify BusName=org.atenia.Router1 ExecStart=/usr/bin/atenia-routerd Slice=app.slice NoNewPrivileges=yes LimitCORE=0; do
    assert_contains "${unit}" "${line}" "atenia-routerd.service"
done
# The mock provider only in the testkit: atenia-routerd has no test path.
assert_not_contains "${routerd_fn}" "/test/" "package_atenia-routerd()"

t "atenia-routerd-testkit ships the test build and its files below test directories only"
routerd_testkit_fn="$(sed -n '/^package_atenia-routerd-testkit() {$/,/^}$/p' "${WORKSPACE_PKGBUILD}")"
assert_eq '"${pkgdir}/usr/lib/atenia/test/atenia-test-routerd"|"${pkgdir}/usr/share/atenia/test/routerd/50-mock.conf"|"${pkgdir}/usr/share/atenia/test/routerd/mock-local.jsonl"|"${pkgdir}/usr/share/atenia/test/routerd/request-schema.json"|"${pkgdir}/usr/share/atenia/test/routerd/request.json"|' \
    "$(grep -o '"${pkgdir}[^"]*"' <<<"${routerd_testkit_fn}" | LC_ALL=C sort | tr '\n' '|')" \
    "destinations of package_atenia-routerd-testkit()"
# The drop-in starts the test build with the script, at the paths above.
assert_contains "$(cat "${REPO_ROOT}/crates/atenia-routerd/testkit/scenarios/50-mock.conf")" \
    "ExecStart=/usr/lib/atenia/test/atenia-test-routerd /usr/share/atenia/test/routerd/mock-local.jsonl" "50-mock.conf"

t "the ISO installs atenia-routerd but not its testkit"
assert_eq "atenia-routerd" "$(grep -E '^atenia-routerd' "${REPO_ROOT}/iso/packages.x86_64")" \
    "atenia-routerd packages in iso/packages.x86_64"

t "the keyring PKGBUILD ships the three files pacman-key --populate atenia reads"
assert_eq "atenia-keyring" "$(pkgbuild_value "${KEYRING_PKGBUILD}" '${pkgname}')" "pkgname"
assert_eq "atenia.gpg atenia-trusted atenia-revoked" \
    "$(pkgbuild_value "${KEYRING_PKGBUILD}" '${source[*]}')" "source"
assert_eq "any" "$(pkgbuild_value "${KEYRING_PKGBUILD}" '${arch[*]}')" "arch"
assert_eq "atenia-keyring.install" "$(pkgbuild_value "${KEYRING_PKGBUILD}" '${install}')" "install"
assert_contains "$(cat "${KEYRING_PKGBUILD}")" '"${pkgdir}/usr/share/pacman/keyrings/"' "package()"
assert_contains "$(pkgbuild_value "${KEYRING_PKGBUILD}" '${pkgdesc}')" "DEVELOPMENT" "pkgdesc"

LLAMA_PKGBUILD="${ARCH_DIR}/llama-cpp/PKGBUILD"
CUDA_PKGBUILD="${ARCH_DIR}/llama-cpp-cuda/PKGBUILD"

t "llama.cpp is pinned to a release tag whose source tarball has a SHA-256"
assert_eq "atenia-llama-server atenia-llama-server-vulkan" "$(pkgbuild_value "${LLAMA_PKGBUILD}" '${pkgname[*]}')" "pkgname"
llama_version="$(pkgbuild_value "${LLAMA_PKGBUILD}" '${pkgver}')"
[[ "${llama_version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "pkgver '${llama_version}' is not a release version"
assert_eq "llama.cpp-${llama_version}.tar.gz::https://github.com/ggml-org/llama.cpp/archive/refs/tags/v${llama_version}.tar.gz" \
    "$(pkgbuild_value "${LLAMA_PKGBUILD}" '${source[0]}')" "source of the tarball"
[[ "$(pkgbuild_value "${LLAMA_PKGBUILD}" '${sha256sums[0]}')" =~ ^[0-9a-f]{64}$ ]] ||
    fail "the tarball's checksum is not a SHA-256"
[[ "$(pkgbuild_value "${LLAMA_PKGBUILD}" '${_commit}')" =~ ^[0-9a-f]{40}$ ]] ||
    fail "_commit is not a full commit ID"
assert_eq "MIT" "$(pkgbuild_value "${LLAMA_PKGBUILD}" '${license[*]}')" "license"

t "the CUDA PKGBUILD builds the same release from the same checksum, and both GPU builds ship the same drop-in"
for expr in '${pkgver}' '${_commit}' '${source[*]}' '${sha256sums[*]}' '${license[*]}'; do
    assert_eq "$(pkgbuild_value "${LLAMA_PKGBUILD}" "${expr}")" "$(pkgbuild_value "${CUDA_PKGBUILD}" "${expr}")" \
        "${expr} of atenia-llama-server-cuda"
done
cmp -s "${ARCH_DIR}/llama-cpp/atenia-llm-gpu.conf" "${ARCH_DIR}/llama-cpp-cuda/atenia-llm-gpu.conf" ||
    fail "the two copies of atenia-llm-gpu.conf differ"
assert_eq "$(sha256sum "${ARCH_DIR}/llama-cpp/atenia-llm-gpu.conf" | cut -d' ' -f1)" \
    "$(pkgbuild_value "${LLAMA_PKGBUILD}" '${sha256sums[1]}')" "checksum of atenia-llm-gpu.conf"
assert_contains "$(cat "${CUDA_PKGBUILD}")" "-DGGML_CUDA=ON" "atenia-llama-server-cuda build()"
assert_contains "$(cat "${LLAMA_PKGBUILD}")" "-DGGML_VULKAN=ON" "atenia-llama-server build()"
# Each GPU build replaces the CPU build: atenia-llama-server-vulkan in its package
# function, atenia-llama-server-cuda at the top of its PKGBUILD.
assert_eq "atenia-llama-server=${llama_version}|atenia-llama-server" \
    "$(pkgbuild_value "${CUDA_PKGBUILD}" '${provides[*]}|${conflicts[*]}')" "provides and conflicts of atenia-llama-server-cuda"
vulkan_fn="$(sed -n '/^package_atenia-llama-server-vulkan() {$/,/^}$/p' "${LLAMA_PKGBUILD}")"
assert_contains "${vulkan_fn}" 'provides=("atenia-llama-server=${pkgver}")' "package_atenia-llama-server-vulkan()"
assert_contains "${vulkan_fn}" 'conflicts=(atenia-llama-server)' "package_atenia-llama-server-vulkan()"
assert_contains "${vulkan_fn}" 'atenia-llm.service.d/50-gpu.conf' "package_atenia-llama-server-vulkan()"
assert_not_contains "$(sed -n '/^package_atenia-llama-server() {$/,/^}$/p' "${LLAMA_PKGBUILD}")" "50-gpu.conf" \
    "package_atenia-llama-server() (the CPU build keeps the unit closed)"

t "the llama.cpp builds turn off everything that reaches the network, and build the server only"
for file in "${LLAMA_PKGBUILD}" "${CUDA_PKGBUILD}"; do
    text="$(cat "${file}")"
    for option in -DLLAMA_USE_PREBUILT_UI=OFF -DLLAMA_BUILD_UI=OFF -DLLAMA_CONNECT=OFF -DLLAMA_OPENSSL=OFF \
        -DLLAMA_SUBPROCESS=OFF -DGGML_NATIVE=OFF -DGGML_AVX2=ON -DBUILD_SHARED_LIBS=OFF "--target llama-server"; do
        assert_contains "${text}" "${option}" "${file#"${ARCH_DIR}/"}"
    done
done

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
# contains FAKE_NAMCAP_ERROR, a warning otherwise; exits FAKE_NAMCAP_STATUS
# (default 0), as namcap does when it cannot read a file.
cat >"${FAKE_BIN}/namcap" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$1" >>"${FAKE_LOG}/namcap"
name="${1##*/}"
if [[ -n "${FAKE_NAMCAP_ERROR:-}" && "$1" == *"${FAKE_NAMCAP_ERROR}"* ]]; then
    printf '%s E: fake-error\n' "${name}"
fi
printf '%s W: fake-warning\n' "${name}"
exit "${FAKE_NAMCAP_STATUS:-0}"
EOF

# makepkg: what makepkg --sign does, for the packages a PKGBUILD names: it
# writes <name>-<pkgver>-<pkgrel>-any.pkg.tar.zst with a .PKGINFO into
# PKGDEST and signs it with GPGKEY from GNUPGHOME. It records its arguments,
# its environment and what it found, and fails for the PKGBUILD directories
# listed in FAKE_MAKEPKG_FAIL. FAKE_BAD_SIGNATURE=<name> signs that package
# and then changes it, so its signature no longer matches;
# FAKE_NO_SIGNATURE=<name> leaves that package unsigned; FAKE_NO_PACKAGE=1
# writes no package at all. FAKE_MAKEPKG_HANG=<dir> makes the makepkg of that
# PKGBUILD directory write ${FAKE_LOG}/hanging and wait (at most 60 s), so a
# test can interrupt the build while makepkg holds the key.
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
if [[ "${FAKE_MAKEPKG_HANG:-}" == "${dir}" ]]; then
    : >"${FAKE_LOG}/hanging"
    for _ in $(seq 600); do sleep 0.1; done
    exit 5
fi
[[ " ${FAKE_MAKEPKG_FAIL:-} " != *" ${dir} "* ]] || exit 4
[[ "${FAKE_NO_PACKAGE:-}" != 1 ]] || exit 0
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
    if [[ "${FAKE_NO_SIGNATURE:-}" == "${name}" ]]; then
        rm -f "${file}.sig"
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

# The build's temporary directory (mktemp -d) goes into FAKE_TMP, so the
# tests can see whether it is removed.
FAKE_TMP="${WORK}/tmp"

# fresh_dirs: a new fake log, an empty HOME and an empty TMPDIR.
fresh_dirs() {
    FAKE_LOG="$(mktemp -d "${WORK}/log.XXXXXX")"
    rm -rf "${FAKE_HOME}" "${FAKE_TMP}"
    mkdir -p "${FAKE_HOME}" "${FAKE_TMP}"
}

# build [env...]: fresh_dirs, then build-packages.sh of ${CHECKOUT:-FIX}.
build() {
    fresh_dirs
    run env -u SOURCE_DATE_EPOCH -u GNUPGHOME ATENIA_DEV_CONTAINER=1 HOME="${FAKE_HOME}" \
        TMPDIR="${FAKE_TMP}" SOURCE_DATE_EPOCH="${EPOCH}" FAKE_LOG="${FAKE_LOG}" \
        PATH="${FAKE_BIN}:${PATH}" "$@" \
        bash "${CHECKOUT:-${FIX}}/scripts/build-packages.sh"
}

# agents_of <dir>: the pids of gpg-agent processes started for a GnuPG home
# under <dir> (gpg starts the agent with --homedir <home>), one per line.
agents_of() {
    local proc cmd
    for proc in /proc/[0-9]*; do
        # A process can exit between the glob and the read. Redirections run
        # left to right, so stderr is silenced before the open can fail.
        cmd="$(tr '\0' ' ' 2>/dev/null <"${proc}/cmdline")" || continue
        [[ "${cmd}" == *gpg-agent*"$1"* ]] && printf '%s\n' "${proc##*/}"
    done
    return 0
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
assert_eq "atenia-agent-0.0.0-1-any.pkg.tar.zst|atenia-agent-0.0.0-1-any.pkg.tar.zst.sig|atenia-agent-testkit-0.0.0-1-any.pkg.tar.zst|atenia-agent-testkit-0.0.0-1-any.pkg.tar.zst.sig|atenia-capd-0.0.0-1-any.pkg.tar.zst|atenia-capd-0.0.0-1-any.pkg.tar.zst.sig|atenia-common-0.0.0-1-any.pkg.tar.zst|atenia-common-0.0.0-1-any.pkg.tar.zst.sig|atenia-keyring-0.0.0-1-any.pkg.tar.zst|atenia-keyring-0.0.0-1-any.pkg.tar.zst.sig|atenia-llama-server-1.1.0-1-any.pkg.tar.zst|atenia-llama-server-1.1.0-1-any.pkg.tar.zst.sig|atenia-llama-server-vulkan-1.1.0-1-any.pkg.tar.zst|atenia-llama-server-vulkan-1.1.0-1-any.pkg.tar.zst.sig|atenia-llm-0.0.0-1-any.pkg.tar.zst|atenia-llm-0.0.0-1-any.pkg.tar.zst.sig|atenia-routerd-0.0.0-1-any.pkg.tar.zst|atenia-routerd-0.0.0-1-any.pkg.tar.zst.sig|atenia-routerd-testkit-0.0.0-1-any.pkg.tar.zst|atenia-routerd-testkit-0.0.0-1-any.pkg.tar.zst.sig|atenia-session-0.0.0-1-any.pkg.tar.zst|atenia-session-0.0.0-1-any.pkg.tar.zst.sig|atenia-taskd-0.0.0-1-any.pkg.tar.zst|atenia-taskd-0.0.0-1-any.pkg.tar.zst.sig|atenia-taskd-testkit-0.0.0-1-any.pkg.tar.zst|atenia-taskd-testkit-0.0.0-1-any.pkg.tar.zst.sig|atenia-toolhost-0.0.0-1-any.pkg.tar.zst|atenia-toolhost-0.0.0-1-any.pkg.tar.zst.sig|atenia-toolhost-testkit-0.0.0-1-any.pkg.tar.zst|atenia-toolhost-testkit-0.0.0-1-any.pkg.tar.zst.sig|atenia-tools-0.0.0-1-any.pkg.tar.zst|atenia-tools-0.0.0-1-any.pkg.tar.zst.sig|atenia-tools-testkit-0.0.0-1-any.pkg.tar.zst|atenia-tools-testkit-0.0.0-1-any.pkg.tar.zst.sig|atenia.db|atenia.db.sig|atenia.db.tar.gz|atenia.db.tar.gz.sig|atenia.files|atenia.files.sig|atenia.files.tar.gz|atenia.files.tar.gz.sig|" \
    "$(find "${REPO}" -mindepth 1 -printf '%f\n' | LC_ALL=C sort | tr '\n' '|')" "files in out/repo"
assert_eq "" "$(find "${REPO}" "${KEYS}" -type l)" "symbolic links in out/ (copies, not links)"
assert_eq "atenia-revoked|atenia-trusted|atenia.gpg|" \
    "$(find "${KEYS}" -mindepth 1 -printf '%f\n' | LC_ALL=C sort | tr '\n' '|')" "files in out/keyring"
assert_eq "" "$(home_left)" "files left in HOME (the GnuPG home with the private key)"
assert_eq "" "$(find "${FAKE_TMP}" -mindepth 1 -maxdepth 1)" "files left in TMPDIR (the build directory)"
assert_eq "" "$(agents_of "${FAKE_HOME}")" "gpg-agent processes left holding the key"
FPR="$(sed -n 's/^GPGKEY=//p' "${FAKE_LOG}/makepkg.atenia.env")"
[[ "${FPR}" =~ ^[0-9A-F]{40}$ ]] || fail "makepkg got GPGKEY='${FPR}', not a fingerprint"
assert_contains "${BUILD_OUT}" "development signing key ${FPR} (destroyed when this build ends)" "stdout"

t "the database lists every package and is signed by the key out/keyring trusts"
assert_eq "atenia-agent-0.0.0-1|atenia-agent-testkit-0.0.0-1|atenia-capd-0.0.0-1|atenia-common-0.0.0-1|atenia-keyring-0.0.0-1|atenia-llama-server-1.1.0-1|atenia-llama-server-vulkan-1.1.0-1|atenia-llm-0.0.0-1|atenia-routerd-0.0.0-1|atenia-routerd-testkit-0.0.0-1|atenia-session-0.0.0-1|atenia-taskd-0.0.0-1|atenia-taskd-testkit-0.0.0-1|atenia-toolhost-0.0.0-1|atenia-toolhost-testkit-0.0.0-1|atenia-tools-0.0.0-1|atenia-tools-testkit-0.0.0-1|" \
    "$(bsdtar -tf "${REPO}/atenia.db" | sed -n 's|/desc$||p' | sort | tr '\n' '|')" "database entries"
assert_eq "${FPR}:4:" "$(cat "${KEYS}/atenia-trusted")" "atenia-trusted"
assert_eq "" "$(cat "${KEYS}/atenia-revoked")" "atenia-revoked"
gpg --batch --quiet --dearmor <"${KEYS}/atenia.gpg" >"${WORK}/atenia.keyring"
for file in atenia.db atenia.files atenia-capd-0.0.0-1-any.pkg.tar.zst atenia-common-0.0.0-1-any.pkg.tar.zst atenia-keyring-0.0.0-1-any.pkg.tar.zst \
    atenia-session-0.0.0-1-any.pkg.tar.zst atenia-taskd-0.0.0-1-any.pkg.tar.zst atenia-taskd-testkit-0.0.0-1-any.pkg.tar.zst \
    atenia-toolhost-0.0.0-1-any.pkg.tar.zst atenia-toolhost-testkit-0.0.0-1-any.pkg.tar.zst atenia-tools-0.0.0-1-any.pkg.tar.zst atenia-tools-testkit-0.0.0-1-any.pkg.tar.zst \
    atenia-agent-0.0.0-1-any.pkg.tar.zst atenia-agent-testkit-0.0.0-1-any.pkg.tar.zst atenia-routerd-0.0.0-1-any.pkg.tar.zst atenia-routerd-testkit-0.0.0-1-any.pkg.tar.zst; do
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

t "the key in out/keyring is one ed25519 key without expiry or subkeys, which cannot encrypt"
colons="$(gpg --batch --show-keys --with-colons "${KEYS}/atenia.gpg")"
assert_eq 1 "$(grep -c '^pub:' <<<"${colons}")" "primary keys in atenia.gpg"
assert_eq 0 "$(grep -c '^sub:' <<<"${colons}" || true)" "subkeys in atenia.gpg"
assert_eq 1 "$(grep -c '^uid:' <<<"${colons}")" "user IDs in atenia.gpg"
pub="$(grep '^pub:' <<<"${colons}")"
# Field 4 is the algorithm (22 = EdDSA), 7 the expiry, 12 the capabilities.
assert_eq 22 "$(cut -d: -f4 <<<"${pub}")" "algorithm of the key (22 is EdDSA)"
assert_eq "" "$(cut -d: -f7 <<<"${pub}")" "expiry of the key"
caps="$(cut -d: -f12 <<<"${pub}")"
assert_contains "${caps}" "s" "capabilities of the key"
[[ "${caps}" != *e* && "${caps}" != *a* ]] || fail "the key can encrypt or authenticate: '${caps}'"
assert_eq "AtenIA OS development signing key (DEVELOPMENT ONLY, generated for one build, not a release key) <development-signing@atenia.invalid>" \
    "$(grep '^uid:' <<<"${colons}" | cut -d: -f10)" "user ID of the key"

t "nothing in out/ holds a secret key, as gpg itself reads the files"
SCAN="${WORK}/gnupg-scan"
mkdir -m 700 "${SCAN}"
while IFS= read -r -d '' file; do
    gpg --homedir "${SCAN}" --batch --quiet --import "${file}" >/dev/null 2>&1 || true
done < <(find "${FIX}/out" -type f -print0)
assert_eq "" "$(gpg --homedir "${SCAN}" --batch --with-colons --list-secret-keys 2>/dev/null)" \
    "secret keys gpg finds in out/"
assert_contains "$(gpg --homedir "${SCAN}" --batch --with-colons --list-keys 2>/dev/null)" ":${FPR}:" \
    "public keys gpg finds in out/ (the scan did read the files)"
gpgconf --homedir "${SCAN}" --kill all >/dev/null 2>&1 || true

t "makepkg signs with the new key from a GnuPG home in HOME, never in the checkout"
for dir in atenia atenia-keyring atenia-session; do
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

t "namcap checks every PKGBUILD but the optional ones, and every package"
assert_eq "${FIX}/packaging/arch/atenia-keyring/PKGBUILD|${FIX}/packaging/arch/atenia-session/PKGBUILD|${FIX}/packaging/arch/atenia/PKGBUILD|${FIX}/packaging/arch/llama-cpp/PKGBUILD|" \
    "$(grep '/PKGBUILD$' "${FAKE_LOG}/namcap" | LC_ALL=C sort | tr '\n' '|')" "PKGBUILDs given to namcap"
assert_eq "atenia-agent-0.0.0-1-any.pkg.tar.zst|atenia-agent-testkit-0.0.0-1-any.pkg.tar.zst|atenia-capd-0.0.0-1-any.pkg.tar.zst|atenia-common-0.0.0-1-any.pkg.tar.zst|atenia-keyring-0.0.0-1-any.pkg.tar.zst|atenia-llama-server-1.1.0-1-any.pkg.tar.zst|atenia-llama-server-vulkan-1.1.0-1-any.pkg.tar.zst|atenia-llm-0.0.0-1-any.pkg.tar.zst|atenia-routerd-0.0.0-1-any.pkg.tar.zst|atenia-routerd-testkit-0.0.0-1-any.pkg.tar.zst|atenia-session-0.0.0-1-any.pkg.tar.zst|atenia-taskd-0.0.0-1-any.pkg.tar.zst|atenia-taskd-testkit-0.0.0-1-any.pkg.tar.zst|atenia-toolhost-0.0.0-1-any.pkg.tar.zst|atenia-toolhost-testkit-0.0.0-1-any.pkg.tar.zst|atenia-tools-0.0.0-1-any.pkg.tar.zst|atenia-tools-testkit-0.0.0-1-any.pkg.tar.zst|" \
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

t "an optional PKGBUILD is built only when --with names it"
[[ ! -e "${FAKE_LOG}/makepkg.llama-cpp-cuda.args" ]] || fail "makepkg ran for atenia-llama-server-cuda without --with"
fresh_dirs
run env -u SOURCE_DATE_EPOCH -u GNUPGHOME ATENIA_DEV_CONTAINER=1 HOME="${FAKE_HOME}" \
    TMPDIR="${FAKE_TMP}" SOURCE_DATE_EPOCH="${EPOCH}" FAKE_LOG="${FAKE_LOG}" PATH="${FAKE_BIN}:${PATH}" \
    bash "${FIX}/scripts/build-packages.sh" --with llama-cpp-cuda
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
[[ -e "${FAKE_LOG}/makepkg.llama-cpp-cuda.args" ]] || fail "makepkg did not run for atenia-llama-server-cuda"
[[ -f "${REPO}/atenia-llama-server-cuda-1.1.0-1-any.pkg.tar.zst" ]] || fail "atenia-llama-server-cuda is not in out/repo"
assert_contains "$(bsdtar -tf "${REPO}/atenia.db")" "atenia-llama-server-cuda-1.1.0-1/desc" "database entries"

t "--with refuses a directory that is not an optional PKGBUILD"
for bad in atenia llama-cpp no-such-dir ../atenia; do
    reset_out
    fresh_dirs
    run env -u SOURCE_DATE_EPOCH -u GNUPGHOME ATENIA_DEV_CONTAINER=1 HOME="${FAKE_HOME}" \
        TMPDIR="${FAKE_TMP}" SOURCE_DATE_EPOCH="${EPOCH}" FAKE_LOG="${FAKE_LOG}" PATH="${FAKE_BIN}:${PATH}" \
        bash "${FIX}/scripts/build-packages.sh" --with "${bad}"
    assert_ne 0 "${RUN_STATUS}" "exit status for --with ${bad}"
    assert_contains "${RUN_ERR}" "not an optional PKGBUILD" "stderr for --with ${bad}"
    [[ ! -e "${FAKE_LOG}/makepkg.atenia.args" ]] || fail "makepkg ran for --with ${bad}"
    kept_old_output
    assert_eq "" "$(home_left)" "files left in HOME for --with ${bad}"
done
run bash "${REPO_ROOT}/scripts/build-packages.sh" --with
assert_eq 2 "${RUN_STATUS}" "exit status of --with without a value"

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

# no_key_left: the failed build left no GnuPG home, no build directory and
# no gpg-agent behind.
no_key_left() {
    assert_eq "" "$(home_left)" "files left in HOME (the GnuPG home with the private key)"
    assert_eq "" "$(find "${FAKE_TMP}" -mindepth 1 -maxdepth 1)" "files left in TMPDIR (the build directory)"
    assert_eq "" "$(agents_of "${FAKE_HOME}")" "gpg-agent processes left holding the key"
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

t "a package that makepkg left unsigned stops the build before the repository is written"
reset_out
build FAKE_NO_SIGNATURE=atenia-keyring
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "atenia-keyring-0.0.0-1-any.pkg.tar.zst has no signature" "stderr"
kept_old_output
no_key_left

t "a makepkg that writes no package stops the build"
reset_out
build FAKE_NO_PACKAGE=1
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "makepkg produced no package" "stderr"
kept_old_output
no_key_left

t "a namcap that fails to run stops the build, even without an error line"
reset_out
build FAKE_NAMCAP_STATUS=2
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "namcap failed on" "stderr"
[[ ! -e "${FAKE_LOG}/makepkg.atenia.args" && ! -e "${FAKE_LOG}/makepkg.atenia-keyring.args" ]] ||
    fail "makepkg ran after namcap failed"
kept_old_output
no_key_left

t "the caller's GNUPGHOME is neither used nor changed"
reset_out
CALLER_GNUPG="${WORK}/caller-gnupg"
rm -rf "${CALLER_GNUPG}"
mkdir -m 700 "${CALLER_GNUPG}"
printf 'mine\n' >"${CALLER_GNUPG}/marker"
build GNUPGHOME="${CALLER_GNUPG}"
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
assert_eq "marker" "$(find "${CALLER_GNUPG}" -mindepth 1 -printf '%f\n')" "files in the caller's GNUPGHOME"
for dir in atenia atenia-keyring atenia-session; do
    assert_ne "GNUPGHOME=${CALLER_GNUPG}" "$(grep '^GNUPGHOME=' "${FAKE_LOG}/makepkg.${dir}.env")" \
        "GNUPGHOME of makepkg for ${dir}"
done
no_key_left

# interrupted <signal> <target>: start a build whose makepkg for atenia
# hangs, wait until it does (the key exists then), and send <signal> to the
# build's process group (as Ctrl-C does) or to the build's shell only (as
# docker stop does through the container's init). Job control gives the
# build a process group of its own, and keeps SIGINT from being ignored as
# it is for background commands of a non-interactive shell.
interrupted() {
    local sig="$1" target="$2" pid status=0
    fresh_dirs
    set -m
    env -u SOURCE_DATE_EPOCH -u GNUPGHOME ATENIA_DEV_CONTAINER=1 HOME="${FAKE_HOME}" \
        TMPDIR="${FAKE_TMP}" SOURCE_DATE_EPOCH="${EPOCH}" FAKE_LOG="${FAKE_LOG}" \
        PATH="${FAKE_BIN}:${PATH}" FAKE_MAKEPKG_HANG=atenia \
        bash "${FIX}/scripts/build-packages.sh" </dev/null >"${WORK}/interrupted.out" 2>"${WORK}/interrupted.err" &
    pid=$!
    set +m
    for _ in $(seq 300); do
        [[ ! -e "${FAKE_LOG}/hanging" ]] || break
        sleep 0.1
    done
    if [[ ! -e "${FAKE_LOG}/hanging" ]]; then
        fail "makepkg did not start within 30 s ($(cat "${WORK}/interrupted.err"))"
    else
        [[ -n "$(home_left)" ]] || fail "no GnuPG home in HOME while makepkg runs (the check below would prove nothing)"
        [[ -n "$(agents_of "${FAKE_HOME}")" ]] ||
            fail "no gpg-agent found while makepkg runs (the check below would prove nothing)"
    fi
    if [[ "${target}" == group ]]; then
        kill "-${sig}" -- "-${pid}" 2>/dev/null || true
    else
        kill "-${sig}" "${pid}" 2>/dev/null || true
    fi
    wait "${pid}" || status=$?
    # What is left of the group (the hanging makepkg, after a signal to the
    # shell only) is stopped, so it cannot outlive the test.
    kill -KILL -- "-${pid}" 2>/dev/null || true
    RUN_STATUS="${status}"
}

for spec in INT:group TERM:group TERM:shell HUP:shell; do
    t "a build stopped by SIG${spec%%:*} (to its ${spec#*:}) while makepkg runs destroys the key"
    reset_out
    interrupted "${spec%%:*}" "${spec#*:}"
    assert_ne 0 "${RUN_STATUS}" "exit status"
    kept_old_output
    no_key_left
done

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

t "a HOME that is a symbolic link into the checkout is refused too"
reset_out
FAKE_LOG="$(mktemp -d "${WORK}/log.XXXXXX")"
mkdir -p "${FIX}/home"
ln -sfn "${FIX}/home" "${WORK}/home-link"
run env -u SOURCE_DATE_EPOCH ATENIA_DEV_CONTAINER=1 HOME="${WORK}/home-link" SOURCE_DATE_EPOCH="${EPOCH}" \
    FAKE_LOG="${FAKE_LOG}" PATH="${FAKE_BIN}:${PATH}" bash "${FIX}/scripts/build-packages.sh"
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "is inside the checkout" "stderr"
assert_eq "" "$(find "${FIX}/home" -mindepth 1)" "files in the HOME inside the checkout"
rm -rf "${FIX:?}/home" "${WORK}/home-link"
kept_old_output

for bad in "" "relative/home" "${WORK}/no-such-home"; do
    t "HOME '${bad}' is refused before a key is generated"
    reset_out
    FAKE_LOG="$(mktemp -d "${WORK}/log.XXXXXX")"
    run env -u SOURCE_DATE_EPOCH ATENIA_DEV_CONTAINER=1 HOME="${bad}" SOURCE_DATE_EPOCH="${EPOCH}" \
        FAKE_LOG="${FAKE_LOG}" PATH="${FAKE_BIN}:${PATH}" bash "${FIX}/scripts/build-packages.sh"
    assert_ne 0 "${RUN_STATUS}" "exit status"
    assert_contains "${RUN_ERR}" "HOME must be a writable absolute directory" "stderr"
    [[ ! -e "${FAKE_LOG}/makepkg.atenia.args" ]] || fail "makepkg ran"
    kept_old_output
done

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
# Any other PEM or OpenSSH private key, and the private keys GnuPG keeps in
# private-keys-v1.d (S-expressions). The patterns are split, as above.
PRIVATE_PATTERNS=("-----BEGIN [A-Z0-9 ]*PRIVATE"" KEY( BLOCK)?-----" "\\((protected-|shadowed-)?private""-key *\\(")
# They do find a real GnuPG private key, as gpg stores and as it exports it.
PROBE="${WORK}/gnupg-probe"
mkdir -m 700 "${PROBE}"
gpg --homedir "${PROBE}" --batch --quiet --pinentry-mode loopback --passphrase '' \
    --quick-generate-key "Probe <probe@example.invalid>" ed25519 sign never
gpg --homedir "${PROBE}" --batch --pinentry-mode loopback --passphrase '' --armor \
    --export-secret-keys >"${PROBE}/exported.asc"
gpgconf --homedir "${PROBE}" --kill all >/dev/null 2>&1 || true
grep -qxF -e "${armor}" "${PROBE}/exported.asc" || fail "the armor line does not find an exported secret key"
grep -qE -e "${PRIVATE_PATTERNS[0]}" "${PROBE}/exported.asc" ||
    fail "'${PRIVATE_PATTERNS[0]}' does not find an exported secret key"
[[ -n "$(grep -rlE -e "${PRIVATE_PATTERNS[1]}" "${PROBE}/private-keys-v1.d" || true)" ]] ||
    fail "'${PRIVATE_PATTERNS[1]}' does not find the keys in private-keys-v1.d"
for pattern in "${PRIVATE_PATTERNS[@]}"; do
    found="$(grep -rlIE --exclude-dir=.git --exclude-dir=.worktrees --exclude-dir=target \
        --exclude-dir=out --exclude-dir=work -e "${pattern}" "${REPO_ROOT}" || true)"
    assert_eq "" "${found}" "files matching '${pattern}'"
done
found="$(find "${REPO_ROOT}" \( -name .git -o -name .worktrees -o -path "${REPO_ROOT}/target" \
    -o -path "${REPO_ROOT}/out" -o -path "${REPO_ROOT}/work" \) -prune -o \
    \( -name 'private-keys-v1.d' -o -name 'secring.gpg' -o -name '*.key' -o -name 'pubring.kbx' \) -print)"
assert_eq "" "${found}" "GnuPG homes or key files"
for pattern in '*.gpg' '*.key' '/out/'; do
    grep -qxF -- "${pattern}" "${REPO_ROOT}/.gitignore" || fail ".gitignore does not ignore ${pattern}"
done

finish
