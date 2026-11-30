#!/usr/bin/env bash
# Tests of the real packages in out/repo/, after `scripts/dev.sh packages`:
# namcap finds no error, pacman accepts the repository only with valid
# signatures from the key in out/keyring/, the keyring package ships that
# same key, and no private key material is anywhere in the output.
#
# Usage, in the dev container (it needs pacman, gpg, bsdtar and namcap):
#   scripts/dev.sh run bash tests/packaging/packages.test.sh [<out dir>]
#
# The packages on the live ISO are checked by tests/iso/image.test.sh, and
# pacman on the booted live system by tests/vm/scenarios/atenia-repo.toml.

set -euo pipefail

# shellcheck source=tests/dev/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../dev/lib.sh"

for tool in pacman gpg gpgconf bsdtar namcap repo-add; do
    command -v "${tool}" >/dev/null 2>&1 || {
        printf 'packages.test.sh: %s is missing; run this in the dev container\n' "${tool}" >&2
        exit 2
    }
done

OUT="${1:-${REPO_ROOT}/out}"
REPO="${OUT}/repo"
KEYS="${OUT}/keyring"
for dir in "${REPO}" "${KEYS}"; do
    [[ -d "${dir}" ]] || {
        printf 'packages.test.sh: %s does not exist; run scripts/dev.sh packages first\n' "${dir}" >&2
        exit 2
    }
done

WORK="$(mktemp -d)"
cleanup() {
    local home
    for home in "${WORK}"/gnupg-*; do
        gpgconf --homedir "${home}" --kill all >/dev/null 2>&1 || true
    done
    rm -rf "${WORK}"
}
trap cleanup EXIT
export GNUPGHOME="${WORK}/gnupg-test"
mkdir -m 700 "${GNUPGHOME}"

mapfile -t PACKAGES < <(find "${REPO}" -maxdepth 1 -name '*.pkg.tar.zst' -printf '%f\n' | sort)
TRUSTED="$(cut -d: -f1 "${KEYS}/atenia-trusted")"

# pacman_conf <file> <gnupg home> <repo dir> [<SigLevel>]: a pacman.conf with
# only the [atenia] repository.
pacman_conf() {
    printf '[options]\nArchitecture = auto\nGPGDir = %s\nSigLevel = Required\n\n[atenia]\nSigLevel = %s\nServer = file://%s\n' \
        "$2" "${4:-Required}" "$3" >"$1"
}

# pm <conf> <name> <args...>: pacman with that configuration and its own
# database and cache directories named <name>, never asking anything.
pm() {
    local conf="$1" name="$2"
    shift 2
    mkdir -p "${WORK}/db-${name}" "${WORK}/cache-${name}"
    run pacman --config "${conf}" --dbpath "${WORK}/db-${name}" --cachedir "${WORK}/cache-${name}" \
        --logfile "${WORK}/pacman.log" --noconfirm --noprogressbar "$@"
}

TRUST="${WORK}/gnupg-trusted"
pacman_keyring "${TRUST}" "${KEYS}" atenia
pacman_conf "${WORK}/good.conf" "${TRUST}" "${REPO}"

t "out/repo has packages, each with its signature, and the signed database"
((${#PACKAGES[@]} > 0)) || fail "no package in ${REPO}"
for pkg in "${PACKAGES[@]}"; do
    [[ -f "${REPO}/${pkg}.sig" ]] || fail "${pkg} has no signature"
done
for file in atenia.db atenia.db.sig atenia.files atenia.files.sig; do
    [[ -f "${REPO}/${file}" && ! -L "${REPO}/${file}" ]] || fail "${file} is missing or a link"
done
assert_eq "atenia-agent atenia-agent-testkit atenia-capd atenia-common atenia-keyring atenia-llama-server atenia-llama-server-vulkan atenia-llm atenia-routerd atenia-routerd-testkit atenia-session atenia-taskd atenia-taskd-testkit atenia-toolhost atenia-toolhost-testkit atenia-tools atenia-tools-testkit" \
    "$(bsdtar -tf "${REPO}/atenia.db" | sed -n 's|-[^-]*-[^-]*/desc$||p' | sort | paste -sd' ')" \
    "packages in the database"

t "namcap reports no error on the PKGBUILDs and the packages"
for file in "${REPO_ROOT}"/packaging/arch/*/PKGBUILD "${PACKAGES[@]/#/${REPO}/}"; do
    report="$(namcap "${file}" 2>&1)"
    printf '  namcap %s: %s\n' "${file#"${REPO_ROOT}/"}" "${report:-no findings}"
    assert_eq "" "$(grep ' E: ' <<<"${report}" || true)" "namcap errors for ${file##*/}"
done

t "the database and every package are signed by the key out/keyring trusts"
[[ "${TRUSTED}" =~ ^[0-9A-F]{40}$ ]] || fail "atenia-trusted names '${TRUSTED}'"
for file in atenia.db atenia.files "${PACKAGES[@]}"; do
    status="$(gpg --homedir "${TRUST}" --batch --status-fd 1 --verify "${REPO}/${file}.sig" "${REPO}/${file}" 2>/dev/null || true)"
    assert_contains "${status}" "[GNUPG:] VALIDSIG ${TRUSTED} " "signature of ${file}"
done

t "pacman syncs the database and fetches every package, checking their signatures"
pm "${WORK}/good.conf" good -Sy
assert_eq 0 "${RUN_STATUS}" "pacman -Sy (${RUN_OUT} ${RUN_ERR})"
# Only [atenia] is configured, so dependencies on Arch packages (pacman)
# cannot resolve; -dd skips that check, not the signature checks.
pm "${WORK}/good.conf" good -Swdd atenia-capd atenia-common atenia-keyring atenia-llm atenia-llama-server atenia-llama-server-vulkan atenia-session atenia-taskd \
    atenia-taskd-testkit atenia-toolhost atenia-toolhost-testkit atenia-tools atenia-tools-testkit atenia-agent atenia-agent-testkit atenia-routerd atenia-routerd-testkit
assert_eq 0 "${RUN_STATUS}" "pacman -Sw (${RUN_OUT} ${RUN_ERR})"
assert_contains "${RUN_OUT}" "checking package integrity" "pacman -Sw"

t "pacman refuses the database when its signature does not match"
cp -R "${REPO}" "${WORK}/tampered-db"
printf 'x' >>"${WORK}/tampered-db/atenia.db"
pacman_conf "${WORK}/tampered-db.conf" "${TRUST}" "${WORK}/tampered-db"
pm "${WORK}/tampered-db.conf" tampered-db -Sy
assert_ne 0 "${RUN_STATUS}" "pacman -Sy of a changed database"
assert_contains "${RUN_ERR}" "invalid or corrupted database (PGP signature)" "stderr"

t "pacman refuses the repository when the key is not trusted"
UNTRUSTED="${WORK}/gnupg-untrusted"
mkdir -m 700 "${UNTRUSTED}"
gpg --homedir "${UNTRUSTED}" --batch --quiet --import "${KEYS}/atenia.gpg"
pacman_conf "${WORK}/untrusted.conf" "${UNTRUSTED}" "${REPO}"
pm "${WORK}/untrusted.conf" untrusted -Sy
assert_ne 0 "${RUN_STATUS}" "pacman -Sy with a known but untrusted key"
assert_contains "${RUN_ERR}" "PGP signature" "stderr"

t "pacman refuses a package signed by another key, even in a database that is not checked"
OTHER="${WORK}/gnupg-other"
mkdir -m 700 "${OTHER}"
gpg --homedir "${OTHER}" --batch --quiet --pinentry-mode loopback --passphrase '' \
    --quick-generate-key "Someone else <other@example.invalid>" ed25519 sign never
mkdir -p "${WORK}/resigned"
cp "${REPO}/atenia-common-"*.pkg.tar.zst "${WORK}/resigned/"
pkg="$(find "${WORK}/resigned" -name '*.pkg.tar.zst' -printf '%f\n')"
gpg --homedir "${OTHER}" --batch --quiet --detach-sign --no-armor -o "${WORK}/resigned/${pkg}.sig" \
    "${WORK}/resigned/${pkg}"
(cd "${WORK}/resigned" && repo-add --quiet atenia.db.tar.gz "${pkg}" >/dev/null 2>&1)
cp -L "${WORK}/resigned/atenia.db" "${WORK}/resigned/atenia.db.real"
mv -f "${WORK}/resigned/atenia.db.real" "${WORK}/resigned/atenia.db"
# The other key is known to the keyring but not trusted, as an attacker's
# key would be; pacman must not import or trust it.
gpg --homedir "${OTHER}" --batch --armor --export >"${WORK}/other.asc"
gpg --homedir "${TRUST}" --batch --quiet --import "${WORK}/other.asc"
pacman_conf "${WORK}/resigned.conf" "${TRUST}" "${WORK}/resigned" "PackageRequired DatabaseNever"
pm "${WORK}/resigned.conf" resigned -Sy
assert_eq 0 "${RUN_STATUS}" "pacman -Sy of the unsigned database (${RUN_ERR})"
pm "${WORK}/resigned.conf" resigned -Swdd atenia-common
assert_ne 0 "${RUN_STATUS}" "pacman -Sw of a package signed by an untrusted key"
assert_contains "${RUN_ERR}" "PGP signature" "stderr"

t "pacman refuses a package whose signature is missing"
cp -R "${REPO}" "${WORK}/unsigned-pkg"
rm "${WORK}/unsigned-pkg/"atenia-common-*.pkg.tar.zst.sig
pacman_conf "${WORK}/unsigned-pkg.conf" "${TRUST}" "${WORK}/unsigned-pkg"
pm "${WORK}/unsigned-pkg.conf" unsigned-pkg -Sy
assert_eq 0 "${RUN_STATUS}" "pacman -Sy (the database is still signed) (${RUN_ERR})"
pm "${WORK}/unsigned-pkg.conf" unsigned-pkg -Swdd atenia-common
assert_ne 0 "${RUN_STATUS}" "pacman -Sw of a package without its .sig"
assert_contains "${RUN_ERR}" "atenia-common" "stderr names the package"

t "pacman refuses the database when its signature is missing"
cp -R "${REPO}" "${WORK}/unsigned-db"
rm "${WORK}/unsigned-db/atenia.db.sig"
pacman_conf "${WORK}/unsigned-db.conf" "${TRUST}" "${WORK}/unsigned-db"
pm "${WORK}/unsigned-db.conf" unsigned-db -Sy
assert_ne 0 "${RUN_STATUS}" "pacman -Sy of a database without its .sig"

t "pacman refuses a package that was changed after it was signed"
cp -R "${REPO}" "${WORK}/changed-pkg"
pkg="$(find "${WORK}/changed-pkg" -name 'atenia-common-*.pkg.tar.zst' -printf '%f\n')"
printf 'x' >>"${WORK}/changed-pkg/${pkg}"
pacman_conf "${WORK}/changed-pkg.conf" "${TRUST}" "${WORK}/changed-pkg"
pm "${WORK}/changed-pkg.conf" changed-pkg -Sy
assert_eq 0 "${RUN_STATUS}" "pacman -Sy (the database is unchanged) (${RUN_ERR})"
pm "${WORK}/changed-pkg.conf" changed-pkg -Swdd atenia-common
assert_ne 0 "${RUN_STATUS}" "pacman -Sw of a changed package"
assert_contains "${RUN_ERR}" "atenia-common" "stderr names the package"

t "out/keyring trusts exactly one key, the one atenia.gpg holds, and revokes none"
colons="$(gpg --batch --show-keys --with-colons "${KEYS}/atenia.gpg")"
assert_eq 1 "$(grep -c '^pub:' <<<"${colons}")" "primary keys in atenia.gpg"
assert_eq 0 "$(grep -c '^sub:' <<<"${colons}" || true)" "subkeys in atenia.gpg"
assert_eq "${TRUSTED}" "$(awk -F: '$1 == "fpr" { print $10; exit }' <<<"${colons}")" \
    "fingerprint in atenia.gpg and in atenia-trusted"
assert_eq "${TRUSTED}:4:" "$(cat "${KEYS}/atenia-trusted")" "atenia-trusted"
assert_eq "" "$(cat "${KEYS}/atenia-revoked")" "atenia-revoked"
pub="$(grep '^pub:' <<<"${colons}")"
assert_eq 22 "$(cut -d: -f4 <<<"${pub}")" "algorithm of the key (22 is EdDSA)"
[[ "$(cut -d: -f12 <<<"${pub}")" != *e* ]] || fail "the key can encrypt"

t "the packages name the development build as their packager"
for pkg in "${PACKAGES[@]}"; do
    assert_eq "packager = AtenIA OS development build <development-signing@atenia.invalid>" \
        "$(bsdtar -xOf "${REPO}/${pkg}" .PKGINFO | grep '^packager = ')" "packager of ${pkg}"
done

t "nothing in out/ or in the packages holds a secret key, as gpg itself reads the files"
SCAN="${WORK}/gnupg-scan"
mkdir -m 700 "${SCAN}"
mkdir -p "${WORK}/extracted"
for pkg in "${PACKAGES[@]}"; do
    mkdir -p "${WORK}/extracted/${pkg}"
    bsdtar -xf "${REPO}/${pkg}" -C "${WORK}/extracted/${pkg}"
done
while IFS= read -r -d '' file; do
    gpg --homedir "${SCAN}" --batch --quiet --import "${file}" >/dev/null 2>&1 || true
done < <(find "${OUT}/repo" "${OUT}/keyring" "${WORK}/extracted" -type f -print0)
assert_eq "" "$(gpg --homedir "${SCAN}" --batch --with-colons --list-secret-keys 2>/dev/null)" \
    "secret keys gpg finds"
assert_contains "$(gpg --homedir "${SCAN}" --batch --with-colons --list-keys 2>/dev/null)" ":${TRUSTED}:" \
    "public keys gpg finds (the scan did read the files)"

t "atenia-keyring ships exactly the public key out/keyring has"
keyring_pkg="$(printf '%s\n' "${PACKAGES[@]}" | grep '^atenia-keyring-')"
for file in atenia.gpg atenia-trusted atenia-revoked; do
    assert_eq "$(sha256sum <"${KEYS}/${file}")" \
        "$(bsdtar -xOf "${REPO}/${keyring_pkg}" "usr/share/pacman/keyrings/${file}" | sha256sum)" \
        "usr/share/pacman/keyrings/${file} in ${keyring_pkg}"
done
assert_eq ".INSTALL usr/share/pacman/keyrings/atenia-revoked usr/share/pacman/keyrings/atenia-trusted usr/share/pacman/keyrings/atenia.gpg" \
    "$(bsdtar -tf "${REPO}/${keyring_pkg}" | grep -vE '^\.(PKGINFO|BUILDINFO|MTREE)$' | grep -v '/$' | sort | paste -sd' ')" \
    "files of ${keyring_pkg}"

t "atenia-common ships the licence notice and the configuration reference"
common_pkg="$(printf '%s\n' "${PACKAGES[@]}" | grep '^atenia-common-')"
assert_eq "usr/share/doc/atenia/configuration.md usr/share/licenses/atenia-common/NOTICE" \
    "$(bsdtar -tf "${REPO}/${common_pkg}" | grep -vE '^\.(PKGINFO|BUILDINFO|MTREE)$' | grep -v '/$' | sort | paste -sd' ')" \
    "files of ${common_pkg}"
assert_eq "$(sha256sum <"${REPO_ROOT}/NOTICE")" \
    "$(bsdtar -xOf "${REPO}/${common_pkg}" usr/share/licenses/atenia-common/NOTICE | sha256sum)" "NOTICE"

t "atenia-capd ships the service, its bus, polkit and sysusers files, and its configuration"
capd_pkg="$(printf '%s\n' "${PACKAGES[@]}" | grep '^atenia-capd-')"
assert_eq "usr/lib/atenia/atenia-capd usr/lib/systemd/system/atenia-capd.service usr/lib/sysusers.d/atenia-capd.conf usr/share/atenia/capd.toml usr/share/dbus-1/interfaces/org.atenia.Capabilities1.xml usr/share/dbus-1/system-services/org.atenia.Capabilities1.service usr/share/dbus-1/system.d/org.atenia.Capabilities1.conf usr/share/doc/atenia/capd.md usr/share/polkit-1/actions/org.atenia.capabilities.policy" \
    "$(bsdtar -tf "${REPO}/${capd_pkg}" | grep -vE '^\.(PKGINFO|BUILDINFO|MTREE)$' | grep -v '/$' | sort | paste -sd' ')" \
    "files of ${capd_pkg}"
assert_contains "$(bsdtar -xOf "${REPO}/${capd_pkg}" .PKGINFO)" "optdepend = polkit: " ".PKGINFO of ${capd_pkg}"

t "atenia-taskd ships its binary, its user unit, its activation files and its interfaces"
taskd_pkg="$(printf '%s\n' "${PACKAGES[@]}" | grep '^atenia-taskd-[0-9]')"
assert_eq "usr/bin/atenia-taskd usr/lib/systemd/user/atenia-taskd.service usr/share/dbus-1/interfaces/org.atenia.Decision1.xml usr/share/dbus-1/interfaces/org.atenia.Decisions1.xml usr/share/dbus-1/interfaces/org.atenia.Task1.xml usr/share/dbus-1/interfaces/org.atenia.Tasks1.xml usr/share/dbus-1/services/org.atenia.Decisions1.service usr/share/dbus-1/services/org.atenia.Tasks1.service" \
    "$(bsdtar -tf "${REPO}/${taskd_pkg}" | grep -vE '^\.(PKGINFO|BUILDINFO|MTREE)$' | grep -v '/$' | LC_ALL=C sort | paste -sd' ')" \
    "files of ${taskd_pkg}"
assert_eq "$(sha256sum <"${REPO_ROOT}/data/systemd/user/atenia-taskd.service")" \
    "$(bsdtar -xOf "${REPO}/${taskd_pkg}" usr/lib/systemd/user/atenia-taskd.service | sha256sum)" \
    "atenia-taskd.service"
pkginfo="$(bsdtar -xOf "${REPO}/${taskd_pkg}" .PKGINFO)"
# atenia-toolhost: the launcher every task unit starts under; atenia-agent:
# the program every agent unit runs.
for dep in atenia-agent atenia-common atenia-toolhost glibc libgcc; do
    assert_contains "${pkginfo}" "depend = ${dep}" ".PKGINFO of ${taskd_pkg}"
done

t "atenia-taskd-testkit ships only the stand-in agent, outside the place of the real one"
taskd_testkit_pkg="$(printf '%s\n' "${PACKAGES[@]}" | grep '^atenia-taskd-testkit-')"
assert_eq "usr/lib/atenia/test/atenia-test-agent" \
    "$(bsdtar -tf "${REPO}/${taskd_testkit_pkg}" | grep -vE '^\.(PKGINFO|BUILDINFO|MTREE)$' | grep -v '/$' | sort | paste -sd' ')" \
    "files of ${taskd_testkit_pkg}"

t "atenia-routerd ships its binary, its user unit, its activation file, its interface and its reference"
routerd_pkg="$(printf '%s\n' "${PACKAGES[@]}" | grep '^atenia-routerd-[0-9]')"
assert_eq "usr/bin/atenia-routerd usr/lib/systemd/user/atenia-routerd.service usr/share/dbus-1/interfaces/org.atenia.Router1.xml usr/share/dbus-1/services/org.atenia.Router1.service usr/share/doc/atenia/routerd.md" \
    "$(bsdtar -tf "${REPO}/${routerd_pkg}" | grep -vE '^\.(PKGINFO|BUILDINFO|MTREE)$' | grep -v '/$' | LC_ALL=C sort | paste -sd' ')" \
    "files of ${routerd_pkg}"
for file in usr/lib/systemd/user/atenia-routerd.service:data/systemd/user/atenia-routerd.service \
    usr/share/dbus-1/services/org.atenia.Router1.service:data/dbus/services/org.atenia.Router1.service \
    usr/share/dbus-1/interfaces/org.atenia.Router1.xml:data/dbus/org.atenia.Router1.xml; do
    assert_eq "$(sha256sum <"${REPO_ROOT}/${file#*:}")" \
        "$(bsdtar -xOf "${REPO}/${routerd_pkg}" "${file%%:*}" | sha256sum)" "${file%%:*}"
done
assert_eq "-rwxr-xr-x usr/bin/atenia-routerd" \
    "$(bsdtar -tvf "${REPO}/${routerd_pkg}" | awk '$1 ~ /^-..x/ { print $1, $NF }' | paste -sd'|')" \
    "executable files of ${routerd_pkg}"
routerd_info="$(bsdtar -xOf "${REPO}/${routerd_pkg}" .PKGINFO)"
for dep in atenia-common ca-certificates glibc libgcc systemd; do
    assert_contains "${routerd_info}" "depend = ${dep}" ".PKGINFO of ${routerd_pkg}"
done
assert_contains "${routerd_info}" "optdepend = atenia-llm: " ".PKGINFO of ${routerd_pkg}"

t "atenia-routerd-testkit ships only the test build, its drop-in and its scripts, below test directories"
routerd_testkit_pkg="$(printf '%s\n' "${PACKAGES[@]}" | grep '^atenia-routerd-testkit-')"
assert_eq "usr/lib/atenia/test/atenia-test-routerd usr/share/atenia/test/routerd/50-mock.conf usr/share/atenia/test/routerd/mock-local.jsonl usr/share/atenia/test/routerd/request-schema.json usr/share/atenia/test/routerd/request.json" \
    "$(bsdtar -tf "${REPO}/${routerd_testkit_pkg}" | grep -vE '^\.(PKGINFO|BUILDINFO|MTREE)$' | grep -v '/$' | LC_ALL=C sort | paste -sd' ')" \
    "files of ${routerd_testkit_pkg}"
assert_contains "$(bsdtar -xOf "${REPO}/${routerd_testkit_pkg}" .PKGINFO)" "depend = atenia-routerd" \
    ".PKGINFO of ${routerd_testkit_pkg}"
mkdir -p "${WORK}/routerd"
bsdtar -xf "${REPO}/${routerd_testkit_pkg}" -C "${WORK}/routerd" usr/lib/atenia/test/atenia-test-routerd
run "${WORK}/routerd/usr/lib/atenia/test/atenia-test-routerd"
assert_eq 2 "${RUN_STATUS}" "exit status of atenia-test-routerd without a script"
assert_contains "${RUN_ERR}" "usage: atenia-test-routerd <mock script>" "stderr of atenia-test-routerd"

t "atenia-agent ships the agent program outside PATH and its reference, and no unit file"
agent_pkg="$(printf '%s\n' "${PACKAGES[@]}" | grep '^atenia-agent-[0-9]')"
assert_eq "usr/lib/atenia/atenia-agent usr/share/doc/atenia/agent.md" \
    "$(bsdtar -tf "${REPO}/${agent_pkg}" | grep -vE '^\.(PKGINFO|BUILDINFO|MTREE)$' | grep -v '/$' | LC_ALL=C sort | paste -sd' ')" \
    "files of ${agent_pkg}"

t "atenia-agent-testkit ships only the stand-in and its specs, below test directories"
agent_testkit_pkg="$(printf '%s\n' "${PACKAGES[@]}" | grep '^atenia-agent-testkit-')"
assert_eq "usr/lib/atenia/test/atenia-agent-drive usr/share/atenia/test/agent/agent-a.json usr/share/atenia/test/agent/agent-b.json" \
    "$(bsdtar -tf "${REPO}/${agent_testkit_pkg}" | grep -vE '^\.(PKGINFO|BUILDINFO|MTREE)$' | grep -v '/$' | LC_ALL=C sort | paste -sd' ')" \
    "files of ${agent_testkit_pkg}"

t "atenia-toolhost ships the tool host, the launcher and the egress proxy, and needs bubblewrap"
toolhost_pkg="$(printf '%s\n' "${PACKAGES[@]}" | grep '^atenia-toolhost-[0-9]')"
assert_eq "usr/lib/atenia/atenia-egress usr/lib/atenia/atenia-sandbox-exec usr/lib/atenia/atenia-toolhost usr/share/doc/atenia/toolhost.md" \
    "$(bsdtar -tf "${REPO}/${toolhost_pkg}" | grep -vE '^\.(PKGINFO|BUILDINFO|MTREE)$' | grep -v '/$' | sort | paste -sd' ')" \
    "files of ${toolhost_pkg}"
assert_contains "$(bsdtar -xOf "${REPO}/${toolhost_pkg}" .PKGINFO)" "depend = bubblewrap" ".PKGINFO of ${toolhost_pkg}"

t "atenia-toolhost-testkit ships only test programs and test manifests, outside the tool directories"
testkit_pkg="$(printf '%s\n' "${PACKAGES[@]}" | grep '^atenia-toolhost-testkit-')"
assert_eq "usr/lib/atenia/test/atenia-test-drive usr/lib/atenia/test/atenia-test-probe usr/share/atenia/test/toolhost/toolhost-a.json usr/share/atenia/test/toolhost/toolhost-b.json usr/share/atenia/test/toolhost/toolhost-c.json usr/share/atenia/test/toolhost/toolhost-d.json usr/share/atenia/test/tools/probe-net.toml usr/share/atenia/test/tools/probe.toml" \
    "$(bsdtar -tf "${REPO}/${testkit_pkg}" | grep -vE '^\.(PKGINFO|BUILDINFO|MTREE)$' | grep -v '/$' | sort | paste -sd' ')" \
    "files of ${testkit_pkg}"

t "atenia-tools ships the three tool servers where their manifests point, and the manifests as in the source"
tools_pkg="$(printf '%s\n' "${PACKAGES[@]}" | grep '^atenia-tools-[0-9]')"
assert_eq "usr/lib/atenia/tools/atenia-tool-fs usr/lib/atenia/tools/atenia-tool-sys usr/lib/atenia/tools/atenia-tool-web usr/share/atenia/tools/fs.toml usr/share/atenia/tools/sys.toml usr/share/atenia/tools/web.toml usr/share/doc/atenia/tools.md" \
    "$(bsdtar -tf "${REPO}/${tools_pkg}" | grep -vE '^\.(PKGINFO|BUILDINFO|MTREE)$' | grep -v '/$' | LC_ALL=C sort | paste -sd' ')" \
    "files of ${tools_pkg}"
for tool in fs sys web; do
    assert_eq "$(sha256sum <"${REPO_ROOT}/data/tools/${tool}.toml")" \
        "$(bsdtar -xOf "${REPO}/${tools_pkg}" "usr/share/atenia/tools/${tool}.toml" | sha256sum)" "${tool}.toml"
    assert_contains "$(bsdtar -xOf "${REPO}/${tools_pkg}" "usr/share/atenia/tools/${tool}.toml")" \
        "exec = \"/usr/lib/atenia/tools/atenia-tool-${tool}\"" "exec of ${tool}.toml"
done
tools_info="$(bsdtar -xOf "${REPO}/${tools_pkg}" .PKGINFO)"
for dep in atenia-toolhost ca-certificates; do
    assert_contains "${tools_info}" "depend = ${dep}" ".PKGINFO of ${tools_pkg}"
done

t "atenia-tools-testkit ships only the HTTPS test server and its specs, below test directories"
tools_testkit_pkg="$(printf '%s\n' "${PACKAGES[@]}" | grep '^atenia-tools-testkit-')"
assert_eq "usr/lib/atenia/test/atenia-test-https usr/share/atenia/test/builtin-tools/tools-a.json usr/share/atenia/test/builtin-tools/tools-b.json" \
    "$(bsdtar -tf "${REPO}/${tools_testkit_pkg}" | grep -vE '^\.(PKGINFO|BUILDINFO|MTREE)$' | grep -v '/$' | LC_ALL=C sort | paste -sd' ')" \
    "files of ${tools_testkit_pkg}"

t "atenia-session ships the session, greetd and labwc files, executable where they are scripts"
session_pkg="$(printf '%s\n' "${PACKAGES[@]}" | grep '^atenia-session-')"
assert_eq "usr/bin/atenia-session usr/lib/systemd/system/greetd.service.d/10-atenia.conf usr/lib/systemd/user/atenia-background.service usr/lib/systemd/user/atenia-session.target usr/share/atenia/greetd/config.toml usr/share/atenia/greetd/data/wayland-sessions/labwc.desktop usr/share/atenia/greetd/regreet.toml usr/share/atenia/xdg/labwc/autostart usr/share/atenia/xdg/labwc/environment usr/share/atenia/xdg/labwc/rc.xml usr/share/atenia/xdg/labwc/shutdown usr/share/doc/atenia/desktop-session.md usr/share/wayland-sessions/atenia.desktop" \
    "$(bsdtar -tf "${REPO}/${session_pkg}" | grep -vE '^\.(PKGINFO|BUILDINFO|MTREE)$' | grep -v '/$' | sort | paste -sd' ')" \
    "files of ${session_pkg}"
assert_eq "-rwxr-xr-x usr/bin/atenia-session|-rwxr-xr-x usr/share/atenia/xdg/labwc/autostart|-rwxr-xr-x usr/share/atenia/xdg/labwc/shutdown" \
    "$(bsdtar -tvf "${REPO}/${session_pkg}" | awk '$1 ~ /^-..x/ { print $1, $NF }' | sort | paste -sd'|')" \
    "executable files of ${session_pkg}"
bsdtar -xOf "${REPO}/${session_pkg}" .PKGINFO >"${WORK}/session.PKGINFO"
for dep in labwc greetd greetd-regreet cage xdg-desktop-portal-wlr pipewire noto-fonts atenia-common; do
    assert_line "${WORK}/session.PKGINFO" "depend = ${dep}" ".PKGINFO of ${session_pkg}"
done
assert_eq "" "$(bsdtar -xOf "${REPO}/${session_pkg}" usr/share/atenia/greetd/config.toml | grep '^\[initial_session\]' || true)" \
    "[initial_session] in the packaged greetd configuration"
t "atenia-llm ships the helper, the units, the catalog and its configuration, and needs llama-server"
llm_pkg="$(printf '%s\n' "${PACKAGES[@]}" | grep '^atenia-llm-')"
assert_eq "usr/lib/atenia/atenia-llm-helper usr/lib/systemd/system/atenia-llm-pull@.service usr/lib/systemd/system/atenia-llm.service usr/lib/sysusers.d/atenia-llm.conf usr/share/atenia/llm.toml usr/share/atenia/models/catalog.toml usr/share/doc/atenia/llm.md usr/share/polkit-1/rules.d/50-atenia-llm-pull.rules" \
    "$(bsdtar -tf "${REPO}/${llm_pkg}" | grep -vE '^\.(PKGINFO|BUILDINFO|MTREE)$' | grep -v '/$' | sort | paste -sd' ')" \
    "files of ${llm_pkg}"
llm_info="$(bsdtar -xOf "${REPO}/${llm_pkg}" .PKGINFO)"
assert_contains "${llm_info}" "optdepend = atenia-llama-server: " ".PKGINFO of ${llm_pkg}"
assert_contains "${llm_info}" "depend = ca-certificates" ".PKGINFO of ${llm_pkg}"
assert_eq "$(sha256sum <"${REPO_ROOT}/data/models/catalog.toml")" \
    "$(bsdtar -xOf "${REPO}/${llm_pkg}" usr/share/atenia/models/catalog.toml | sha256sum)" "catalog.toml"
mkdir -p "${WORK}/llm"
bsdtar -xf "${REPO}/${llm_pkg}" -C "${WORK}/llm" usr/lib/atenia/atenia-llm-helper
run "${WORK}/llm/usr/lib/atenia/atenia-llm-helper" --frobnicate
assert_eq 2 "${RUN_STATUS}" "atenia-llm-helper with an unknown argument"
assert_contains "${RUN_ERR}" "usage: atenia-llm-helper" "stderr of atenia-llm-helper"

for name in atenia-llama-server atenia-llama-server-vulkan; do
    t "${name} ships llama-server of the pinned commit, linked to no llama or ggml library, and its licences"
    pkg="$(printf '%s\n' "${PACKAGES[@]}" | grep -E "^${name}-[0-9]")"
    files="$(bsdtar -tf "${REPO}/${pkg}" | grep -vE '^\.(PKGINFO|BUILDINFO|MTREE)$' | grep -v '/$' | sort)"
    assert_contains "${files}" "usr/lib/atenia/llama-server" "files of ${pkg}"
    assert_contains "${files}" "usr/share/licenses/${name}/LICENSE" "files of ${pkg}"
    assert_eq "" "$(grep -vE '^usr/(lib/atenia/llama-server$|share/licenses/|lib/systemd/system/atenia-llm\.service\.d/50-gpu\.conf$)' <<<"${files}" || true)" \
        "other files in ${pkg}"
    dir="${WORK}/${name}"
    mkdir -p "${dir}"
    bsdtar -xf "${REPO}/${pkg}" -C "${dir}" usr/lib/atenia/llama-server
    needed="$(readelf -d "${dir}/usr/lib/atenia/llama-server" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' | paste -sd' ')"
    assert_not_contains "${needed}" "libllama" "libraries of llama-server in ${pkg}"
    assert_not_contains "${needed}" "libggml" "libraries of llama-server in ${pkg}"
    assert_not_contains "${needed}" "libssl" "libraries of llama-server in ${pkg} (no HTTPS client)"
    run "${dir}/usr/lib/atenia/llama-server" --version
    # shellcheck disable=SC2016 # the script is for the inner shell
    commit="$(env -i bash -c 'source "$1"; printf %s "${_commit:0:7}"' _ "${REPO_ROOT}/packaging/arch/llama-cpp/PKGBUILD")"
    assert_contains "${RUN_OUT}${RUN_ERR}" "${commit}" "llama-server --version of ${pkg}"
done
vulkan_pkg="$(printf '%s\n' "${PACKAGES[@]}" | grep -E '^atenia-llama-server-vulkan-[0-9]')"
assert_eq "$(sha256sum <"${REPO_ROOT}/packaging/arch/llama-cpp/atenia-llm-gpu.conf")" \
    "$(bsdtar -xOf "${REPO}/${vulkan_pkg}" usr/lib/systemd/system/atenia-llm.service.d/50-gpu.conf | sha256sum)" \
    "the GPU drop-in of ${vulkan_pkg}"
assert_contains "$(bsdtar -xOf "${REPO}/${vulkan_pkg}" .PKGINFO)" "conflict = atenia-llama-server" ".PKGINFO of ${vulkan_pkg}"

t "the key is a development key, and no private key material is in the output"
packets="$(gpg --batch --list-packets "${KEYS}/atenia.gpg" 2>&1)"
assert_contains "${packets}" ":public key packet:" "packets of atenia.gpg"
assert_not_contains "${packets}" "secret" "packets of atenia.gpg"
assert_contains "${packets}" "DEVELOPMENT ONLY" "user ID of the key"
assert_eq "" "$(grep -rl 'PRIVATE KEY' "${OUT}/repo" "${OUT}/keyring" || true)" "files with a private key block"
for pkg in "${PACKAGES[@]}"; do
    assert_eq "" "$(bsdtar -tf "${REPO}/${pkg}" | grep -E 'private-keys-v1\.d|secring|\.key$|gnupg/' || true)" \
        "key files in ${pkg}"
done

finish
