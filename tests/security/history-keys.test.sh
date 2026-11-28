#!/usr/bin/env bash
# Tests of tests/security/history-keys.sh, the scan of the Git history for
# private key material (issue #53). Each test builds a throwaway repository
# with what it needs in its history and runs the scanner on it. No network.
# The key material is assembled at run time, so this file does not match the
# patterns; where gpg is installed, a real GnuPG key is also used, to show
# that the patterns find what gpg writes.
#
# Usage: tests/security/history-keys.test.sh   (needs git; on the host or in
# the dev container; .github/workflows/main.yml runs it before the scan)

set -euo pipefail

# shellcheck source=tests/dev/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../dev/lib.sh"

SCAN="${REPO_ROOT}/tests/security/history-keys.sh"
WORK="$(mktemp -d)"
trap 'gpgconf --homedir "${WORK}/gnupg" --kill all >/dev/null 2>&1 || true; rm -rf "${WORK}"' EXIT

# Git with no system or user configuration, so a signing or hook setting of
# whoever runs the tests cannot change them.
export GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL=/dev/null
export GIT_AUTHOR_NAME="Test" GIT_AUTHOR_EMAIL="test@example.invalid"
export GIT_COMMITTER_NAME="Test" GIT_COMMITTER_EMAIL="test@example.invalid"

# Key material, assembled here so this file holds none of it.
ARMOR="-----BEGIN PGP PRIVATE"" KEY BLOCK-----"
PEM="-----BEGIN OPENSSH PRIVATE"" KEY-----"
SEXP="(protected-private""-key (ecc (curve Ed25519)"

# new_repo <name>: an empty repository with one clean commit on main; prints
# its path.
new_repo() {
    local dir="${WORK}/$1"
    git init -q -b main "${dir}"
    printf 'A text that talks about private keys without holding one.\n' >"${dir}/README.md"
    git -C "${dir}" add README.md
    git -C "${dir}" commit -q -m "clean"
    printf '%s\n' "${dir}"
}

# commit_file <repo> <path> <content> [message]: write and commit a file.
commit_file() {
    local dir="$1" path="$2" content="$3"
    mkdir -p "$(dirname "${dir}/${path}")"
    printf '%s\n' "${content}" >"${dir}/${path}"
    git -C "${dir}" add -- "${path}"
    git -C "${dir}" commit -q -m "${4:-add ${path}}"
    git -C "${dir}" rev-parse HEAD
}

# remove_file <repo> <path>: delete and commit.
remove_file() {
    git -C "$1" rm -q -- "$2"
    git -C "$1" commit -q -m "remove $2"
}

scan() {
    run bash "${SCAN}" "$1"
}

# --- clean histories -----------------------------------------------------------

t "a clean history passes and says how many commits it read"
repo="$(new_repo clean)"
commit_file "${repo}" docs/keys.md "Run gpg --export-secret-keys and never commit the output." >/dev/null
scan "${repo}"
assert_eq 0 "${RUN_STATUS}" "exit status (stdout: ${RUN_OUT}; stderr: ${RUN_ERR})"
assert_contains "${RUN_OUT}" "no private key material in 2 commits of ${repo}" "stdout"

t "public keys and their file names are not findings"
repo="$(new_repo public)"
commit_file "${repo}" keyring/atenia.gpg "-----BEGIN PGP PUBLIC KEY BLOCK-----" >/dev/null
commit_file "${repo}" keyring/atenia-trusted "0123456789ABCDEF0123456789ABCDEF01234567:4:" >/dev/null
scan "${repo}"
assert_eq 0 "${RUN_STATUS}" "exit status (stdout: ${RUN_OUT})"

# --- contents --------------------------------------------------------------------

t "a key committed and deleted later is found, with its commit and path"
repo="$(new_repo deleted)"
sha="$(commit_file "${repo}" secrets/id_ed25519 "$(printf '%s\nAAAA\n' "${PEM}")")"
remove_file "${repo}" secrets/id_ed25519
scan "${repo}"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_eq "${sha} secrets/id_ed25519" "${RUN_OUT}" "findings"
assert_contains "${RUN_ERR}" "private key material in the history of ${repo}" "stderr"

t "an armored PGP private key is found"
repo="$(new_repo armor)"
sha="$(commit_file "${repo}" notes.txt "${ARMOR}")"
scan "${repo}"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_eq "${sha} notes.txt" "${RUN_OUT}" "findings"

t "a GnuPG private key S-expression is found"
repo="$(new_repo sexp)"
sha="$(commit_file "${repo}" data/blob "${SEXP}")"
scan "${repo}"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_eq "${sha} data/blob" "${RUN_OUT}" "findings"

t "a key in the middle of a line, after other text, is found"
repo="$(new_repo inline)"
sha="$(commit_file "${repo}" config.json "{\"key\": \"${PEM}\\nAAAA\"}")"
scan "${repo}"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_eq "${sha} config.json" "${RUN_OUT}" "findings"

t "a key in a file Git takes for binary is found"
repo="$(new_repo binary)"
printf 'header\0\0\0\n%s\n\0tail\n' "${ARMOR}" >"${repo}/blob.bin"
git -C "${repo}" add blob.bin
git -C "${repo}" commit -q -m "binary"
sha="$(git -C "${repo}" rev-parse HEAD)"
scan "${repo}"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_eq "${sha} blob.bin" "${RUN_OUT}" "findings"

t "a key only on a branch that was never merged is found"
repo="$(new_repo branch)"
git -C "${repo}" switch -q -c side
sha="$(commit_file "${repo}" side.txt "${PEM}")"
git -C "${repo}" switch -q main
scan "${repo}"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_eq "${sha} side.txt" "${RUN_OUT}" "findings"

t "a key only under another ref (a pull request head, a tag) is found"
repo="$(new_repo refs)"
git -C "${repo}" switch -q -c pr
sha="$(commit_file "${repo}" pr.txt "${PEM}")"
git -C "${repo}" update-ref refs/pull/7/head "${sha}"
git -C "${repo}" switch -q main
git -C "${repo}" branch -q -D pr
scan "${repo}"
assert_eq 1 "${RUN_STATUS}" "exit status (pull request head)"
assert_eq "${sha} pr.txt" "${RUN_OUT}" "findings (pull request head)"
git -C "${repo}" update-ref -d refs/pull/7/head
git -C "${repo}" tag -a -m tagged v0 "${sha}"
scan "${repo}"
assert_eq 1 "${RUN_STATUS}" "exit status (annotated tag)"
assert_eq "${sha} pr.txt" "${RUN_OUT}" "findings (annotated tag)"

t "a key that only a merge commit adds is found"
# An "evil merge": neither parent has the line, the merge's own tree does.
repo="$(new_repo merge)"
git -C "${repo}" switch -q -c side
commit_file "${repo}" side.txt "side" >/dev/null
git -C "${repo}" switch -q main
commit_file "${repo}" main.txt "main" >/dev/null
git -C "${repo}" merge -q --no-ff --no-commit side >/dev/null
printf '%s\n' "${PEM}" >"${repo}/merged.txt"
git -C "${repo}" add merged.txt
git -C "${repo}" commit -q -m "merge side"
sha="$(git -C "${repo}" rev-parse HEAD)"
scan "${repo}"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_eq "${sha} merged.txt" "${RUN_OUT}" "findings"

t "a key in the root commit is found"
dir="${WORK}/root"
git init -q -b main "${dir}"
printf '%s\n' "${PEM}" >"${dir}/first.txt"
git -C "${dir}" add first.txt
git -C "${dir}" commit -q -m "root"
sha="$(git -C "${dir}" rev-parse HEAD)"
scan "${dir}"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_eq "${sha} first.txt" "${RUN_OUT}" "findings"

t "a path with spaces and non-ASCII letters is reported as it is"
repo="$(new_repo names)"
sha="$(commit_file "${repo}" "claves de prueba/llave ñ.txt" "${PEM}")"
scan "${repo}"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_eq "${sha} claves de prueba/llave ñ.txt" "${RUN_OUT}" "findings"

t "a line that looks like a diff header inside a file is still read as content"
repo="$(new_repo header)"
sha="$(commit_file "${repo}" tricky.txt "$(printf '++ not a header\n++ %s\n' "${SEXP}")")"
scan "${repo}"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_eq "${sha} tricky.txt" "${RUN_OUT}" "findings"

t "every finding is listed, each once"
repo="$(new_repo many)"
a="$(commit_file "${repo}" a.txt "$(printf '%s\n%s\n' "${PEM}" "${ARMOR}")")"
b="$(commit_file "${repo}" b.txt "${SEXP}")"
scan "${repo}"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_eq "$(printf '%s\n' "${a} a.txt" "${b} b.txt" | sort)" "${RUN_OUT}" "findings"

t "every PEM private key header form is found"
for kind in "" "RSA " "EC " "DSA " "ENCRYPTED "; do
    repo="$(new_repo "pem-${kind// /}")"
    sha="$(commit_file "${repo}" key.pem "$(printf -- '-----BEGIN %sPRIVATE'' KEY-----\nAAAA\n' "${kind}")")"
    scan "${repo}"
    assert_eq 1 "${RUN_STATUS}" "exit status for '${kind}PRIVATE KEY'"
    assert_eq "${sha} key.pem" "${RUN_OUT}" "findings for '${kind}PRIVATE KEY'"
done

t "a key with Windows line endings is found"
repo="$(new_repo crlf)"
printf '%s\r\nAAAA\r\n' "${PEM}" >"${repo}/key.txt"
git -C "${repo}" add key.txt
git -C "${repo}" commit -q -m "crlf"
sha="$(git -C "${repo}" rev-parse HEAD)"
scan "${repo}"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_eq "${sha} key.txt" "${RUN_OUT}" "findings"

t "a key renamed and then deleted is found under both of its names"
# Renames are not followed (--no-renames), so the move reads as a new file.
repo="$(new_repo renamed)"
sha="$(commit_file "${repo}" a/key.txt "${ARMOR}")"
mkdir -p "${repo}/b"
git -C "${repo}" mv a/key.txt b/moved.txt
git -C "${repo}" commit -q -m "move"
moved="$(git -C "${repo}" rev-parse HEAD)"
remove_file "${repo}" b/moved.txt
scan "${repo}"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_eq "$(printf '%s\n' "${sha} a/key.txt" "${moved} b/moved.txt" | sort)" "${RUN_OUT}" "findings"

# A commit or tag message is part of the history GitHub serves and publishes
# with the repository, like the files: a key pasted into one (an error message
# copied whole, say) is as public as a committed file.
t "a key pasted into a commit message is found"
repo="$(new_repo commit-message)"
printf 'more\n' >>"${repo}/README.md"
git -C "${repo}" commit -q -a -m "fix signing" -m "$(printf '%s\nAAAA\n' "${PEM}")"
scan "${repo}"
assert_eq 1 "${RUN_STATUS}" "exit status (stdout: ${RUN_OUT})"
assert_contains "${RUN_OUT}" "$(git -C "${repo}" rev-parse HEAD)" "findings"

t "a key pasted into an annotated tag's message is found"
repo="$(new_repo tag-message)"
git -C "${repo}" tag -a v1 -m "release" -m "${ARMOR}"
scan "${repo}"
assert_eq 1 "${RUN_STATUS}" "exit status (stdout: ${RUN_OUT})"

t "a message finding names the commit or tag object it is in"
repo="$(new_repo message-report)"
printf 'more\n' >>"${repo}/README.md"
git -C "${repo}" commit -q -a -m "fix" -m "${SEXP}"
commit="$(git -C "${repo}" rev-parse HEAD)"
git -C "${repo}" tag -a v1 -m "release" -m "${PEM}"
tag="$(git -C "${repo}" rev-parse refs/tags/v1)"
scan "${repo}"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_eq "$(printf '%s\n' "${commit} (commit)" "${tag} (tag)" | sort)" "${RUN_OUT}" "findings"

t "a key in the message of a tag of a tag is found"
repo="$(new_repo nested-tag)"
git -C "${repo}" tag -a inner -m "inner" -m "${ARMOR}"
inner="$(git -C "${repo}" rev-parse refs/tags/inner)"
git -C "${repo}" tag -a outer -m "outer" inner 2>/dev/null
git -C "${repo}" tag -d inner >/dev/null
scan "${repo}"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_eq "${inner} (tag)" "${RUN_OUT}" "findings"

t "a key after a message line that looks like an object header is found"
# cat-file --batch frames each object with "<name> <type> <size>"; the scan
# must go by the size, not by a line that only looks like that.
repo="$(new_repo fake-frame)"
printf 'more\n' >>"${repo}/README.md"
git -C "${repo}" commit -q -a -m "fix" \
    -m "$(printf '%s commit 1\n%s\n' 0123456789abcdef0123456789abcdef01234567 "${PEM}")"
sha="$(git -C "${repo}" rev-parse HEAD)"
scan "${repo}"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_eq "${sha} (commit)" "${RUN_OUT}" "findings"

t "a key in a commit header, such as the tag a mergetag embeds, is found"
repo="$(new_repo mergetag)"
parent="$(git -C "${repo}" rev-parse HEAD)"
tree="$(git -C "${repo}" rev-parse 'HEAD^{tree}')"
sha="$(printf '%s\n' \
    "tree ${tree}" \
    "parent ${parent}" \
    "author Test <test@example.invalid> 1700000000 +0000" \
    "committer Test <test@example.invalid> 1700000000 +0000" \
    "mergetag object ${parent}" \
    " type commit" \
    " tag v0" \
    " tagger Test <test@example.invalid> 1700000000 +0000" \
    " " \
    " ${ARMOR}" \
    "" \
    "merge v0" | git -C "${repo}" hash-object -t commit -w --stdin)"
git -C "${repo}" update-ref refs/heads/main "${sha}"
scan "${repo}"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_eq "${sha} (commit)" "${RUN_OUT}" "findings"

t "a key in a commit a replace ref hides is still found"
# A clone gets the commit itself; a local refs/replace entry must not hide it
# from the scan.
repo="$(new_repo replaced)"
parent="$(git -C "${repo}" rev-parse HEAD)"
sha="$(commit_file "${repo}" key.txt "${PEM}" "add key.txt")"
clean="$(git -C "${repo}" commit-tree -p "${parent}" -m "add key.txt" "$(git -C "${repo}" rev-parse "${parent}^{tree}")")"
git -C "${repo}" replace "${sha}" "${clean}"
scan "${repo}"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_eq "${sha} key.txt" "${RUN_OUT}" "findings"

# --- names -----------------------------------------------------------------------

t "GnuPG homes and key files are found by name, also after they were deleted"
for path in "home/.gnupg/private-keys-v1.d/ABCD.key" "old/secring.gpg" "pubring.kbx" "certs/server.key" \
    "x/private-keys-v1.d/notes"; do
    repo="$(new_repo "name-${path//\//-}")"
    sha="$(commit_file "${repo}" "${path}" "not key material")"
    remove_file "${repo}" "${path}"
    scan "${repo}"
    assert_eq 1 "${RUN_STATUS}" "exit status for ${path}"
    assert_eq "${path} (first in ${sha})" "${RUN_OUT}" "findings for ${path}"
done

t "names that only resemble those are not findings"
repo="$(new_repo near-names)"
for path in "docs/keys.md" "data/key" "a.keys" "private-keys-v1.d.md" "my-secring.gpg.txt" "monkey.keyboard"; do
    commit_file "${repo}" "${path}" "text" >/dev/null
done
scan "${repo}"
assert_eq 0 "${RUN_STATUS}" "exit status (stdout: ${RUN_OUT})"

# --- real GnuPG key material ---------------------------------------------------------

t "the patterns find a real GnuPG private key as gpg exports and stores it"
if ! command -v gpg >/dev/null 2>&1; then
    skip "needs gpg"
else
    home="${WORK}/gnupg"
    mkdir -m 700 "${home}"
    gpg --homedir "${home}" --batch --quiet --pinentry-mode loopback --passphrase '' \
        --quick-generate-key "Probe <probe@example.invalid>" ed25519 sign never
    repo="$(new_repo real)"
    gpg --homedir "${home}" --batch --pinentry-mode loopback --passphrase '' --armor \
        --export-secret-keys >"${repo}/exported.asc"
    stored="$(find "${home}/private-keys-v1.d" -type f -name '*.key' | head -n 1)"
    cp "${stored}" "${repo}/stored"
    gpgconf --homedir "${home}" --kill all >/dev/null 2>&1 || true
    git -C "${repo}" add exported.asc stored
    git -C "${repo}" commit -q -m "real key"
    sha="$(git -C "${repo}" rev-parse HEAD)"
    scan "${repo}"
    assert_eq 1 "${RUN_STATUS}" "exit status"
    assert_eq "$(printf '%s\n' "${sha} exported.asc" "${sha} stored")" "${RUN_OUT}" "findings"
fi

# --- what cannot be scanned ------------------------------------------------------------

t "a directory that is not a repository cannot be scanned"
mkdir -p "${WORK}/plain"
scan "${WORK}/plain"
assert_eq 2 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "is not a Git repository" "stderr"

t "a repository with no commits cannot be scanned"
git init -q -b main "${WORK}/empty"
scan "${WORK}/empty"
assert_eq 2 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "has no commits" "stderr"

t "a shallow clone cannot be scanned, because its history is incomplete"
repo="$(new_repo deep)"
commit_file "${repo}" more.txt "more" >/dev/null
git clone -q --depth 1 "file://${repo}" "${WORK}/shallow"
scan "${WORK}/shallow"
assert_eq 2 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "is a shallow clone" "stderr"

t "the scanner takes at most one argument"
run bash "${SCAN}" a b
assert_eq 2 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_ERR}" "usage:" "stderr"

finish
