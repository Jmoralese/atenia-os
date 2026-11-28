#!/usr/bin/env bash
# Scan the whole Git history of a repository for private key material
# (threat model ADV-SUP-01, control C60; issue #53).
#
# tests/packaging/build.test.sh checks the working tree. A key that was
# committed and deleted later passes that check but is still in the history,
# and anyone who can clone the repository (everyone, once it is public) can
# read it. This script reads every commit reachable from any ref the
# repository has, and fails when:
#
#   * a line added by any commit holds an armored or PEM private key header,
#     or the S-expression GnuPG stores in private-keys-v1.d (the patterns of
#     tests/packaging/build.test.sh). Each commit is compared with its first
#     parent, and a root commit with nothing, so every line of every tree
#     reachable from a ref appears as added in some commit; binary files are
#     read as text;
#   * a commit or an annotated tag object holds one of those patterns itself:
#     in its message (a key pasted with an error output, say) or in a header
#     (a merge commit's mergetag header embeds a whole tag, message
#     included). Those objects are published with the repository as much as
#     the files are. Every commit and tag reachable from a ref is read, a tag
#     of a tag too, whole and as text;
#   * any commit adds, changes or deletes a path that names a GnuPG home or
#     a key file: private-keys-v1.d, secring.gpg, pubring.kbx or *.key.
#
# Replace refs (refs/replace/*) are not applied: the objects read are those
# stored under each name, the ones a clone of the repository gets.
#
# Only what the repository has fetched is read: in CI, main.yml fetches every
# branch, tag and pull request head first.
#
# Usage: tests/security/history-keys.sh [<repository>]
#        (default: the checkout this script belongs to)
#
# Exit status: 0 nothing found; 1 something found, one line per finding on
# standard output ("<commit> <path>" for file contents, "<object> (commit)"
# or "<object> (tag)" for a commit or tag object's own message or headers,
# "<path> (first in <commit>)" for names); 2 the repository cannot be
# scanned (not a Git repository, a shallow clone, or no commits).
#
# Tests: tests/security/history-keys.test.sh.

set -euo pipefail

die() {
    printf 'history-keys.sh: %s\n' "$*" >&2
    exit 2
}

(($# <= 1)) || die "usage: tests/security/history-keys.sh [<repository>]"
repo="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)}"

# Git as the scan needs it, whatever the user's configuration says: no pager,
# no colour, no external diff or text conversion, paths printed unquoted, no
# replace refs.
g() {
    git -C "${repo}" -c core.quotePath=false -c color.ui=never -c diff.noprefix=false \
        -c log.showSignature=false --no-pager --no-replace-objects "$@"
}

g rev-parse --git-dir >/dev/null 2>&1 || die "${repo} is not a Git repository Git can read here"
[[ "$(g rev-parse --is-shallow-repository)" == false ]] ||
    die "${repo} is a shallow clone, so its history is incomplete; fetch it whole (git fetch --unshallow)"
commits="$(g rev-list --all --count)"
((commits > 0)) || die "${repo} has no commits"

# The patterns are split so that this file does not match them; they are
# those of tests/packaging/build.test.sh, which shows that they find real
# GnuPG private keys.
export HISTORY_KEYS_ARMOR="-----BEGIN [A-Z0-9 ]*PRIVATE"" KEY( BLOCK)?-----"
export HISTORY_KEYS_SEXP="\\((protected-|shadowed-)?private""-key *\\("
names_re='(^|/)(private-keys-v1\.d(/|$)|secring\.gpg$|pubring\.kbx$|[^/]*\.key$)'

findings="$(mktemp)"
trap 'rm -f "${findings}"' EXIT

# Contents. A diff's header (from "diff --git" to the first "@@") names the
# path; only the lines of its hunks are content. The patterns come in through
# ENVIRON, which awk does not unescape as it does -v values.
g log --all --root --diff-merges=first-parent --no-renames --no-ext-diff --no-textconv \
    --src-prefix=a/ --dst-prefix=b/ --text --unified=0 --format='commit %H' -p |
    awk '
        /^commit [0-9a-f]+$/ { commit = $2; header = 0; next }
        /^diff --git / { header = 1; path = ""; next }
        # Git ends the name with a tab when it has a space.
        header && /^\+\+\+ / { path = substr($0, 5); sub(/^b\//, "", path); sub(/\t$/, "", path); next }
        /^@@/ { header = 0; next }
        !header && /^\+/ {
            if ($0 ~ ENVIRON["HISTORY_KEYS_ARMOR"] || $0 ~ ENVIRON["HISTORY_KEYS_SEXP"]) {
                print commit " " path
            }
        }
    ' | sort -u >>"${findings}"

# Commit and tag objects. rev-list --objects lists every object reachable
# from a ref, annotated tags (and tags of tags) included; cat-file --batch
# then prints each commit and tag as "<name> <type> <size>", its <size> bytes
# and a newline. The size, not the text, says where an object ends, so a
# message line that looks like such a header is still read as message; awk
# counts bytes under LC_ALL=C. A NUL byte, which awk may not read, becomes a
# space first: one byte for one, so the sizes still hold.
g rev-list --all --objects --no-object-names |
    g cat-file --batch-check='%(objecttype) %(objectname)' |
    awk '$1 == "commit" || $1 == "tag" { print $2 }' |
    g cat-file --batch |
    tr '\000' ' ' |
    LC_ALL=C awk '
        left <= 0 {
            # Between objects: the newline cat-file adds after one that ends
            # in a newline reads as an empty line.
            if ($0 == "") { next }
            object = $1; type = $2; left = $3 + 0
            next
        }
        {
            left -= length($0) + 1
            if ($0 ~ ENVIRON["HISTORY_KEYS_ARMOR"] || $0 ~ ENVIRON["HISTORY_KEYS_SEXP"]) {
                print object " (" type ")"
            }
        }
    ' | sort -u >>"${findings}"

# Names, as Git stores them (-z: no quoting, any character).
while IFS= read -r -d '' path; do
    [[ -n "${path}" ]] || continue
    if [[ "${path}" =~ ${names_re} ]]; then
        first="$(g log --all --root --format=%H --no-renames -- "${path}" | tail -n 1)"
        printf '%s (first in %s)\n' "${path}" "${first}" >>"${findings}"
    fi
done < <(g log --all --root --diff-merges=first-parent --no-renames --format= --name-only -z | sort -zu)

if [[ -s "${findings}" ]]; then
    printf 'history-keys.sh: private key material in the history of %s:\n' "${repo}" >&2
    cat "${findings}"
    exit 1
fi
printf 'history-keys.sh: no private key material in %s commits of %s\n' "${commits}" "${repo}"
