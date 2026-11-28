#!/usr/bin/env bash
# Acceptance checks of T005 that need GitHub:
#
#   - "The workflow runs and passes on the PR that adds it": the CI workflow
#     ran for the pull request on the commit checked out here, completed, and
#     its `check` job succeeded.
#   - "Actions are pinned by SHA": each pinned SHA is the commit that the
#     release named in its comment (`# vX.Y.Z`) points to upstream, so a pin
#     is not just well-formed but the release a reviewer reads.
#
# Needs network. The first check also needs the GitHub CLI (`gh`), logged in
# with access to the repository, and the commit pushed with its CI run
# finished; without `gh` it is skipped, and says so. The second needs `git`.
# The deterministic tests of the workflow are in tests/dev/ci.test.sh.
#
# Usage: tests/dev/ci-remote.test.sh   (from a clone with a GitHub remote)

set -euo pipefail

# shellcheck source=tests/dev/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

WORKFLOWS="${REPO_ROOT}/.github/workflows"

t "the CI workflow ran on this commit's pull request and passed"
if ! command -v gh >/dev/null 2>&1 || ! gh auth status >/dev/null 2>&1; then
    skip "needs the GitHub CLI (gh), logged in"
elif ! head="$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null)"; then
    skip "git cannot read the repository at ${REPO_ROOT} from here"
else
    run bash -c 'cd "$1" && gh run list --workflow ci.yml --commit "$2" --event pull_request \
        --limit 1 --json databaseId,status,conclusion \
        --jq ".[] | \"\(.databaseId) \(.status) \(.conclusion)\""' _ "${REPO_ROOT}" "${head}"
    assert_eq 0 "${RUN_STATUS}" "gh run list (stderr: ${RUN_ERR})"
    read -r run_id status conclusion <<<"${RUN_OUT}" || true
    if [[ -z "${run_id:-}" ]]; then
        fail "no pull_request run of ci.yml for ${head} (is it pushed, with a pull request open?)"
    else
        printf 'run %s on %s\n' "${run_id}" "${head}"
        assert_eq "completed" "${status}" "status of run ${run_id}"
        assert_eq "success" "${conclusion}" "conclusion of run ${run_id}"
        run bash -c 'cd "$1" && gh run view "$2" --json jobs \
            --jq ".jobs[] | select(.name == \"check\") | .conclusion"' _ "${REPO_ROOT}" "${run_id}"
        assert_eq 0 "${RUN_STATUS}" "gh run view (stderr: ${RUN_ERR})"
        assert_eq "success" "${RUN_OUT}" "conclusion of the check job of run ${run_id}"
    fi
fi

t "each pinned SHA is the commit of the release its comment names"
PIN_RE='uses:[[:space:]]*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(/[A-Za-z0-9_./-]+)?@([0-9a-f]{40})[[:space:]]+#[[:space:]]*(v[0-9][0-9.]*)'
checked=0
while IFS= read -r line; do
    if [[ ! "${line}" =~ ${PIN_RE} ]]; then
        fail "cannot read a pin and a release from: ${line}"
        continue
    fi
    repo="${BASH_REMATCH[1]}"
    sha="${BASH_REMATCH[3]}"
    tag="${BASH_REMATCH[4]}"
    run git ls-remote "https://github.com/${repo}.git" "refs/tags/${tag}" "refs/tags/${tag}^{}"
    if ((RUN_STATUS != 0)); then
        fail "git ls-remote ${repo} failed (network?): ${RUN_ERR}"
        continue
    fi
    # An annotated tag lists the tag object and, peeled (^{}), its commit.
    commit="$(awk -v ref="refs/tags/${tag}^{}" '$2 == ref { print $1 }' <<<"${RUN_OUT}")"
    if [[ -z "${commit}" ]]; then
        commit="$(awk -v ref="refs/tags/${tag}" '$2 == ref { print $1 }' <<<"${RUN_OUT}")"
    fi
    if [[ -z "${commit}" ]]; then
        fail "${repo} has no tag ${tag}"
    else
        assert_eq "${commit}" "${sha}" "commit of ${repo} ${tag}"
        printf '%s %s = %s\n' "${repo}" "${tag}" "${commit}"
    fi
    checked=$((checked + 1))
done < <(grep -hE '^[[:space:]-]*uses:' "${WORKFLOWS}"/*.yml "${WORKFLOWS}"/*.yaml 2>/dev/null | sort -u)
((checked > 0)) || fail "found no pinned action in ${WORKFLOWS}"

finish
