#!/usr/bin/env bash
# Acceptance check of T009 that needs GitHub: "The workflow passes on main
# after merge". The Main workflow (.github/workflows/main.yml) ran for the
# commit checked out here on a push to main (or on demand), completed, and
# both of its jobs succeeded.
#
# Needs the GitHub CLI (`gh`), logged in with access to the repository, and
# the commit merged to main with its Main run finished; without `gh` it is
# skipped, and says so. The deterministic tests of the workflow are in
# tests/dev/main-ci.test.sh.
#
# Usage: tests/dev/main-ci-remote.test.sh   (from a clone of main)

set -euo pipefail

# shellcheck source=tests/dev/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

t "the Main workflow ran on this commit of main and passed"
if ! command -v gh >/dev/null 2>&1 || ! gh auth status >/dev/null 2>&1; then
    skip "needs the GitHub CLI (gh), logged in"
elif ! head="$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null)"; then
    skip "git cannot read the repository at ${REPO_ROOT} from here"
else
    # The newest completed run for this commit, from a push or by hand; a
    # cancelled run (a newer push came) is not a result.
    run bash -c 'cd "$1" && gh run list --workflow main.yml --commit "$2" --status completed \
        --limit 20 --json databaseId,event,conclusion \
        --jq "[.[] | select(.event == \"push\" or .event == \"workflow_dispatch\")
               | select(.conclusion != \"cancelled\")][0]
              | \"\(.databaseId) \(.conclusion)\""' _ "${REPO_ROOT}" "${head}"
    assert_eq 0 "${RUN_STATUS}" "gh run list (stderr: ${RUN_ERR})"
    read -r run_id conclusion <<<"${RUN_OUT}" || true
    if [[ -z "${run_id:-}" || "${run_id}" == null ]]; then
        fail "no completed push run of main.yml for ${head} (is it merged to main, with its run finished?)"
    else
        printf 'run %s on %s\n' "${run_id}" "${head}"
        assert_eq "success" "${conclusion}" "conclusion of run ${run_id}"
        run bash -c 'cd "$1" && gh run view "$2" --json jobs \
            --jq ".jobs[] | \"\(.name): \(.conclusion)\""' _ "${REPO_ROOT}" "${run_id}"
        assert_eq 0 "${RUN_STATUS}" "gh run view (stderr: ${RUN_ERR})"
        assert_eq "$(printf '%s\n' 'no private key in the Git history: success' \
            'packages, ISO and VM scenarios: success' | sort)" "$(sort <<<"${RUN_OUT}")" \
            "jobs of run ${run_id}"
    fi
fi

finish
