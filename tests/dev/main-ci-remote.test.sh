#!/usr/bin/env bash
# Acceptance checks of T009 that need GitHub: "The workflow passes on main
# after merge", and what a pass must contain. The Main workflow
# (.github/workflows/main.yml) ran for the commit checked out here on main
# (pushed, by hand or at night), completed, and:
#
#   * the run and both of its jobs succeeded;
#   * every step that builds, checks, boots or uploads ran and succeeded (a
#     green run whose VM step was skipped proves nothing), and no step failed;
#   * the ISO and the VM logs were uploaded as artifacts kept 3 days;
#   * in the VM logs, every scenario of tests/vm/scenarios/ passed, under
#     KVM (`-accel kvm` on QEMU's command line, never TCG), and the broken
#     fixture failed at its broken step: "Failing scenario fails the
#     workflow" shown on the runner.
#
# Needs the GitHub CLI (`gh`), logged in with access to the repository, and
# the commit merged to main with its Main run finished; without `gh` it is
# skipped, and says so. The VM logs are kept 3 days; after that their check is
# skipped, and says so. The deterministic tests of the workflow are in
# tests/dev/main-ci.test.sh, which also checks that every step named in
# REQUIRED_STEPS below is a step of main.yml.
#
# Usage: tests/dev/main-ci-remote.test.sh   (from a clone of main)
#        MAIN_CI_RUN_ID=<run id> tests/dev/main-ci-remote.test.sh
#            check that run instead of the one of HEAD on main, for example a
#            run on a task branch before the merge. That is not the
#            acceptance check: the "on main" test is then skipped, and says so.

# Single-quoted strings with '$' are jq programs, meant literally.
# shellcheck disable=SC2016

set -euo pipefail

# shellcheck source=tests/dev/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# "<job name>|<step name>": the steps that must have run and succeeded in a
# passing run: every step of main.yml with no condition, and the uploads. The
# steps not listed are the cache steps that run only on a cache hit or miss,
# the disk report, and the steps GitHub adds (set up, post, complete).
REQUIRED_STEPS=(
    "packages, ISO and VM scenarios|Check out"
    "packages, ISO and VM scenarios|Check that the runner has KVM"
    "packages, ISO and VM scenarios|Restore the dev container image"
    "packages, ISO and VM scenarios|Build the dev container image if needed"
    "packages, ISO and VM scenarios|Find the ISO package cache"
    "packages, ISO and VM scenarios|Restore the ISO package cache"
    "packages, ISO and VM scenarios|Build the signed [atenia] packages"
    "packages, ISO and VM scenarios|Check the built packages"
    "packages, ISO and VM scenarios|Build the ISO"
    "packages, ISO and VM scenarios|Check the built ISO"
    "packages, ISO and VM scenarios|Run the VM scenarios"
    "packages, ISO and VM scenarios|Check that a failing scenario fails"
    "packages, ISO and VM scenarios|Upload the ISO"
    "packages, ISO and VM scenarios|Upload the VM logs"
    "no private key in the Git history|Check out the whole history"
    "no private key in the Git history|Fetch every pull request head"
    "no private key in the Git history|Test the history scan"
    "no private key in the Git history|Scan the history for private keys"
)
JOBS="$(printf '%s\n' 'no private key in the Git history: success' \
    'packages, ISO and VM scenarios: success' | sort)"
# The live ISO is about 600 MB; an upload under 100 MB is not one.
MIN_ISO_BYTES=100000000
# retention-days: 3. GitHub sets the expiry a few seconds before 3 days after
# the upload; allow up to an hour either way.
MIN_KEEP_S=$((3 * 86400 - 3600))
MAX_KEEP_S=$((3 * 86400 + 3600))

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

# gh_here ARGS...: gh, run from the top of the repository, so {owner}/{repo}
# and the default repository are this one. Output in RUN_OUT, RUN_ERR,
# RUN_STATUS.
gh_here() {
    run bash -c 'cd "$1" && shift && gh "$@"' _ "${REPO_ROOT}" "$@"
}

# The checks of one completed run.
check_run() {
    local id="$1" line step conclusion name size created expires expired keep
    local -A steps=()

    t "run ${id}: the run and both of its jobs succeeded"
    gh_here run view "${id}" --json conclusion,jobs \
        --jq '"run: \(.conclusion)", (.jobs[] | "\(.name): \(.conclusion)")'
    assert_eq 0 "${RUN_STATUS}" "gh run view (stderr: ${RUN_ERR})"
    assert_eq "run: success" "$(head -n 1 <<<"${RUN_OUT}")" "conclusion of run ${id}"
    assert_eq "${JOBS}" "$(tail -n +2 <<<"${RUN_OUT}" | sort)" "jobs of run ${id}"

    t "run ${id}: every build, check, VM and upload step ran and succeeded, and no step failed"
    gh_here run view "${id}" --json jobs \
        --jq '.jobs[] | .name as $job | .steps[] | "\($job)|\(.name)|\(.conclusion)"'
    assert_eq 0 "${RUN_STATUS}" "gh run view (stderr: ${RUN_ERR})"
    while IFS= read -r line; do
        [[ -n "${line}" ]] || continue
        conclusion="${line##*|}"
        steps["${line%|*}"]="${conclusion}"
        case "${conclusion}" in
            success | skipped) ;;
            *) fail "step '${line%|*}' of run ${id} concluded '${conclusion}'" ;;
        esac
    done <<<"${RUN_OUT}"
    for step in "${REQUIRED_STEPS[@]}"; do
        assert_eq "success" "${steps[${step}]:-missing}" "step '${step}' of run ${id}"
    done

    t "run ${id}: the ISO and the VM logs were uploaded, kept 3 days"
    gh_here api "repos/{owner}/{repo}/actions/runs/${id}/artifacts" \
        --jq '.artifacts[] | "\(.name)|\(.size_in_bytes)|\(.created_at)|\(.expires_at)|\(.expired)"'
    assert_eq 0 "${RUN_STATUS}" "gh api artifacts (stderr: ${RUN_ERR})"
    local artifacts="${RUN_OUT}" iso_found=0 logs_name="" logs_expired=""
    while IFS='|' read -r name size created expires expired; do
        [[ -n "${name}" ]] || continue
        keep=$(($(date -u -d "${expires}" +%s) - $(date -u -d "${created}" +%s)))
        case "${name}" in
            "atenia-iso-${id}-"*)
                iso_found=1
                ((size >= MIN_ISO_BYTES)) || fail "${name} is ${size} bytes, expected an ISO of at least ${MIN_ISO_BYTES}"
                ;;
            "vm-logs-${id}-"*)
                logs_name="${name}"
                logs_expired="${expired}"
                ((size > 0)) || fail "${name} is empty"
                ;;
            *)
                fail "unexpected artifact ${name} in run ${id}"
                continue
                ;;
        esac
        ((keep >= MIN_KEEP_S && keep <= MAX_KEEP_S)) ||
            fail "${name} is kept ${keep} s (${created} to ${expires}), expected 3 days"
    done <<<"${artifacts}"
    ((iso_found == 1)) || fail "no atenia-iso-${id}-* artifact in run ${id}; it has: ${artifacts}"
    [[ -n "${logs_name}" ]] || fail "no vm-logs-${id}-* artifact in run ${id}; it has: ${artifacts}"

    t "run ${id}: every scenario passed under KVM, and the broken fixture failed at its broken step"
    if [[ -z "${logs_name}" ]]; then
        fail "no VM logs to read"
        return
    elif [[ "${logs_expired}" == true ]]; then
        skip "${logs_name} has expired (it is kept 3 days)"
        return
    fi
    local logs="${WORK}/logs-${id}" toml scenario first
    gh_here run download "${id}" --name "${logs_name}" --dir "${logs}"
    assert_eq 0 "${RUN_STATUS}" "gh run download ${logs_name} (stderr: ${RUN_ERR})"
    local -a names=()
    for toml in "${REPO_ROOT}"/tests/vm/scenarios/*.toml; do
        scenario="$(sed -n 's/^name = "\(.*\)"$/\1/p' "${toml}" | head -n 1)"
        [[ -n "${scenario}" ]] || {
            fail "no name in ${toml}"
            continue
        }
        names+=("${scenario}")
        first="$(head -n 1 "${logs}/${scenario}/result.txt" 2>/dev/null)" || true
        [[ "${first}" =~ ^PASSED\ ${scenario}\ \( ]] ||
            fail "scenario ${scenario}: result.txt starts '${first}', expected 'PASSED ${scenario} (...'"
    done
    ((${#names[@]} >= 1)) || fail "tests/vm/scenarios/ has no scenario"
    first="$(head -n 1 "${logs}/boot-smoke-broken/result.txt" 2>/dev/null)" || true
    [[ "${first}" =~ ^FAILED\ boot-smoke-broken,\ step\ [0-9]+\ \"os-release\" ]] ||
        fail "boot-smoke-broken: result.txt starts '${first}', expected it FAILED at step \"os-release\""
    for scenario in "${names[@]}" boot-smoke-broken; do
        if ! grep -q -e '^\$ qemu-system-x86_64 .* -accel kvm ' "${logs}/${scenario}/qemu.log" 2>/dev/null; then
            fail "scenario ${scenario}: qemu.log does not show QEMU started with -accel kvm"
        fi
    done
}

t "the Main workflow ran on this commit of main"
if ! command -v gh >/dev/null 2>&1 || ! gh auth status >/dev/null 2>&1; then
    skip "needs the GitHub CLI (gh), logged in"
    finish
    exit
fi
if [[ -n "${MAIN_CI_RUN_ID:-}" ]]; then
    [[ "${MAIN_CI_RUN_ID}" =~ ^[0-9]+$ ]] || {
        fail "MAIN_CI_RUN_ID must be a run id, not '${MAIN_CI_RUN_ID}'"
        finish
        exit
    }
    skip "MAIN_CI_RUN_ID=${MAIN_CI_RUN_ID} is checked instead; this is not the acceptance check on main"
    run_id="${MAIN_CI_RUN_ID}"
elif ! head="$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null)"; then
    skip "git cannot read the repository at ${REPO_ROOT} from here"
    finish
    exit
else
    # The newest completed run of main.yml for this commit on main; a
    # cancelled run (a newer push came) is not a result.
    gh_here run list --workflow main.yml --branch main --commit "${head}" --status completed \
        --limit 20 --json databaseId,event,conclusion,headBranch,headSha \
        --jq "[.[] | select(.headSha == \"${head}\" and .headBranch == \"main\")
               | select(.event == \"push\" or .event == \"workflow_dispatch\" or .event == \"schedule\")
               | select(.conclusion != \"cancelled\")][0] | \"\(.databaseId)\""
    assert_eq 0 "${RUN_STATUS}" "gh run list (stderr: ${RUN_ERR})"
    run_id="${RUN_OUT}"
    if [[ ! "${run_id}" =~ ^[0-9]+$ ]]; then
        fail "no completed run of main.yml on main for ${head} (is it merged, with its run finished?)"
        finish
        exit
    fi
    printf 'run %s on %s\n' "${run_id}" "${head}"
fi

check_run "${run_id}"

finish
