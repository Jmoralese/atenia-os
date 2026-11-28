#!/usr/bin/env bash
# Tests of the CI workflow on main, .github/workflows/main.yml (task T009:
# packages, ISO and boot test on main and nightly, the ISO and logs as
# artifacts with short retention, pinned actions, minimal permissions; and
# "Failing scenario fails the workflow").
#
# The first part reads the workflow as GitHub parses it (YAML, through
# tests/dev/workflow_query.py): triggers, permissions, concurrency, pins, the
# steps and their order and conditions, the cache keys and the artifacts. The
# second part runs the shell of the workflow's own steps against fixtures,
# with fakes of docker, stat and scripts/dev.sh. No network, no Docker, no
# GitHub. That the workflow passes on GitHub is
# tests/dev/main-ci-remote.test.sh.
#
# Needs python3 with PyYAML (python3-yaml on Ubuntu); without it every test is
# skipped, and says so.
#
# Usage: tests/dev/main-ci.test.sh   (from the host, for example WSL)

# Single-quoted strings with '$' are meant literally: GitHub expressions,
# workflow text, or scripts for an inner shell.
# shellcheck disable=SC2016

set -euo pipefail

# shellcheck source=tests/dev/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

WF="${REPO_ROOT}/.github/workflows/main.yml"
CI_WF="${REPO_ROOT}/.github/workflows/ci.yml"
QUERY="${REPO_ROOT}/tests/dev/workflow_query.py"
DEV_SH="${REPO_ROOT}/scripts/dev.sh"
PINNED_RE='^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$'
JOB="build-and-boot"

t "the workflow file exists"
if [[ ! -f "${WF}" ]]; then
    fail "${WF} does not exist"
    finish
    exit
fi

if ! python3 -c 'import yaml' >/dev/null 2>&1; then
    t "the workflow as GitHub parses it"
    skip "needs python3 with PyYAML (apt install python3-yaml)"
    finish
    exit
fi

q() {
    python3 "${QUERY}" "${WF}" "$@"
}

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

# --- triggers, permissions, concurrency -------------------------------------------

t "the workflow has two jobs on the ubuntu-24.04 runner, each with a time limit"
assert_eq "$(printf '%s\n' build-and-boot history)" "$(q keys jobs 2>&1)" "jobs"
for job in build-and-boot history; do
    assert_eq '"ubuntu-24.04"' "$(q get "jobs.${job}.runs-on" 2>&1)" "runs-on of ${job}"
    limit="$(q get "jobs.${job}.timeout-minutes" 2>&1)" || true
    if [[ ! "${limit}" =~ ^[0-9]+$ ]] || ((limit < 1 || limit > 120)); then
        fail "timeout-minutes of ${job} is '${limit}', expected 1 to 120"
    fi
done

t "it runs on pushes to main, once a night, and on demand, and on nothing else"
assert_eq "$(printf '%s\n' push schedule workflow_dispatch)" "$(q keys on 2>&1)" "triggers"
assert_eq '{"branches":["main"]}' "$(q get on.push 2>&1)" "on.push"
cron="$(q get on.schedule 2>&1)" || true
[[ "${cron}" =~ ^\[\{\"cron\":\"[0-9]{1,2}\ [0-9]{1,2}\ \*\ \*\ \*\"\}\]$ ]] ||
    fail "on.schedule is not one daily cron: ${cron}"
assert_eq 'null' "$(q get on.workflow_dispatch 2>&1)" "on.workflow_dispatch (no inputs)"

t "the workflow token can only read the repository contents, in every job"
assert_eq '{"contents":"read"}' "$(q get permissions 2>&1)" "top-level permissions"
assert_eq 1 "$(q find permissions | wc -l)" "permissions blocks (only the top-level one)"

t "a newer run on main cancels the one still running"
assert_eq '"${{ github.workflow }}-${{ github.ref }}"' "$(q get concurrency.group 2>&1)" "concurrency group"
assert_eq 'true' "$(q get concurrency.cancel-in-progress 2>&1)" "cancel-in-progress"

t "no secret, registry login or push; the token is used by one step, to read"
code="$(grep -vE '^[[:space:]]*#' "${WF}")" || true
for word in 'secrets.' 'GITHUB_TOKEN' 'docker login' 'docker push' 'ghcr.io' ': write' 'write-all' 'git push'; do
    assert_not_contains "${code}" "${word}" "workflow (outside comments)"
done
assert_eq 1 "$(grep -c 'github.token' <<<"${code}")" "uses of github.token"
assert_eq '{"TOKEN":"${{ github.token }}"}' "$(q step history 'Fetch every pull request head' env 2>&1)" \
    "env of the fetch step"

t "no checkout keeps the token in the working copy"
for job in build-and-boot history; do
    assert_contains "$(q step "${job}" '#0' uses 2>&1)" "actions/checkout@" "first step of ${job}"
    assert_contains "$(q step "${job}" '#0' with 2>&1)" '"persist-credentials":false' "checkout with of ${job}"
done
assert_eq 2 "$(q find persist-credentials | wc -l)" "persist-credentials settings (one per checkout)"

t "no step or job may fail without failing the run"
assert_eq "" "$(q find continue-on-error 2>&1)" "continue-on-error"

t "no run step expands a GitHub expression into its shell"
while IFS= read -r script; do
    assert_not_contains "${script}" '${{' "a run step"
done < <(q find run)

# --- pins ---------------------------------------------------------------------------

t "every action is pinned by a full commit SHA and names its release"
USES="$(q find uses)" || true
[[ -n "${USES}" ]] || fail "the workflow uses no action"
while IFS= read -r value; do
    value="${value//\"/}"
    [[ "${value}" =~ ${PINNED_RE} ]] || fail "not pinned by commit SHA: ${value}"
done <<<"${USES}"
COMMENT_RE='@[0-9a-f]{40}[[:space:]]+#[[:space:]]*v[0-9]+(\.[0-9]+)*[[:space:]]*$'
while IFS= read -r line; do
    [[ "${line}" =~ ${COMMENT_RE} ]] || fail "no '# vX.Y.Z' after the SHA: ${line}"
done < <(grep -E '^[[:space:]-]*uses:' "${WF}")
assert_eq "$(printf '%s\n' "${USES}" | wc -l)" "$(grep -cE '^[[:space:]-]*uses:' "${WF}")" \
    "uses in the YAML vs uses: lines"

t "an action used by ci.yml too is pinned to the same commit in both"
declare -A ci_pin=()
while IFS= read -r value; do
    value="${value//\"/}"
    ci_pin["$(cut -d/ -f1-2 <<<"${value%@*}")"]="${value##*@}"
done < <(python3 "${QUERY}" "${CI_WF}" find uses)
while IFS= read -r value; do
    value="${value//\"/}"
    repo="$(cut -d/ -f1-2 <<<"${value%@*}")"
    if [[ -n "${ci_pin[${repo}]:-}" ]]; then
        assert_eq "${ci_pin[${repo}]}" "${value##*@}" "pin of ${repo}"
    fi
done <<<"${USES}"

# --- the steps of build-and-boot ------------------------------------------------------

NSTEPS="$(q steps "${JOB}" | wc -l)" || true
# Index of the one step of JOB whose FIELD contains TEXT; -1 none, -2 several.
step_where() {
    local field="$1" text="$2" i found=-1 value
    for ((i = 0; i < NSTEPS; i++)); do
        value="$(q step "${JOB}" "#${i}" "${field}" 2>/dev/null)" || continue
        if [[ "${value}" == *"${text}"* ]]; then
            if ((found >= 0)); then
                printf '%s\n' -2
                return
            fi
            found="${i}"
        fi
    done
    printf '%s\n' "${found}"
}
# The step whose id is exactly ID.
step_id() {
    local i
    for ((i = 0; i < NSTEPS; i++)); do
        if [[ "$(q step "${JOB}" "#${i}" id 2>/dev/null)" == "$1" ]]; then
            printf '%s\n' "${i}"
            return
        fi
    done
    printf '%s\n' -1
}
# The step whose run is exactly TEXT (trailing blanks aside).
step_run() {
    local i value
    for ((i = 0; i < NSTEPS; i++)); do
        value="$(q step "${JOB}" "#${i}" run 2>/dev/null)" || continue
        value="${value%"${value##*[![:space:]]}"}"
        if [[ "${value}" == "$1" ]]; then
            printf '%s\n' "${i}"
            return
        fi
    done
    printf '%s\n' -1
}

# The index of each part of the job. They are read through ROLES, by name
# (${!role}), which shellcheck cannot follow.
# shellcheck disable=SC2034
{
    CHECKOUT="$(step_where uses 'actions/checkout@')"
    KVM="$(step_where run '/dev/kvm')"
    IMG_RESTORE="$(step_id image-cache)"
    IMG_LOAD="$(step_where run 'docker load')"
    IMG_BUILD="$(step_run 'scripts/dev.sh image')"
    IMG_EXPORT="$(step_where run 'docker save')"
    IMG_SAVE="$(step_where name 'Save the dev container image')"
    PKG_FIND="$(step_id pkg)"
    PKG_RESTORE="$(step_id pkg-cache)"
    PKG_LOAD="$(step_where run '-C /work -xf')"
    PACKAGES="$(step_run 'scripts/dev.sh packages')"
    PACKAGES_CHECK="$(step_run 'sudo scripts/dev.sh run bash tests/packaging/run.sh --built')"
    ISO="$(step_run 'scripts/dev.sh iso')"
    PKG_EXPORT="$(step_id pkg-export)"
    PKG_SAVE="$(step_where name 'Save the ISO package cache')"
    ISO_CHECK="$(step_run 'sudo scripts/dev.sh run bash tests/iso/run.sh --image')"
    VM="$(step_run 'scripts/dev.sh vm --accel kvm')"
    BROKEN="$(step_where run 'boot-smoke-broken.toml')"
    UP_ISO="$(step_where name 'Upload the ISO')"
    UP_LOGS="$(step_where name 'Upload the VM logs')"
}

ROLES=(CHECKOUT KVM IMG_RESTORE IMG_LOAD IMG_BUILD IMG_EXPORT IMG_SAVE PKG_FIND PKG_RESTORE PKG_LOAD
    PACKAGES PACKAGES_CHECK ISO PKG_EXPORT PKG_SAVE ISO_CHECK VM BROKEN UP_ISO UP_LOGS)

t "each part of the job is exactly one step"
for role in "${ROLES[@]}"; do
    index="${!role}"
    ((index >= 0)) || fail "${role}: $([[ "${index}" == -1 ]] && echo 'no step' || echo 'several steps')"
done

t "the steps run in the order the build needs"
# KVM is checked before anything costly; packages before the ISO that
# carries them; the package cache is saved only after the ISO built; the
# built artifacts are checked before they are booted; the broken scenario
# runs after the real ones; uploads come last.
for ((i = 1; i < ${#ROLES[@]}; i++)); do
    before="${ROLES[i - 1]}"
    after="${ROLES[i]}"
    ((${!before} < ${!after})) || fail "${before} (step ${!before}) is not before ${after} (step ${!after})"
done

t "the build, check and VM steps have no condition, so any failure before them stops the run"
for role in KVM IMG_BUILD PKG_FIND PACKAGES PACKAGES_CHECK ISO ISO_CHECK VM BROKEN; do
    if q step "${JOB}" "#${!role}" if >/dev/null 2>&1; then
        fail "the ${role} step has a condition"
    fi
done

t "the scenarios run with KVM only, never falling back to TCG"
while IFS= read -r script; do
    if [[ "${script}" == *"scripts/dev.sh vm"* ]]; then
        assert_contains "${script}" "scripts/dev.sh vm --accel kvm" "a VM step"
    fi
done < <(q find run)

t "the dev container image is cached exactly as ci.yml caches it"
ci_steps="$(python3 "${QUERY}" "${CI_WF}" steps check)" || true
assert_eq "$(python3 "${QUERY}" "${CI_WF}" step check image-cache with)" "$(q step "${JOB}" image-cache with)" \
    "with of the restore step"
assert_contains "${ci_steps}" "image-cache" "ci.yml steps"
for field in run if; do
    assert_eq "$(python3 "${QUERY}" "${CI_WF}" step check 'Load the cached image' "${field}")" \
        "$(q step "${JOB}" "#${IMG_LOAD}" "${field}")" "${field} of the load step"
    assert_eq "$(python3 "${QUERY}" "${CI_WF}" step check export "${field}")" \
        "$(q step "${JOB}" "#${IMG_EXPORT}" "${field}")" "${field} of the export step"
done
assert_eq "$(python3 "${QUERY}" "${CI_WF}" step check 'Save the dev container image' with)" \
    "$(q step "${JOB}" "#${IMG_SAVE}" with)" "with of the save step"

t "the package cache is keyed on the archive date and the package list"
with="$(q step "${JOB}" pkg-cache with 2>&1)" || true
assert_contains "${with}" '"key":"atenia-iso-pkg-${{ runner.os }}-${{ steps.pkg.outputs.date }}-${{ hashFiles('"'iso/packages.x86_64'"') }}"' "restore with"
assert_contains "${with}" '"restore-keys":"atenia-iso-pkg-${{ runner.os }}-${{ steps.pkg.outputs.date }}-"' "restore with"
assert_contains "${with}" '"path":"${{ runner.temp }}/atenia-iso-pkg.tar"' "restore with"
save_with="$(q step "${JOB}" "#${PKG_SAVE}" with 2>&1)" || true
assert_contains "${save_with}" '"key":"${{ steps.pkg-cache.outputs.cache-primary-key }}"' "save with"
assert_contains "${save_with}" '"path":"${{ runner.temp }}/atenia-iso-pkg.tar"' "save with"

t "each package cache step runs only when it should"
assert_eq "steps.pkg-cache.outputs.cache-matched-key != ''" "$(q step "${JOB}" "#${PKG_LOAD}" if 2>&1)" "if of the load step"
assert_eq "steps.pkg-cache.outputs.cache-hit != 'true'" "$(q step "${JOB}" "#${PKG_EXPORT}" if 2>&1)" "if of the export step"
assert_eq "steps.pkg-export.outputs.saved == 'true'" "$(q step "${JOB}" "#${PKG_SAVE}" if 2>&1)" "if of the save step"

t "the ISO and the VM logs are uploaded, kept 3 days, also when a scenario failed"
iso_with="$(q step "${JOB}" "#${UP_ISO}" with 2>&1)" || true
logs_with="$(q step "${JOB}" "#${UP_LOGS}" with 2>&1)" || true
assert_contains "${iso_with}" '"path":"out/atenia-*.iso\nout/atenia-*.iso.sha256\n"' "ISO upload with"
assert_contains "${logs_with}" '"path":"out/vm/"' "logs upload with"
for with in "${iso_with}" "${logs_with}"; do
    assert_contains "${with}" '"retention-days":3' "upload with"
    assert_contains "${with}" '"if-no-files-found":"error"' "upload with"
done
for role in UP_ISO UP_LOGS; do
    assert_eq "\${{ !cancelled() && steps.iso.outcome == 'success' }}" "$(q step "${JOB}" "#${!role}" if 2>&1)" \
        "if of ${role}"
done
assert_eq "iso" "$(q step "${JOB}" "#${ISO}" id 2>&1)" "id of the ISO step"

t "the history job reads the whole history, every pull request head, and tests the scan first"
assert_contains "$(q step history '#0' with 2>&1)" '"fetch-depth":0' "checkout with"
fetch="$(q step history 'Fetch every pull request head' run 2>&1)" || true
assert_contains "${fetch}" "'+refs/pull/*/head:refs/remotes/origin/pull/*'" "fetch step"
assert_eq "bash tests/security/history-keys.test.sh" "$(q step history '#2' run 2>&1 | sed -e 's/[[:space:]]*$//')" "step 2"
assert_eq "bash tests/security/history-keys.sh" "$(q step history '#3' run 2>&1 | sed -e 's/[[:space:]]*$//')" "step 3"
assert_eq 4 "$(q steps history | wc -l)" "steps of history"

t "the work volume the package cache uses is the one scripts/dev.sh mounts for iso"
# container_run: worktree_id is the first 12 hex digits of the SHA-256 of the
# checkout path, and the privileged mode mounts atenia-work-<id> at /work.
assert_contains "$(cat "${DEV_SH}")" 'worktree_id="$(printf '"'%s'"' "${root}" | sha256_of | cut -c1-12)"' "scripts/dev.sh"
assert_contains "$(cat "${DEV_SH}")" '--volume "atenia-work-${worktree_id}:/work"' "scripts/dev.sh"
assert_contains "$(q step "${JOB}" pkg run 2>&1)" 'volume="atenia-work-$(printf '"'%s'"' "${root}" | sha256sum | cut -c1-12)"' \
    "the step that names the volume"

t "every run step runs in GitHub's bash, which stops at the first failing command"
# shell: bash is `bash --noprofile --norc -eo pipefail {0}`: a command that
# fails anywhere in a multi-line step, or in a pipe, fails the step. sh or a
# custom shell would let a failing scenario pass unseen.
assert_eq '{"run":{"shell":"bash"}}' "$(q get defaults 2>&1)" "workflow defaults"
assert_eq "" "$(q find shell 2>&1 | grep -vxF '"bash"' || true)" "a shell other than the default"
assert_eq 1 "$(q find shell | wc -l)" "shell settings (only the default)"
assert_eq "" "$(q find working-directory 2>&1)" "working-directory (the steps run at the top of the checkout)"

t "no job is skipped by a condition, waits on another or runs as a matrix"
# A job-level if, needs or strategy could leave the build and boot job out of
# a run that is still green.
for job in build-and-boot history; do
    assert_eq "$(printf '%s\n' name runs-on steps timeout-minutes)" "$(q keys "jobs.${job}" 2>&1)" \
        "keys of job ${job}"
done

t "the VM step names no scenario, so the harness runs every file in tests/vm/scenarios/"
# tests/vm/run.sh with no scenario argument takes tests/vm/scenarios/*.toml
# and fails when there is none.
VM_RUN="$(cat "${REPO_ROOT}/tests/vm/run.sh")"
assert_contains "${VM_RUN}" 'all=(tests/vm/scenarios/*.toml)' "tests/vm/run.sh"
assert_contains "${VM_RUN}" '((${#all[@]} > 0)) || die "no scenarios in tests/vm/scenarios"' "tests/vm/run.sh"
assert_contains "$(cat "${DEV_SH}")" 'tests/vm/run.sh' "scripts/dev.sh"
shopt -s nullglob
scenario_files=("${REPO_ROOT}"/tests/vm/scenarios/*.toml)
shopt -u nullglob
((${#scenario_files[@]} >= 1)) || fail "tests/vm/scenarios/ has no scenario"
for toml in "${scenario_files[@]}"; do
    # A scenario meant to fail belongs in tests/vm/fixtures/: here it would
    # turn every run red.
    assert_not_contains "$(cat "${toml}")" "Must FAIL" "${toml#"${REPO_ROOT}"/}"
done
[[ ! -e "${REPO_ROOT}/tests/vm/scenarios/boot-smoke-broken.toml" ]] ||
    fail "boot-smoke-broken.toml is in tests/vm/scenarios/, so the VM step would always fail"

t "the broken fixture fails at step 2, \"os-release\", and the check reads the harness's own result line"
FIXTURE="${REPO_ROOT}/tests/vm/fixtures/boot-smoke-broken.toml"
# The step names of the fixture in order: its second step is the broken one.
mapfile -t fixture_steps < <(awk '/^\[\[step\]\]$/ { s = 1; next } s && /^name = / { sub(/^name = "/, ""); sub(/"$/, ""); print; s = 0 }' "${FIXTURE}")
assert_eq "os-release" "${fixture_steps[1]:-}" "step 2 of the fixture"
assert_contains "$(cat "${FIXTURE}")" 'name = "boot-smoke-broken"' "the fixture"
# The fixture expects a name the image does not have; boot-smoke expects the
# one it has. So the fixture can only fail at that step, and for that reason.
os_name="$(sed -n 's/^NAME="\(.*\)"$/\1/p' "${REPO_ROOT}/iso/airootfs/etc/os-release")"
assert_eq "AtenIA OS" "${os_name}" "NAME in iso/airootfs/etc/os-release"
assert_contains "$(cat "${FIXTURE}")" 'expect_stdout = "^Arch Linux$"' "the fixture"
assert_contains "$(cat "${REPO_ROOT}/tests/vm/scenarios/boot-smoke.toml")" "expect_stdout = '^${os_name}\\|" \
    "boot-smoke.toml"
# The first line of result.txt is the harness's Display of a step failure,
# with a 1-based step number and the step name in Rust's {:?} quoting.
HARNESS_LIB="$(cat "${REPO_ROOT}/tests/vm/harness/src/lib.rs")"
assert_contains "${HARNESS_LIB}" '"FAILED {}, step {} {:?} ({}): {}",' "tests/vm/harness/src/lib.rs"
assert_contains "${HARNESS_LIB}" 'File::create(results.join("result.txt"))' "tests/vm/harness/src/lib.rs"
broken_run="$(q step "${JOB}" "#${BROKEN}" run 2>&1)" || true
assert_contains "${broken_run}" "grep -qE '^FAILED boot-smoke-broken, step [0-9]+ \"os-release\"' out/vm/boot-smoke-broken/result.txt" \
    "the broken-scenario step"

t "the post-merge check requires every step that has no condition, and names only steps of main.yml"
# tests/dev/main-ci-remote.test.sh lists in REQUIRED_STEPS the steps a
# passing run must show as succeeded; a renamed step there would make the
# check fail on main, a step missing there would let a skipped one pass.
REMOTE="${REPO_ROOT}/tests/dev/main-ci-remote.test.sh"
mapfile -t required < <(sed -n '/^REQUIRED_STEPS=($/,/^)$/{s/^    "\(.*\)"$/\1/p}' "${REMOTE}")
((${#required[@]} > 0)) || fail "no REQUIRED_STEPS in ${REMOTE}"
mapfile -t wf_steps < <(python3 -c '
import sys, yaml
doc = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
for job in doc["jobs"].values():
    for step in job["steps"]:
        name = step.get("name", "")
        cond = step.get("if")
        always = cond is not None and "always()" in str(cond)
        print("%s|%s|%s" % (job["name"], name, "if" if cond is not None and not always else "-"))
' "${WF}")
declare -A wf_has=()
for line in "${wf_steps[@]}"; do
    wf_has["${line%|*}"]=1
done
declare -A req_has=()
for step in "${required[@]}"; do
    req_has["${step}"]=1
    [[ -n "${wf_has[${step}]:-}" ]] || fail "REQUIRED_STEPS names '${step}', which is not a step of main.yml"
done
for line in "${wf_steps[@]}"; do
    step="${line%|*}"
    if [[ "${line##*|}" == "-" && "${step}" != *"|Report disk space" ]]; then
        [[ -n "${req_has[${step}]:-}" ]] || fail "'${step}' has no condition but is not in REQUIRED_STEPS"
    fi
done
for step in "Upload the ISO" "Upload the VM logs"; do
    [[ -n "${req_has[packages, ISO and VM scenarios|${step}]:-}" ]] || fail "'${step}' is not in REQUIRED_STEPS"
done
assert_contains "$(cat "${REMOTE}")" "jobs of run" "the post-merge check"
assert_contains "$(cat "${REMOTE}")" "-accel kvm" "the post-merge check"

t "the docs describe this workflow"
assert_contains "$(cat "${REPO_ROOT}/tools/dev-container/README.md")" ".github/workflows/main.yml" "tools/dev-container/README.md"
assert_contains "$(cat "${REPO_ROOT}/tests/vm/README.md")" ".github/workflows/main.yml" "tests/vm/README.md"

# --- the steps' shell, run against fakes -------------------------------------------------

FAKE_BIN="${WORK}/fake-bin"
mkdir -p "${FAKE_BIN}"
# The fake docker logs each call to FAKE_DOCKER_LOG. `image ls` prints
# FAKE_IMAGE_REFS; `volume inspect` fails unless FAKE_VOLUME_EXISTS=1; `run`
# with `-cf /cache/...` writes that tarball into RUNNER_TEMP.
cat >"${FAKE_BIN}/docker" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"${FAKE_DOCKER_LOG}"
case "${1:-} ${2:-}" in
    "image ls") printf '%s' "${FAKE_IMAGE_REFS:-}" ;;
    "volume create") printf '%s\n' "$3" ;;
    "volume inspect") [[ "${FAKE_VOLUME_EXISTS:-0}" == 1 ]] ;;
    run\ *)
        if [[ " $* " == *" -cf /cache/atenia-iso-pkg.tar "* ]]; then
            printf 'tarball\n' >"${RUNNER_TEMP}/atenia-iso-pkg.tar"
        fi
        ;;
    *) exit 99 ;;
esac
EOF
chmod +x "${FAKE_BIN}/docker"

# step_script ROLE FILE: the run script of a build-and-boot step.
step_script() {
    q step "${JOB}" "#${!1}" run >"${WORK}/$2" || fail "cannot read the run of ${1}"
}
step_script KVM kvm.sh
step_script PKG_FIND pkg.sh
step_script PKG_LOAD pkg-load.sh
step_script PKG_EXPORT pkg-export.sh
step_script VM vm.sh
step_script BROKEN broken.sh

t "every run step passes shellcheck"
if ! command -v shellcheck >/dev/null 2>&1; then
    skip "needs shellcheck"
else
    i=0
    while IFS= read -r -d '' script; do
        i=$((i + 1))
        printf '#!/usr/bin/env bash\n%s\n' "${script}" >"${WORK}/check-${i}.sh"
        # The workflow runs at the top of the checkout, so sourced files are
        # found from there.
        run bash -c 'cd "$1" && shellcheck --external-sources "$2"' _ "${REPO_ROOT}" "${WORK}/check-${i}.sh"
        assert_eq 0 "${RUN_STATUS}" "shellcheck of run step ${i} (${RUN_OUT})"
    done < <(python3 -c '
import sys, yaml
doc = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
for job in doc["jobs"].values():
    for step in job["steps"]:
        if "run" in step:
            sys.stdout.write(step["run"] + "\0")
' "${WF}")
fi

# in_runner SCRIPT [VAR=value...]: run a step script as the runner would, from
# the top of a checkout (CHECKOUT_DIR, default this one), with a fresh
# RUNNER_TEMP, GITHUB_OUTPUT and docker log, and the fakes first on PATH.
STEP_N=0
in_runner() {
    local script="$1"
    shift
    STEP_N=$((STEP_N + 1))
    RT="${WORK}/runner-temp-${STEP_N}"
    LOG="${RT}.docker-log"
    OUT="${RT}.output"
    mkdir -p "${RT}"
    : >"${LOG}"
    : >"${OUT}"
    run env PATH="${FAKE_BIN}:${PATH}" RUNNER_TEMP="${RT}" GITHUB_OUTPUT="${OUT}" FAKE_DOCKER_LOG="${LOG}" \
        "$@" bash -c 'cd "$1" && bash "$2"' _ "${CHECKOUT_DIR:-${REPO_ROOT}}" "${WORK}/${script}"
}

t "the KVM check passes on a character device its group can read and write"
sed 's|/dev/kvm|/dev/null|g' "${WORK}/kvm.sh" >"${WORK}/kvm-null.sh"
in_runner kvm-null.sh
assert_eq 0 "${RUN_STATUS}" "exit status (stdout: ${RUN_OUT}; stderr: ${RUN_ERR})"
assert_contains "${RUN_OUT}" "KVM: /dev/null, mode 666" "stdout"

t "the KVM check fails without /dev/kvm"
sed "s|/dev/kvm|${WORK}/no-such-device|g" "${WORK}/kvm.sh" >"${WORK}/kvm-missing.sh"
in_runner kvm-missing.sh
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_OUT}" "::error::this runner has no" "stdout"

t "the KVM check fails when the device's group cannot read and write it"
printf '#!/usr/bin/env bash\ncase "$2" in %%a) echo 600 ;; *) echo root ;; esac\n' >"${FAKE_BIN}/stat"
chmod +x "${FAKE_BIN}/stat"
in_runner kvm-null.sh
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_OUT}" "cannot read and write it (mode 600)" "stdout"
rm -f "${FAKE_BIN}/stat"

t "the package cache step names dev.sh's work volume and the pinned archive date"
in_runner pkg.sh FAKE_IMAGE_REFS=$'atenia-dev:0123456789abcdef\n'
assert_eq 0 "${RUN_STATUS}" "exit status (stdout: ${RUN_OUT}; stderr: ${RUN_ERR})"
date="$(sed -n 's|^ARG ARCHIVE_DATE=\(.*\)$|\1|p' "${REPO_ROOT}/tools/dev-container/Dockerfile")"
assert_line "${OUT}" "date=${date//\//-}" "GITHUB_OUTPUT"
assert_line "${OUT}" "volume=atenia-work-$(checkout_id "${REPO_ROOT}")" "GITHUB_OUTPUT"
assert_line "${OUT}" "image=atenia-dev:0123456789abcdef" "GITHUB_OUTPUT"

t "the package cache step fails without a dev image"
in_runner pkg.sh FAKE_IMAGE_REFS=''
assert_ne 0 "${RUN_STATUS}" "exit status"

t "the package cache step fails when the archive date is not pinned once"
CHECKOUT_DIR="${WORK}/bad-date"
mkdir -p "${CHECKOUT_DIR}/scripts" "${CHECKOUT_DIR}/tools/dev-container"
cp "${REPO_ROOT}/scripts/build-iso.sh" "${CHECKOUT_DIR}/scripts/"
printf 'ARG ARCHIVE_DATE=2026/11/22\nARG ARCHIVE_DATE=2026/11/23\n' >"${CHECKOUT_DIR}/tools/dev-container/Dockerfile"
in_runner pkg.sh FAKE_IMAGE_REFS=$'atenia-dev:x\n'
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_eq "" "$(cat "${OUT}")" "GITHUB_OUTPUT"
unset CHECKOUT_DIR

t "cached packages go into the work volume as root, and the tarball is deleted"
in_runner pkg-load.sh VOLUME=atenia-work-abc IMAGE=atenia-dev:x
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
assert_line "${LOG}" "volume create atenia-work-abc" "docker calls"
assert_line "${LOG}" "run --rm --user 0:0 --entrypoint tar --volume atenia-work-abc:/work --volume ${RT}:/cache:ro atenia-dev:x -C /work -xf /cache/atenia-iso-pkg.tar" "docker calls"

t "the package cache is exported from the work volume after the build"
in_runner pkg-export.sh VOLUME=atenia-work-abc IMAGE=atenia-dev:x FAKE_VOLUME_EXISTS=1
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
assert_line "${LOG}" "run --rm --user 0:0 --entrypoint tar --volume atenia-work-abc:/work:ro --volume ${RT}:/cache atenia-dev:x -C /work -cf /cache/atenia-iso-pkg.tar pkg" "docker calls"
assert_line "${OUT}" "saved=true" "GITHUB_OUTPUT"

t "a work volume dev.sh did not use only warns, and nothing is saved"
in_runner pkg-export.sh VOLUME=atenia-work-abc IMAGE=atenia-dev:x
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_OUT}" "::warning::scripts/dev.sh did not use the work volume atenia-work-abc" "stdout"
assert_eq "" "$(cat "${OUT}")" "GITHUB_OUTPUT"

# A checkout with a fake scripts/dev.sh: it logs its arguments, exits
# FAKE_DEV_STATUS, and for a scenario writes FAKE_RESULT into its result.txt.
FAKE_CHECKOUT="${WORK}/checkout"
mkdir -p "${FAKE_CHECKOUT}/scripts"
cat >"${FAKE_CHECKOUT}/scripts/dev.sh" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"${FAKE_DEV_LOG}"
for arg in "$@"; do
    if [[ "${arg}" == *.toml ]]; then
        name="$(basename "${arg}" .toml)"
        mkdir -p "out/vm/${name}"
        printf '%s\n' "${FAKE_RESULT:-}" >"out/vm/${name}/result.txt"
    fi
done
exit "${FAKE_DEV_STATUS:-0}"
EOF
chmod +x "${FAKE_CHECKOUT}/scripts/dev.sh"

# fake_dev SCRIPT STATUS [RESULT]: run a step script in the fake checkout.
fake_dev() {
    rm -rf "${FAKE_CHECKOUT}/out"
    : >"${WORK}/dev-log"
    CHECKOUT_DIR="${FAKE_CHECKOUT}" in_runner "$1" FAKE_DEV_LOG="${WORK}/dev-log" FAKE_DEV_STATUS="$2" \
        FAKE_RESULT="${3:-}"
}

t "a failing scenario fails the VM step, with the harness's exit status"
fake_dev vm.sh 1
assert_eq 1 "${RUN_STATUS}" "exit status when the harness exits 1"
assert_line "${WORK}/dev-log" "vm --accel kvm" "dev.sh calls"
fake_dev vm.sh 2
assert_eq 2 "${RUN_STATUS}" "exit status when the harness exits 2"

t "passing scenarios pass the VM step"
fake_dev vm.sh 0
assert_eq 0 "${RUN_STATUS}" "exit status"

# The first line of result.txt as the harness writes it.
BROKEN_RESULT='FAILED boot-smoke-broken, step 2 "os-release" (run): stdout did not match /^Arch Linux$/'
t "the broken-scenario check passes when the scenario fails at its broken step"
fake_dev broken.sh 1 "${BROKEN_RESULT}"
assert_eq 0 "${RUN_STATUS}" "exit status (stdout: ${RUN_OUT})"
assert_line "${WORK}/dev-log" "vm --accel kvm tests/vm/fixtures/boot-smoke-broken.toml" "dev.sh calls"

t "the broken-scenario check fails the run when the scenario passes"
fake_dev broken.sh 0 "PASSED boot-smoke-broken"
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_OUT}" "exited 0, expected 1" "stdout"

t "the broken-scenario check fails the run on a bad scenario file or a crash"
fake_dev broken.sh 2 ""
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_OUT}" "exited 2, expected 1" "stdout"

t "the broken-scenario check fails the run when it fails at another step"
fake_dev broken.sh 1 'FAILED boot-smoke-broken, step 1 "reach login" (wait_for): timed out'
assert_eq 1 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_OUT}" "did not fail at its os-release step" "stdout"

finish
