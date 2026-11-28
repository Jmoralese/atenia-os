#!/usr/bin/env bash
# Tests of the pull request CI workflow, .github/workflows/ci.yml (task T005:
# "Actions are pinned by SHA; permissions are minimal", and the workflow runs
# every local gate through scripts/dev.sh in the cached dev container image).
#
# The first part reads the workflow as GitHub parses it (YAML, through
# tests/dev/workflow_query.py) and checks the triggers, the permissions, the
# action pins, the cache key and the order of the steps. The second part runs
# the shell of the workflow's own steps (the pin check, and loading, exporting
# and checking the cached image) against fixtures, with a fake docker that
# records its arguments. No network, no Docker, no GitHub.
#
# That the workflow runs and passes on GitHub, and that each pin is the commit
# of the release its comment names, needs network: tests/dev/ci-remote.test.sh.
#
# Needs python3 with PyYAML (python3-yaml on Ubuntu); without it every test is
# skipped, and says so.
#
# Usage: tests/dev/ci.test.sh   (from the host, for example WSL)

# Single-quoted strings with '$' are meant literally: GitHub expressions,
# workflow text, or scripts for an inner shell.
# shellcheck disable=SC2016

set -euo pipefail

# shellcheck source=tests/dev/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

WF="${REPO_ROOT}/.github/workflows/ci.yml"
QUERY="${REPO_ROOT}/tests/dev/workflow_query.py"
DEV_SH="${REPO_ROOT}/scripts/dev.sh"
DOCKERFILE="${REPO_ROOT}/tools/dev-container/Dockerfile"
# A well-formed commit SHA for fixtures. It names no real commit.
SHA="0123456789abcdef0123456789abcdef01234567"
# What a pinned `uses:` value looks like: owner/repo[/path]@<40 hex digits>.
PINNED_RE='^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$'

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

# --- structure ---------------------------------------------------------------

t "the workflow is valid YAML with one job, check, on the pinned ubuntu-24.04 runner"
run q keys jobs
assert_eq 0 "${RUN_STATUS}" "parse (stderr: ${RUN_ERR})"
assert_eq "check" "${RUN_OUT}" "jobs"
assert_eq '"check"' "$(q get jobs.check.name 2>&1)" "job name (the status check branch protection requires)"
assert_eq '"ubuntu-24.04"' "$(q get jobs.check.runs-on 2>&1)" "runs-on"

t "it runs on every pull request and on pushes to main"
q keys on >"${WORK}/triggers" 2>&1 || true
assert_line "${WORK}/triggers" "pull_request" "triggers"
assert_line "${WORK}/triggers" "push" "triggers"
assert_eq '{"branches":["main"]}' "$(q get on.push 2>&1)" "on.push"
# A branch or path filter would leave some pull requests without the check,
# and a required check that never reports blocks the merge.
for filter in branches branches-ignore paths paths-ignore; do
    if q get "on.pull_request.${filter}" >/dev/null 2>&1; then
        fail "on.pull_request has a ${filter} filter"
    fi
done

t "no trigger runs untrusted code with secrets or a write token"
for trigger in pull_request_target workflow_run issue_comment; do
    assert_no_line "${WORK}/triggers" "${trigger}" "triggers"
done

# --- permissions and credentials ---------------------------------------------

t "the workflow token can only read the repository contents"
assert_eq '{"contents":"read"}' "$(q get permissions 2>&1)" "top-level permissions"

t "no job widens the permissions"
while IFS= read -r block; do
    [[ "${block}" =~ ^\{(\"[a-z-]+\":\"(read|none)\",?)*\}$ ]] ||
        fail "a permissions block grants more than read: ${block}"
done < <(q find permissions)
assert_eq 1 "$(q find permissions | wc -l)" "permissions blocks (only the top-level one)"

t "no secret, token, registry login or push is used"
code="$(grep -vE '^[[:space:]]*#' "${WF}")" || true
for word in 'secrets.' 'github.token' 'GITHUB_TOKEN' 'docker login' 'docker push' 'ghcr.io' ': write' 'write-all'; do
    assert_not_contains "${code}" "${word}" "workflow (outside comments)"
done

# Index of the one step whose FIELD contains TEXT; -1 when none, -2 when
# several match.
NSTEPS="$(q steps check | wc -l)" || true
step_where() {
    local field="$1" text="$2" i found=-1 value
    for ((i = 0; i < NSTEPS; i++)); do
        value="$(q step check "#${i}" "${field}" 2>/dev/null)" || continue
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

CHECKOUT="$(step_where uses 'actions/checkout@')"
PINS="$(step_where run 'not pinned by commit SHA')"
RESTORE="$(step_where uses 'actions/cache/restore@')"
LOAD="$(step_where run 'docker load')"
IMAGE="$(step_where run 'scripts/dev.sh image')"
EXPORT="$(step_where run 'docker save')"
SAVE="$(step_where uses 'actions/cache/save@')"
WARN="$(step_where run '::warning::')"
CHECK="$(step_where run 'scripts/dev.sh check')"
SUITES="$(step_where run 'tests/dev/run.sh')"

t "each part of the job is exactly one step"
for role in CHECKOUT PINS SUITES RESTORE LOAD IMAGE EXPORT SAVE WARN CHECK; do
    index="${!role}"
    ((index >= 0)) || fail "${role}: $([[ "${index}" == -1 ]] && echo 'no step' || echo 'several steps')"
done

t "checkout does not keep the token in the working copy"
assert_contains "$(q step check "#${CHECKOUT}" with 2>&1)" '"persist-credentials":false' "checkout with"

# --- action pins --------------------------------------------------------------

t "every action the workflow uses is pinned by a full commit SHA"
USES="$(q find uses)" || true
[[ -n "${USES}" ]] || fail "the workflow uses no action at all"
while IFS= read -r value; do
    value="${value#\"}"
    value="${value%\"}"
    [[ "${value}" =~ ${PINNED_RE} ]] || fail "not pinned by commit SHA: ${value}"
done <<<"${USES}"

t "every pin names its release in a comment"
COMMENT_RE='@[0-9a-f]{40}[[:space:]]+#[[:space:]]*v[0-9]+(\.[0-9]+)*[[:space:]]*$'
while IFS= read -r line; do
    [[ "${line}" =~ ${COMMENT_RE} ]] ||
        fail "no '# vX.Y.Z' after the SHA: ${line}"
done < <(grep -E '^[[:space:]-]*uses:' "${WF}")

t "each action repository is pinned to one commit everywhere"
declare -A pin_of=()
while IFS= read -r value; do
    value="${value//\"/}"
    repo="$(cut -d/ -f1-2 <<<"${value%@*}")"
    sha="${value##*@}"
    if [[ -n "${pin_of[${repo}]:-}" && "${pin_of[${repo}]}" != "${sha}" ]]; then
        fail "${repo} is pinned to ${pin_of[${repo}]} and to ${sha}"
    fi
    pin_of["${repo}"]="${sha}"
done <<<"${USES}"

t "every action is on a line the release comment check can see"
# The pin check step parses the YAML, but the check above, that each pin
# names its release, reads `uses:` lines; an action written another way (a
# flow mapping, a quoted key) would escape it.
assert_eq "$(printf '%s\n' "${USES}" | wc -l)" \
    "$(grep -cE '^[[:space:]-]*uses:' "${WF}")" "uses in the YAML vs uses: lines"

# --- the steps run the gates through dev.sh ------------------------------------

t "the job builds the image and then runs every gate through scripts/dev.sh"
assert_eq "scripts/dev.sh image" "$(q step check "#${IMAGE}" run | sed -e 's/[[:space:]]*$//')" "image step"
assert_eq "scripts/dev.sh check" "$(q step check "#${CHECK}" run | sed -e 's/[[:space:]]*$//')" "gates step"
assert_eq "$((NSTEPS - 1))" "${CHECK}" "index of the gates step (the last one)"

t "pull requests run the workflow test suites and the history scan's tests (issue #15)"
# main.yml runs only on main; these are what catch a pull request that breaks
# it, this workflow or the scan before the merge. Each command on its own
# line, so that neither is a comment or an argument of the other.
q step check "#${SUITES}" run 2>&1 | sed -e 's/[[:space:]]*$//' >"${WORK}/suites-run" || true
for line in "set -euo pipefail" "bash tests/dev/run.sh" "bash tests/security/history-keys.test.sh"; do
    assert_line "${WORK}/suites-run" "${line}" "the workflow tests step"
done
for suite in ci.test.sh main-ci.test.sh; do
    assert_contains "$(grep -E '^suites=' "${REPO_ROOT}/tests/dev/run.sh")" "${suite}" \
        "the deterministic suites of tests/dev/run.sh"
done

t "the gates are not repeated in the workflow"
while IFS= read -r script; do
    for tool in 'cargo ' 'shellcheck ' 'rustfmt' 'clippy'; do
        assert_not_contains "${script}" "${tool}" "a run step"
    done
done < <(q find run)

t "no run step expands a GitHub expression into its shell"
# Expressions in `run:` are pasted into the script before it runs (script
# injection); the steps read the environment instead.
while IFS= read -r script; do
    assert_not_contains "${script}" '${{' "a run step"
done < <(q find run)

t "the steps run in the order the cache needs"
# Pins are checked before anything is restored or built; the image is saved
# before the workflow tests and the gates, so a pull request whose tests fail
# still keeps it, and the tests that start dev.sh find the image.
order=(CHECKOUT PINS RESTORE LOAD IMAGE EXPORT SAVE SUITES CHECK)
for ((i = 1; i < ${#order[@]}; i++)); do
    before="${order[i - 1]}"
    after="${order[i]}"
    ((${!before} < ${!after})) || fail "${before} (step ${!before}) is not before ${after} (step ${!after})"
done
((WARN > IMAGE && WARN < CHECK)) || fail "the warning step (${WARN}) is not between the image (${IMAGE}) and the gates (${CHECK})"

t "each cache step runs only when it should"
RESTORE_ID="$(q step check "#${RESTORE}" id 2>&1)" || true
EXPORT_ID="$(q step check "#${EXPORT}" id 2>&1)" || true
hit="steps.${RESTORE_ID}.outputs.cache-hit"
assert_eq "${hit} == 'true'" "$(q step check "#${LOAD}" if 2>&1)" "if of the load step"
assert_eq "${hit} != 'true'" "$(q step check "#${EXPORT}" if 2>&1)" "if of the export step"
assert_eq "steps.${EXPORT_ID}.outcome == 'success'" "$(q step check "#${SAVE}" if 2>&1)" "if of the save step"
assert_eq "${hit} == 'true'" "$(q step check "#${WARN}" if 2>&1)" "if of the warning step"
for role in SUITES IMAGE CHECK; do
    if q step check "#${!role}" if >/dev/null 2>&1; then
        fail "the ${role} step has a condition; it must always run"
    fi
done

# --- the cache key covers the image inputs -------------------------------------

t "the cache key hashes exactly the files the image tag hashes"
# image_ref in scripts/dev.sh: cat "${root}/A" "${root}/B" | sha256 ...
tag_inputs="$(sed -n '/^image_ref() {/,/^}/p' "${DEV_SH}" |
    grep -oE '"\$\{root\}/[^"]+"' | sed -e 's|^"\${root}/||' -e 's|"$||' | sort)" || true
key="$(q step check "#${RESTORE}" with 2>&1 | python3 -c 'import json, sys; print(json.load(sys.stdin)["key"])')" || true
key_inputs="$(grep -oE "hashFiles\([^)]*\)" <<<"${key}" | grep -oE "'[^']+'" | tr -d "'" | sort)" || true
[[ -n "${tag_inputs}" ]] || fail "found no input files in image_ref of scripts/dev.sh"
assert_eq "${tag_inputs}" "${key_inputs}" "files hashed by the image tag vs by the cache key"
assert_contains "${key}" '${{ runner.os }}' "cache key"

t "the image has no inputs besides those files"
# Nothing is copied from the build context, and the only build argument comes
# from rust-toolchain.toml; otherwise the tag and the key would miss an input.
if grep -nE '^[[:space:]]*(COPY|ADD)[[:space:]]' "${DOCKERFILE}"; then
    fail "the Dockerfile copies files from the build context"
fi
assert_eq "1" "$(grep -c -- '--build-arg' "${DEV_SH}")" "--build-arg in scripts/dev.sh"
assert_contains "$(grep -- '--build-arg' "${DEV_SH}")" 'RUST_TOOLCHAIN=${toolchain}' "the build argument"

t "the image is saved under the key and the path it is restored from"
restore_with="$(q step check "#${RESTORE}" with 2>&1)" || true
save_with="$(q step check "#${SAVE}" with 2>&1)" || true
assert_contains "${restore_with}" '"path":"${{ runner.temp }}/atenia-dev-image.tar"' "restore with"
assert_contains "${save_with}" '"path":"${{ runner.temp }}/atenia-dev-image.tar"' "save with"
assert_contains "${save_with}" "\"key\":\"\${{ steps.${RESTORE_ID}.outputs.cache-primary-key }}\"" "save with"

t "the job has a time limit and older runs of a pull request are cancelled"
limit="$(q get jobs.check.timeout-minutes 2>&1)" || true
if [[ ! "${limit}" =~ ^[0-9]+$ ]] || ((limit < 1 || limit > 60)); then
    fail "timeout-minutes is '${limit}', expected 1 to 60"
fi
assert_contains "$(q get concurrency.group 2>&1)" 'github.event.pull_request.number' "concurrency group"
assert_eq '"${{ github.event_name == '"'pull_request'"' }}"' "$(q get concurrency.cancel-in-progress 2>&1)" \
    "cancel-in-progress (pull requests only; runs on main save the image)"

t "the dev container README documents the CI cache"
assert_contains "$(cat "${REPO_ROOT}/tools/dev-container/README.md")" ".github/workflows/ci.yml" "tools/dev-container/README.md"

# --- the pin check step, run against fixtures -----------------------------------

q step check "#${PINS}" run >"${WORK}/pins.sh" || true

# fixture NAME FILE TEXT: add a workflow file to fixture NAME; prints its dir.
fixture() {
    local dir="${WORK}/fx/$1"
    mkdir -p "${dir}/.github/workflows"
    printf '%s\n' "$3" >"${dir}/.github/workflows/$2"
    printf '%s\n' "${dir}"
}

pin_check() {
    run bash -c 'cd "$1" && bash "$2"' _ "$1" "${WORK}/pins.sh"
}

# pin_check_rejects WHAT LINES [REPORTED]: a workflow with LINES fails the
# check and the error names REPORTED, by default LINES without its leading
# spaces. When LINES spans several lines, REPORTED is the one with the
# offending `uses` key, as file:number:text.
FX_N=0
pin_check_rejects() {
    local dir
    FX_N=$((FX_N + 1))
    dir="$(fixture "case-${FX_N}" ci.yml "$(printf 'jobs:\n  x:\n    steps:\n%s' "$2")")"
    pin_check "${dir}"
    assert_ne 0 "${RUN_STATUS}" "exit status for $1"
    assert_contains "${RUN_OUT}" "::error::actions not pinned by commit SHA" "stdout for $1"
    assert_contains "${RUN_OUT}" "${3:-${2#"${2%%[! ]*}"}}" "stdout for $1"
}

pin_check_accepts() {
    local dir
    FX_N=$((FX_N + 1))
    dir="$(fixture "case-${FX_N}" ci.yml "$(printf 'jobs:\n  x:\n    steps:\n%s' "$2")")"
    pin_check "${dir}"
    assert_eq 0 "${RUN_STATUS}" "exit status for $1 (stdout: ${RUN_OUT})"
}

t "the pin check passes on this repository's workflows"
dir="${WORK}/fx/real"
mkdir -p "${dir}/.github"
cp -R "${REPO_ROOT}/.github/workflows" "${dir}/.github/"
pin_check "${dir}"
assert_eq 0 "${RUN_STATUS}" "exit status (stdout: ${RUN_OUT})"
assert_contains "${RUN_OUT}" "every action is pinned by commit SHA" "stdout"

t "the pin check accepts SHA pins with or without a comment, and CRLF lines"
pin_check_accepts "a step" "      - uses: actions/checkout@${SHA} # v1.2.3"
pin_check_accepts "an action in a subdirectory" "      - uses: actions/cache/restore@${SHA}"
pin_check_accepts "a key on its own line" "$(printf '      - name: x\n        uses: o/r@%s' "${SHA}")"
pin_check_accepts "a CRLF line" "$(printf '      - uses: o/r@%s\r' "${SHA}")"
pin_check_accepts "a commented-out step" "      # - uses: actions/checkout@v4"

t "the pin check rejects tags, branches and short or malformed SHAs"
pin_check_rejects "a tag" "      - uses: actions/checkout@v4"
pin_check_rejects "a branch" "      - uses: actions/checkout@main"
pin_check_rejects "a short SHA" "      - uses: actions/checkout@${SHA:0:7}"
pin_check_rejects "41 hex digits" "      - uses: actions/checkout@${SHA}0"
pin_check_rejects "a SHA with a suffix" "      - uses: actions/checkout@${SHA}-x"
pin_check_rejects "an upper-case SHA" "      - uses: actions/checkout@${SHA^^}"
pin_check_rejects "a SHA only in the comment" "      - uses: actions/checkout@v4 # ${SHA}"
pin_check_rejects "no ref" "      - uses: actions/checkout"

t "the pin check rejects docker and local references, and quoted unpinned values"
pin_check_rejects "a docker image" "      - uses: docker://alpine:3.20"
pin_check_rejects "a local action" "      - uses: ./.github/actions/x"
pin_check_rejects "a double-quoted value" '      - uses: "actions/checkout@v4"'
pin_check_rejects "a single-quoted value" "      - uses: 'actions/checkout@v4'"

t "the pin check rejects a reusable workflow called by tag"
dir="$(fixture reusable call.yml "$(printf 'jobs:\n  x:\n    uses: o/r/.github/workflows/w.yml@main')")"
pin_check "${dir}"
assert_ne 0 "${RUN_STATUS}" "exit status"

t "the pin check reads every workflow file, .yml and .yaml"
dir="$(fixture two a.yml "$(printf 'jobs:\n  x:\n    steps:\n      - uses: o/r@%s' "${SHA}")")"
fixture two b.yaml "$(printf 'jobs:\n  x:\n    steps:\n      - uses: o/r@v1')" >/dev/null
pin_check "${dir}"
assert_ne 0 "${RUN_STATUS}" "exit status with an unpinned action in b.yaml only"
assert_contains "${RUN_OUT}" "b.yaml" "stdout"

t "the pin check rejects an unpinned action written as a flow mapping"
# GitHub accepts `- { uses: ... }` like any other YAML mapping.
pin_check_rejects "a flow mapping" "      - { name: x, uses: actions/checkout@v4 }"

t "the pin check rejects an unpinned action under a quoted key"
pin_check_rejects "a quoted key" '      - "uses": actions/checkout@v4'

t "the pin check reads the YAML, not lines: other spellings of an unpinned action"
pin_check_rejects "a single-quoted key" "      - 'uses': actions/checkout@v4"
pin_check_rejects "an escaped key" '      - "\x75ses": actions/checkout@v4'
WF_FX=".github/workflows/ci.yml"
pin_check_rejects "a flow mapping over two lines" "$(printf '      - { name: x,\n          uses: actions/checkout@v4 }')" \
    "${WF_FX}:5:          uses: actions/checkout@v4 }"
pin_check_rejects "a value on the next line" "$(printf '      - uses:\n          actions/checkout@v4')" \
    "${WF_FX}:4:      - uses:"
pin_check_rejects "a block scalar" "$(printf '      - uses: >-\n          actions/checkout@v4')" \
    "${WF_FX}:4:      - uses: >-"
pin_check_rejects "an alias of an unpinned value" "$(printf '      - name: &ref actions/checkout@v4\n      - uses: *ref')" \
    "${WF_FX}:5:      - uses: *ref"
pin_check_rejects "a duplicate key after a pinned one" "$(printf '      - uses: o/r@%s\n        uses: actions/checkout@v4' "${SHA}")" \
    "${WF_FX}:5:        uses: actions/checkout@v4"
pin_check_rejects "a SHA tagged as binary" "      - uses: !!binary o/r@${SHA}"
pin_check_rejects "a second YAML document" "$(printf '      - uses: o/r@%s\n---\nx:\n  - uses: actions/checkout@v4' "${SHA}")" \
    "${WF_FX}:7:  - uses: actions/checkout@v4"

t "the pin check accepts a pinned action however the YAML spells it"
pin_check_accepts "a flow mapping" "      - { name: x, uses: o/r@${SHA} }"
pin_check_accepts "a quoted key" "      - \"uses\": o/r@${SHA}"
pin_check_accepts "a quoted value" "      - uses: \"o/r@${SHA}\""

t "the pin check fails on a workflow it cannot parse"
dir="$(fixture broken ci.yml "$(printf 'jobs:\n  x: [\n    steps:\n      - uses: o/r@%s' "${SHA}")")"
pin_check "${dir}"
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_OUT}" "::error::cannot read .github/workflows/ci.yml as YAML" "stdout"

# --- the image cache steps, run with a fake docker ------------------------------

FAKE_BIN="${WORK}/fake-bin"
mkdir -p "${FAKE_BIN}"
# The fake docker appends each call to FAKE_DOCKER_LOG. `image ls` prints
# FAKE_IMAGE_REFS, or FAKE_IMAGE_IDS with --quiet; `save` writes the tarball;
# `load` fails when the tarball is missing.
cat >"${FAKE_BIN}/docker" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"${FAKE_DOCKER_LOG}"
case "${1:-} ${2:-}" in
    "image ls")
        if [[ " $* " == *" --quiet "* ]]; then
            printf '%s' "${FAKE_IMAGE_IDS:-}"
        else
            printf '%s' "${FAKE_IMAGE_REFS:-}"
        fi
        ;;
    "save --output") printf 'tarball\n' >"$3" ;;
    "load --input") [[ -f "$3" ]] ;;
    *) exit 99 ;;
esac
EOF
chmod +x "${FAKE_BIN}/docker"

q step check "#${LOAD}" run >"${WORK}/load.sh" || true
q step check "#${EXPORT}" run >"${WORK}/export.sh" || true
q step check "#${WARN}" run >"${WORK}/warn.sh" || true

# cache_step SCRIPT [VAR=value...]: run a step script as the runner would,
# with a fresh RUNNER_TEMP and docker log.
STEP_N=0
cache_step() {
    local script="$1"
    shift
    STEP_N=$((STEP_N + 1))
    RT="${WORK}/runner-temp-${STEP_N}"
    LOG="${RT}.docker-log"
    mkdir -p "${RT}"
    : >"${LOG}"
    run env PATH="${FAKE_BIN}:${PATH}" RUNNER_TEMP="${RT}" FAKE_DOCKER_LOG="${LOG}" \
        "$@" bash "${WORK}/${script}"
}

t "a cache hit loads the tarball and then deletes it"
RT_PRE="${WORK}/runner-temp-load"
mkdir -p "${RT_PRE}"
printf 'tarball\n' >"${RT_PRE}/atenia-dev-image.tar"
: >"${RT_PRE}.docker-log"
run env PATH="${FAKE_BIN}:${PATH}" RUNNER_TEMP="${RT_PRE}" FAKE_DOCKER_LOG="${RT_PRE}.docker-log" \
    bash "${WORK}/load.sh"
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
assert_line "${RT_PRE}.docker-log" "load --input ${RT_PRE}/atenia-dev-image.tar" "docker calls"
[[ ! -e "${RT_PRE}/atenia-dev-image.tar" ]] || fail "the tarball is still in RUNNER_TEMP"

t "a cache hit with a missing tarball fails the run"
cache_step load.sh
assert_ne 0 "${RUN_STATUS}" "exit status"

t "a cache miss exports the one dev image to the tarball the cache saves"
cache_step export.sh FAKE_IMAGE_REFS=$'atenia-dev:05568fdfb942e4b4\n'
assert_eq 0 "${RUN_STATUS}" "exit status (stdout: ${RUN_OUT}; stderr: ${RUN_ERR})"
assert_line "${LOG}" "image ls --filter reference=atenia-dev:* --format {{.Repository}}:{{.Tag}}" "docker calls"
assert_line "${LOG}" "save --output ${RT}/atenia-dev-image.tar atenia-dev:05568fdfb942e4b4" "docker calls"
[[ -s "${RT}/atenia-dev-image.tar" ]] || fail "no tarball in RUNNER_TEMP"

t "exporting fails when there is no dev image"
cache_step export.sh FAKE_IMAGE_REFS=''
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_OUT}" "::error::expected one atenia-dev image, found 0" "stdout"
assert_not_contains "$(cat "${LOG}")" "save" "docker calls"

t "exporting fails when there are several dev images, instead of caching the wrong one"
cache_step export.sh FAKE_IMAGE_REFS=$'atenia-dev:aaaa\natenia-dev:bbbb\n'
assert_ne 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_OUT}" "found 2: atenia-dev:aaaa atenia-dev:bbbb" "stdout"
[[ ! -e "${RT}/atenia-dev-image.tar" ]] || fail "a tarball was written"

t "a cache hit that dev.sh reused gives no warning"
cache_step warn.sh FAKE_IMAGE_IDS=$'0c1d6de31538\n'
assert_eq 0 "${RUN_STATUS}" "exit status (stderr: ${RUN_ERR})"
assert_not_contains "${RUN_OUT}" "::warning::" "stdout"
assert_line "${LOG}" "image ls --filter reference=atenia-dev:* --quiet" "docker calls"

t "the same image under two tags gives no warning"
cache_step warn.sh FAKE_IMAGE_IDS=$'0c1d6de31538\n0c1d6de31538\n'
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_not_contains "${RUN_OUT}" "::warning::" "stdout"

t "a cache hit after which dev.sh built another image warns, without failing"
cache_step warn.sh FAKE_IMAGE_IDS=$'0c1d6de31538\n9f8e7d6c5b4a\n'
assert_eq 0 "${RUN_STATUS}" "exit status"
assert_contains "${RUN_OUT}" "::warning::scripts/dev.sh built a new image although the cache hit" "stdout"

finish
