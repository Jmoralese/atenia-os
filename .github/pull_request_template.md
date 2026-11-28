<!--
Title: Conventional Commits form, for example "fix(capd): reject expired grants".
The title becomes the commit subject on main when the pull request is squash-merged.
-->

## What

<!-- What this change does, in a few sentences. -->

## Why

<!-- The problem it solves. Link the task (T0NN in plan/backlog.yaml) or the issue. -->

Task: T0NN

## Acceptance evidence

<!--
One entry per acceptance check of the task: the check, the command you ran and its result.
Do not claim a check passed unless you ran it. If a gate could not run, say so and why.
-->

| Check | Command | Result |
|---|---|---|
| | | |

## Risks

<!-- What could break, for whom, and how it would be noticed or rolled back. -->

## How this was built

<!--
Say how the change was written: by hand, with AI assistance (name the tool), or by the
project's agents. Agent-made pull requests state:
"Built by agents; reviewed by agents; see docs/process/AGENTS.md".
-->

## Checklist

- [ ] Every commit has a `Signed-off-by` line (DCO; see CONTRIBUTING.md).
- [ ] Commits written with AI help have a `Co-Authored-By` line naming the model.
- [ ] `scripts/dev.sh check` passes, or it does not exist yet and this is stated above.
- [ ] New behaviour has tests; a bug fix has a test that failed before the fix.
- [ ] User-visible behaviour is documented in `docs/`.
- [ ] A decision that is expensive to reverse has an ADR in `docs/adr/`.
- [ ] No secrets, personal data, binaries, ISOs or model files are added.
