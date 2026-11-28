# Orchestrator

How the agents that build AtenIA OS are driven. Published so anyone can see,
and reproduce, the process behind every pull request.

- `wave.js` — a Claude Code workflow script. It takes a list of backlog tasks
  and runs each one through: build (implementer, architect, integrator or docs
  role) → independent tests (tester) → adversarial review, plus a security audit
  where the task requires it → up to four fix rounds → integration (rebase,
  gates, CI, squash-merge) and follow-up issues for real problems that do not
  block the change. From the second review round on, reviewers first verify the
  earlier findings, and a new finding blocks only if it is exploitable, a
  contradiction, or a missing acceptance check.
- `setstatus.py` — updates task status in `plan/backlog.yaml` between waves
  without reformatting the file. Run from the repository root:
  `python tools/orchestrator/setstatus.py T005=done:"PR #4"`.

The role definitions the agents follow are in `.claude/agents/`, and the gates
in `docs/process/ENGINEERING.md`. Only the orchestrator edits `plan/`.
