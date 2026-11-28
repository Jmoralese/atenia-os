# Status

Target: **0.1.0** — installable ISO, agent layer working end to end in a VM.
Repository private until Javier says "launch".

## Now

- Phase: F0 foundations.
- Wave: 5 (T012 resumed, T016 local model, T020 toolhost, T028 graphical session).

## How the loop works

The orchestrator (the Claude Code session that runs the loop) picks up to four
`todo` tasks whose dependencies are `done` and whose areas do not overlap, and
runs one **wave**: for each task, implement → test → review (+ security audit
where required) → fix up to three rounds → integrate. After the wave it updates
`plan/backlog.yaml` and this file on `main`, then starts the next wave.

- A task that fails three fix rounds becomes `blocked` with its diagnosis.
- A task that needs Javier becomes `needs_decision` and goes to
  [DECISIONS.md](DECISIONS.md). The loop continues with other tasks.
- The loop stops when the Claude plan usage reaches **90 %** of the 5-hour or
  the 7-day window (Javier's rule, 2026-11-28, so he keeps capacity for other
  work), when every remaining task waits for Javier, or when tokens run out. It
  checks before each wave, watches during the wave, and resumes after the
  window resets. State lives in files, so "resume" continues where it stopped.

## Wave log

| Wave | Date | Tasks | Result |
|---|---|---|---|
| 1 | 2026-11-28 | T001, T002, T004 | T001 and T004 merged. T002 (13 ADRs) open after 3 fix rounds: each review found new, real security gaps in the sandbox and undo design; 5 remain. Review now converges: later rounds verify earlier findings and file the rest as follow-up issues. 20 agents, about 105 minutes. |
| 2 | 2026-11-28 | T002, T005, T006, T011 | All four merged. T002 converged in one more round; 4 follow-up issues filed. PR CI passes in about 1 minute with the cached image. The ISO (589 MiB) boots under UEFI and BIOS to a root shell with 0 failed units. 22 agents, about 135 minutes. |
| 3 | 2026-11-28 | T003, T007, T008, T010 | All four merged. Threat model with 63 controls mapped to tasks and to T025 cases (ADR-0014); QEMU harness passes boot-smoke under UEFI and BIOS; signed [atenia] repository on the ISO; atenia-proto crate. Paused once at 93 % of the 5-hour window and resumed after the reset without redoing finished work. |
| 4 | 2026-11-28 | T009, T012, T015, T019, T038 | Four merged: main CI (packages, ISO, QEMU boot), routerd (OpenAI-compatible and Anthropic adapters, routing policy), capd (capability broker), run-vm.sh. T012 taskd still open (PR #60) after its fix round; resumes next wave. Main workflow red on the history-key scan gaps. 34 agents, about 2 h 45 min. |
