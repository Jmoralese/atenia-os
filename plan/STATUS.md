# Status

Target: **0.1.0** — installable ISO, agent layer working end to end in a VM.
Repository private until Javier says "launch".

## Now

- Phase: F0 foundations.
- Wave: 1 (T001 governance, T002 founding ADRs, T004 dev container).

## How the loop works

The orchestrator (the Claude Code session that runs the loop) picks up to four
`todo` tasks whose dependencies are `done` and whose areas do not overlap, and
runs one **wave**: for each task, implement → test → review (+ security audit
where required) → fix up to three rounds → integrate. After the wave it updates
`plan/backlog.yaml` and this file on `main`, then starts the next wave.

- A task that fails three fix rounds becomes `blocked` with its diagnosis.
- A task that needs Javier becomes `needs_decision` and goes to
  [DECISIONS.md](DECISIONS.md). The loop continues with other tasks.
- The loop stops only when tokens run out or every remaining task waits for
  Javier. State lives in files, so "resume" continues where it stopped.

## Wave log

| Wave | Date | Tasks | Result |
|---|---|---|---|
