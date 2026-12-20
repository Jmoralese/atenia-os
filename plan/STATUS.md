# Status

Target: **0.1.0** — installable ISO, agent layer working end to end in a VM.
Repository public since 2026-11-29 (Javier's decision). There is no release
yet: publishing one, and announcing the project, are Javier's calls.

## Now

- Phase: F1 core services.
- Paused (2026-11-30): during wave 8 the WSL VM stopped answering at about 09:58, and Windows logged four "delayed write failed, data lost" errors on the WSL disk file. No more builds until the disk is checked again and the cause is understood. Likely cause, found 2026-12-20: the folder that holds the WSL disk file is NTFS-compressed. A large compressed file that keeps growing hits NTFS fragmentation limits, and writes to it fail; Windows logged 45 such failures between 2026-11-30 and 2026-12-20, one of them when WSL was started that day, and WSL no longer answers. Fix before any build: stop WSL, decompress the folder, run e2fsck. The host now has 32 GB of RAM. Wave 8 left T017, T024 and T026 with green CI and T044 committed, all waiting for their local gates and VM scenarios. Next: those gates, then T022 undo, then T043, which completes a task end to end. T018 (model benchmark) waits for more RAM: the host has 16 GB and WSL is capped at 8 GB.
- GitHub Actions runs again since the repository went public on 2026-11-29. Checks marked as failed before then with "the job was not started" never ran and are re-run.

## How the loop works

The orchestrator (the Claude Code session that runs the loop) picks up to four
`todo` tasks whose dependencies are `done` and whose areas do not overlap, and
runs one **wave**: for each task, implement → test → review (+ security audit
where required) → fix up to three rounds → integrate. After the wave it updates
`plan/backlog.yaml` and this file on `main`, then starts the next wave.

- A task that fails three fix rounds becomes `blocked` with its diagnosis.
- A task that needs Javier becomes `needs_decision` and goes to
  [DECISIONS.md](DECISIONS.md). The loop continues with other tasks.
- The loop stops when the Claude plan usage reaches **90 %** of the 5-hour
  window or **70 %** of the 7-day window (Javier's rules of 2026-11-28 and
  2026-11-30, so he keeps capacity for other work), when every remaining task waits for Javier, or when tokens run out. It
  checks before each wave, watches during the wave, and resumes after the
  window resets. State lives in files, so "resume" continues where it stopped.

## Wave log

| Wave | Date | Tasks | Result |
|---|---|---|---|
| 1 | 2026-11-28 | T001, T002, T004 | T001 and T004 merged. T002 (13 ADRs) open after 3 fix rounds: each review found new, real security gaps in the sandbox and undo design; 5 remain. Review now converges: later rounds verify earlier findings and file the rest as follow-up issues. 20 agents, about 105 minutes. |
| 2 | 2026-11-28 | T002, T005, T006, T011 | All four merged. T002 converged in one more round; 4 follow-up issues filed. PR CI passes in about 1 minute with the cached image. The ISO (589 MiB) boots under UEFI and BIOS to a root shell with 0 failed units. 22 agents, about 135 minutes. |
| 3 | 2026-11-28 | T003, T007, T008, T010 | All four merged. Threat model with 63 controls mapped to tasks and to T025 cases (ADR-0014); QEMU harness passes boot-smoke under UEFI and BIOS; signed [atenia] repository on the ISO; atenia-proto crate. Paused once at 93 % of the 5-hour window and resumed after the reset without redoing finished work. |
| 4 | 2026-11-28 | T009, T012, T015, T019, T038 | Four merged: main CI (packages, ISO, QEMU boot), routerd (OpenAI-compatible and Anthropic adapters, routing policy), capd (capability broker), run-vm.sh. T012 taskd still open (PR #60) after its fix round; resumes next wave. Main workflow red on the history-key scan gaps. 34 agents, about 2 h 45 min. |
| 5 | 2026-11-29 | T012, T016, T020, T028 | Three merged: taskd (task store, lifecycle, Tasks1/Decisions1 on D-Bus), local model service (atenia-models crate, pinned llama.cpp, catalog of eight Apache-2.0 models with SHA-256, hardware tiers), graphical session (labwc, greetd with ReGreet, no autologin on the installed system). T020 toolhost passes its 31-step VM scenario but needs ADR-0017 (proposed): on the pinned stack bubblewrap cannot start under four of ADR-0004's unit settings, so the tools unit drops them and compensates with seccomp. Main went green again without a fix. The 5-hour watch fired at 90 % but its notice arrived after the reset; the watch now fires at 87 %. 28 agents, about 5 h 55 min. |
| 6 | 2026-11-29 | T013, T014, T017, T020, T024 | Three merged: toolhost (MCP host, bubblewrap/Landlock/seccomp sandbox, egress proxy; the unit-hardening change was accepted as ADR-0018 after architecture and security review), task units (each task in its own systemd slice; the VM found and fixed three real taskd bugs), agent loop (a task completes with a tool call; the step budget stops it). T017 atenia-ctl open (PR #121): tester failures to fix and its end-to-end VM check needed T013 and T014, now merged. T024 decision flow open (PR #112): its VM check needs T017. The host froze twice from memory: WSL is now capped at 8 GB and cargo at 4 jobs. GitHub Actions stopped starting jobs (billing); merges rely on local gates. 40 agents, about 6 h 30 min. |
| 7 | 2026-11-29 | T017, T021, T023, T026 | Two merged: built-in tools fs, sys and web (every action declares whether it can be undone; web only through the egress proxy) and taint tracking with the irreversibility table of ADR-0012 in capd (all 96 cases tested). T017 atenia-ctl and T024 decision flow are done except their end-to-end VM runs, which need taskd to serve ModelCall, ToolCall and WaitDecision (no task owned it, issue #150) and a routerd package: added as T043 and T044, and those VM checks moved there. T026 memd open (PR #158): the gates on its final head could not finish. A race test run on ext4 made the WSL kernel report a corrupt directory and remount the disk read-only, twice; the disk now mounts with errors and needs e2fsck before more builds. The repository became public and CI runs again. 24 agents, about 4 h 25 min. |
| 8 | 2026-11-30 | T017, T024, T026, T044 | None merged. All three open PRs were brought up to date with main and have green CI on their new heads. T026 found the real cause of its flaky crash test: on Linux, closing any descriptor of a file drops the process's fcntl locks on it. The same fault was in memd's Store::open and is fixed there too. T024 found that openat2 fails with ENOSYS under the taskd unit's RestrictSUIDSGID=yes, so grant roots could never be read in the real unit; it now walks with openat per component (#161). T044 packaged routerd and moved the mock provider into a test-only package (no PR yet). About 09:58 the WSL VM hung during a package build and Windows logged four "delayed write failed, data lost" errors on the WSL disk file; no local gate, package, ISO or VM run finished on the final heads. 4 agents, about 1 h 40 min. |
