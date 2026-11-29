# Architecture decision records

An ADR records a decision that is expensive to reverse: the context, the options
that were really considered with their trade-offs, the decision, and its
consequences, good and bad. When an ADR and
[OVERVIEW.md](../architecture/OVERVIEW.md) disagree, the ADR wins and the overview
is updated.

## Index

| ADR | Title | Status | Date |
|---|---|---|---|
| [0001](0001-base-distribution.md) | Arch Linux as the base distribution | accepted | 2026-11-28 |
| [0002](0002-language-and-workspace.md) | Rust, one Cargo workspace, edition 2024 | accepted | 2026-11-28 |
| [0003](0003-ipc-dbus.md) | D-Bus through zbus for IPC, a session/system split, and polkit | accepted | 2026-11-28 |
| [0004](0004-task-execution-transient-units.md) | Each task runs in its own slice of transient systemd user units | accepted, amended by [ADR-0018](0018-tools-unit-settings-for-bubblewrap.md) | 2026-11-28 |
| [0005](0005-capability-model.md) | Capability model: grants with scope, budget and expiry, checked per call by capd | accepted | 2026-11-28 |
| [0006](0006-tool-protocol-and-sandbox.md) | Tools speak MCP over stdio and run under bubblewrap, Landlock and seccomp | accepted | 2026-11-28 |
| [0007](0007-model-runtime-and-providers.md) | llama.cpp server, two provider adapter families, a deterministic routing policy | accepted | 2026-11-28 |
| [0008](0008-desktop.md) | labwc, GTK4 with gtk4-layer-shell, and greetd | accepted | 2026-11-28 |
| [0009](0009-storage-and-undo.md) | btrfs with snapper for undo, and a journal where btrfs is absent | accepted | 2026-11-28 |
| [0010](0010-licence-and-contribution.md) | Apache-2.0 licence, contributions under the DCO | accepted | 2026-11-28 |
| [0011](0011-reproducible-builds.md) | Pinned inputs: Arch Linux Archive date, pinned dev container, locked dependencies | accepted | 2026-11-28 |
| [0012](0012-taint-model.md) | Taint model: integrity and confidentiality labels, computed by taskd | accepted | 2026-11-28 |
| [0013](0013-vm-test-harness.md) | A Rust QEMU harness with declarative TOML scenarios | accepted | 2026-11-28 |
| [0014](0014-serial-autologin-test-images.md) | Root autologin on the serial console is for test images; the F0 live medium is one | superseded by [ADR-0017](0017-live-medium-login.md) | 2026-11-28 |
| [0015](0015-threat-model-controls.md) | Controls added by the threat model (refines 0004 to 0009) | accepted | 2026-11-28 |
| [0016](0016-taskd-store.md) | taskd keeps tasks in one SQLite store, scrubs it on Delete and bounds what a task can make it hold | proposed | 2026-11-28 |
| [0017](0017-live-medium-login.md) | The live medium logs root in on the serial console only; its screen starts an unprivileged live session once per boot (supersedes 0014) | proposed | 2026-11-29 |
| [0018](0018-tools-unit-settings-for-bubblewrap.md) | The tools unit drops four ADR-0004 settings that stop bubblewrap, and keeps their effect by other means (amends 0004) | accepted | 2026-11-29 |

ADR-0001 and ADR-0010 record decisions Javier Morales made on 2026-11-28. The
others were proposed by the architect agent and are accepted when the pull
request that adds them merges. Javier can overturn any of them.

Interface drafts that belong to these decisions live in
[docs/architecture/dbus/](../architecture/dbus/README.md).

## Format

[MADR 4](https://adr.github.io/madr/), with YAML front matter:

```markdown
---
status: proposed | accepted | rejected | deprecated | superseded by ADR-NNNN
date: YYYY-MM-DD
decision-makers: ...
---

# ADR-NNNN: <decision as a short statement>

## Context and Problem Statement
## Decision Drivers
## Considered Options          (at least two real options)
## Decision Outcome
### Consequences               (good and bad)
### Confirmation               (which task or test proves it)
## Pros and Cons of the Options
## More Information            (sources, with retrieval date; what was not verified)
```

## Rules

* File name: `NNNN-short-title.md`, numbered in order. Numbers are never reused.
* Claims about other software cite a primary source (upstream documentation, man
  page, specification, source code). A claim that could not be verified says so in
  "More Information".
* An accepted ADR is not rewritten. To change a decision, write a new ADR that
  supersedes it, and set the old one's status to `superseded by ADR-NNNN`. Fixing
  a typo or a broken link is fine.
* Decisions that belong to Javier (product, licence, naming, public
  communication) are marked "Decision for Javier" in the ADR and listed in
  `plan/DECISIONS.md` by the orchestrator. Work continues with the recommended
  option until he decides.
