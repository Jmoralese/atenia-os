# AtenIA OS

English | [Español](README.es.md)

AtenIA OS is a planned agent layer on top of Arch Linux. You state what you want
done, agents do it under permissions you grant per task, and you supervise and
decide. It is free software under the Apache License 2.0, built in the open with
its community, the way Linux distributions are built.

## Status

**Pre-alpha. Do not use it with real data or on a machine you care about.**

There is no code, no package and no ISO yet. This repository holds the plan, the
architecture baseline and the rules the project is built by. Progress is tracked
in [plan/STATUS.md](plan/STATUS.md), and the full task list with its acceptance
checks is in [plan/backlog.yaml](plan/backlog.yaml).

## What works today

Nothing. No feature of AtenIA OS exists or has been tested yet.

This section will list a feature only when a test in this repository
demonstrates it. Until then, everything else in this README describes intent,
not behaviour.

## What it is meant to be

The design is written down in
[docs/architecture/OVERVIEW.md](docs/architecture/OVERVIEW.md). Architecture
decision records in `docs/adr/` will confirm or change it; the first ones are
task T002. In short, the plan is:

- The unit of work is a **task**, not an application. Each task gets a grant
  with a scope (paths, hosts, tools), a budget (steps, tokens, time, money) and
  an expiry.
- Every action is classified as reversible or irreversible. Reversible actions
  can be undone; irreversible ones wait for your explicit approval.
- Content from outside (web pages, mail, documents, tool output) is labelled
  untrusted. An irreversible action derived from untrusted content always asks
  you first.
- A small local model handles everyday work. A remote model that you connect
  yourself, or none, handles the rest. A local-only mode is planned.
- The pieces are ordinary Linux services: systemd units, D-Bus interfaces,
  polkit, pacman packages, FHS and XDG paths.

The first target is version 0.1.0: an installable ISO with the agent layer
working end to end in a virtual machine. None of the points above is
implemented yet.

## How it is built

AI agents write most of the code and documentation of AtenIA OS. A person, the
founder, sets the direction and makes the decisions that are expensive to
reverse. We say this openly because you should know it before you trust or
contribute to the project.

The agents work under the same rules as human contributors:

- After the two founding commits, every change is one task from
  [plan/backlog.yaml](plan/backlog.yaml), on its own branch, merged through a
  pull request.
- A task is done only when its acceptance checks pass and the gates in
  [docs/process/ENGINEERING.md](docs/process/ENGINEERING.md) pass: formatting,
  lints with no warnings, tests, licence and advisory checks, an adversarial
  review, and a security audit where the area requires it.
- The roles the agents play are defined in [.claude/agents/](.claude/agents/).
- Every commit an agent writes carries a `Co-Authored-By` line that names the
  AI model. You can check this with `git log --format='%h %(trailers:key=Co-Authored-By)'`.

A full account of the agent process, `docs/process/AGENTS.md`, is planned as
part of task T040.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md). Contributions are accepted under the
Developer Certificate of Origin (a `Signed-off-by` line on every commit); there
is no contributor licence agreement. Everyone taking part follows the
[Code of Conduct](CODE_OF_CONDUCT.md). How decisions are made is described in
[GOVERNANCE.md](GOVERNANCE.md), and the current maintainers are listed in
[MAINTAINERS](MAINTAINERS).

## Security

Do not report security problems in public issues. [SECURITY.md](SECURITY.md)
explains how to report them privately.

## Licence

AtenIA OS is licensed under the [Apache License 2.0](LICENSE). See also
[NOTICE](NOTICE).
