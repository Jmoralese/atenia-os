# Contributing to AtenIA OS

Thank you for considering a contribution. This file explains how changes get
into the project. The binding engineering rules are in
[docs/process/ENGINEERING.md](docs/process/ENGINEERING.md); when this file and
that one disagree, ENGINEERING.md wins and this file is fixed.

Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Current state

AtenIA OS is pre-alpha. The ISO boots in a VM and the core services (task,
capability, routing, local model, agent loop and tool host) are in place, but
there is no release yet and nothing is meant for daily use. The work in
progress and what comes next are in [plan/STATUS.md](plan/STATUS.md) and
[plan/backlog.yaml](plan/backlog.yaml). The rules below apply strictly.

## How work is organised

- The source of truth for work is [plan/backlog.yaml](plan/backlog.yaml). Each
  task has an ID (`T001`, `T002`, ...), the paths it owns, its dependencies and
  its acceptance checks. Only the orchestrator edits files under `plan/`.
- One task is one branch, `task/<ID>-<slug>`, and one pull request, which is
  squash-merged into `main`. `main` is always releasable.
- A bug fix comes with a test that fails without the fix.
- A change that is expensive to reverse needs an architecture decision record
  in `docs/adr/`. A large change needs an RFC first; see
  [GOVERNANCE.md](GOVERNANCE.md).
- If you want to work on something that is not in the backlog, open a feature
  request or an RFC issue first, so the work can be planned.

## Developer Certificate of Origin

AtenIA OS does not use a contributor licence agreement. Instead, every commit
must carry a `Signed-off-by` line, by which you certify the Developer
Certificate of Origin 1.1 (<https://developercertificate.org/>):

```text
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

Add the line with `git commit -s`. It uses the `user.name` and `user.email` from
your Git configuration:

```text
Signed-off-by: Your Name <you@example.org>
```

You may use the private e-mail address GitHub gives you
(`<id>+<login>@users.noreply.github.com`) instead of a personal one. Commits
without a valid sign-off cannot be merged.

Contributions are licensed under the [Apache License 2.0](LICENSE), like the
rest of the project.

## Contributions written with AI tools

Most of AtenIA OS is written by AI agents, so AI-assisted contributions are
welcome. Two rules apply:

1. You sign off the commit. By doing so you certify the DCO for the whole
   change, including the parts a tool wrote, and you are responsible for it.
2. You say so. Add a `Co-Authored-By` trailer naming the model, as the
   project's own agents do:

   ```text
   Co-Authored-By: <model name> <address the vendor publishes for this purpose>
   ```

## Commit messages

Commit messages follow [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/):

```text
<type>(<scope>): <summary in the imperative, lower case, no final period>

<body: what changed and why, wrapped at 72 columns>

Signed-off-by: Your Name <you@example.org>
```

- Types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`,
  `chore`, `revert`.
- The scope is the component or area, for example `taskd`, `capd`, `iso`,
  `docs`. It may be omitted for changes that span the repository.
- A breaking change adds `!` after the type or scope and a
  `BREAKING CHANGE:` footer that explains the migration.

Example:

```text
fix(capd): reject grants whose expiry is in the past

A grant created with an expiry earlier than the current time was
accepted and then failed every check. It is now refused at creation
with an error that names the expiry.

Signed-off-by: Your Name <you@example.org>
```

Because pull requests are squash-merged, the pull request title becomes the
commit subject on `main`; give it the same form.

## Running the gates

All builds and checks run in a pinned dev container, never directly on your
host. The gates are:

- `cargo fmt --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace`
- `cargo deny check` (licence allow-list and security advisories)
- `shellcheck` on every shell script
- the ISO profile tests, `tests/iso/run.sh` (no root, no network, no built ISO)
- the D-Bus introspection check, `tests/dbus/run.sh`: every file in `data/dbus/`
  is valid against the D-Bus introspection DTD

One command will run all of them inside the container:

```sh
scripts/dev.sh check
```

**This script does not exist yet.** It is delivered by task T004 (dev container,
Cargo workspace and gates script). Until T004 is merged, the repository holds
only documentation and there is nothing for the gates to check. Continuous
integration runs the same command on every pull request once task T005 is
merged.

On Windows, run the command from WSL2 inside the clone, as described in
[docs/process/ENGINEERING.md](docs/process/ENGINEERING.md).

## Pull requests

The [pull request template](.github/pull_request_template.md) asks for:

- what the change does and why;
- the task ID and the evidence for each acceptance check (the command you ran
  and its result);
- the risks;
- how the change was built (by hand, with AI assistance, or by the project's
  agents).

A pull request is merged when its acceptance checks pass, the gates pass, the
reviewer has no blocking finding and, for areas listed in ENGINEERING.md, the
security auditor has none either.

## Things that never enter the repository

- Secrets of any kind, including test keys that look real.
- Personal data of anyone, in code, tests, fixtures, docs or history. Remove
  user names, host names, paths and addresses from logs before you paste them.
- Generated binaries, ISOs, packages, model files and build output.

## Reporting bugs and security problems

Use the issue templates for bugs, feature requests and RFCs. Do not report
security problems in public issues; follow [SECURITY.md](SECURITY.md) instead.
