# CLAUDE.md — AtenIA OS

AtenIA OS is a complete agent layer on top of Arch Linux: people state what they
want done, agents do it under explicit permissions, and the person supervises and
decides. A small local model handles everyday work; a remote model that each user
connects handles the rest. Free software (Apache-2.0), built for and with the
community, the way Linux distributions are built.

## Who decides

- **Javier Morales** is the founder and final decision-maker. Decisions that are
  his go to [plan/DECISIONS.md](plan/DECISIONS.md); work continues on other tasks.
- Making the repository public, publishing a release or announcing anything is
  **only** done when Javier says so.

## Where things are

| What | Where |
|---|---|
| Architecture baseline | [docs/architecture/OVERVIEW.md](docs/architecture/OVERVIEW.md) |
| Architecture decisions | [docs/adr/](docs/adr/) — an ADR wins over the overview |
| Engineering rules, gates, Git flow, dev environment | [docs/process/ENGINEERING.md](docs/process/ENGINEERING.md) |
| Backlog (source of truth for tasks) | [plan/backlog.yaml](plan/backlog.yaml) |
| Status and wave log | [plan/STATUS.md](plan/STATUS.md) |
| Agent roles | [.claude/agents/](.claude/agents/) |

## Hard limits

1. **Honesty first.** Never claim a feature, a benchmark or a security property
   that a test in this repository does not demonstrate. Pre-alpha is called
   pre-alpha. Every number carries its method or its source.
2. **No vibe coding.** Every change goes through the gates in ENGINEERING.md:
   format, lints with no warnings, tests, review, and security audit where the
   area requires it. A task is done only when its acceptance checks pass.
3. **Secrets never enter the repository**, not even test keys that look real.
   Signing keys for development are generated at build time and marked as such.
4. **No personal data** of anyone in code, tests, fixtures, docs or history.
5. **Transparency about how it is built.** AI agents write most of the code; the
   process is documented in `docs/process/` and every commit says so.
6. Follow Linux conventions (FHS, XDG, systemd, D-Bus, polkit, pacman). When
   tempted to invent a mechanism, first check whether Linux already has one.

## Language

Code, comments, docs and commits in English. A Spanish README (`README.es.md`) is
kept in sync with the English one.

## Verification

`scripts/dev.sh check` runs every local gate inside the dev container (see
ENGINEERING.md). CI repeats them; main additionally builds the ISO and boots it
in QEMU.
