# Governance

This document says who decides what in AtenIA OS and how a change of any size
gets decided. It describes the project as it is today, a founder-led project in
pre-alpha, and how it is meant to grow into a project run by its maintainers.

## Principles

- **Decisions are written down.** Pull requests, architecture decision records
  (ADRs) and RFCs are the record. A decision made in a private conversation does
  not count until it is in the repository.
- **Evidence over opinion.** A claim about behaviour, performance or security is
  settled by a test or a measurement, not by who makes it.
- **Linux conventions first.** Before a new mechanism is invented, the
  discussion checks whether the Linux stack already has one.
- **Openness about how the project is built.** AI agents write most of the code.
  That is stated in every commit they write and in the process documents.

## Roles

### Founder

Javier Morales (GitHub [@Jmoralese](https://github.com/Jmoralese)) founded the
project and is, for now, its final decision-maker. The founder:

- sets the direction and the release target;
- decides RFCs and any question the maintainers cannot settle by consensus;
- decides alone when the repository is made public, when a release is
  published and when anything is announced;
- appoints and removes maintainers while the project is founder-led.

### Maintainers

Maintainers are listed in [MAINTAINERS](MAINTAINERS). They review and merge
pull requests, triage issues, keep the gates working and enforce the
[Code of Conduct](CODE_OF_CONDUCT.md). Today the only maintainer is the founder.

A contributor can become a maintainer after a sustained record of good
contributions and reviews in an area. Any maintainer may propose it; the
founder decides, and the change is a pull request to `MAINTAINERS`. A
maintainer may step down at any time with a pull request that moves them to the
emeritus list. A maintainer who has been inactive for twelve months, or who
breaks the Code of Conduct, may be removed by the founder, with the reason
recorded in the pull request.

### Contributors

Anyone who opens an issue, reviews a pull request or sends a change is a
contributor. Contributions follow [CONTRIBUTING.md](CONTRIBUTING.md), including
the Developer Certificate of Origin sign-off.

### AI agents

Agents are tools, not members of the project. They have no vote and hold no
role. Agents act under the founder's account and authority, follow the same
rules and gates as everyone else ([docs/process/ENGINEERING.md](docs/process/ENGINEERING.md)),
and the founder is accountable for what they merge. Questions that agents may
not decide on their own are queued for the founder in
[plan/DECISIONS.md](plan/DECISIONS.md).

## How decisions are made

| Kind of change | How it is decided |
|---|---|
| Ordinary change (bug fix, task from the backlog, documentation) | A pull request that passes the gates and has no blocking review finding is merged by a maintainer. |
| Decision that is expensive to reverse (format, protocol, dependency with lasting impact) | An ADR in `docs/adr/`, reviewed in its pull request. |
| Large change (see below) | An RFC, decided by the founder after public discussion. |
| Change to this document, the Code of Conduct or the licence | An RFC. |

Maintainers aim for consensus. If a pull request has an unresolved objection
from a maintainer, it is not merged until the objection is resolved or the
founder decides.

## RFC process

An RFC (request for comments) is a design proposal written before the work
starts, so that a large change is discussed while it is still cheap to change.

### When an RFC is needed

- A new component, service, D-Bus interface or tool protocol.
- A change to the security model: grants, sandboxing, taint labels, decisions
  or the audit log.
- A change that breaks users, packagers or the on-disk format.
- A change to governance, licensing or the Code of Conduct.

When in doubt, open an RFC issue and ask.

### Steps

1. **Idea.** Open an issue with the RFC template to check interest and scope.
2. **Draft.** Open a pull request that adds `docs/rfc/NNNN-short-title.md`,
   where `NNNN` is the next free number. The `docs/rfc/` directory is created by
   the first RFC. The RFC states the problem, the proposal, the alternatives
   considered with their trade-offs, the security and privacy impact, the
   migration path and the open questions.
3. **Discussion.** The pull request stays open for at least fourteen days so
   that people can comment. Substantial changes to the proposal restart that
   period.
4. **Decision.** The founder accepts, rejects or postpones the RFC and writes
   the reason in the pull request. An accepted RFC is merged with status
   `accepted`; a rejected one is merged with status `rejected`, so the reasoning
   is kept.
5. **Implementation.** An accepted RFC becomes tasks in the backlog. Its
   lasting design decisions are recorded as ADRs, which then take precedence
   over the RFC text.

## Moving beyond a founder-led project

The founder-led model is meant to be temporary. When the project has several
active maintainers, an RFC will propose how decisions move from the founder to
the maintainers as a group (for example a steering group elected by the
maintainers). The repository may also move from the founder's personal account
to a GitHub organization when it is made public.
