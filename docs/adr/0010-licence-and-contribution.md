---
status: accepted
date: 2026-11-28
decision-makers: Javier Morales (founder)
consulted: architect agent
---

# ADR-0010: Apache-2.0 licence, contributions under the Developer Certificate of Origin

## Context and Problem Statement

AtenIA OS is a free community project with no revenue (see `plan/DECISIONS.md`).
Its code must be easy to adopt, contribute to and redistribute, including inside
other distributions. Which licence do we use for our code, and how do contributors
certify they have the right to contribute?

The founder decided "Apache-2.0, contributions under DCO" on 2026-11-28. This ADR
records the reasoning and the consequences.

## Decision Drivers

* **Adoption**: other distributions and projects can reuse components (the
  capability broker, the sandbox launcher) without licence friction.
* **Patent safety** for contributors and users.
* **Low contribution friction**: no legal paperwork before a first pull request.
* **Compatibility** with the licences of what we ship and link.

## Considered Options

Licence:

* Apache-2.0
* GPL-3.0-or-later
* MIT
* MPL-2.0

Contribution:

* Developer Certificate of Origin (sign-off per commit)
* Contributor Licence Agreement

## Decision Outcome

Chosen options: **Apache-2.0** for all code and documentation in this repository,
and the **Developer Certificate of Origin 1.1** [dco] for contributions.

* Every commit carries `Signed-off-by:` (see `docs/process/ENGINEERING.md`).
* Commits written by AI agents also carry a `Co-Authored-By:` line naming the
  model, so the history states how each change was made (hard limit 5).
* A `NOTICE` file lists required attributions (T001).
* Packages built from other projects keep their own licences; the ISO is an
  aggregate of separately licensed packages. The release audit (T042) lists the
  licence of every shipped package and model.
* Models are not code: each model in the catalog carries its own licence, and the
  person accepts it explicitly before download (ADR-0007).

### Consequences

* Good, because Apache-2.0 is permissive and includes an explicit patent grant.
* Good, because Apache-2.0 code can be included in GPLv3 projects: the Apache
  Software Foundation states "Apache 2 software can therefore be included in GPLv3
  projects" [asf-gpl], so GPL-licensed distributions can reuse our components.
* Good, because the DCO is a one-line sign-off, familiar from the Linux kernel,
  with no agreement to sign up front.
* Bad, because the incompatibility runs one way: GPLv3 code "cannot be included
  in Apache projects" [asf-gpl], so we cannot copy GPL code into our crates
  (ADR-0002 denies GPL crates for the same reason). Apache-2.0 is also
  incompatible with GPLv2-only code.
* Bad, because a permissive licence allows proprietary forks; this is accepted
  for a community project that wants the mechanisms to spread.
* Bad, because without a CLA the project cannot relicense contributions later
  without contributors' consent; this is accepted as a feature of community
  ownership.

### Confirmation

* T001 adds `LICENSE` (present), `NOTICE`, `CONTRIBUTING.md` with the DCO text
  and sign-off instructions.
* T005 or a later CI task may check sign-off lines on pull requests.
* T042 audits licences of every shipped package and model.

## Pros and Cons of the Options

### Apache-2.0

* Good, because it is permissive with a patent grant and is widely understood.
* Bad, because of the one-way GPL incompatibility above.

### GPL-3.0-or-later

* Good, because it keeps derivatives free.
* Bad, because components could not be reused by permissively licensed projects,
  which limits the spread of the capability and sandbox mechanisms.

### MIT

* Good, because it is the simplest permissive licence.
* Bad, because it has no explicit patent grant.

### MPL-2.0

* Good, because its file-level copyleft is a middle ground.
* Bad, because it is less familiar to contributors and adds per-file obligations
  without a clear benefit for this project.

### Contributor Licence Agreement

* Good, because the project could relicense.
* Bad, because it is friction before the first contribution and concentrates
  rights in the project owner, which does not fit a community project.

## More Information

Sources (retrieved 2026-11-28):

* [dco] Developer Certificate of Origin, version 1.1: <https://developercertificate.org/>
* [asf-gpl] Apache Software Foundation, "Apache License v2.0 and GPL
  Compatibility": <https://www.apache.org/licenses/GPL-compatibility.html>
* Apache License 2.0: `LICENSE` in this repository.
