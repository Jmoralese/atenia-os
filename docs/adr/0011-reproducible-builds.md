---
status: accepted
date: 2026-11-28
decision-makers: architect agent (reviewed in the T002 pull request)
---

# ADR-0011: Pinned inputs everywhere: an Arch Linux Archive date, a pinned dev container, locked Rust dependencies

## Context and Problem Statement

Arch is rolling (ADR-0001): the same `pacman -S` gives different results on
different days. A release must still be rebuildable later from its sources, and
CI results must not change because upstream moved overnight. What is pinned,
where, and what level of reproducibility do we promise?

## Decision Drivers

* **A release can be rebuilt** from its Git tag alone.
* **CI is deterministic**: a red build means our change broke it, not upstream.
* **One place per pin**, so moving forward is one reviewed change.
* **Honesty** (hard limit 1): we only claim the level of reproducibility a test
  demonstrates.

## Considered Options

* Pin to an Arch Linux Archive date, pin the container image by digest, lock
  Rust dependencies
* Mirror the needed packages into our own repository and pin that
* Build against live Arch mirrors and accept drift
* Nix-style hermetic builds

## Decision Outcome

Chosen option: **pin to an Arch Linux Archive date, pin the dev container image
by digest, and lock Rust dependencies**.

### What is pinned

| Input | Pin | Where |
|---|---|---|
| Arch repositories (`core`, `extra`, `multilib` if used) for the container and the ISO | One date `YYYY/MM/DD` on `https://archive.archlinux.org/repos/<date>/$repo/os/$arch` | The `ARCHIVE_DATE` build argument's default in `tools/dev-container/Dockerfile` (T004). The ISO's `pacman.conf` takes its date from the same place (T006); it must not introduce a second copy |
| Base image | `archlinux:base-devel-YYYYMMDD.0.NNNNNN` **and** its `sha256` digest | The `ARCH_IMAGE` build argument's default in the same `Dockerfile`, as `<tag>@sha256:<digest>` (T004) |
| Rust toolchain | exact version | `rust-toolchain.toml` (ADR-0002) |
| Rust dependencies | `Cargo.lock`, builds with `--locked` | repository root |
| Upstream sources we package (llama.cpp and others) | release tag and SHA-256 in the `PKGBUILD` | `packaging/` |
| GitHub Actions | commit SHA | workflows (T005, T009) |
| Timestamps | `SOURCE_DATE_EPOCH` = commit time of `HEAD` | to be set by the ISO build in `scripts/dev.sh` (T006); T004's `scripts/dev.sh` does not set it yet |

* The Archive keeps dated snapshots of the official repositories; pointing
  `Server=` at a dated path makes pacman install exactly that day's packages
  [ala]. All repositories are pinned to the **same** date, because mixing
  archive and current mirrors is unsafe [ala].
* The official Arch images on Docker Hub carry dated tags of the form
  `base-devel-YYYYMMDD.0.NNNNNN` [docker-arch]; pinning the digest as well makes
  the base immutable even if a tag were rebuilt.
* `mkarchiso` honours `SOURCE_DATE_EPOCH` for the ISO's timestamps, from work
  merged in 2019 and later [archiso-sde].
* Moving any pin is its own pull request, and must pass the whole QEMU suite
  (ADR-0013) before merging.
* CI caches downloaded packages on a volume so each run does not fetch the same
  packages from the Archive again; it is a single community-run service and we
  use it gently.

### What we promise

* **Level 1, rebuildable** (target for 0.1): from a release tag, `scripts/dev.sh
  iso` rebuilds the release from the same pinned inputs. This is what we claim,
  and T042 checks it.
* **Level 2, bit-for-bit reproducible** (goal, not a claim): two builds of the
  same tag produce identical ISO checksums. We do not claim it until a CI job
  builds twice and compares (with `diffoscope` to explain differences). The
  release notes say which level a release reached.

### Consequences

* Good, because builds no longer depend on the day they run.
* Good, because a single date moves the whole base forward in a reviewable way.
* Good, because a CI failure after a pin bump is clearly the bump's.
* Bad, because security fixes in Arch reach AtenIA only when we move the date;
  the pin must move regularly (at least monthly, and at once for critical
  advisories). This is a duty, written into the release process.
* Bad, because we depend on archive.archlinux.org staying available; old
  packages are eventually moved to the Internet Archive [ala], so long-term
  rebuilds of very old releases may need that source.

### Confirmation

* T004: the image build uses only pinned inputs.
* T006: the ISO's `pacman.conf` points only at the pinned date.
* T042: rebuild check of the release candidate.

## Pros and Cons of the Options

### Archive date + image digest + lock files

* Good, because it uses infrastructure Arch already provides.
* Bad, because of the dependency on the Archive service.

### Own mirror of needed packages

* Good, because we control availability completely.
* Bad, because it means hosting and signing many gigabytes for a project with
  no budget, and re-signing upstream packages muddies the chain of trust.

### Live mirrors

* Good, because it needs no work.
* Bad, because builds drift daily, which makes CI flaky and releases
  unrebuildable.

### Nix-style hermetic builds

* Good, because it gives the strongest guarantees.
* Bad, because it means leaving pacman and archiso, which contradicts ADR-0001.

## More Information

Sources (retrieved 2026-11-28):

* [ala] Arch Linux Archive, ArchWiki: <https://wiki.archlinux.org/title/Arch_Linux_Archive>
* [docker-arch] Official `archlinux` images and tags:
  <https://hub.docker.com/_/archlinux/tags>; build repository:
  <https://gitlab.archlinux.org/archlinux/archlinux-docker>
* [archiso-sde] "Making archiso deterministic" patch series (2019) and
  "mkarchiso: pass SOURCE_DATE_EPOCH to chroot":
  <https://lists.archlinux.org/archives/list/arch-releng@lists.archlinux.org/thread/7W623J6GQSQQLQQYBLT6Y6DDAOV3JOBH>,
  <https://gitlab.archlinux.org/archlinux/archiso/-/commits/master/archiso/mkarchiso>
* Reproducible builds status of Arch packages: <https://reproducible.archlinux.org/>
* diffoscope: <https://diffoscope.org/>

**Not verified first-hand:** the ArchWiki refused automated access while this
ADR was written. The Archive's `Server=` pattern, the warning against mixing
archive and current mirrors, and the move of old packages to the Internet Archive
come from search-result excerpts of the wiki page. The current state of
`SOURCE_DATE_EPOCH` handling in `mkarchiso` was not read from today's source.
T004 and T006 verify both.
