# Dev container

Everything in AtenIA OS is built, linted and tested inside one container image,
so results do not depend on the host. The host needs only `bash` and Docker.
Use it through `scripts/dev.sh`.

## Commands

| Command | What it does |
|---|---|
| `scripts/dev.sh check` | Every local gate: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo deny check`, `shellcheck` on every shell script, the ISO profile tests `tests/iso/run.sh`, the D-Bus introspection check `tests/dbus/run.sh`, the packaging tests `tests/packaging/run.sh`. Runs all gates, prints which failed, exits non-zero if any did. |
| `scripts/dev.sh build [args]` | `cargo build --workspace --all-targets [args]` |
| `scripts/dev.sh test [args]` | `cargo test --workspace [args]` |
| `scripts/dev.sh shell` | Interactive shell in the container. `scripts/dev.sh <command>` also works from inside it. |
| `scripts/dev.sh run <cmd...>` | Any command in the container. |
| `scripts/dev.sh packages` | Runs `scripts/build-packages.sh`: the signed `[atenia]` repository in `out/repo/` and its public key in `out/keyring/` (see [packaging/README.md](../../packaging/README.md)). |
| `scripts/dev.sh iso [args]` | Runs `scripts/build-iso.sh` as root in a privileged container (mkarchiso needs it). It needs the repository that `packages` builds. |
| `scripts/dev.sh vm [args]` | Runs the VM test harness `tests/vm/run.sh`. |
| `scripts/dev.sh image` | Builds the image if it is missing. |

`packages` and `iso` pass `SOURCE_DATE_EPOCH` (the commit time of `HEAD`, or
yours if set) into the container; see [packaging/README.md](../../packaging/README.md)
and [iso/README.md](../../iso/README.md).
`vm` builds the VM test harness and runs the scenarios given, or every
scenario in `tests/vm/scenarios/`; see [tests/vm/README.md](../../tests/vm/README.md).

The D-Bus introspection check uses the DTD of the `dbus` package
(`/usr/share/xml/dbus-1/introspect.dtd`) and `xmllint` from `libxml2`, which
the image gets as a dependency of pacman's `libarchive`. The check stops with
an error if either is missing, so it never passes without validating.

From Windows, run the commands in WSL, for example:

```sh
wsl -d Ubuntu-24.04 -- bash -lc "cd /mnt/c/code/atenia-os && scripts/dev.sh check"
```

## How it runs

- The repository (or the worktree the script lives in) is mounted at `/src`.
- `CARGO_HOME` is the Docker volume `atenia-cargo-home-<uid>` at `/cargo`:
  crates.io index, downloaded crates and the RustSec advisory database, shared
  by all checkouts.
- `CARGO_TARGET_DIR` is the volume `atenia-target-<id>-<uid>` at `/target`, one
  per checkout (`<id>` is derived from its absolute path), so worktrees built
  in parallel do not invalidate each other. Build output never lands in the
  source tree, which matters when the source is on a slow mount such as
  `/mnt/c` in WSL.
- Commands run as your user id and group id, so files they write in the
  repository (for example `Cargo.lock`) belong to you. `iso` is the exception:
  it runs as root with `--privileged` and keeps its work directory on the
  volume `atenia-work-<id>` at `/work`. `packages` runs as you too, except
  when you are root (as in WSL by default): makepkg refuses to run as root,
  so it then runs as `nobody` (uid and gid 65534), with that user's own cargo
  home and build output volumes.
- `<uid>` is the user id the container runs as: yours, or `0` for `iso`. Each
  user id has its own cargo home and build output, so every file in one of
  those volumes belongs to the only user that writes there. If root shared
  them, the directories it creates (mode 755, owned by root) would stop cargo
  and `cargo deny` from taking their locks the next time you run as yourself.
  The cost is that `iso` downloads and builds its own copy.
- `/dev/kvm` is passed through when the host has it.
- A TTY is attached only when the script runs in a terminal, so it works the
  same in CI.

To start from empty caches, remove the volumes:
`docker volume rm atenia-cargo-home-<uid> atenia-target-<id>-<uid>`
(`docker volume ls --filter name=atenia-` lists them).

## In CI

`.github/workflows/ci.yml` runs `scripts/dev.sh check` on every pull request
and every push to `main`, with this same image. The image is kept in the
GitHub Actions cache as a `docker save` tarball, keyed on the same two inputs
the image tag hashes (the `Dockerfile` and `rust-toolchain.toml`), so it is
built only when one of them changes: once in that pull request and once on
`main` after the merge, because a pull request cannot read another pull
request's cache entries. If you change which files `image_ref` in
`scripts/dev.sh` hashes, change the cache key in the workflow too; the
workflow warns when a cache hit still made `dev.sh` build a new image.

`.github/workflows/main.yml` runs on every push to `main`, every night and
on demand (`gh workflow run main.yml`). With the same image, from the same
cache entry, it runs `scripts/dev.sh packages`, `tests/packaging/run.sh
--built`, `scripts/dev.sh iso`, `tests/iso/run.sh --image`, and then
`scripts/dev.sh vm --accel kvm` (every scenario in `tests/vm/scenarios/`).
The two checks of built output run pacman sync operations, which pacman
allows only to root, so the workflow runs them with `sudo scripts/dev.sh
run ...` (a container as root, not privileged).

- The runner must have `/dev/kvm` and the scenarios must run with KVM; the
  workflow fails instead of falling back to TCG.
- A failing scenario fails the run. To show that this still holds, the run
  also boots `tests/vm/fixtures/boot-smoke-broken.toml` and requires it to
  fail at its broken step.
- The ISO and `out/vm/` (serial, QEMU and QMP logs, the guest journal) are
  uploaded as artifacts kept 3 days, also when a scenario failed.
- The Arch packages `build-iso.sh` downloads are kept in the Actions cache,
  one entry per Arch Linux Archive date and package list, so a run fetches
  from the Archive only what it has not cached (ADR-0011). The workflow puts
  them into, and takes them from, the work volume `dev.sh` mounts for `iso`
  (`atenia-work-<id>`); if `dev.sh` names that volume differently, the
  workflow warns that nothing was cached.
- A newer run on `main` cancels an older one still running, so a burst of
  merges builds only the latest commit.
- A second job scans the whole Git history, every branch, tag and pull
  request head, for private key material in files and in commit and tag
  messages (`tests/security/history-keys.sh`, after its own tests).

`tests/dev/main-ci.test.sh` tests the workflow without GitHub, and the
`check` job of `ci.yml` runs it on every pull request, with the other
suites of `tests/dev/run.sh` and the tests of the history scan;
`tests/dev/main-ci-remote.test.sh`, on a commit of `main`, checks that its
run passed, that every build, check, VM and upload step ran, that both
artifacts are kept 3 days, and, from the uploaded VM logs, that every
scenario passed under KVM and the broken fixture failed at its broken step.
`MAIN_CI_RUN_ID=<run id>` points it at another run, such as one on a task
branch; that is not the check on `main`, and the test says so.

## Pinned inputs

The image is rebuilt from pinned inputs only:

| Input | Pinned in | How |
|---|---|---|
| Base image | `Dockerfile`, `ARCH_IMAGE` | `archlinux:base-devel-<date>` tag plus its digest |
| Every Arch Linux package | `Dockerfile`, `ARCHIVE_DATE` | pacman reads only the dated [Arch Linux Archive](https://wiki.archlinux.org/title/Arch_Linux_Archive) snapshot, and `pacman -Syyuu` brings the base image to exactly that snapshot |
| Rust toolchain | `rust-toolchain.toml` | exact version; `scripts/dev.sh` passes it to the build, and `RUSTUP_AUTO_INSTALL=0` makes a mismatch fail instead of downloading another toolchain |

The image tag is `atenia-dev:<hash>`, where the hash covers the `Dockerfile` and
`rust-toolchain.toml`. Changing either produces a new tag and a rebuild; with no
change, the cached image is reused. `ATENIA_DEV_REBUILD=1` rebuilds it from
scratch, without the layer cache.

What this pins is the set of inputs, not the bytes of the image: two builds
from the same inputs install the same package versions and the same toolchain,
but file timestamps in the layers differ.

Not pinned by the image: crates (pinned by `Cargo.lock`, checked with
`--locked`) and the RustSec advisory database, which `cargo deny` fetches at
check time on purpose, so new advisories reach the gate without a rebuild.

### Updating the inputs

1. Pick a newer tag from the
   [archlinux image tags](https://hub.docker.com/_/archlinux/tags?name=base-devel-)
   and its digest; set `ARCH_IMAGE` and set `ARCHIVE_DATE` to the date in the tag.
2. To move Rust, change `channel` in `rust-toolchain.toml` and `rust-version` in
   `Cargo.toml` if the minimum supported version moves too.
3. Run `scripts/dev.sh check` and commit the change in its own pull request.
