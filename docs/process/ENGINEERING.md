# Engineering rules

These rules apply to every contributor, human or agent.

## Definition of done (every task)

A task is done when **all** of these are true:

1. Its acceptance checks in `plan/backlog.yaml` pass, and the evidence (command
   and result) is in the pull request description.
2. `scripts/dev.sh check` passes: `cargo fmt --check`, `cargo clippy
   --workspace --all-targets -- -D warnings`, `cargo test --workspace`,
   `cargo deny check`, plus `shellcheck` on shell scripts, the ISO
   profile tests (`tests/iso/run.sh`), the D-Bus introspection check
   (`tests/dbus/run.sh`) and the packaging tests (`tests/packaging/run.sh`).
3. New behaviour has tests. Bug fixes have a test that failed before the fix.
4. Public items are documented. Behaviour visible to users is in `docs/`.
5. A decision that is expensive to reverse has an ADR.
6. The adversarial reviewer has no blocking finding. Tasks marked
   `security_review: true` also have no blocking finding from the security
   auditor.
7. Tasks marked `vm_test: true` pass the QEMU test for their scenario.

## Code rules

- Rust stable, edition 2021 or later as set in ADR-0002. Workspace lints are
  set in the root `Cargo.toml`; do not silence a lint without a comment saying
  why.
- No `unwrap()`/`expect()` in non-test code paths that handle external input.
  Errors are typed (`thiserror`) in libraries and contextual (`anyhow` or
  equivalent) only at binary edges.
- No `unsafe` outside crates whose ADR allows it, and every `unsafe` block has a
  `// SAFETY:` comment.
- Dependencies: prefer few, maintained, permissively licensed crates. Every new
  dependency must pass `cargo deny` (licence allow-list and advisories).
- Logs through `tracing`, to the journal in production, with structured fields.
  Never log secrets or full prompts at info level.
- Configuration is TOML, layered vendor → admin → user (see OVERVIEW §4).
- Shell scripts: `bash`, `set -euo pipefail`, pass `shellcheck`.

## Git and pull requests

- `main` is always releasable. One task = one branch `task/<ID>-<slug>` = one
  pull request, squash-merged.
- Commit messages follow Conventional Commits (`feat(taskd): …`) and end with:

  ```
  Signed-off-by: Javier Morales <155529581+Jmoralese@users.noreply.github.com>
  Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
  ```

  The sign-off is the Developer Certificate of Origin (see CONTRIBUTING.md); the
  co-author line states openly that an AI agent wrote the change.
- Pull request description: what, why, the acceptance evidence, risks, and
  "Built by agents; reviewed by agents; see docs/process/AGENTS.md".
- Never commit secrets, generated binaries, ISOs, model files or build output.

## Development environment (for agents working from Windows)

The repository lives at `C:\code\atenia-os`. Builds never run on the Windows
host: they run in the dev container inside WSL2 (`Ubuntu-24.04`, which has
Docker and `/dev/kvm`).

- Each task works in its own Git worktree: `C:\code\atenia-os\.worktrees\<ID>`
  (ignored by Git), on branch `task/<ID>-<slug>`.
  `git -C C:/code/atenia-os worktree add .worktrees/<ID> -b task/<ID>-<slug> origin/main`
- Run commands in the container from WSL, for example:
  `wsl -d Ubuntu-24.04 -- bash -lc "cd /mnt/c/code/atenia-os/.worktrees/<ID> && scripts/dev.sh check"`
- Line endings are LF everywhere (`.gitattributes`). Do not create files with
  CRLF. Mark scripts executable with `git update-index --chmod=+x <file>`,
  because the Windows file system does not keep the bit.
- Avoid backslashes inside shell heredocs: write files with the editor tools.
- Until task T004 exists, there is no dev container; tasks before it only write
  documentation.

## Areas that always need the security auditor

`atenia-capd`, `atenia-toolhost`, `atenia-egress`, sandboxing, taint tracking, `atenia-agent`,
`atenia-routerd` (secrets and outbound data), built-in tools, the installer,
package signing, and anything that runs as root: on an installed or live
system, or in a privileged build container (a mistake there can damage the
developer's host).
