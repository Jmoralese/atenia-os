---
status: accepted
date: 2026-11-28
decision-makers: architect agent (reviewed in the T002 pull request)
---

# ADR-0013: A Rust QEMU harness with declarative TOML scenarios over the serial console and QMP

## Context and Problem Statement

Many acceptance checks say "VM scenario": the ISO boots, a task runs in its unit,
the sandbox holds inside the real system, the desktop renders. These tests run
locally in the dev container (WSL2 with `/dev/kvm`) and in CI on `main`. What
runs the VM, how are scenarios written, and in which language?

## Decision Drivers

* **Headless and scriptable**: no display needed, works in CI.
* **Deterministic and diagnosable**: a failure names the step, shows what was
  expected and what came back, and keeps the logs.
* **Same gates as the rest of the code** (ADR-0002).
* **Desktop tests later**: screenshots and accessibility checks (T035).
* **Fast enough** to run on every merge to `main` within the CI budget.

## Considered Options

* A Rust harness of our own, TOML scenarios, serial console and QMP
* openQA (os-autoinst)
* The NixOS test driver
* A Python harness with pexpect

## Decision Outcome

Chosen option: **a Rust harness of our own** (`tests/vm/harness`, binary
`atenia-vmtest`, run with `scripts/dev.sh vm <scenario>`).

### What the harness does

* Starts QEMU with KVM when `/dev/kvm` is usable and falls back to TCG with all
  timeouts multiplied by a configurable factor (default 5), and says so in the
  log.
* Firmware: UEFI through OVMF (`edk2-ovmf`) or BIOS (SeaBIOS), per scenario.
* Boots an ISO (`-cdrom`) or a disk image (`-drive if=virtio`), with optional
  extra blank disks for installer tests, and a snapshot overlay so the base image
  is never modified.
* **Serial console** on a UNIX socket (`-serial unix:...`), which the test ISO
  enables (T006). The harness logs in as root on test images only, and runs
  commands framed by unique markers so it can read each command's output and
  exit status unambiguously.
* **QMP** on a second UNIX socket for power control and screenshots:
  `screendump` with `format: "png"` (PNG support since QEMU 7.1) [qemu-qmp].
* Collects, on success and on failure: the serial log, the QEMU log, and the
  guest journal (`journalctl -o export` through the console), into
  `out/vm/<scenario>/`.
* Exits non-zero on the first failing step, printing the step name, the
  expectation, the last 50 lines of the console and the paths of the logs.

### Scenario format

```toml
schema = 1
name = "boot-smoke"
description = "The ISO boots to multi-user and reports AtenIA OS."

[vm]
image = "out/atenia-*.iso"        # glob, must match exactly one file
firmware = "uefi"                 # "uefi" | "bios"
memory_mib = 2048
cpus = 2
timeout_factor_tcg = 5

[[step]]
name = "reach login"
wait_for = "login:"               # regular expression on the console
timeout_s = 120

[[step]]
name = "multi-user reached"
run = "systemctl is-system-running --wait"
expect_stdout = "^(running|degraded)$"
timeout_s = 60

[[step]]
name = "no failed units"
run = "systemctl --failed --no-legend | wc -l"
expect_stdout = "^0$"

[[step]]
name = "os-release"
run = ". /etc/os-release; echo $NAME"
expect_stdout = "^AtenIA OS$"
```

Step kinds: `wait_for` (pattern on the console), `run` (command with
`expect_exit`, default 0, and optional `expect_stdout` / `expect_stderr`
patterns), `screenshot` (with `compare` against a reference image and a
`tolerance`, for T035), `copy_out` (a guest file into the results), `reboot`,
`poweroff`. Unknown keys are an error, so a typo cannot silently weaken a test.

Rules:

* Every step has a timeout (default 30 s × the TCG factor when it applies).
* Scenarios are data, not code; anything a TOML step cannot express is a new step
  kind in the harness, reviewed like any other code.
* Desktop accessibility checks (T035) run an AT-SPI script inside the guest
  through a `run` step; the harness itself stays generic.

### Consequences

* Good, because the harness is small, built and linted with the rest of the
  workspace, and the scenarios are readable by anyone.
* Good, because serial and QMP need no guest agent and work from the first boot
  stage.
* Good, because failures are self-explanatory and keep their logs.
* Bad, because we maintain our own harness instead of adopting a mature
  framework; we keep it deliberately small.
* Bad, because screenshot comparison with tolerances is fragile across QEMU and
  font changes; references are updated in their own reviewed pull requests.
* Bad, because TCG fallback is slow; CI must run on runners with KVM.

### Confirmation

* T007: `scripts/dev.sh vm tests/vm/scenarios/boot-smoke.toml` passes on the
  T006 ISO; a deliberately broken expectation fails with a clear message.
* T009: CI on `main` fails when a scenario fails.

## Pros and Cons of the Options

### Own Rust harness

* Good, because it fits exactly, uses one toolchain, and stays small.
* Bad, because it is ours to maintain.

### openQA (os-autoinst)

* Good, because it is mature, used by openSUSE and Fedora for distribution
  testing, with needle-based screen matching.
* Bad, because it is a large service (web UI, workers, database) and a Perl test
  API; heavy for a small project and awkward to run inside our dev container.

### NixOS test driver

* Good, because it is an excellent Python API for VM tests.
* Bad, because it is built around Nix-built images, not archiso ISOs.

### Python harness with pexpect

* Good, because it is quick to write.
* Bad, because it adds a second language to the gates (formatter, linter, type
  checker) for one component.

## More Information

Sources (retrieved 2026-11-28):

* [qemu-qmp] QEMU QAPI schema `qapi/ui.json`: `screendump` with optional
  `format` (`ImageFormat`: `ppm`, `png`; "Since: 7.1"):
  <https://github.com/qemu/qemu/blob/master/qapi/ui.json>; QMP reference:
  <https://www.qemu.org/docs/master/interop/qemu-qmp-ref.html>
* openQA: <https://open.qa/>
* NixOS integration tests: <https://nixos.org/manual/nixos/stable/#sec-nixos-tests>
