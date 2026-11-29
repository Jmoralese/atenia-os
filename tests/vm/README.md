# VM tests

`tests/vm/` boots AtenIA OS images in QEMU and checks them from the outside,
as [ADR-0013](../../docs/adr/0013-vm-test-harness.md) decides:

| Path | What it is |
|---|---|
| `harness/` | `atenia-vmtest`, the harness (a Rust crate in the workspace, so it goes through every gate). |
| `scenarios/` | The scenarios `scripts/dev.sh vm` runs by default. |
| `fixtures/` | Scenarios that must fail, for testing the harness itself. Never run by default. |
| `run.sh` | Builds the harness and runs it from the top of the repository. |

## Run

In the dev container, which has QEMU, OVMF and `/dev/kvm`, after building the
ISO (`scripts/dev.sh iso`):

```sh
scripts/dev.sh vm                                         # every scenario in scenarios/
scripts/dev.sh vm tests/vm/scenarios/boot-smoke.toml      # one scenario
scripts/dev.sh vm --accel tcg tests/vm/scenarios/boot-smoke.toml
scripts/dev.sh vm --image out/other.iso tests/vm/scenarios/boot-smoke.toml
scripts/dev.sh vm --check tests/vm/fixtures/*.toml        # only check the files
```

From Windows, run it in WSL like every `dev.sh` command (see
[tools/dev-container/README.md](../../tools/dev-container/README.md)). Only
one VM per scenario runs at a time; each takes the memory its scenario asks
for (2 GiB for the boot scenarios).

Exit status: `0` every scenario passed, `1` a scenario failed, `2` the command
line or a scenario file is wrong (nothing was booted).

On a machine with KVM, `boot-smoke` takes about 50 seconds. Without a usable
`/dev/kvm` the harness uses TCG, says so, and multiplies every timeout by the
scenario's `timeout_factor_tcg` (default 5).

## What a run leaves

`out/vm/<scenario>/`, emptied at the start of each run, on success and on
failure:

| File | Contents |
|---|---|
| `result.txt` | What `atenia-vmtest` printed at the end: passed, or the failing step with what it expected and what came back, the last 50 console lines and these paths. |
| `serial.log` | Everything the guest wrote to its serial console, byte for byte, escape sequences included. It also holds the harness's command traffic (base64). |
| `qemu.log` | The QEMU command line and QEMU's own output. |
| `qmp.log` | The QMP conversation (commands, replies, events). |
| `journal-boot<n>.export.gz` | The guest journal of boot `n` in `journalctl -o export` format, compressed with gzip in the guest (the serial console is slow); `systemd-journal-remote` turns it back into a journal file. |
| `journal-boot<n>.txt` | The same journal as text (`-o short-monotonic`). |
| `steps/<nn>.stdout`, `.stderr` | Output of each `run` step, exactly. |
| `screenshots/<name>.png` | Screenshots. |
| `files/<guest path>` | Files copied out of the guest. |

The journal of the live system lives in memory, so the harness saves it
before each `reboot` and `poweroff` step and at the end. If it cannot (QEMU
already gone, shell not answering), `result.txt` says so.

## Scenario files

A scenario is TOML data; anything a step cannot express is a new step kind in
the harness, reviewed like other code. The file name without `.toml` is the
scenario's `name`.

```toml
schema = 1
name = "boot-smoke"
description = "The live ISO boots with UEFI to multi-user."

[vm]
image = "out/atenia-*.iso"   # required; a glob in the file name must match exactly one file
firmware = "uefi"            # required; "uefi" (OVMF) or "bios" (SeaBIOS)
memory_mib = 2048            # default 2048
cpus = 2                     # default 2
timeout_factor_tcg = 5       # default 5
extra_disks_gib = [8]        # default none: blank sparse virtio disks
network = "isolated"         # default; or "none"

[[vm.serve]]                 # optional, at most 8; needs network = "isolated"
name = "model.gguf"          # the guest fetches http://10.0.2.100/model.gguf
url = "https://example.org/model.gguf"   # https only, fetched on the host
sha256 = "<64 lower-case hex digits>"    # checked before boot

[[step]]
name = "reach login"
wait_for = "login:"
timeout_s = 180              # default 30, times the TCG factor without KVM

[[step]]
name = "os-release"
run = ". /etc/os-release; echo \"$NAME\""
expect_stdout = "^AtenIA OS$"
```

Every step has a `name` (unique), an optional `timeout_s`, and exactly one of:

| Key | What the step does |
|---|---|
| `wait_for = "<regex>"` | Waits until the pattern matches console output that arrived after the previous step. `^` and `$` match at line starts and ends. |
| `run = "<command>"` | Runs the command as root with `bash` in the guest; checks `expect_exit` (default `0`), and `expect_stdout` / `expect_stderr` if given. At most 2048 bytes. |
| `screenshot = "<name>"` | Saves the screen as `screenshots/<name>.png` (QMP `screendump`). `compare` and `tolerance` are refused until T035 implements them. |
| `copy_out = "/guest/path"` | Copies a guest file to `files/guest/path`. |
| `keys = ["<chord>", ...]` | Presses keys on the guest's keyboard, chord after chord (QMP `send-key`, 150 ms apart). A chord is QEMU key codes (`qcode`) joined by `-`, as QEMU's `sendkey` writes them: `"a"`, `"shift-a"`, `"ret"`, `"tab"`, `"ctrl-alt-t"`. At most 256 chords of at most 4 keys; QEMU refuses an unknown code and the step fails. The keys go to whatever has the keyboard focus: check the effect with a `run` step. |
| `reboot = true` | Saves the journal, then runs `systemctl reboot`. Follow it with a `wait_for` for the login. |
| `poweroff = true` | Saves the journal, presses the ACPI power button and waits for QEMU to exit. Only as the last step. |

How the patterns match:

* `expect_stdout` and `expect_stderr` match the whole output with one
  trailing newline removed: `^0$` matches `0\n` but not `10\n` or `0\n0\n`.
  Put `(?m)` at the start to match line by line.
* `wait_for` matches the console text after terminal control sequences are
  removed (colours, cursor movement, and the OSC 3008 context sequences
  systemd 262 wraps around logins, prompts and commands, issue #19) and with
  carriage returns dropped. `serial.log` keeps the raw bytes.
* Regular expressions use the Rust `regex` syntax.

Unknown keys, a step with no kind or two, keys of another kind, patterns that
do not compile and values out of range are errors when the file is loaded,
before any VM starts, so a typo cannot silently weaken a test.

## How it works

* **QEMU** runs headless (`-display none` with a `virtio-vga` device, so
  screenshots work and the guest's compositor has a virtio-gpu output), q35, `-nodefaults`, KVM with `-cpu host` or TCG with `-cpu max`. An
  ISO is a read-only CD-ROM; a disk image is opened with `snapshot=on`, so the
  base image is never modified. The network is QEMU user networking with
  `restrict=on`: the guest gets an address by DHCP but cannot reach the host
  or the Internet. A virtio RNG feeds the guest's entropy.
* **Served files** (`[[vm.serve]]`): before boot the harness downloads each
  file with `curl` (HTTPS only, redirects to HTTPS only) into
  `<out-dir>/.serve-cache/<sha256>`, checks its SHA-256 and fails the
  scenario before boot if it differs; a cached file with the right digest is
  not fetched again. QEMU forwards `10.0.2.100:80` in the guest to
  `atenia-vmtest serve-http`, which it starts for each connection and which
  answers `GET /<name>` with the file and anything else with 404 or 405.
  `restrict=on` does not apply to explicit forwarding rules, so this address
  is all the guest can reach. Large test inputs (the model of
  `scenarios/llm.toml`) stay out of the repository and the image this way.
* **Sockets**: the harness listens on two UNIX sockets in a private temporary
  directory and QEMU connects to both when it starts, the serial console and
  QMP, so no console output is lost before the harness is connected.
* **Commands** (`run`, `copy_out`, the journal): the image must log root in
  on `ttyS0` (a test image, [ADR-0017](../../docs/adr/0017-live-medium-login.md)).
  Before the first command the harness sends one setup line that turns off
  echo, line editing, prompts and kernel messages on the console
  (`dmesg -n 1`; the boot messages before it are in `serial.log`). The line
  is sent again every 2 seconds until the shell answers, because `login`
  flushes what was typed while it started the shell. Each command then
  travels base64-encoded on one line, runs with its output in files under
  `/run/atenia-vmtest`, and comes back as one frame with the exit status and
  both outputs in base64, between markers that are never typed literally and
  carry a random value of the run. If the console shows a login prompt
  instead, the harness fails and says the image is not a test image.
* A `run` step that times out leaves the command running; before saving the
  journal the harness interrupts it with Ctrl-C and sets the shell up again.

## Tests of the harness

`cargo test -p atenia-vmtest` (part of `scripts/dev.sh check`) needs no VM:

* unit tests of the scenario checks, the escape-sequence filter, the command
  protocol, the QMP client (against a fake QEMU) and the QEMU command line;
* `harness/tests/fake_guest.rs`: every step kind and failure path against a
  fake guest that speaks the protocol on a socket pair, including the failure
  message of a broken expectation, a hung command, a lost setup line and a
  console that closes;
* `harness/tests/serial_fixture.rs`: a cut of a real serial log of the T006
  ISO, with its OSC 3008 sequences, matched as plain text (issue #19);
* `harness/tests/scenario_files.rs`: every file in `scenarios/` and
  `fixtures/` loads.

`fixtures/boot-smoke-broken.toml` boots the ISO with a wrong `os-release`
expectation and must fail at that step:

```sh
scripts/dev.sh vm tests/vm/fixtures/boot-smoke-broken.toml   # exits 1
```

## Limits

* Screenshot comparison (`compare`, `tolerance`) is not implemented; T035
  adds it with the desktop tests.
* A `run` command is at most 2048 bytes; longer logic belongs in a script in
  the image.
* Kernel messages are off on the console after the first command; read them
  in the journal.
* `scripts/dev.sh check` does not boot a VM (it has no ISO). CI on `main`
  (`.github/workflows/main.yml`) builds the ISO and runs every scenario with
  KVM on each push to `main` and every night; a failing scenario fails the
  run, and the results above are uploaded as an artifact kept 3 days (see
  [tools/dev-container/README.md](../../tools/dev-container/README.md#in-ci)).
