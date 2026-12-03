# atenia-llm: the local model

**Pre-alpha.** atenia-llm runs llama.cpp's HTTP server (`llama-server`) with a
GGUF model from the catalog, on a UNIX socket only the group `atenia-llm` can
reach (ADR-0007). This page says how it is installed, how a model is pulled,
what is configurable and what the service refuses. Installed as
`/usr/share/doc/atenia/llm.md`.

## Packages and files

| Package | What |
| --- | --- |
| `atenia-llama-server` | `/usr/lib/atenia/llama-server`, CPU build for x86-64 with AVX2, FMA, F16C and BMI2. The default. |
| `atenia-llama-server-vulkan` | The same server with the Vulkan backend (AMD, Intel, NVIDIA). Replaces `atenia-llama-server` and adds the GPU drop-in below. |
| `atenia-llama-server-cuda` | The CUDA backend for NVIDIA. Replaces `atenia-llama-server`. Built only on request and **not yet built or tested by the project** (packaging/README.md). |
| `atenia-llm` | The helper, the units, the catalog, the system user and this page. Needs one of the three above, as an optional dependency for a packaging reason (packaging/arch/atenia/PKGBUILD); the ISO installs `atenia-llama-server`. |

All three llama.cpp packages are built from release **v1.1.0**
(commit `074f1f3f730c`), whose source tarball is pinned by SHA-256 in the
PKGBUILDs. Only `llama-server` is built, without the web UI, the HTTPS
client, the `llama-connect` tunnel or subprocess support. The packages and the
binary path are AtenIA's own, not Arch's `llama-cpp` and
`/usr/bin/llama-server`: atenia-llm runs only `/usr/lib/atenia/llama-server`,
and installing Arch's package changes nothing for it.

| Path | What |
| --- | --- |
| `/usr/lib/atenia/atenia-llm-helper` | Runs for the units: `launch`, `pull <model>:<licence>`, `tier [--json]`. |
| `/usr/lib/systemd/system/atenia-llm.service` | The model service. |
| `/usr/lib/systemd/system/atenia-llm-pull@.service` | One download. |
| `/usr/lib/systemd/system/atenia-llm.service.d/50-gpu.conf` | Shipped by the GPU builds only: opens the GPU device nodes (see below). |
| `/usr/lib/sysusers.d/atenia-llm.conf` | The system user and group `atenia-llm`. |
| `/usr/share/polkit-1/rules.d/50-atenia-llm-pull.rules` | Lets group members in an active local session start a download. |
| `/usr/share/atenia/models/catalog.toml` | The vendor catalog. |
| `/etc/atenia/models/catalog.toml` | The administrator's catalog layer (optional). |
| `/usr/share/atenia/llm.toml`, `/etc/atenia/llm.toml` | Configuration, vendor and administrator layers. |
| `/var/lib/atenia-llm/models/` | Verified model files (`0700`, owned by `atenia-llm`). |
| `/var/lib/atenia-llm/downloads/` | Locks and partial downloads, never loaded. |
| `/run/atenia-llm/llm.sock` | The socket: directory `0750`, socket `0660`, both `atenia-llm:atenia-llm`. |

## Using it

```sh
# 1. Let a person use the model (log in again afterwards).
usermod -aG atenia-llm <name>

# 2. See the machine's tier and which llama.cpp build fits it.
/usr/lib/atenia/atenia-llm-helper tier

# 3. Pull a model, naming the licence you accept (the catalog's SPDX ID).
systemctl start atenia-llm-pull@qwen3-1.7b-q8_0:Apache-2.0.service

# 4. Select it and start the service.
printf 'model = "qwen3-1.7b-q8_0"\n' >>/etc/atenia/llm.toml
systemctl enable --now atenia-llm.service

# 5. Ask it something (any member of atenia-llm).
curl --unix-socket /run/atenia-llm/llm.sock http://localhost/v1/chat/completions \
    -H 'Content-Type: application/json' \
    -d '{"messages":[{"role":"user","content":"Hello"}],"max_tokens":32}'
```

`atenia-ctl model tier` does step 2, `atenia-ctl model pull <ID> --accept-licence
<SPDX-ID>` step 3 (it checks the model and the licence against the catalog,
then starts the same unit), and `atenia-ctl model status` shows the service,
the tier, the selected model and which catalog models are downloaded. Step 4
stays a change to `/etc/atenia/llm.toml`; see `docs/reference/atenia-ctl.md`.

The service does not start (`ConditionDirectoryNotEmpty=`) until the models
directory has a file, and it fails with a message in the journal
(`journalctl -u atenia-llm`) when no model is selected: the catalog has no
default per tier until the T018 benchmark sets them.

## Hardware tiers

`atenia-llm-helper tier` reads `MemTotal` (`/proc/meminfo`), the physical
cores and the flags of `/proc/cpuinfo`, and each DRM card with a PCI display
class under `/sys/class/drm`. GPU memory comes from `mem_info_vram_total`
(`amdgpu`) or from `nvidia-smi` (NVIDIA's driver puts none in sysfs). A GPU
whose memory is not known (Intel, NVIDIA without `nvidia-smi`, `nouveau`)
counts as having none, which can only place a machine lower. An AMD APU's
reported memory is the part of system memory set aside for it.

The tier is the highest whose every requirement the machine meets, from the
`[tier.*]` tables of the catalog (shipped values, a hypothesis until T018
measures them):

| Tier | Cores | `MemTotal` | GPU memory | CPU flags |
| --- | --- | --- | --- | --- |
| minimum | 4 | 7372 MiB (8 GiB less 10 %) | none | avx2, fma, f16c, bmi2 |
| recommended | 6 | 14745 MiB (16 GiB) | 7372 MiB (8 GiB) | the same |
| comfortable | 8 | 29491 MiB (32 GiB) | 11059 MiB (12 GiB) | the same |

Below the minimum there is no tier, and the tier picks no default model.
The suggested package is `atenia-llama-server-vulkan` or `atenia-llama-server-cuda` only when the
tier counts the GPU (recommended and up).

## The catalog

Only models in the catalog can be pulled or served. The vendor file lists
eight Apache-2.0 models from their authors' Hugging Face repositories, each
pinned to a commit, with the size and SHA-256 of the file at that commit.
The administrator can add models or change fields in
`/etc/atenia/models/catalog.toml`; there is no user layer.

```toml
schema = 1

[tier.minimum]           # also recommended, comfortable: all three required
min_cores = 4
min_ram_mib = 7372
min_vram_mib = 0
cpu_flags = ["avx2", "fma", "f16c", "bmi2"]

# The ID is quoted when it holds a dot.
[model."qwen3-1.7b-q8_0"]
name = "Qwen3 1.7B, Q8_0"                # printable text
publisher = "Qwen (Alibaba Cloud)"
tiers = ["minimum"]                      # tiers it is a candidate for
default_for = []                         # set from T018; one model per tier
licence = "Apache-2.0"                   # SPDX ID the person must name
licence_url = "https://huggingface.co/.../LICENSE"
url = "https://huggingface.co/<repo>/resolve/<commit>/<file>"   # https only
file = "Qwen3-1.7B-Q8_0.gguf"            # plain name ending in .gguf, unique
size = 1834426016                        # bytes
sha256 = "061b54da..."                   # 64 lower-case hex digits
```

Model IDs are 1 to 64 of `a-z`, `0-9`, `.`, `_` and `-`, starting with a
letter or digit. A catalog with any invalid field is refused as a whole.

## Pulling a model

`atenia-llm-pull@<model>:<licence>.service` runs `atenia-llm-helper pull`
as the user `atenia-llm`. It:

1. refuses unless `<licence>` is exactly the catalog's licence of `<model>`;
   the refusal names the right unit, so the person sees what they accept;
2. takes a lock per model (one pull of a model at a time);
3. keeps a file already in place with the catalog's size and SHA-256;
4. downloads to `downloads/<file>.partial` (new, `0600`, never through a
   symbolic link), hashing as it writes and stopping as soon as the data
   exceeds the catalog's size; HTTPS with the system CA store, redirects
   only to HTTPS (at most 8), 30 s to connect, 60 s of silence at most;
5. moves the file into `models/` only with exactly the catalog's size and
   SHA-256, after syncing it.

What the tests show of the HTTPS path, and what they do not:

- On the host (`crates/atenia-models/tests/https.rs`), against local TLS
  servers with a CA made for each test: the client sends SNI and ALPN
  `http/1.1`, refuses a certificate from an untrusted CA, for another name
  or expired, follows a redirect to another host and a relative one, and
  refuses a redirect to `http://` without connecting to it.
- In the VM (`tests/vm/scenarios/llm.toml`), through the real unit: a pull
  from a local HTTPS server is refused until the test CA is added to the
  system store with `update-ca-trust`, then follows a 302 to a second host
  and is verified. The two names resolve through the system resolver from
  `/etc/hosts`.
- **Not tested:** a download from Hugging Face itself, its real redirect
  chain to its CDN, and a DNS query to a server on the network from inside
  the unit (under `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`). The
  VM's model pulls use the plain-HTTP mirror.

On any failure, and when the unit is stopped, the partial file is removed:
**nothing partial or unverified is left in `models/`**, and the journal says
why (for a wrong checksum, both digests).

The unit has the network (link-local and multicast addresses denied), runs
with the same hardening as the service otherwise, and has 6 hours before
systemd stops it.

Members of `atenia-llm` in an active local session can start these units
without a password (the polkit rule); anyone else needs an administrator.
polkit counts a session as local only when it is on a seat (a graphical or
virtual-terminal login); a session without one, such as `ssh` or
`machinectl shell`, needs an administrator too. Only `start` is granted:
stopping a download needs an administrator.

## Configuration: `llm.toml`

| Key | Default | Meaning |
| --- | --- | --- |
| `model` | none | Catalog ID of the model to serve; without it, the catalog's default for the tier. |
| `ctx_size` | `4096` | Tokens of context per slot (256 to 1048576). |
| `parallel` | `1` | Slots: requests served at the same time (1 to 64). The server's total context is `ctx_size * parallel`. |
| `threads` | `0` | CPU threads; `0` lets llama-server choose (at most 1024). |
| `[pull] mirror` | none | `http://` or `https://` base URL: files are fetched from `<mirror>/<file>`. The catalog's size and SHA-256 still decide; over `http://`, the network sees which model is fetched. |

Unknown keys are errors.

## What the service runs, and refuses

`atenia-llm-helper launch` checks that the selected model's file is a
regular file (not a link) of the catalog's size owned by `atenia-llm`, then
replaces itself with:

```text
/usr/lib/atenia/llama-server --model <file> --alias <id> --host /run/atenia-llm/llm.sock
  --ctx-size <ctx_size * parallel> --parallel <parallel>
  --no-slots --no-ui --no-cache-prompt --cache-ram 0
  --slot-prompt-similarity 0 --sleep-idle-seconds -1 --jinja --offline
  [--threads <threads>]
```

with an environment of `PATH`, `LANG`, `HOME` and `XDG_CONFIG_HOME` and
`XDG_CACHE_HOME` pointing at a path that does not exist, and with
`/etc/llama.cpp` hidden, so no `config.ini` or `LLAMA_ARG_*` variable can add
options. As a result (threat model C53, C54):

* no TCP port, and no network at all (`PrivateNetwork=yes`, only `AF_UNIX`);
* `GET /slots`, `GET /metrics`, `POST /props` and slot save and restore are
  refused (`--metrics`, `--props` and `--slot-save-path` are never passed);
* no built-in tools, agent, MCP proxy or chat app;
* by default no request reuses another's cached prompt, there is no prompt
  cache shared between slots, and slots are not chosen by prompt similarity.

`GET /props` stays readable to every member: llama-server has no option to
turn it off. It shows the model path, chat template and slot count, not
request content.

**What remains (threat model R18).** The model is shared by everyone in the
group. A member can still ask, in their own request, for cached-prompt reuse
(`cache_prompt`, `n_cache_reuse`) on a chosen slot (`id_slot`); the response's
`timings.cache_n` then says how many leading tokens matched what that slot
processed last, which can reveal the beginning of another member's prompt
token by token. Every member can also slow the others down and see when the
model is busy. Keep the group to people who may see each other's use of the
model. A proxy that strips those fields is an open decision (issue #36).

## The service's sandbox

The unit runs as `atenia-llm` with no capabilities, `ProtectSystem=strict`,
`ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`,
`PrivateNetwork=yes`, `MemoryDenyWriteExecute=yes`, the `@system-service`
system call set without `@privileged` and `@resources`, and no core dumps.

The GPU builds add `50-gpu.conf`, which sets `PrivateDevices=no` with
`DevicePolicy=closed` and allows only the DRM nodes and NVIDIA's nodes, adds
the group `render`, and sets `MemoryDenyWriteExecute=no`, which the GPU
drivers' just-in-time code needs. The GPU path has not been tested in a VM:
the VM scenario covers the CPU build.

## Tests

* `cargo test -p atenia-models`: catalog validation, tiers on captures of
  real machines (`crates/atenia-models/tests/fixtures/hardware/`), pulls
  against a local HTTP server (wrong checksum, wrong size, redirects,
  licence, lock, interruption), and the server's command line.
* `scripts/dev.sh vm tests/vm/scenarios/llm.toml`: the CPU build in a VM,
  with the smallest catalog model: a wrong checksum leaves nothing, a pull
  succeeds, a completion is answered, and the refusals above hold; a member
  on a VT of seat0 starts a pull without a password, a non-member there and
  a member outside a seat session cannot.
