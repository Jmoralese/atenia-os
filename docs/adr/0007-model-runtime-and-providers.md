---
status: accepted
date: 2026-11-28
decision-makers: architect agent (reviewed in the T002 pull request; security review required)
---

# ADR-0007: llama.cpp server for the local model, two provider adapter families, a deterministic routing policy

## Context and Problem Statement

A small local model handles everyday work; a remote model that each person
connects handles the rest (OVERVIEW §5). We must choose the local runtime, how
remote providers are spoken to, where API keys live, and how `atenia-routerd`
decides, for each call, which model receives which data.

## Decision Drivers

* **Privacy by construction**: a person can guarantee that nothing leaves the
  machine (local-only), and private data never leaves silently in any mode.
* **Works without a GPU and without a local model** (OVERVIEW §5).
* **Few adapters, broad coverage** of providers and self-hosted servers.
* **Testable without real keys**: recorded fixtures and a mock provider.
* **Every routing decision is explainable** after the fact (trace).
* **Secrets never in plain text** on disk, in logs or in traces.

## Considered Options

Local runtime:

* R1. llama.cpp `llama-server`
* R2. Ollama
* R3. vLLM
* R4. An in-process Rust runtime (for example mistral.rs or candle)

Remote access:

* A1. Two native adapter families: OpenAI-compatible Chat Completions and the
  Anthropic Messages API
* A2. OpenAI-compatible only, reaching other providers through a gateway
  (for example LiteLLM)
* A3. One native adapter per provider

## Decision Outcome

Chosen options: **R1 (llama-server)** and **A1 (two adapter families)**, with the
routing policy below.

### Local runtime: `atenia-llm`

* Package llama.cpp's `llama-server`, pinned to an exact upstream release
  (llama.cpp is MIT-licensed [llama-licence]; the newest release when this ADR
  was written was `v1.1.0`, 2026-11-26). CPU and Vulkan builds; CUDA as an
  optional package (T016).
* System service `atenia-llm.service`, running as the static system user
  `atenia-llm` (`sysusers.d`). It listens **only on a UNIX socket**:
  `--host /run/atenia-llm/llm.sock`. llama-server accepts "UNIX socket paths
  ending in .sock" for `--host` [llama-server]. The unit sets
  `PrivateNetwork=yes`, so the runtime has no TCP stack at all, plus the usual
  hardening and `DeviceAllow=` only for the GPU device nodes it needs.
* Access to the socket is by file permission: `RuntimeDirectory=atenia-llm`
  with `Group=atenia-llm`, `RuntimeDirectoryMode=0750` and `UMask=0007`, so the
  socket is `0660` and only the group can reach it. The state directory is
  private: `StateDirectory=atenia-llm` with `StateDirectoryMode=0700` (systemd's
  default would be `0755` [sd-exec]); the download unit writes models with
  `UMask=0077`. People allowed to use the local model
  are members of that group (the installer adds the first user). No API key is
  configured, because the socket is not reachable from the network and the
  sandboxed tools cannot see `/run` (ADR-0006).
* llama-server's own `--tools` and `--agent` options stay **off**: upstream warns
  they expose "file read/write over the API" and must not be enabled in untrusted
  environments [llama-server]. AtenIA's tools go through capd, never through the
  runtime.
* Tool calling uses the server's OpenAI-compatible endpoint with Jinja chat
  templates (`--jinja`, enabled by default upstream) [llama-server]. On the
  Comfortable tier, the server's router mode (`--models-dir`, `--models-max`)
  can hold a fast and a good model at once.
* Models are GGUF files in `/var/lib/atenia-llm/models/`, listed in
  `/usr/share/atenia/models/catalog.toml` with source URL, licence and SHA-256.
  Downloading is a separate oneshot unit (`atenia-llm-pull@<model>.service`) that
  has network access, verifies the checksum before moving the file into place,
  and requires the person to accept the model licence explicitly (T016).
* The hardware tier is detected from RAM, GPU vendor and VRAM; the default model
  per tier is chosen by the T018 benchmark, never by reputation.

### Provider adapters in `atenia-routerd`

| Adapter | Wire API | Covers |
|---|---|---|
| `openai-compatible` | `POST /v1/chat/completions` with tools and streaming | OpenAI and the many providers and self-hosted servers that implement the same API, including vLLM, Ollama's compatibility endpoint and llama-server |
| `anthropic` | `POST /v1/messages` with tool use and streaming | Anthropic's API |
| `local` | `openai-compatible` over `/run/atenia-llm/llm.sock` | `atenia-llm` |
| `mock` | scripted responses | tests (T014, T015) |

* Each adapter is written against a **pinned API version** and recorded
  fixtures. The Anthropic adapter sends the `anthropic-version` header with the
  version it was tested against (currently `2026-10-21` [anthropic-versioning]).
  There is no official Anthropic SDK for Rust, so the adapter is a thin, typed
  HTTP client.
* Adapters only send fields the pinned version accepts. For example, Anthropic
  API version `2026-10-21` rejects `temperature`, `top_p` and `top_k` on every
  model, so deterministic tests rely on the mock provider and on recorded
  fixtures, not on sampling settings.
* OpenAI's newer Responses API is not an adapter in 0.1: Chat Completions is the
  interface self-hosted servers implement, and one OpenAI-style adapter is
  enough to start.
* Provider definitions live in TOML (vendor `/usr/share/atenia/providers/`,
  user `$XDG_CONFIG_HOME/atenia/providers/`): adapter, base URL, models, and a
  **dated** price table used for the money budget. Costs shown to the person are
  labelled as estimates.

### Secrets

* `atenia-ctl provider add` reads the key from standard input, never from an
  argument, and stores it encrypted with `systemd-creds --user encrypt`
  (systemd 256 or later), which binds the credential to the user and the machine
  [systemd-creds]. The file is `$XDG_CONFIG_HOME/atenia/credentials/<provider>.cred`.
* `atenia-routerd` decrypts a key only when it makes a call, keeps it in memory
  in a type that zeroizes on drop and redacts itself in `Debug`, and never logs
  it, puts it in a trace or sends it to any host other than that provider's.
* **No core dumps of routerd**, which hold decrypted keys and prompts: routerd
  calls `prctl(PR_SET_DUMPABLE, 0)` before it decrypts anything (the dumpable
  attribute "determines whether core dumps are produced" [pr-dumpable]), and its
  unit sets `LimitCORE=0`, below which systemd-coredump stores nothing (its
  source is cited in ADR-0004). Task units cannot read stored core dumps in any case
  (ADR-0004, minimal system view).
* The Secret Service API is a possible second backend later; it is not needed
  for 0.1 and does not work on servers without a desktop session.

### Outbound connections

`atenia-routerd` connects only to the base URLs of configured providers, over
HTTPS, plus the local socket. The allow-list is built from configuration at
start and on reload. Under `local-only` it opens no outbound connection at all.

### Routing policy

Inputs per call: task class (from the plan: classify, extract, summarise, draft,
plan, tool-use, ...), the **confidentiality** of the request's content
(`public` or `private`, from ADR-0012, computed by taskd), the person's privacy
mode, the grant's `model.remote` scope, and the health of the local runtime.

Privacy modes:

* **`local-only`**: never remote. If the local model is missing or fails, the
  call fails with a clear error.
* **`prefer-local`** (proposed default): local first. Escalate to remote only
  if the local result fails its self-check, the grant allows remote, and the
  request contains no `private` content. If it contains `private` content,
  escalation becomes a **decision** ("Send this task's content to
  <provider>?"), never a silent fallback.
* **`prefer-remote`**: remote for task classes the vendor table marks as
  remote-preferred (planning, long drafting), local for the rest; `private`
  content may go remote, and each such call is recorded.

A local **self-check** fails when the output does not parse or validate against
the expected schema after one retry, when the model declines, or when a
class-specific verifier rejects it (thresholds come from the T018 benchmark).

The policy is a **deterministic, ordered rule table** in code (first match wins),
so that it can be tested exhaustively. Every call yields a `RoutingDecision`
record: call ID, task ID, mode, the rule that matched, the inputs that decided it
(as labels, not content), provider and model chosen, whether it escalated and
why, tokens and estimated cost. It goes to the task trace and, without content,
to the journal.

### Consequences

* Good, because the local runtime has no network interface and no API exposed
  beyond a permission-controlled socket.
* Good, because two adapter families cover nearly every provider and every
  self-hosted server people use.
* Good, because private data can only leave the machine under `prefer-remote`
  or through an explicit decision.
* Good, because keys are encrypted at rest with a mechanism the system already
  has.
* Bad, because provider APIs change; each adapter needs maintenance and new
  fixtures when its pinned version moves.
* Bad, because UNIX-socket access by group means every member of `atenia-llm` can
  use the local model; it is a shared resource on multi-user machines.
* Bad, because the self-check cannot detect every wrong answer; it catches
  malformed output and explicit refusals, and the rest depends on measured
  thresholds.

### Confirmation

* T015: adapter tests against recorded HTTP fixtures (no real keys); policy tests
  prove `local-only` never calls remote and `private` content never leaves under
  `prefer-local` without a decision; a test proves keys do not appear in logs or
  traces; a crash of routerd (`SIGSEGV` sent in a VM test) leaves no core dump.
* T016: `/var/lib/atenia-llm` is `0700` and `/run/atenia-llm` `0750`; a user
  outside the group `atenia-llm` cannot connect to the socket.
* T016: VM scenario where a tiny catalog model answers over the socket; a wrong
  checksum aborts the download and leaves no partial file.
* T018: benchmark with method, hardware and date.

## Pros and Cons of the Options

### R1. llama.cpp `llama-server`

* Good, because it runs on CPU, CUDA and Vulkan, supports GGUF quantizations,
  tool calling and UNIX sockets, and is MIT-licensed.
* Bad, because it moves fast; we pin a release and update deliberately.

### R2. Ollama

* Good, because it is very easy to use and popular.
* Bad, because it adds its own model registry and daemon conventions on top of
  llama.cpp, which duplicates what our catalog, checksums and units already do.

### R3. vLLM

* Good, because it has excellent GPU throughput for many concurrent requests.
* Bad, because it targets data-centre GPUs and a Python stack, not 8 GB
  CPU-only machines.

### R4. In-process Rust runtime

* Good, because there is one process less and no IPC.
* Bad, because model crashes or memory spikes would take routerd down, and the
  GPU backends are less mature than llama.cpp's.

### A1. Two adapter families

* Good, because of broad coverage with little code.
* Bad, because provider-specific features outside these APIs are not available.

### A2. OpenAI-compatible only, plus a gateway

* Good, because there would be one adapter.
* Bad, because a gateway is one more service that sees every key and every
  prompt, and Anthropic's tool-use semantics are lost in translation.

### A3. One adapter per provider

* Good, because each would be exact.
* Bad, because the maintenance cost grows with every provider.

## Decision for Javier

**Default privacy mode for new installations.** Options: `local-only`,
`prefer-local` (recommended: useful out of the box, and private data never leaves
without a decision), `prefer-remote`. Reversible: yes, it is a setting; the
first-boot assistant (T037) shows it. This ADR assumes `prefer-local` until
Javier decides.

## More Information

Sources (retrieved 2026-11-28):

* [llama-server] llama.cpp `tools/server/README.md` (`--host` UNIX sockets,
  `--api-key`, `--jinja`, router mode, warnings on `--tools`/`--agent`):
  <https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md>
* [llama-licence] <https://github.com/ggml-org/llama.cpp/blob/master/LICENSE>
* [anthropic-versioning] Anthropic API versioning:
  <https://platform.claude.com/docs/en/api/versioning>; Messages API:
  <https://platform.claude.com/docs/en/api/messages>
* OpenAI Chat Completions API reference:
  <https://platform.openai.com/docs/api-reference/chat>
* [systemd-creds] `systemd-creds(1)` (`--user` added in version 256; host and
  TPM2 keys): <https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html>
* [pr-dumpable] `PR_SET_DUMPABLE(2const)`:
  <https://man7.org/linux/man-pages/man2/PR_SET_DUMPABLE.2const.html>
* [sd-exec] `systemd.exec(5)` (`RuntimeDirectoryMode=`, `StateDirectoryMode=`
  "Defaults to 0755"; `UMask=`; `LimitCORE=`):
  <https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html>

**To verify in T016:** whether llama-server creates its socket honouring the
unit's `UMask=` (otherwise the unit adjusts permissions after start), and the
polkit rule that lets an active local session start `atenia-llm-pull@.service`.
