# Configuration, logging and credentials

How every AtenIA OS component reads its configuration, where it logs and where
it gets its secrets. The code is in `crates/atenia-common`.

Status: pre-alpha. This page describes the shared mechanism every component
uses; atenia-routerd ([routerd](#routerd)), atenia-taskd
([taskd.toml](#taskdtoml)) and atenia-memd ([memd.toml](#memdtoml)) read
their configuration this way.

## Configuration layers

A component's configuration `<name>` (for example `taskd`) is read from up to
three TOML files. Each one is optional; later layers override earlier ones.

| Layer | File | Who writes it |
|---|---|---|
| vendor | `/usr/share/atenia/<name>.toml` | packages; do not edit |
| admin | `/etc/atenia/<name>.toml` | the administrator |
| user | `$XDG_CONFIG_HOME/atenia/<name>.toml` | the person (only for components that run as the person; system services read the first two layers) |

Merging works key by key:

* tables are merged recursively, so an override file only needs the keys it
  changes;
* any other value (string, number, boolean, date, array) replaces the earlier
  one whole. Arrays are not concatenated: to add an entry to a vendor list,
  repeat the whole list.

A missing file is skipped. A file that exists but cannot be read, is not UTF-8
or is not valid TOML is an error, and so is a value the component does not
accept. Errors name the file:

```
/etc/atenia/taskd.toml:3:11: string values must be quoted, expected literal string
/home/person/.config/atenia/taskd.toml: key `limits.max_tasks`: invalid type: string "many", expected u32
key `name`: missing field `name` (searched /usr/share/atenia/taskd.toml, /etc/atenia/taskd.toml, /home/person/.config/atenia/taskd.toml)
```

The exact message after the key comes from the TOML parser or from the
component's types and may change between versions.

Configuration files never hold secrets; see [Credentials](#credentials).

### Configuration directories

Some configurations are a set of files rather than one file: one file per
provider, per tool manifest and so on. A component reads the directory
`<subdir>` of each layer (`/usr/share/atenia/<subdir>/`,
`/etc/atenia/<subdir>/`, `$XDG_CONFIG_HOME/atenia/<subdir>/`) with the rules
systemd uses for drop-in directories (`systemd.unit(5)`):

* each `<name>.toml` is one entry, named `<name>`;
* a file in a higher layer replaces the lower layers' file of the same name
  whole; files of a directory are never merged key by key;
* an empty file, or a symbolic link to `/dev/null`, masks the name: neither it
  nor any lower layer's file of that name is used;
* a missing directory is empty; names starting with `.` and names not ending
  in `.toml` are ignored; a `.toml` entry that is neither a file nor a
  symbolic link to one is an error.

## taskd.toml

atenia-taskd runs as the person, so it reads all three layers. Every key is
optional; an unknown key or a value outside its range stops taskd at start-up
with an error that names the file.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `trace_limit_bytes` | integer | `268435456` (256 MiB) | Most bytes of trace (and, with T013, context) one task may store; at least `65536`. A task that would pass it ends as `failed` with reason `trace_limit` (ADR-0015 §7, ADR-0016). |
| `export_stall_timeout_ms` | integer | `30000` | How long `Task1.ExportTrace` waits for a reader that makes no room before it closes the descriptor; at least `1`. |
| `planning.memory_max_bytes` | integer | `1073741824` (1 GiB) | `MemoryMax=` of a planning task's slice (`MemoryHigh=` is 90 % of it); at least `67108864` (64 MiB). A task that passes it ends as `failed` with reason `oom`. |
| `planning.cpu_quota_percent` | integer | `100` | `CPUQuota=` of the slice, in percent of one CPU; at least `1`. |
| `planning.tasks_max` | integer | `64` | `TasksMax=` of the slice: processes and threads of the task together; at least `1`. |
| `planning.wall_seconds` | integer | `600` | `RuntimeMaxSec=` of a planning task's agent service; at least `1`. A task that reaches it ends as `timed_out` with reason `wall_time_exceeded`. |

The `[planning]` limits apply while a task plans, before a grant gives it a
budget (ADR-0004); a running task's units take the grant's budget instead.
Each task runs in `app-atenia-task-<id>.slice`, which `systemctl --user status`
shows with these limits.

```toml
# ~/.config/atenia/taskd.toml
trace_limit_bytes = 67108864

[planning]
memory_max_bytes = 536870912
wall_seconds = 300
```

taskd keeps its store in `$XDG_STATE_HOME/atenia/tasks.sqlite` (directory
`0700`, file `0600`). Its logs carry task and decision IDs, states and sizes,
never a request, a title, a trace payload or a decision's arguments, at any
level.

## memd.toml

atenia-memd, the personal memory ([memd.md](memd.md)), runs as the person, so
it reads all three layers. Every key is optional; an unknown key or a value
outside its range stops memd at start-up with an error that names the file.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `embeddings.socket` | string | `/run/atenia-llm/llm.sock` | The UNIX socket of the local model (atenia-llm), which serves `POST /v1/embeddings`; an absolute path. Only a UNIX socket can be named: memd has no network client. |
| `embeddings.model` | string | `""` | The model name sent with each request (at most 128 ASCII letters, digits, `.`, `_`, `-`, `:`, `/`); empty sends none, and the server answers with the model it serves. |
| `embeddings.timeout_ms` | integer | `10000` | How long one embeddings request may take; `1` to `600000`. |

```toml
# /etc/atenia/memd.toml
[embeddings]
socket = "/run/atenia-llm/llm.sock"
timeout_ms = 30000
```

memd keeps its store in `$XDG_DATA_HOME/atenia/memory/memory.sqlite`
(directory `0700`, file `0600`). Its logs carry fact, entity and task IDs,
counts and sizes, never a fact's text, an entity's name, a source, a kind or a
query, at any level.

## Directories

The system-wide paths shared by every component follow the FHS:
`/usr/share/atenia` (vendor defaults), `/etc/atenia` (administrator
configuration) and `/usr/lib/atenia` (private helpers).

There is no shared state or runtime directory. Each system service has its
own, declared in its unit with `StateDirectory=` and `RuntimeDirectory=`, for
example `/var/lib/atenia-capd` for the capability service and
`/run/atenia-llm` for the local model runtime (see
[docs/architecture/OVERVIEW.md](../architecture/OVERVIEW.md) §4). systemd
creates them with the mode the unit sets and passes their paths to the service
in `$STATE_DIRECTORY` and `$RUNTIME_DIRECTORY` (`systemd.exec(5)`). When the
variable is missing, for example because the unit lacks the directive, the
shared code returns an error that names both the variable and the directive.

Per-person paths follow the XDG Base Directory Specification. A variable that
is unset, empty or not an absolute path falls back as the specification says:

| Variable | Fallback | AtenIA directory |
|---|---|---|
| `XDG_CONFIG_HOME` | `$HOME/.config` | `$XDG_CONFIG_HOME/atenia` |
| `XDG_DATA_HOME` | `$HOME/.local/share` | `$XDG_DATA_HOME/atenia` |
| `XDG_STATE_HOME` | `$HOME/.local/state` | `$XDG_STATE_HOME/atenia` |
| `XDG_CACHE_HOME` | `$HOME/.cache` | `$XDG_CACHE_HOME/atenia` |
| `XDG_RUNTIME_DIR` | none (the specification defines none) | `$XDG_RUNTIME_DIR/atenia` |

A component that needs the runtime directory fails with a clear error when
`XDG_RUNTIME_DIR` is not set. `XDG_CONFIG_DIRS` and `XDG_DATA_DIRS` are not
used: the system layers are the FHS directories above.

## routerd

atenia-routerd (ADR-0007) runs as the person and reads three layers.

`routerd.toml`:

| Key | Default | Meaning |
|---|---|---|
| `privacy_mode` | `"prefer-local"` | The mode until the person sets one with `Router1.SetPrivacyMode`, which routerd keeps in `$XDG_STATE_HOME/atenia/routerd/privacy-mode`. |
| `remote_preferred` | `["plan", "draft"]` | The task classes `prefer-remote` sends to the remote provider first. |
| `[local] socket` | `"/run/atenia-llm/llm.sock"` | The local model's socket. |
| `[local] model` | `"local"` | The model name sent to the local server. |
| `[local] mock_script` | none | A JSON Lines file of scripted replies that replaces the local model, for tests and VM scenarios only. |
| `[remote] provider` | the first provider, by ID, with a key | The remote provider to use. |
| `[remote] model` | the provider's first model | The model to use, if the provider lists it. |

Providers are the configuration directory `providers`: one
`<provider-id>.toml` per provider in the `atenia.provider/1` format
(`crates/atenia-proto/src/model.rs`): `schema`, `adapter`
(`openai-compatible` or `anthropic`), an `https://` `base_url`, `models`, and a
dated price table. A definition that is not valid is left out and logged.
The `base_url` is `https://host[:port][/path]` with no user information, query
or fragment; the host is an ASCII DNS name whose last label is not a number,
a dotted-decimal IPv4 address or a bracketed IPv6 address. Other numeric
spellings such as `0x7f.0.0.1` or `2130706433` are refused, because the
resolver would read them as an address.
`Router1.AddProvider` writes the person's layer (mode `0600`);
`Router1.RemoveProvider` deletes that file, or masks a provider a lower layer
defines with an empty file.

Provider keys are not configuration. `AddProvider` reads the key from a pipe
and stores it with `systemd-creds --user encrypt` in
`$XDG_CONFIG_HOME/atenia/credentials/<provider-id>.cred` (mode `0600`);
routerd decrypts it with `systemd-creds --user decrypt` for each call.

## atenia-llm

The local model (ADR-0007) reads two system layers and no user layer:
`llm.toml` (`/usr/share/atenia/llm.toml`, `/etc/atenia/llm.toml`: the model
to serve, context size, slots, threads and an optional download mirror) and
the model catalog (`/usr/share/atenia/models/catalog.toml`,
`/etc/atenia/models/catalog.toml`). Unknown keys are errors in both. Every
key, and what the service refuses, is in [llm.md](llm.md).

## Logging

Under systemd, a service's standard error is connected to the journal and
systemd sets `JOURNAL_STREAM`. When that variable matches standard error,
AtenIA components log to the journal with structured fields: a field written
as `atenia_task` in the code is stored as `ATENIA_TASK`, so
`journalctl ATENIA_TASK=<id>` finds every line about one task. Otherwise (a
terminal, a test, a container) they log readable text to standard error.

`ATENIA_LOG` sets which events are kept, as a default level followed by
`target=level` pairs, for example:

```sh
ATENIA_LOG=warn,atenia_taskd=debug
```

The default is `info`. An invalid value stops the component at start-up with
an error that quotes it.

## Readiness and watchdog

Services of type `Type=notify` report readiness, status text and watchdog
pings through `NOTIFY_SOCKET` (`sd_notify(3)`). With `WatchdogSec=` set in the
unit, a service pings every half of the watchdog time. Outside systemd nothing
is sent.

## Credentials

Secrets that the system configures reach a service as systemd credentials: the
unit declares `LoadCredential=` or `LoadCredentialEncrypted=`, and the service
reads the credential from `$CREDENTIALS_DIRECTORY` (`systemd.exec(5)`).
Provider keys, which the person adds at run time, are kept by routerd instead
([routerd](#routerd)).

A secret is shown as `Secret(<redacted>)` if it is ever printed for
debugging; tests in `crates/atenia-common` check that `Debug` output and log
lines never contain it.

In memory, a secret's bytes are held in a `zeroize::Zeroizing` buffer that is
overwritten when the secret is dropped. This relies on the `zeroize` crate
and is not verified by a test. It covers only that buffer: copies the
component makes of the secret (for example into a request header) are not
overwritten, and neither is a secret that is kept for the life of the
process.
