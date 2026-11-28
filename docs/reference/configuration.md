# Configuration, logging and credentials

How every AtenIA OS component reads its configuration, where it logs and where
it gets its secrets. The code is in `crates/atenia-common`.

Status: pre-alpha. No component reads a configuration file yet; this page
describes the shared mechanism they will all use.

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

Secrets such as provider API keys reach a service as systemd credentials: the
unit declares `LoadCredential=` or `LoadCredentialEncrypted=`, and the service
reads the credential from `$CREDENTIALS_DIRECTORY` (`systemd.exec(5)`).

A secret is shown as `Secret(<redacted>)` if it is ever printed for
debugging; tests in `crates/atenia-common` check that `Debug` output and log
lines never contain it.

In memory, a secret's bytes are held in a `zeroize::Zeroizing` buffer that is
overwritten when the secret is dropped. This relies on the `zeroize` crate
and is not verified by a test. It covers only that buffer: copies the
component makes of the secret (for example into a request header) are not
overwritten, and neither is a secret that is kept for the life of the
process.
