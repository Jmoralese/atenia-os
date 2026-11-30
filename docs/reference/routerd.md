# atenia-routerd: the model router

**Pre-alpha.** atenia-routerd decides, for every model call of a task,
whether it runs on the local model or goes to a remote provider, and makes
the call ([ADR-0007](../adr/0007-model-runtime-and-providers.md)). Its
adapters are written against the providers' public API documentation and
tested against recorded fixtures, not yet against live providers. This page
says how it is installed and started. Installed as
`/usr/share/doc/atenia/routerd.md`.

## Packages and files

| Package | What |
| --- | --- |
| `atenia-routerd` | The router, its user unit, its D-Bus activation file and its interface. The ISO installs it. |
| `atenia-routerd-testkit` | The test build of the router with the mock provider as its local model, for test systems only. **No image installs it**; it is in the `[atenia]` repository so that a test can install it (below). |

`atenia-routerd`:

| Path | What |
| --- | --- |
| `/usr/bin/atenia-routerd` | The router. |
| `/usr/lib/systemd/user/atenia-routerd.service` | Its unit in the person's user manager, in `app.slice` (capd identifies routerd by that cgroup, ADR-0005). No core dumps, umask `0077`, no new privileges. |
| `/usr/share/dbus-1/services/org.atenia.Router1.service` | D-Bus activation: the session bus asks the user manager to start the unit the first time anything calls `org.atenia.Router1`. |
| `/usr/share/dbus-1/interfaces/org.atenia.Router1.xml` | The interface, for introspection tools ([Router1.md](../architecture/dbus/Router1.md)). |

It runs as the person, has no system user and no `tmpfiles.d` entry: it
keeps its files in the person's own directories, the privacy mode in
`$XDG_STATE_HOME/atenia/routerd/` and the encrypted provider keys in
`$XDG_CONFIG_HOME/atenia/credentials/`, which it creates itself. Its
configuration, `routerd.toml` and the `providers` directory, is in
[configuration.md](configuration.md#routerd).

## Starting

Nothing has to be enabled. The first call to `org.atenia.Router1` on the
person's session bus starts it, and `atenia-session.target` starts it with the
graphical session. To see it run:

```sh
busctl --user get-property org.atenia.Router1 /org/atenia/Router1 org.atenia.Router1 LocalStatus
systemctl --user status atenia-routerd.service
journalctl --user -u atenia-routerd.service
```

`LocalStatus` is `absent` until atenia-llm runs a model (see
[llm.md](llm.md)).

## The mock provider is for tests only

The `mock` adapter answers from a script of replies, with no network and no
key. `atenia-routerd` cannot run it: no setting of `routerd.toml` puts it in
place of the local model, and a `routerd.toml` with the `[local]
mock_script` key of earlier builds is refused. Only the test build
`/usr/lib/atenia/test/atenia-test-routerd` of `atenia-routerd-testkit` runs it.

On a test system, the VM scenario
[`tests/vm/scenarios/routerd.toml`](../../tests/vm/scenarios/routerd.toml)
installs `atenia-routerd-testkit` from the medium's signed repository and
copies its drop-in into `/run/systemd/user/atenia-routerd.service.d/`, so
that the same unit, started by the same D-Bus activation, runs the test build
with `/usr/share/atenia/test/routerd/mock-local.jsonl`. `/run` is cleared at
every boot.
