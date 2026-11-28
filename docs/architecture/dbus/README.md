# D-Bus interfaces (draft)

Draft descriptions of AtenIA's D-Bus interfaces, written in T002 from ADR-0003,
ADR-0004 and ADR-0005. T010 turns them into introspection XML in `data/dbus/` and
zbus traits in `atenia-proto`; where T010 finds a problem, it changes this draft
in the same pull request.

| Interface | Bus | Service | Draft |
|---|---|---|---|
| `org.atenia.Tasks1`, `org.atenia.Task1` | session | `atenia-taskd` | [Tasks1.md](Tasks1.md) |
| `org.atenia.Decisions1`, `org.atenia.Decision1` | session | `atenia-taskd` | [Decisions1.md](Decisions1.md) |
| `org.atenia.Capabilities1` | system | `atenia-capd` | [Capabilities1.md](Capabilities1.md) |
| `org.atenia.Router1` | session | `atenia-routerd` | [Router1.md](Router1.md) |
| `org.atenia.Memory1` | session | `atenia-memd` | [Memory1.md](Memory1.md) |
| `org.atenia.TaskRuntime1`, `org.atenia.ToolHost1`, `org.atenia.Egress1` | peer-to-peer | `atenia-taskd` | [internal.md](internal.md) (internal, may change between releases) |

## Notation

Signatures use D-Bus type codes. `in`/`out` mark arguments. A method written

```
Create(in s request, in a{sv} options, out o task, out s task_id)
```

takes a string and a dictionary of variants and returns an object path and a
string.

## Conventions

### Names and versions

* Bus name, object path and main interface share the versioned name:
  `org.atenia.Tasks1` at `/org/atenia/Tasks1`. The D-Bus specification recommends
  including "the major version of the interface in the name" and incrementing it
  for incompatible changes.
* Compatible additions (a new method, property, signal or option key) keep the
  version. Removing or changing anything is incompatible and creates `…2`.
* Every service exposes a read-only `Version` property (`u`) with the revision of
  the implementation of that interface, so clients can detect additions.

### Objects

* Collections (tasks, decisions) are objects under an
  `org.freedesktop.DBus.ObjectManager` at the service root, so clients get
  `GetManagedObjects`, `InterfacesAdded` and `InterfacesRemoved` for free.
* Object paths for items use the item ID: `/org/atenia/Tasks1/task/<id>`.

### Types

| Concept | Type | Notes |
|---|---|---|
| IDs (task, decision, grant, call, fact) | `s` | Lowercase ULID, 26 characters. Unit-name safe (ADR-0004). |
| Timestamps | `t` | Microseconds since the Unix epoch, UTC. `0` means "none". |
| Durations | `t` | Microseconds. |
| Money | `t` + currency | Micro-units of the currency, ISO 4217 code in a separate `s`. |
| Enumerations | `s` | Lowercase snake case (`waiting_decision`). The privacy modes keep their hyphens (`local-only`, `prefer-local`, `prefer-remote`), as ADR-0007 names them. Unknown values must be tolerated by clients. |
| Tool, action and provider IDs | `s` | Tool and provider IDs: 1 to 64 characters of `a-z`, `0-9`, `.`, `_`, `-`, starting with a letter or digit (`atenia.model`). A provider ID names files, so it can never hold `/` or start with `.`. Actions: 1 to 128 characters of `A-Za-z0-9_.-` (MCP tool names). |
| Digests | `s` | SHA-256 as 64 lowercase hexadecimal characters. |
| Labels | `(ss)` | `(integrity, confidentiality)`, ADR-0012. |
| Extensible options | `a{sv}` | Unknown keys are rejected with `org.atenia.Error.InvalidArgument`, so typos do not pass silently. |
| Structured documents | `s` (JSON) | Only for deeply nested, versioned documents: plans, model requests, surfaces, trace payloads. Each document has a `"schema"` field such as `"atenia.plan/1"`; schemas live in `atenia-proto`. Maximum 1 MiB per argument. A member name that appears twice in one object of the schema is `InvalidArgument`. Two kinds of embedded JSON are not objects of the schema: tool arguments (`preapproved[].arguments`, a trace's `call.arguments`) are kept as written and passed on to capd, whose strict parser refuses repeated names there; an MCP result in a `tool_result` trace payload is held as a parsed value, which keeps the last of two equal names. |
| Streams and bulk data | `h` | The caller passes a file descriptor (usually a pipe's write end); the service writes JSON Lines to it and closes it. |

Security-relevant inputs that capd evaluates are plain D-Bus types or JSON that
capd itself parses strictly (I-JSON) and canonicalizes; capd never trusts a
digest or a resource list computed by its caller, and the canonical bytes it
returns are the ones that run (ADR-0005).

### Signals

* Signals carry identifiers and states only, never content (prompts, arguments,
  file contents, tool output). Content is read with a method call.
* Properties emit `org.freedesktop.DBus.Properties.PropertiesChanged` unless the
  draft says otherwise.

### Pagination

Methods that list many items take `(in s cursor, in u limit)` and return
`(..., out s next_cursor)`. An empty cursor starts from the beginning; an empty
`next_cursor` means the end. `limit` is capped by the service (default 100).

### Errors

Errors are named `org.atenia.Error.<Name>`. The stable catalog (with numeric codes
for the CLI and the journal) lives in `atenia-proto` (T010). Names used in these
drafts:

| Error | Meaning |
|---|---|
| `NotFound` | The ID does not exist, or is not visible to the caller. |
| `AccessDenied` | The caller is not allowed to call this method on this object. |
| `InvalidArgument` | Malformed argument, unknown option key, schema violation. |
| `IllegalTransition` | The object's state does not allow the operation. |
| `BindingMismatch` | A decision was answered for arguments other than the ones bound to it. |
| `Expired` | Grant or decision past its expiry. |
| `Revoked` | Grant revoked. |
| `BudgetExhausted` | A budget dimension is used up. |
| `Unavailable` | A dependency (local model, provider, snapper) is not available. |
| `PolicyDenied` | The person's policy (for example `local-only`) forbids it. |
| `ScrubPending` | `Memory1.Forget` deleted the facts, or `Task1.Delete` the task, but the service has not yet scrubbed its store (ADR-0015 §8, ADR-0016). |

The catalog is `atenia_proto::catalog::Code`. Each code has a snake-case name
(`illegal_transition`, used in `StateReason` and in capd's `reason`), a D-Bus
error name for the eleven above (`org.atenia.Error.IllegalTransition`) and a
number that never changes. `rate_limited` (22) and `too_many_grants` (23),
capd's per-uid limits (ADR-0015 §7), are never a `deny` reason: they appear
only as the first word of a `PolicyDenied` message
([Capabilities1.md](Capabilities1.md#limits)). The number is also the agent's exit status
(ADR-0004), so the numbers stay in 8 to 63 and 79 to 125, outside the ranges
that systemd.exec(5) gives to the C library, LSB, BSD sysexits and systemd.

A reply or property the service produced but cannot send, such as a document
over the 1 MiB limit in `Task1.GetTrace`, the `Task1.Plan` property,
`Capabilities1.Get` or `Router1.GetRoutingDecision`, is the service's failure:
it is answered with the standard `org.freedesktop.DBus.Error.Failed`, never
with `InvalidArgument`, which would blame the caller (issue #43).

### Introspection XML

`data/dbus/<interface>.xml` holds the introspection of each public
interface, one interface per file, valid against the D-Bus introspection DTD
(`tests/dbus/run.sh`, the `dbus-xml` gate). The zbus servers and proxies in
`atenia_proto::dbus` must match these files member by member, which
`crates/atenia-proto/tests/dbus_interfaces.rs` checks by introspecting them.
A change to an interface changes the draft, the XML and the Rust code in the
same pull request.

### Who may call

* Session-bus services accept calls from the session user. Task processes never
  reach the session bus or the system bus (ADR-0004), so "a task called it"
  cannot happen there; task requests arrive through taskd.
* capd's per-method rules are in [Capabilities1.md](Capabilities1.md).

### Activation and policy files (T012, T015, T019, T026)

T010 ships the introspection XML only. Each service's task ships its
activation and policy files together with the unit they name:

* Session services: `/usr/share/dbus-1/services/org.atenia.<Name>1.service` with
  `SystemdService=atenia-<name>.service`. taskd's two
  (`org.atenia.Tasks1.service`, `org.atenia.Decisions1.service`, both naming
  `atenia-taskd.service`) are in `data/dbus/services/`, its user unit in
  `data/systemd/user/`.
* capd: `/usr/share/dbus-1/system-services/org.atenia.Capabilities1.service`
  (`User=atenia-capd`, `SystemdService=atenia-capd.service`) and the policy file
  `/usr/share/dbus-1/system.d/org.atenia.Capabilities1.conf`.
