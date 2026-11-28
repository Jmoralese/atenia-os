# org.atenia.Router1 (draft)

* **Bus**: session. **Name**: `org.atenia.Router1`. **Served by**: `atenia-routerd`.
* **Object**: `/org/atenia/Router1`.
* Semantics (adapters, privacy modes, routing rules, secrets) are in ADR-0007.

## Methods

### Model calls

```
Complete(in s task_id, in s request_json, in h stream, in a{sv} options,
         out s call_id)
```

Routes and runs one model call for a task. `request_json` is
`atenia.router.request/1`:

* `class`: task class of this call;
* `messages`: role, content blocks and the `(integrity, confidentiality)` label
  of each message, as computed by taskd (ADR-0012);
* `tools`: tool schemas offered to the model;
* `response_schema` (optional): JSON Schema the answer must satisfy, used by the
  local self-check;
* `limits`: `max_output_tokens`.

routerd asks capd (`Check` with `atenia.model`) before calling a provider, and
reports usage with `Charge`. It returns as soon as the routing decision is made;
the call's events are written to `stream` as JSON Lines and the descriptor is
closed at the end:

| Event `type` | Content |
|---|---|
| `routing` | The `RoutingDecision` (rule, mode, provider, model, escalation, reason). |
| `delta` | Text fragment. |
| `tool_call` | One complete tool call: name and arguments (validated JSON). |
| `usage` | Tokens and estimated cost. |
| `done` | Stop reason. |
| `error` | Catalog code and message; last event. |

Options: `deadline_us` `t`. Errors: `PolicyDenied` (for example `local-only`
with no local model), `Unavailable`, `BudgetExhausted`, `InvalidArgument`. If
escalation needs the person (private content under `prefer-local`), the
`routing` event says `needs_decision`, no provider is contacted, and taskd raises
an `escalation` decision.

* Allowed: session user. In practice taskd, on behalf of a task's agent.

```
Cancel(in s call_id)
```

Stops a running call; the stream ends with `error` `cancelled`.

```
GetRoutingDecision(in s call_id, out s routing_json)
```

The stored `RoutingDecision` for a call (kept as long as the task's trace).

### Providers

```
ListProviders(out a(sssb) providers)
```

`(id, adapter, base_url, has_credential)`. Never returns keys.

```
AddProvider(in s id, in s config_toml, in h key_fd)
```

Adds or replaces a provider from its TOML definition (`atenia.provider/1`:
adapter, base URL, models, price table with its date). The key is read from
`key_fd` (a pipe), never passed as a string, so it does not appear in bus
messages; routerd encrypts it with `systemd-creds --user` (ADR-0007). Errors:
`InvalidArgument` (unknown adapter, non-HTTPS base URL).

```
RemoveProvider(in s id)
```

Deletes the provider and its credential file.

```
TestProvider(in s id, out b ok, out s message)
```

Makes a minimal request to verify the key and the base URL. `message` never
contains the key or response bodies.

### Privacy mode

```
SetPrivacyMode(in s mode)
```

`local-only`, `prefer-local` or `prefer-remote`. Takes effect for new calls.

## Properties

| Name | Type | Access | Meaning |
|---|---|---|---|
| `Version` | `u` | read | Implementation revision. |
| `PrivacyMode` | `s` | read | Current mode (change with `SetPrivacyMode`). |
| `LocalStatus` | `s` | read | `ready`, `loading`, `unavailable`, `absent`. |
| `LocalModel` | `s` | read | Catalog ID of the loaded local model, empty if none. |
| `HardwareTier` | `s` | read | `minimum`, `recommended`, `comfortable` (T016). |

## Signals

None beyond `PropertiesChanged`. Call content only travels through the stream
descriptor of the caller that made the call.

## Authorization

Session user for all methods. Provider management is also exposed by
`atenia-ctl provider` and the settings surface (T034), which call these methods.
