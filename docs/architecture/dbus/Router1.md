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
* `limits`: `max_output_tokens`;
* `grant_id` (optional): the task's grant. Without one (planning, before the
  person approved a grant) the call may only run on the local model, and capd
  is neither asked nor charged;
* `privacy_mode` (optional): the task's mode, applied only if it is stricter
  than the person's;
* `escalation_decision` (optional): the approved `escalation` decision that
  lets private content go to a remote provider under `prefer-local`. taskd
  sets it from Decisions1; it never comes from the agent. routerd records it
  in the routing decision and does not look it up.

The types are in `crates/atenia-proto/src/model.rs` (`ModelRequest`,
`ModelEvent`, `ProviderConfig`). A `response_schema` may use only the JSON
Schema keywords the self-check can check (`type`, `properties`, `required`,
`additionalProperties`, `items`, `enum`, `const`, `minimum`, `maximum`,
`minLength`, `maxLength`, `minItems`, `maxItems`, and annotations); any other
keyword is `InvalidArgument`.

routerd asks capd (`Check` with `atenia.model`) before calling a provider, and
reports usage with `Charge`. It returns as soon as the routing decision is made;
the call's events are written to `stream` as JSON Lines and the descriptor is
closed at the end:

| Event `type` | Content |
|---|---|
| `routing` | The `RoutingDecision` (rule, mode, provider, model, escalation, reason). A call that leaves the local model after it failed has a second one. |
| `delta` | Text fragment. |
| `tool_call` | One complete tool call: name and arguments (validated JSON). |
| `usage` | Tokens and estimated cost. |
| `done` | Stop reason. |
| `error` | Catalog code and message; last event. |

Local answers are checked before any of them is written: a failed answer is
retried once, then the routing table is asked again (escalate, ask for a
decision, or fail with `provider_error`). Remote answers are streamed as they
arrive. A call that passes `deadline_us` ends with `error`
`wall_time_exceeded`; a provider that sends nothing for 120 s fails it with
`provider_error`; a caller that stops reading for 30 s ends its call.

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

The stored `RoutingDecision` for a call, best effort: routerd keeps the last
10 000 decisions since it started, in memory only, so a call that is older, or
that ran before routerd last restarted, gives `NotFound`. The durable record of
every decision is the `routing` event that taskd writes to the task's trace
(threat model C52).

Errors: `NotFound`.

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
`key_fd` (a pipe, or a UNIX socket), never passed as a string, so it does not appear in bus
messages; routerd encrypts it with `systemd-creds --user` (ADR-0007). Errors:
`InvalidArgument` (unknown adapter, non-HTTPS base URL).

```
RemoveProvider(in s id)
```

Deletes the provider and its credential file.

```
TestProvider(in s id, out b ok, out s message)
```

Makes a minimal request (one public message, one output token) to verify the
key and the base URL. `message` never contains the key or response bodies.
Refused with `PolicyDenied` under `local-only`. It is not a task's call, so
no grant is checked or charged.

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
| `HardwareTier` | `s` | read | `minimum`, `recommended`, `comfortable` (T016). Until T016 measures it, reading it fails with `Unavailable`. |

## Signals

None beyond `PropertiesChanged`. Call content only travels through the stream
descriptor of the caller that made the call.

## Authorization

Session user for all methods. Provider management is also exposed by
`atenia-ctl provider` and the settings surface (T034), which call these methods.
