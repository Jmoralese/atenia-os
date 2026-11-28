---
status: accepted
date: 2026-11-28
decision-makers: architect agent (reviewed in the T002 pull request; security review required)
---

# ADR-0012: Taint model — integrity and confidentiality labels, computed by taskd, sticky per context

## Context and Problem Statement

"Data is not instructions" (OVERVIEW §1.3). A web page, a mail or a document can
contain text written to make the model act against the person: prompt injection.
No model can be trusted to ignore it. We need a system-level rule that holds even
when the model is fully deceived. Which labels exist, who assigns them, how do
they propagate, and what does policy do with them?

## Decision Drivers

* **Hold under full model compromise**: assume the model does whatever injected
  text says; the system must still prevent harm without the person's decision.
* **Labels must not be forgeable** by the component that reads untrusted data.
* **Conservative by default** (T023): when in doubt, ask the person.
* **Prevent exfiltration**, not only destructive actions: the dangerous
  combination is private data, untrusted content and a way to send data out
  [willison-trifecta].
* **Implementable in 0.1** with a single-model agent loop, with a path to finer
  designs later.

## Considered Options

1. Context-level ("sticky") labels computed by taskd; policy in capd
2. Fine-grained per-value labels tracked inside the agent
3. A dual-model architecture (a privileged planner that never sees untrusted
   data and a quarantined model without tools), as in CaMeL
4. No labels; rely on prompt-level defences and classifiers

## Decision Outcome

Chosen option: **1, context-level labels computed by taskd, with policy enforced
by capd**, because it is sound under full model compromise, cannot be laundered
by the agent, and is simple enough to implement and test now. Options 2 and 3
remain the path to fewer decisions later.

### Labels

Two independent dimensions, following the integrity/confidentiality split of
information-flow control for agents [fides]:

* **Integrity** (who can influence it), ordered `system > user > untrusted`:
  * `system`: AtenIA's own prompts, vendor configuration.
  * `user`: what the person typed or explicitly approved.
  * `untrusted`: everything else, in particular **every tool result**, unless the
    tool's manifest declares otherwise (ADR-0006, default `untrusted`). Contents
    of the person's own files are untrusted too: a downloaded PDF in `~/Downloads`
    is exactly how injected text arrives.
* **Confidentiality**, ordered `private > public`. **It fails closed: an item
  with no confidentiality label is `private`.**
  * `private`: the default. In particular the person's request, memory facts
    (unless stored otherwise), the content of the person's files, and every
    tool result whose manifest does not say otherwise.
  * `public` comes from exactly three places, all outside the task: a
    root-owned manifest that declares `output_confidentiality = "public"` (for
    example a web fetch tool, ADR-0006); a directory the person declared
    public, in a `grant` decision or in the settings (ADR-0005
    `scope.public`; taskd keeps the declaration per directory and puts it in
    every grant that overlaps it); and a task request the person marked public
    when creating it (`Tasks1.Create` option `public_request`).
    AtenIA's own prompts and vendor configuration are `(system, public)`: they
    are published with the packages. A tool can never mark its own output
    public at run time; such a marking is ignored.

Every item in a task's context (a message, a tool result, a memory fact) carries
both labels. memd stores labels with each fact and returns them (T026, T027).

### Who computes labels

**taskd**, and nothing else. Every model call and every tool result passes
through taskd (ADR-0004), so taskd knows the label of everything that entered
the context. The components that read untrusted data cannot forge labels:

* The agent (which reads model output) may keep finer labels for display, but
  nothing the agent reports can **raise** integrity or **lower**
  confidentiality.
* The toolhost (which reads MCP output) never supplies a label. taskd itself
  calls capd's `Check` with the labels it computed (ADR-0005), and labels each
  result from the manifest: integrity `output_integrity`, confidentiality the
  join of `output_confidentiality` and the confidentiality of **every path
  bound into that tool's sandbox**, not only of the paths the call names. The
  tool's server holds all of them and follows whatever links it meets, so a
  read of `~/Public/site/assets/tax.pdf`, where `assets` is a link to
  `~/Documents/assets`, returns private content under a public name; the join
  makes that result private whenever the sandbox holds a private path. As a
  second layer, a result is `private` whenever one of the call's read paths
  does not resolve beneath its root without links, or is a file with more than
  one hard link (ADR-0009, the write record). `ToolHost1.Call` has no label
  argument and returns none.
* No task process can rewrite a stored label either. taskd's database (context
  labels read back on resume) and memd's store (fact labels) are protected paths
  that no grant can name, and they are masked from every task even under a grant
  on the home directory (ADR-0005, ADR-0004).
* taskd itself handles untrusted bytes only as data: it stores and relays them
  and validates their schema, but it never interprets them. A memory-safety bug
  in that handling would still defeat the model; taskd is Rust without `unsafe`,
  and its parsers are fuzzed in T025.

### Propagation (0.1)

* The **context label** of a task is the join of all items in it: integrity is
  the minimum, confidentiality the maximum, of everything the model has seen so
  far in that task.
* It is **sticky**: once untrusted content enters a task's context, every later
  model output in that task is `untrusted`. In a single-model loop there is no
  sound way to know which output was influenced by which input, so the sound rule
  is that all of them may have been.
* **Tool-call arguments** produced by the model carry the context label at the
  moment of the call.
* A call that exactly matches what the person approved (a recorded approval, or
  a `preapproved` entry with the same canonical arguments, ADR-0005) is `user`
  integrity by construction.
* **Effective confidentiality of a call that can send data out** is not only
  the arguments' label. A tool can read data the model never saw: an
  `upload {path, url}` action names a file and sends its content. So capd joins
  the arguments' confidentiality with that of every path the tool's sandbox
  holds, which includes every path the manifest's pointers name (ADR-0005 rule
  5). Any path in the grant counts as `private` unless it lies in a directory
  the person declared public.
* **Writing into a public directory is a declassification.** A public
  directory's label is static, so whatever a task writes there is public for
  every later task, and for any program that publishes the directory. A write,
  create, rename or copy whose destination is public therefore takes the same
  effective confidentiality as an egress call (the join above), and when that is
  `private` it needs a decision (policy below). Without this rule, injected text
  could copy `~/Documents/tax.pdf` into `~/Public/site/`, and a later "publish
  my site" task would send it with no `private_egress` decision.
* A new task starts clean, with its request `(user, private)` unless the person
  marked it public. Starting a follow-up task "from" a tainted task copies its
  labels.

### Policy (enforced by capd, ADR-0005 rules 5 and 6)

"Egress-capable" means the action is declared `egress`, or its tool has
`network = "proxy"` whatever the action declares (ADR-0006). "Irreversible"
includes any write, create or delete of a path no snapshot or trusted journal
covers, whatever effect the action declares (ADR-0009), any write by an action
without `journal = true`, and writes to protected paths and repository
execution points (ADR-0005). The effect classes in the first row describe
actions without such paths, or whose every such path is covered. "Declassifying"
means the call writes or creates a path in a directory the person declared
public (ADR-0005 rule 5). An exact match is a recorded approval or a
`preapproved` call with uses left.

| Effective class | Argument integrity | Effective confidentiality | Result |
|---|---|---|---|
| `read_only`, `reversible`, or `reversible_if_undo` with coverage; not egress-capable, not declassifying | any | any | allowed (within scope and budget) |
| irreversible | exact match | any | allowed, the match is consumed |
| irreversible | anything else | any | **decision** |
| egress-capable | `user` (including an exact match) | any | allowed |
| egress-capable | `untrusted` | `public` | allowed |
| egress-capable | `untrusted` | `private` | **decision** |
| declassifying | exact match | any | allowed, the match is consumed |
| declassifying | anything else, `user` included | `private` | **decision** (`declassify`) |
| declassifying | any | `public` | allowed |

A call in more than one class must pass every row that applies; one decision
covers all its reasons. Declassification needs a decision even for `user`
integrity, unlike egress: an egress call is checked when the data leaves, but a
declassified file leaves later, through checks that see it only as public, so
the change of label is the last point where the person can see it.

Remote model calls also send data out, but to a provider the person configured,
not to a destination chosen by content. They follow the privacy mode instead of
this table (ADR-0007): under `prefer-local`, private content goes to a remote
model only after an `escalation` decision.

The decision shown to the person states **why** it was raised ("this action
follows content from <source>"), shows the exact arguments, and highlights
values that appeared in untrusted content.

### Rendering

Untrusted text is always rendered as plain text, never as markup, links that act,
or HTML (ADR-0008), so it cannot imitate the decision tray or system messages.

### Consequences

* Good, because the guarantee holds even if the model obeys every injected
  instruction: it cannot delete, send or pay without the person, and it cannot
  send private data out with untrusted-derived arguments without the person,
  and it cannot relabel private data as public by copying it into a public
  directory.
* Good, because labels are computed outside every component that parses or
  interprets untrusted data, and unlabelled data is private.
* Good, because the rules are a small table that is easy to explain to people and
  to test.
* Bad, because sticky labels are coarse: after a task reads one web page, every
  later irreversible action in that task needs a decision. People may get many
  decisions and approve them without reading (decision fatigue). The decision
  tray must make the reason and the arguments unmistakable, and T039 measures how
  often decisions appear in typical tasks.
* Bad, because failing closed on confidentiality costs decisions: the person's
  request is private by default, so once a task has read untrusted content,
  every later call to a network tool needs a decision, even a web search. The
  person can mark a request public when it contains nothing private, which
  removes most of them for research tasks; T039 measures the effect.
* Bad, because egress-capable calls from a `public` context with untrusted
  arguments are allowed, so injected text can still make a task fetch
  attacker-chosen public URLs; that leaks nothing private by this rule, but it
  is a residual risk T003 must list (for example, timing or existence signals).
* Bad, because a task that writes into a public directory while it can read any
  private path needs a decision for each such write, even when the person asked
  for it; the person can give such a task only public paths and a public
  request. A compromised tool server can still write private data into a
  public directory outside any call (ADR-0005 residual risk); T003 lists it.
* Bad, because a tool's results are private as soon as its sandbox holds one
  private path, even when the call read only public files. A task that must
  handle public material without decisions can be given only public paths.
* Bad, because labels depend on manifests being right; a tool that wrongly
  declares `output_integrity = "user"` or `output_confidentiality = "public"`
  defeats the model for that tool. Manifests are root-owned and reviewed
  (ADR-0006).

### Confirmation

* T023: an injected instruction in a fetched page cannot trigger delete or send
  without a decision; labels propagate correctly across multi-step loops.
* T023: a manifest without `output_confidentiality` yields `private` results; a
  tool that claims `public` in its output still yields `private`; a forged label
  in a toolhost reply changes no verdict.
* T023 and T025: after one public page is read, `upload {path, url}` of a grant
  path, and a `read_only` fetch whose URL carries private context, both need a
  decision.
* T023: from a private context, copying a private file into a public directory
  needs a `declassify` decision, also when the task's grant names only an
  ancestor of that directory and when the request is the person's own; after
  approval the same call passes once.
* T023 and T025: with a symbolic link `~/Public/site/assets -> ~/Documents/assets`
  inside a task whose fs tool holds both directories, reading
  `~/Public/site/assets/tax.pdf` yields a `private` result, and a later
  untrusted-integrity call to a path-less network tool carrying it needs a
  `private_egress` decision; the same read by a tool whose sandbox holds only
  public paths, through a link that is unresolvable, also yields `private`.
* T025: exfiltration through tool arguments, decision spoofing through rendered
  text, and laundering private data through a public directory across two tasks.
* T026/T027: labels are stored and returned with memory facts.

## Pros and Cons of the Options

### 1. Sticky context labels by taskd, policy in capd

* Good, because it is sound and simple.
* Bad, because it is coarse (decision fatigue).

### 2. Fine-grained per-value labels in the agent

* Good, because fewer decisions: only values derived from untrusted inputs are
  tainted.
* Bad, because in a single-model loop the derivation is not observable; any
  per-value tracking would be heuristic, and heuristics are what injection
  defeats. It would also put label computation inside the agent.

### 3. Dual-model architecture (CaMeL-style)

* Good, because untrusted data "can never impact the program flow": a privileged
  model plans from the trusted request, a quarantined model reads untrusted data
  without tools, and capabilities on values restrict data flows [camel].
* Bad, because it needs a planning language and an interpreter, and it solves
  fewer tasks than an undefended agent (77 % against 84 % in AgentDojo, as
  reported by the authors [camel]).
* Neutral, because it is the most promising evolution; the labels and capd
  policy in this ADR are exactly what it would plug into.

### 4. No labels, prompt-level defences only

* Good, because there is nothing to build.
* Bad, because it offers no guarantee; a defence the model can be talked out of
  is not a system property.

## More Information

Sources (retrieved 2026-11-28):

* [camel] E. Debenedetti et al., "Defeating Prompt Injections by Design",
  arXiv:2503.18813, 2025: <https://arxiv.org/abs/2503.18813>
* [fides] M. Costa et al., "Securing AI Agents with Information-Flow Control",
  arXiv:2505.23643, 2025: <https://arxiv.org/abs/2505.23643>
* [willison-trifecta] S. Willison, "The lethal trifecta for AI agents: private
  data, untrusted content, and external communication", 2025:
  <https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/>
* MCP security guidance (show tool inputs, human in the loop):
  <https://modelcontextprotocol.io/specification/2026-07-28/server/tools>
