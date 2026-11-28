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
* **Confidentiality**, ordered `private > public`:
  * `private`: content from the person's files, memory (memd), mail, or anything
    a manifest marks private.
  * `public`: content the person or a tool marks as public (for example a public
    web page).

Every item in a task's context (a message, a tool result, a memory fact) carries
both labels. memd stores labels with each fact and returns them (T026, T027).

### Who computes labels

**taskd**, not the agent. Every model call and every tool result passes through
taskd (ADR-0004), so taskd knows the label of everything that entered the
context. The agent may keep finer labels for display, but nothing the agent
reports can **raise** integrity or **lower** confidentiality.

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
* Arguments that taskd can prove come from the person, for example values the
  person approved in the plan and that are bound into the grant as `preapproved`
  digests (ADR-0005), keep `user` integrity.
* A new task starts clean. Starting a follow-up task "from" a tainted task copies
  its labels.

### Policy (enforced by capd, ADR-0005 rule 6)

| Effect class (from the manifest) | Argument integrity | Context confidentiality | Result |
|---|---|---|---|
| `read_only`, `reversible`, `reversible_if_undo` with undo available | any | any | allowed (within scope and budget) |
| `irreversible` | `user` and the call is pre-approved | any | allowed |
| `irreversible` | anything else | any | **decision** |
| `egress` (sends data off the machine) | `user` | any | allowed |
| `egress` | `untrusted` | `public` | allowed |
| `egress` | `untrusted` | `private` | **decision** |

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
  send private data out with untrusted-derived arguments without the person.
* Good, because labels are computed outside the component that reads untrusted
  data.
* Good, because the rules are a small table that is easy to explain to people and
  to test.
* Bad, because sticky labels are coarse: after a task reads one web page, every
  later irreversible action in that task needs a decision. People may get many
  decisions and approve them without reading (decision fatigue). The decision
  tray must make the reason and the arguments unmistakable, and T039 measures how
  often decisions appear in typical tasks.
* Bad, because `egress` of `public` context with untrusted arguments is allowed,
  so injected text can still make a task fetch attacker-chosen public URLs; that
  leaks nothing private by this rule, but it is a residual risk T003 must list
  (for example, timing or existence signals).
* Bad, because labels depend on manifests being right; a tool that wrongly
  declares `output_integrity = "user"` defeats the model for that tool. Manifests
  are root-owned and reviewed (ADR-0006).

### Confirmation

* T023: an injected instruction in a fetched page cannot trigger delete or send
  without a decision; labels propagate correctly across multi-step loops.
* T025: exfiltration through tool arguments, decision spoofing through rendered
  text.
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
