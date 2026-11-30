# atenia-ctl

`atenia-ctl` is the AtenIA OS command line (T017): it runs and follows
tasks, answers the decisions they raise, manages the local model and the
remote providers, and shows the configuration. It is how a task is first
tried end to end without the desktop. **Pre-alpha.**

It is a client and keeps no state. It talks to the services of the
person's login session over D-Bus: `atenia-taskd` (`org.atenia.Tasks1` and
`org.atenia.Decisions1`) and `atenia-routerd` (`org.atenia.Router1`). The
`model` commands read the catalog and the hardware through the
`atenia-models` library and start downloads through systemd.

The package `atenia-ctl` installs:

| Path | What |
| --- | --- |
| `/usr/bin/atenia-ctl` | The binary. |
| `/usr/share/man/man1/atenia-ctl.1`, `atenia-ctl-<command>-<subcommand>.1` | A man page per command, made at build time from the same definition the binary parses. |
| `/usr/share/bash-completion/completions/atenia-ctl` | bash completion. |
| `/usr/share/zsh/site-functions/_atenia-ctl` | zsh completion. |
| `/usr/share/fish/vendor_completions.d/atenia-ctl.fish` | fish completion. |
| `/usr/share/doc/atenia/atenia-ctl.md` | This page. |

## Commands

| Command | What it does |
| --- | --- |
| `task run <REQUEST>...` | Creates a task and follows it: state changes on standard error, then the result and the trace on standard output. `-` reads the request from standard input. `--no-wait` prints the ID and returns; `--timeout <S>` stops following (the task goes on). `--class`, `--privacy-mode`, `--plan-only` and `--public` set the task's options (`CreateOptions` of `Tasks1.Create`). |
| `task list` | Newest first; `--state` (repeatable) filters, `--limit` (default 50, `0` for all). |
| `task show <ID>` | Every property, the plan and, once it ended, the result. |
| `task cancel <ID>` | Cancels it. |
| `task undo <ID>` | Reverts it (`--dry-run` checks only; waits until the undo ends unless `--no-wait`). |
| `task trace <ID>` | The trace; `--follow` keeps printing new events until the task ends. |
| `decision list` | Pending decisions (`--state`, `--all`, `--limit`). |
| `decision show <ID>` | Everything the decision binds, the exact arguments, and host names outside ASCII. |
| `decision approve <ID>`, `decision deny <ID>`, `decision answer <ID> <OPTION>` | Answer it (`--note` adds a note; `--yes` answers without asking). |
| `model status` | The service, the hardware tier, the selected model and the catalog with what is downloaded. |
| `model tier` | The hardware and the tier it gives, with the reason. |
| `model pull <ID> --accept-licence <SPDX-ID>` | Downloads and verifies a catalog model through `atenia-llm-pull@<ID>:<SPDX-ID>.service`. |
| `provider add <ID> --config <FILE>` | Adds or replaces a provider; the key is read from standard input. |
| `provider list`, `provider remove <ID>`, `provider test <ID>` | As named. |
| `config show [COMPONENT]` | For taskd, routerd, llm and capd: each layer file (vendor, administrator, the person's) and the merged result. |

`atenia-ctl --help` and `atenia-ctl <command> <subcommand> --help` say the
same with examples; the man pages carry the same text.

## Output

Results go to standard output; progress, prompts and errors to standard
error. With `--json` standard output is one JSON document, also for errors:

```json
{ "error": { "status": 3, "code": "unreachable", "message": "...", "hint": "..." } }
```

`code` is the D-Bus error catalog's name (`not_found`, `binding_mismatch`,
...) when a service refused, or one of `unreachable`, `usage`, `refused`,
`io`, `catalog`, `licence_not_accepted` and similar for atenia-ctl's own
errors. A command line that atenia-ctl cannot parse is such an error too
(`usage`, status 2): with `--json` the parser's message is the document's
`message` and its tips and usage line the `hint`, and standard error still
shows the parser's text. Times are microseconds since the epoch (`*_us`);
for people they are printed in UTC.

| Exit status | Meaning |
| --- | --- |
| 0 | Success. For `task run`, the task finished as `done`. |
| 1 | The operation failed, or the task ended in another state. |
| 2 | The command line is wrong; nothing was done. |
| 3 | A service atenia-ctl needs is not reachable (the hint names its unit), or did not answer a call within three minutes (the service may still carry the request out). |
| 4 | `--timeout` passed; the task goes on. |

## Decisions

`decision approve`, `deny` and `answer`, and `task run` when the task asks
something at a terminal, print the decision in full first: title,
explanation, options, what it is bound to and the exact arguments, never
shortened. The answer quotes the digest the decision is bound to, after
atenia-ctl checked that the digest is the one of the arguments it printed
(threat model C29):

| Kind | The digest atenia-ctl computes |
| --- | --- |
| `grant` | SHA-256 of `Arguments` (the proposed grant), against `grant_request_digest`. |
| `action` | SHA-256 of `{"action":A,"arguments":<Arguments>,"grant_id":G,"tool":T}`, the RFC 8785 form capd computes, against `args_digest`. |
| `escalation`, `undo_conflict` | SHA-256 of `Arguments`. |

When they differ atenia-ctl refuses to approve and decides nothing. Denying
allows nothing, so a denial quotes the bound digest as it is.

`decision approve` and `answer` ask for confirmation at a terminal
(`[y/N]`); an irreversible action needs `yes` typed out. Without a terminal
they need `--yes`, which a person types on purpose. `task run` puts a pending
decision to the person only when standard input is a terminal: typing an
option is the answer, and an irreversible action also needs `yes`; pressing
Enter leaves it for later. taskd is to refuse `Decide` from a task's own
slice (C42, T024), so that a task cannot approve itself through atenia-ctl.

## Provider keys

The key is read from standard input only, never from an argument, so it
stays out of the shell history and the process list (threat model C48,
CT-3). At a terminal it is read with echo off (Ctrl-C stops and restores the
terminal); otherwise the whole input is read and one line end removed. It
must be 1 to 16384 bytes of printable ASCII without spaces, the rule routerd
applies. atenia-ctl writes it into a new pipe and passes the read end to
`Router1.AddProvider`: it is never in a D-Bus message, an argument or the
environment, and the buffers that held it are zeroized.

```sh
atenia-ctl provider add example --config example.toml      # asks for the key
atenia-ctl provider add example --config example.toml < key.txt
```

## How untrusted text is shown

Task titles, requests, results, traces, decision arguments, service error
messages, file paths and host names can come from a model, a tool, a file or
the web. atenia-ctl prints them with these characters shown as escapes,
`\u{XXXX}` with at least four upper-case hexadecimal digits (threat model
C43, ADR-0015 section 5):

* everywhere: control characters (`Cc`) other than tab and newline, format
  characters (`Cf`, which includes the bidirectional controls; they are also
  listed by code point), line and paragraph separators (`Zl`, `Zp`),
  private-use, surrogate and unassigned code points, and every
  `Default_Ignorable_Code_Point` (variation selectors, U+034F, the Hangul
  fillers, tags);
* in single-line fields (titles, IDs, table cells, one-line messages): tab,
  newline and whitespace at the start or end, so a field stays one line and
  its edges are visible;
* in paths and host names: also every space separator other than U+0020
  (U+00A0, U+3000, ...) and U+2800, which look like spaces; bytes of a path
  that are not UTF-8 are shown as `\xNN`.

A backslash in such text is shown as `\\`, so an escape cannot be forged.
JSON printed for people (arguments, plans) keeps JSON's own escapes. With
`--json` the strings carry the same shown form (the JSON string for a title
with U+202E contains the eight characters `\u{202E}`, escaped by JSON as
`\\u{202E}`), so a script that prints a value cannot be tricked either.

Host names outside ASCII are followed by their A-label: `bücher.example
(xn--bcher-kva.example)`. atenia-ctl looks for them in provider URLs, in
trace events, and in decisions (arguments, highlights, title, explanation
and options): the host of every URL (`scheme://host`) and the domain of
every e-mail address, also inside a sentence, and values under keys named
`host`, `hostname` or `domain`. Punctuation at the end of a word (`.`,
`,`, `)`, a closing quote) is read as ending the sentence; a host written
without a scheme or an `@` is not recognised. The A-label is the Punycode (RFC 3492) of each
label as written, without the mapping of UTS 46, so it shows exactly what
was sent; U+3002, U+FF0E and U+FF61 separate labels, as IDNA reads them.

The character properties are those of Unicode 18.0.0 (`unicode-properties`
0.1.5), with the `Default_Ignorable_Code_Point` ranges of
`DerivedCoreProperties-18.0.0.txt`.

## Limits of this version

* taskd runs each task in its own agent unit (T013) with atenia-agent
  (T014), but does not yet serve the agent's model and tool calls
  (`TaskRuntime1.ModelCall` and `ToolCall`, issue #150), so on the live
  system `task run` follows a task to `failed (internal)` at the end of
  planning and prints that result and its trace
  (`tests/vm/scenarios/ctl.toml`). Decisions are answered by taskd from
  T024: until then `decision` commands find nothing to answer. A full run
  to `done`, with approval, is tested only against a fake taskd on a
  private bus (`crates/atenia-ctl/tests/task.rs`). The run to `done` on the
  live system, with routerd's mock provider and a built-in tool, is a check
  of T043, which serves those calls.
* routerd is not on the ISO yet (T044 packages it), so `provider` commands
  report exit status 3 there.
* atenia-ctl trusts the service that owns a name on the session bus; any
  program of the person's session can own one first (threat model CT-1,
  residual risk R17).
