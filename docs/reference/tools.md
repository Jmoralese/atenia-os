# Built-in tools reference

The package `atenia-tools` installs three MCP servers (revision
`2026-07-28`, standard input and output) in `/usr/lib/atenia/tools/` and their
manifests in `/usr/share/atenia/tools/`. Each runs only under
`atenia-toolhost`, in its own sandbox, and capd checks every call before the
toolhost forwards it. Design:
[ADR-0005](../adr/0005-capability-model.md) (rule 5, reversibility),
[ADR-0006](../adr/0006-tool-protocol-and-sandbox.md) (protocol, manifest,
sandbox, egress), [ADR-0009](../adr/0009-storage-and-undo.md) (what undo needs),
[ADR-0012](../adr/0012-taint-model.md) (labels),
[ADR-0018](../adr/0018-tools-unit-settings-for-bubblewrap.md) (system calls
in a sandbox). Code: `crates/atenia-tools`.

What every result shares:

- The first text block is a JSON summary with `"ok"`. A failure is a tool
  result with `isError: true` and `{"ok": false, "error": "<code>",
  "detail": "<text>"}`, plus `"errno"` when the system refused. The second
  text block, when there is one, is the file's or the page's text.
- Every manifest declares its output `untrusted` and `private`. Tools never
  label anything: taskd labels each result from the manifest (ADR-0012), so
  text a file or a page contains is data for the model, never instructions.
- Answers larger than the toolhost accepts (4 MiB a line) are replaced by a
  `too_large` error; requests over 2 MiB are dropped.

## fs

| Action | Effect | Journal | Pointers | Does |
|---|---|---|---|---|
| `list` | `read_only` | no | `/path` read | The entries of a directory (at most 5000), with type, size and link target. |
| `read` | `read_only` | no | `/path` read | Up to 512 KiB (default 256 KiB) of a regular file from `offset`; UTF-8 as is, other bytes as base64. A read that ends inside a character leaves it for the next read; one smaller than its first character returns those bytes as base64, so paging always moves on. |
| `search` | `read_only` | no | `/path` read | Files below a directory by name (`name`, case-insensitive substring) and content (`text`, bytes); at most 1000 results, 100 000 entries, depth 64, 1 MiB a file and 64 MiB in all. |
| `write` | `reversible_if_undo` | yes | `/path` write | Replaces the content of an existing regular file, in place (same inode). At most 1 MiB. |
| `create` | `reversible_if_undo` | yes | `/path` create | A new file (optionally with content) or directory; never replaces and never creates parents. |
| `move` | `reversible_if_undo` | yes | `/from` delete, `/to` create | Renames with `RENAME_NOREPLACE`; never into itself. In a tool sandbox, only within one directory for now (see below). |
| `delete` | `reversible_if_undo` | yes | `/path` delete | Removes a file, a link (never its target) or an empty directory; with `recursive`, a whole tree. |
| `delete_permanently` | `irreversible` | no | `/path` delete | The same, for when the person means it to be final: capd asks every time. |

capd's class of each call (ADR-0005 rule 5): the read-only actions are
allowed; `write`, `create`, `move` and `delete` are reversible where
`undo.journal` (or a snapshot) covers the paths, and irreversible, so a
decision, everywhere else, including repository execution points such as
`.git/config` and `.envrc`; `delete_permanently` is always a decision.

**Paths.** A path is absolute and normalized: no `.`, `..`, empty component
or trailing `/` (`invalid_path`); at most 4095 bytes, 255 a component.
`openat2` fails with `ENOSYS` in a tool sandbox (ADR-0018), so the tool
opens every path one component at a time from `/` with `openat` and
`O_NOFOLLOW`, and checks each step with `fstat`: a symbolic link in any
component, or as the final entry, is refused as `symlink` (`ELOOP`), and so
are `/proc/<pid>/root` and the other magic links. Because each step holds
the directory open, replacing a component with a link during a call is
refused too, never followed. `read` opens with `O_NONBLOCK` and refuses
anything but a regular file (`not_regular`), so a FIFO or a device never
blocks it.

**What undo needs (ADR-0009).** The writing actions have `journal = true`,
which promises that they change only the paths their pointers name: `write`
changes one file in place and refuses one with a second hard link
(`hard_linked`), since writing it would change another name; `create` and
`move` never replace an entry; no temporary file or implicit parent is
made. A recursive `delete` removes only what is below the named directory
and refuses, before it removes anything, another mount below it
(`crosses_mount`), whether a directory or a single file is mounted there (a
file bind mount), a tree of more than 100 000 entries or deeper than 64,
and names it cannot report (not UTF-8). `search` and `disk_usage` do not
enter another mount either, and neither read nor count a mounted file; they
report how many they skipped (`skipped.mounts`).
Each success reports `changed`, the paths and what happened to them. The
tool keeps no journal itself: taskd copies the paths capd's `journal_paths`
names before it forwards the call (T022).

**Limit: single-path actions go through mounts (issue #169).** Only the
recursive walks refuse another mount. A `read`, `write`, `create`, `move`
or `delete` of one path goes through a mount below the grant root, such as
a USB drive or a FUSE file system the person has there: bubblewrap binds a
grant with the mounts below it, and the tool, which is not told the grant
root, cannot tell them from the mounts the toolhost made. Threat model C36
puts this check on taskd, which does not make it yet (issues #161, #163).

**Limit: no move into another directory in a sandbox (issue #167).** On
the live ISO, a `move` from one directory to another fails in the tool's
sandbox with `EXDEV`. A rename within one directory works. Landlock
refuses to move an entry to a new parent directory unless every layer of
the domain grants `LANDLOCK_ACCESS_FS_REFER`. The tools unit's own layer
handles no file-system rights, but the kernel still denies REFER in it, and
granting REFER there would make Landlock refuse the `mount(2)` calls that
bubblewrap needs. The tool reports this case as `cross_directory_refused`,
not as a mount boundary. Fixing it needs a change to the sandbox design
(ADR-0006, ADR-0018).

## sys

| Action | Effect | Pointers | Does |
|---|---|---|---|
| `overview` | `read_only` | none | Operating system (`/usr/lib/os-release`), kernel release, uptime, load, memory, CPUs, and the system file system's size. |
| `disk_usage` | `read_only` | `/path` read | The file system holding a granted path, and the files, directories, apparent and allocated bytes below it (100 000 entries, depth 64, not crossing mounts). |

**Limit.** T021 asks for processes, network information and installed
packages. In its sandbox the tool cannot see them: it has its own PID
namespace and a fresh `/proc` (only its own processes), its own network
namespace (only a loopback), and no `/var`, so no pacman database
(ADR-0004, ADR-0006). Reporting them needs a decision the ADRs do not make
(a privileged helper, a broker, or a wider view for this tool); until then
`sys` offers only what it can report truthfully.

## web

| Action | Effect | Network | Does |
|---|---|---|---|
| `fetch` | `egress` | `proxy` | `GET` of an `https://` URL; the status, and the body when it is text. |

- **HTTPS only.** Any other scheme is refused before anything is sent
  (`not_https`); so are URLs with user information, a port outside 1 to
  65535 or longer than 8 KiB (`invalid_url`). TLS is rustls with the system's CA certificates, which
  the sandbox binds read-only; the name is always checked (`tls_error`).
- **Only through the egress proxy.** The tool connects only to the proxy
  `HTTPS_PROXY` names, which must be on the loopback (the sandbox's
  forwarder), and asks it for `CONNECT host:port`. The proxy resolves the
  name, allows only the grant's hosts and global addresses, and answers
  `403` otherwise (`proxy_refused`). Without such a proxy nothing is fetched
  (`no_proxy`). capd does not yet check the host of each call against the
  grant (issue #83): the proxy is what enforces it today.
- **Limits.** `max_bytes` at most 512 KiB (default 256 KiB): a
  `Content-Length` above it is refused before the body is read, and a body
  that grows past it is cut off (`too_large`). `timeout_s` at most 50
  (default 30) for the whole fetch (`timeout`). Response heads are bounded
  at 64 KiB as hyper counts it, between reads: a head somewhat larger can
  still parse, one of 128 KiB or more is refused (`http_error`). Bodies
  are asked for and accepted only as `identity`
  (`content_encoding`), so nothing expands after the check.
- **Redirects** are followed only to the same host and port, at most five.
  Any other is returned with `followed: false` and its `location`: fetching
  it is a new call, which capd and the proxy check.
- **Nothing else is sent**: no cookies, credentials or `Referer`.
- **Private output.** ADR-0012 gives `public` as an example for a web tool;
  this manifest says `private`, because a URL can carry a capability token
  and a page can be a LAN or intranet one. capd asks before a fetch from an
  untrusted, private context (`private_egress`).

## Tests

`cargo test -p atenia-tools` runs, outside a sandbox: traversal, link
escapes (in every component, `/proc` magic links, a link swapped in during
reads, on tmpfs only), hard links, special files, size limits and a tree comparison
showing that each writing action changes only the paths it names
(`tests/fs.rs`); the declared effect, journal and pointers of every action,
and capd's class of each with and without undo (`tests/reversibility.rs`);
the web tool against a local HTTPS server and CONNECT proxy from
`atenia-tools-testkit`, with a CA made at test time (`tests/web.rs`); and
the three programs against the toolhost's own MCP client
(`tests/protocol.rs`); and the cases an attacker or a careless model would
try, races during writes and recursive deletes on tmpfs among them
(`tests/fs_adversarial.rs`, `tests/web_adversarial.rs`). The VM scenario `tests/vm/scenarios/tools.toml` runs
them in their real sandboxes behind capd and the egress proxy.
