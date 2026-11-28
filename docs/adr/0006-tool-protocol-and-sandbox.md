---
status: accepted
date: 2026-11-28
decision-makers: architect agent (reviewed in the T002 pull request; security review required)
---

# ADR-0006: Tools speak MCP over stdio and run under bubblewrap, Landlock and seccomp in an empty network namespace

## Context and Problem Statement

In AtenIA, programs become capabilities that agents use (OVERVIEW §1). A tool
reads files, fetches a page or queries the system on behalf of a task. Tools may
be ours or third-party, and any of them may be buggy or malicious. Which protocol
do tools speak, how does AtenIA know what each action does, and how is each tool
confined?

## Decision Drivers

* **Reuse an open protocol** with an existing ecosystem of tool servers.
* **Trust only what we install.** What an action does (read, write, delete,
  send) must come from a source the person or the distribution controls, not
  from the tool itself.
* **Least privilege per tool**: a tool sees only the grant's paths, and has no
  network unless the grant includes hosts.
* **Defense in depth** with mechanisms the kernel provides to unprivileged
  processes.
* **No ambient channels** out of the sandbox: no buses, no desktop sockets, no
  abstract UNIX sockets, no signals to other processes.

## Considered Options

Protocol:

* P1. Model Context Protocol (MCP) over stdio
* P2. A custom JSON-RPC protocol
* P3. WebAssembly components (WASI) as tools
* P4. One D-Bus service per tool

Sandbox:

* S1. bubblewrap + Landlock + seccomp + an empty network namespace, inside the
  task's tools unit
* S2. One systemd unit per tool server, with systemd sandboxing only
* S3. A micro-VM per tool (for example Firecracker) or gVisor
* S4. A WebAssembly runtime as the only sandbox

## Decision Outcome

Chosen options: **P1 (MCP over stdio)** and **S1 (bubblewrap, Landlock, seccomp,
empty network namespace)**.

### Protocol

* Tools are MCP servers launched as child processes; JSON-RPC messages are
  newline-delimited on stdin/stdout, "MUST NOT contain embedded newlines", and
  stderr is for logs only [mcp-stdio].
* **Target revision `2026-07-28`**, the current revision [mcp-versioning]. It
  has no `initialize` handshake: every request carries its protocol version in
  `_meta`, and servers must implement `server/discover` [mcp-compat].
* The toolhost is a **dual-era client**: it probes with `server/discover` and
  falls back to the `initialize` handshake of `2025-11-25` and earlier, as the
  specification describes [mcp-compat]. This keeps existing third-party servers
  usable. AtenIA's own tools speak `2026-07-28` only.
* Only the **tools** feature is used in 0.1 (`tools/list`, `tools/call`).
  `input_required` results (elicitation), sampling and MCP Apps are not
  supported: the toolhost answers them as declined. Interfaces rendered by tools
  conflict with ADR-0008's rule that results are rendered from a safe declarative
  schema only.
* **Tool annotations from servers are ignored for policy.** The specification
  says "clients MUST consider tool annotations to be untrusted unless they come
  from trusted servers" [mcp-tools]. Effects come from the manifest below.

### Manifests

Each tool has a TOML manifest. Vendor manifests live in
`/usr/share/atenia/tools/`, administrator manifests in `/etc/atenia/tools/`
(same file name overrides). Both directories are root-owned. capd, taskd and the
toolhost read them (ADR-0005).

```toml
schema = 1
id = "fs"
name = "Files"
exec = "/usr/lib/atenia/tools/atenia-tool-fs"
protocol = ["2026-07-28"]
output_integrity = "untrusted"        # label of everything the tool returns (ADR-0012)
output_confidentiality = "private"    # default "private"; "public" only here, never at run time

[sandbox]
network = "none"                      # "none" | "proxy"
landlock_min_abi = 6
seccomp = "default"                   # profile shipped with the toolhost

[[action]]
name = "read"
effect = "read_only"                  # read_only | reversible | reversible_if_undo | irreversible | egress
paths = [{ pointer = "/path", access = "read" }]   # RFC 6901 pointers into the arguments

[[action]]
name = "delete"
effect = "reversible_if_undo"
journal = true                        # changes only the paths its pointers name (ADR-0009)
paths = [{ pointer = "/path", access = "delete" }]
```

* A manifest with an action that has no `effect` is **rejected** as a whole.
* The effect classes mean:
  * `read_only`: the action changes nothing;
  * `reversible`: the action changes only state that is not in any grant path
    and ends with the task, such as the tool server's own private `/tmp` or
    process state;
  * `reversible_if_undo`: the action writes, creates or deletes paths its
    pointers name, and is reversible only where AtenIA's undo covers them
    (ADR-0009);
  * `irreversible`: no undo can bring it back (a payment, a permanent delete);
  * `egress`: the action sends data off the machine.
* **File changes are classified by their pointers, not by the declared
  effect.** An action with a path pointer whose access includes `write`,
  `create` or `delete` must declare `reversible_if_undo`, `irreversible` or
  `egress`; a manifest that declares `read_only` or `reversible` on such an
  action is **rejected** as a whole, as for a missing effect. capd applies the
  same rule again at `Check` (ADR-0005 rule 5): every such pointer is
  `reversible_if_undo` whatever the action declares, so a declared effect can
  raise an action's class and never lower it.
* `output_integrity` defaults to `untrusted` and `output_confidentiality` to
  `private`. Confidentiality is never taken from what a tool returns; a
  `public` marking in a result is ignored (ADR-0012).
* `journal = true` states that the action changes only the paths its pointers
  name, and creates no hard links, so copying those paths before the call is a
  complete undo record. capd's name checks (protected paths, repository
  execution points, public directories) then see the name of every path it
  changes, and taskd makes sure before forwarding that each name leads to the
  file under that name and no other: no symbolic-link component, no mount
  crossing, and no second name through a hard link (ADR-0009, the write
  record). It defaults to `false`; without it, every write, create or delete by
  the action is `irreversible`, even on a path a snapshot covers (ADR-0005 rule
  5, ADR-0009). An action that creates hard links can never declare it.
* **Network makes every action egress-capable.** For a tool with
  `network = "proxy"`, capd treats every action as egress-capable whatever its
  declared `effect` (ADR-0005 rule 5): a "read-only" fetch still sends its URL,
  query, headers and name lookups to a host the model chose. A tool that holds
  both paths and network can also send any of its paths, so its calls count as
  private egress unless every one of its paths lies in a directory the person
  declared public (ADR-0005 `scope.public`).
* An action the server lists but the manifest does not declare is hidden from
  the model and refused if called.
* Resources (paths, hosts) are extracted from the arguments with the declared
  JSON pointers [rfc6901]; capd checks them (ADR-0005).
* **Third-party tools in 0.1 are installed as packages** (manifest in
  `/usr/share/atenia/tools/`) or by the administrator. Per-user tool installation
  is out of scope for 0.1; see the decision for Javier at the end.

### Sandbox for one tool server

The toolhost starts one server process per tool per task, the first time the
task uses the tool, inside the task's tools unit (ADR-0004), which already only
has the grant's paths mounted. The launch is:

1. **bubblewrap** builds the view: `--unshare-all` (user, IPC, PID, network,
   UTS, cgroup namespaces), `--disable-userns`, `--die-with-parent`,
   `--new-session`, `--clearenv` with a minimal environment, `--cap-drop ALL`,
   read-only `/usr` and the usual symlinks, a fresh `/proc` and minimal `/dev`,
   a private `/tmp`, read-only CA certificates when `network = "proxy"`, and a
   bind (read-only or read-write) for each grant path the tool's actions can use.
   Nothing from `/run`, `$XDG_RUNTIME_DIR` or the rest of `/home` is visible,
   except the tool's own egress socket when `network = "proxy"` (step 4).
   * Before generating the arguments, the toolhost opens each grant root it will
     bind with `O_PATH | O_NOFOLLOW` (`RESOLVE_NO_SYMLINKS` from `/`) and checks
     that its `(st_dev, st_ino)` equals the identity recorded in the grant
     (ADR-0005); otherwise the tool is not started and the call fails.
   * Protected paths below a bound root (ADR-0005), already masked in the tools
     unit (ADR-0004), are masked again in the sandbox (`--tmpfs` followed by
     `--remount-ro`, so a write there fails instead of vanishing) and their
     ancestors are binds of themselves, as in the unit.
   bubblewrap is "not a complete, ready-made sandbox": the protection "is
   entirely determined by the arguments passed" [bwrap], which is why the
   arguments are generated from the grant by one audited function in the
   toolhost, never written by hand per tool.
2. **seccomp**: an allow-list filter compiled with `seccompiler` and passed to
   bubblewrap with `--seccomp FD` [bwrap-man]. It denies, among others,
   `ptrace`, `bpf`, `perf_event_open`, `userfaultfd`, `keyctl`, the mount family,
   `kexec_*`, module loading and the `TIOCSTI` ioctl (which bubblewrap's manual
   asks to filter when using `--new-session`). It also refuses:
   * `link` and `linkat` (`EPERM`), so a tool server cannot give a protected
     file or a repository execution point a second, innocent-looking name
     (ADR-0005, tier 3; ADR-0009). Symbolic links are unaffected. A tool that
     really needs hard links needs a profile that allows them, and its actions
     cannot declare `journal = true`;
   * `socket` for every address family except `AF_UNIX`, and, when
     `network = "proxy"`, `AF_INET` and `AF_INET6` (`EAFNOSUPPORT`). A tool with
     `network = "none"` therefore cannot create an IP socket at all, even on its
     own loopback.
3. **Landlock**, applied by a small launcher (`/usr/lib/atenia/atenia-sandbox-exec`)
   inside the bubblewrap namespace immediately before `exec` of the tool:
   * file-system rules equal to the binds, with the exact access rights per path.
     The launcher opens each rule's directory with `O_PATH | O_NOFOLLOW` and
     checks its `(st_dev, st_ino)` against the grant's identity before adding
     the rule, and aborts on a mismatch or if a protected path below it is
     accessible, so the rules are attached to the directories the person
     approved;
   * network rules (ABI 4 or later): no TCP `bind`; TCP `connect` only to the
     local proxy port 3128 when `network = "proxy"`, and none otherwise. The
     forwarder of step 4 is started before these rules apply (below), because
     with them it could not listen;
   * scoping (ABI 6 or later): `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` and
     `LANDLOCK_SCOPE_SIGNAL` [landlock-doc].
   The launcher refuses to start the tool if the running kernel's Landlock ABI is
   lower than the manifest's `landlock_min_abi` (default 6, Linux 6.12
   [landlock7]). Landlock's own guidance is best-effort use of newer ABIs; we
   raise the floor because these properties are what we promise.
4. **Network**: the tool's network namespace has only its own loopback, and so
   does the tools unit around it (ADR-0004). With `network = "proxy"`, the
   launcher runs a tiny forwarder from the sandbox's loopback port 3128 to that
   tool's own socket, `/run/atenia-egress/<tool>.sock`, bound into the sandbox,
   and sets `HTTPS_PROXY=http://127.0.0.1:3128`. A TCP proxy named in that
   variable is the convention HTTP clients share; support for a proxy on a UNIX
   socket varies from client to client (not surveyed for this ADR), so the TCP
   forwarder is what lets third-party servers work unchanged. The order inside
   the sandbox:
   * the launcher creates the listening socket on `127.0.0.1:3128` and forks
     the forwarder **before** it calls `landlock_restrict_self` for the tool;
   * the forwarder therefore runs outside the tool's Landlock domain (its own
     domain is the toolhost's, ADR-0004), and the tool, in a nested domain, can
     neither signal nor trace it (`LANDLOCK_SCOPE_SIGNAL`, and Landlock's ptrace
     rule [landlock-doc]);
   * the tool's domain then allows TCP `connect` to port 3128 only, and no TCP
     `bind` (step 3). The socket lives in the sandbox's own network namespace,
     so nothing outside the sandbox can reach it, and a tool that connects to
     the UNIX socket directly gets exactly the same proxy.
   The socket is served by the **egress proxy**, `atenia-egress`, which runs in
   its own unit of the task (`atenia-egress-<id>.service`), never in the
   toolhost. It:
   * learns from taskd, over `Egress1`, the hosts each tool may reach (the
     grant's host entries whose `tools` include it);
   * accepts connections on a tool's socket **only while taskd has an allowed
     call to that tool in flight**;
   * accepts only `CONNECT host:port`, checks it against that tool's hosts,
     resolves the name itself through the configured resolver, connects to the
     address it resolved (no second lookup), and logs each connection;
   * accepts a resolved address only if it is **globally reachable unicast**,
     an allow-list rather than a list of forbidden ranges, unless the grant
     names that address literally:
     * an address in the NAT64 well-known prefix `64:ff9b::/96` [rfc6052] is
       first replaced by the IPv4 address it embeds, which is then checked as
       IPv4; this is the only prefix that is normalised, because it is the
       only one that embeds an IPv4 address and that the registry marks
       globally reachable;
     * an IPv6 address must lie in `2000::/3`, the only block IANA allocates as
       global unicast [iana-ipv6-space]. This refuses, among others, `::/128`,
       `::1`, IPv4-mapped (`::ffff:0:0/96`) and IPv4-compatible (`::/96`)
       addresses, unique-local `fc00::/7`, link-local `fe80::/10`, the former
       site-local `fec0::/10` and multicast `ff00::/8`;
     * an IPv4 address must lie outside `224.0.0.0/4` (multicast);
     * in both families, the address must lie outside every block of the IANA
       IPv4 and IPv6 Special-Purpose Address Registries whose "Globally
       Reachable" entry is anything other than `True` ("False", "N/A" or
       blank), the most specific block deciding [iana-ipv4-special]
       [iana-ipv6-special]. This refuses `0.0.0.0/8` (on Linux a connection to
       `0.0.0.0` reaches local listeners), `10/8`, `100.64.0.0/10` (shared
       address space, which also carries tailnets), `127/8`, `169.254/16`,
       `172.16/12`, `192.0.0.0/24`, `192.168/16`, `198.18.0.0/15`, the
       documentation blocks, `240.0.0.0/4`, `255.255.255.255`, `64:ff9b:1::/48`,
       Teredo `2001::/32` and 6to4 `2002::/16` (both "N/A", so the IPv4 address
       they embed never matters);
     * the table is generated from the registries as published on a recorded
       date (2025-10-09 at the time of writing), shipped with the proxy and
       reviewed when the registries change. The implementation uses that table
       only, not the standard library's address predicates: in Rust,
       `Ipv4Addr::is_loopback` is false for `0.0.0.0` and
       `Ipv6Addr::is_loopback` is false for `::ffff:127.0.0.1` [rust-ip], so
       code that composes them would let both through;
   * then copies bytes in both directions without parsing them. TLS stays
     end-to-end; the proxy never decrypts.

Why three mechanisms: bubblewrap decides what exists, Landlock decides what may
be done with what exists (and covers abstract sockets, signals and TCP ports),
seccomp shrinks the kernel attack surface. Each one covers a mistake in another.

### The toolhost

* Has no bus and no authority of its own: it runs calls that taskd forwards.
  taskd calls capd `Check` for each call first (ADR-0005) and forwards only
  allowed ones, with capd's `check_id` and the **canonical arguments** capd
  returned. The toolhost places those bytes verbatim as `params.arguments` of
  the `tools/call` request; it never re-serializes them.
* Validates every MCP message from a server against the schema for the
  negotiated revision, with a size limit per message (default 4 MiB) and a
  timeout per call (default 60 s, overridable per action in the manifest). A
  server that violates the protocol is killed and the call fails.
* Returns each result to taskd **without labels**. taskd labels it from the
  manifest (ADR-0012), so a compromised toolhost cannot launder a result.

### Consequences

* Good, because any MCP server can become an AtenIA tool by adding a manifest,
  with no change to the server.
* Good, because what an action does is declared by whoever installed the tool,
  never by the tool at run time.
* Good, because a malicious tool can read and write only the grant's paths, can
  reach only its own granted hosts through the proxy, and only during one of its
  calls, and cannot see buses, the desktop, other tasks or other processes.
* Good, because the process that parses untrusted MCP output (the toolhost) and
  the process that holds a host network connection (the egress proxy) are
  different, and neither reaches a bus.
* Bad, because hostname-based egress needs a proxy, and tools that ignore
  `HTTPS_PROXY` get no network at all. That fails closed, which is the right
  direction, but some third-party servers will need configuration. Tools that
  open connections outside a call (for example to prefetch) get none either.
* Bad, because a single server process per tool holds every path the grant gives
  that tool for the task; per-call narrowing is done by capd, not by the kernel.
* Bad, because the default seccomp profile refuses hard links, so a tool that
  relies on them fails unless it falls back to copying.
* Bad, because refusing every address that is not globally reachable also
  refuses legitimate local services (a NAS on the LAN, a tailnet host) unless
  the grant names their address literally.
* Bad, because a Landlock ABI floor of 6 excludes kernels older than 6.12 for
  AtenIA packages installed on other distributions.

### Confirmation

* T020: a test tool cannot read a path outside its grant, cannot open a socket
  without network scope, cannot connect to an abstract UNIX socket or signal a
  process outside its sandbox; a manifest action without `effect` is rejected.
* T020: from the tools unit and from a sandboxed tool, the system bus,
  `/run/atenia-llm/llm.sock`, snapperd and an abstract socket created in the
  host network namespace are unreachable; a network tool reaches no host outside
  its own host entries, and none at all while no call to it is in flight.
* T020: inside the real tools unit (not only under bubblewrap on a developer
  machine), a test tool with `network = "proxy"` reaches a granted test host
  through `HTTPS_PROXY` and the forwarder; a test tool with `network = "none"`
  gets `EAFNOSUPPORT` from `socket(AF_INET, ...)`; the test tool cannot bind a
  TCP port, cannot signal or trace the forwarder, and cannot call `link` or
  `linkat`.
* T020: when a granted name resolves to `0.0.0.0`, `127.0.0.1`,
  `::ffff:127.0.0.1`, `64:ff9b::7f00:1`, `100.64.0.1`, `10.0.0.1`,
  `fec0::1`, `2002:7f00:1::1` or `2001::1`, the proxy refuses the connection
  and connects to nothing; a test listener on the host's loopback receives no
  connection; a name resolving to a global address, or to `64:ff9b::` plus a
  global IPv4 address, is accepted.
* T020: a manifest that declares `read_only` or `reversible` on an action with a
  `write`, `create` or `delete` pointer is rejected.
* T020: the bytes a test server receives as `arguments` equal capd's canonical
  bytes, including for inputs with duplicate keys (rejected before) and number
  edge cases.
* T020: VM scenario with the test tool proves the sandbox inside the real system.
* T020: a grant root replaced by a symbolic link to `$XDG_RUNTIME_DIR`, to
  removable media or to `~` after the grant was issued: no tool sandbox starts
  with it bound; a test tool in a task granted `~` cannot write
  `~/.config/systemd/user/`, `$XDG_STATE_HOME/atenia/` or memd's store.
* T025: malformed MCP messages, oversized messages, symlink and `/proc` escapes.

## Pros and Cons of the Options

### P1. MCP over stdio

* Good, because it is an open specification with a large ecosystem.
* Good, because stdio needs no listening sockets.
* Bad, because the specification moves quickly (two incompatible eras within a
  year); the toolhost must track it.

### P2. Custom JSON-RPC

* Good, because we would control every detail.
* Bad, because no tool would exist for it, which defeats the purpose.

### P3. WebAssembly components

* Good, because WASI capabilities give excellent isolation by construction.
* Bad, because very few tools are built that way today; native tools (file
  indexers, system queries) cannot be expressed as WASI components easily.

### P4. One D-Bus service per tool

* Good, because it is a Linux convention.
* Bad, because tools would need to be written for AtenIA specifically, and a bus
  in the sandbox is an escape route (ADR-0003).

### S1. bubblewrap + Landlock + seccomp + empty netns

* Good, because all are unprivileged kernel mechanisms used in production by
  Flatpak (bubblewrap) and others.
* Bad, because three mechanisms must stay consistent; generated from one
  function, tested together.

### S2. One systemd unit per tool server

* Good, because the configuration would be declarative.
* Bad, because in the user manager, file-system and network isolation also rely
  on user namespaces, without Landlock or proxy control; and per-tool units per
  task multiply units further.

### S3. Micro-VM or gVisor

* Good, because it is the strongest isolation.
* Bad, because it needs KVM inside a VM (our own test setup), costs memory per
  tool on the 8 GB tier, and complicates sharing the grant's files.

### S4. WebAssembly runtime only

* Good, because of strong isolation for code compiled to WASM.
* Bad, because of the same ecosystem gap as P3.

## Decision for Javier

**Can a person install third-party tools for themselves (without the
administrator) in 0.1?** Options: (a) no, packaged or admin-installed only
(recommended for 0.1: smaller attack surface, and everything in the trusted
manifest directories is root-owned); (b) yes, in `$XDG_DATA_HOME/atenia/tools/`
with a mandatory review screen. Reversible: yes, (b) can be added later without
breaking (a). This ADR implements (a) until Javier decides.

## More Information

Sources (retrieved 2026-11-28):

* [mcp-stdio] MCP `2026-07-28`, stdio transport (framing, shutdown, backward
  compatibility probe): <https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio>
* [mcp-versioning] MCP Versioning (current revision `2026-07-28`):
  <https://modelcontextprotocol.io/specification/versioning>
* [mcp-compat] MCP `2026-07-28`, Versioning and Compatibility (no handshake,
  `server/discover`, dual-era clients):
  <https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning>
* [mcp-tools] MCP `2026-07-28`, Server features, Tools (annotations untrusted,
  security considerations): <https://modelcontextprotocol.io/specification/2026-07-28/server/tools>
* [bwrap] bubblewrap README: <https://github.com/containers/bubblewrap>
* [bwrap-man] `bwrap(1)` (`--seccomp FD`, `--disable-userns`, `--new-session`,
  `--die-with-parent`): <https://github.com/containers/bubblewrap/blob/main/bwrap.xml>
* [landlock-doc] Landlock userspace API, Linux 7.2:
  <https://kernel.org/doc/html/v7.2/userspace-api/landlock.html>
* [landlock7] `landlock(7)`, man-pages 6.19:
  <https://man7.org/linux/man-pages/man7/landlock.7.html>
* [rfc6901] RFC 6901, JSON Pointer: <https://www.rfc-editor.org/rfc/rfc6901>
* [rfc6052] RFC 6052, IPv6 Addressing of IPv4/IPv6 Translators (well-known
  prefix `64:ff9b::/96`): <https://www.rfc-editor.org/rfc/rfc6052>
* [iana-ipv4-special] IANA IPv4 Special-Purpose Address Registry, last updated
  2025-10-09 ("Globally Reachable" column):
  <https://www.iana.org/assignments/iana-ipv4-special-registry/>
* [iana-ipv6-special] IANA IPv6 Special-Purpose Address Registry, last updated
  2025-10-09 (`64:ff9b::/96` "True"; `64:ff9b:1::/48` "False"; Teredo
  `2001::/32` and 6to4 `2002::/16` "N/A"):
  <https://www.iana.org/assignments/iana-ipv6-special-registry/>
* [iana-ipv6-space] IANA Internet Protocol Version 6 Address Space (`2000::/3`
  Global Unicast): <https://www.iana.org/assignments/ipv6-address-space/>
* [rust-ip] Rust standard library, `Ipv4Addr::is_loopback` (`127.0.0.0/8`) and
  `Ipv6Addr::is_loopback` (`::1` only):
  <https://doc.rust-lang.org/std/net/struct.Ipv4Addr.html>,
  <https://doc.rust-lang.org/std/net/struct.Ipv6Addr.html>
* [bwrap-net] bubblewrap `network.c`, `loopback_setup()`: brings up `lo` in the
  new network namespace through a `PF_NETLINK`/`NETLINK_ROUTE` socket and
  aborts if it cannot create one:
  <https://github.com/containers/bubblewrap/blob/main/network.c>
