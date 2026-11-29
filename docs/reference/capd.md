# atenia-capd, the capability broker

Status: **pre-alpha**. capd works on its own and is tested in a VM, but no
AtenIA component calls it yet: taskd (T012) and routerd (T016) are still to
come. Nothing here is a security guarantee for a real system yet.

capd decides, for every tool call an AtenIA task makes, whether the call is
inside what the person granted to that task. It is the policy layer of
ADR-0005; the sandboxes of ADR-0004 and ADR-0006 are the layers below it.

## What it does

* **Issue.** taskd asks capd for a grant for one task: the paths, hosts, tools
  and actions it may use, a budget, an expiry (at most 24 hours) and calls the
  person approved in advance. capd checks the request and stores the grant.
  A grant never widens.
* **Check.** Before each tool call, taskd asks capd. capd parses the call's
  arguments strictly, finds the paths in them with the tool's trusted
  manifest, and answers `allow`, `deny` or `needs_decision` (the person must
  approve). Every answer is in the journal.
* **Revoke and expire.** A grant ends when taskd revokes it, at its expiry, or
  when its budget is used up. The next check of an ended grant is `deny`.

The interface is `org.atenia.Capabilities1` on the system bus; its exact
rules are in
[docs/architecture/dbus/Capabilities1.md](../architecture/dbus/Capabilities1.md).

## Who may use a grant

capd looks at the caller at every call: its uid, and the systemd unit its
process is in. Only the owner's `atenia-taskd.service` may issue grants and
check tool calls, and only the owner's `atenia-routerd.service` may check and
charge model calls. Any process of the owner may read and revoke its grants;
a process inside a running task may only revoke. Another user can never see or
use your grants. A caller capd cannot place in a unit (the bus gave no
process descriptor) is refused everything but `Revoke`, `Get` and `List`.

## Paths that need more than a grant

Under a grant on your home, capd keeps some places out of reach
(ADR-0005, "Protected paths"):

* **Never**, whatever you approve: AtenIA's own state
  (`~/.config/atenia`, `~/.local/share/atenia`, `~/.local/state/atenia`, or
  the same below moved XDG directories) and `~/.snapshots`.
* **Only when named and authorized** (polkit asks for an administrator's
  password): every hidden entry of your home (`~/.config`, `~/.ssh`,
  `~/.bashrc`, ...), all of your XDG directories and `~/.local`, the list in
  `/usr/share/atenia/capd.toml` (for example `~/bin`), and paths outside your
  home. A write there always needs your decision.
* **Always your decision**: writing a repository's `.git` entry, its
  `config`, its `commondir` (which tells git where its configuration and
  hooks are), its hooks or submodules, or a direnv file (`.envrc`,
  `.direnv/`) in a granted project.

A grant on a device on your local network, named by its address, also needs
polkit; loopback, link-local and multicast addresses are refused.

## When you are asked

A call inside the grant still waits for your decision when it is one of
these (ADR-0012, ADR-0005 rule 6). It does not matter what the model
believes or what a web page or a document told it: taskd labels what the
task has seen, and capd decides from the labels and the tool's trusted
manifest.

* **It cannot be undone**: an action its manifest declares `irreversible`
  (sending mail, paying, a permanent delete), a change to a file that no
  snapshot or journal covers, and an action that says it changes files but
  names none of them in its arguments. Even when the task has read nothing
  but your own request.
* **It could send private data out** after the task has read something it
  cannot trust (any tool result, a fetched page, a file from your
  Downloads): a call of a tool that can reach the network, while the task's
  context or the tool's sandbox holds anything private. Everything is
  private unless it comes from a directory you declared public, a tool
  whose manifest says its output is public, or a request you marked public.
  A "read-only" fetch counts: its URL leaves the machine.
* **It would make private data public**: writing into a directory you
  declared public while the task or the tool holds anything private, also
  when the request is your own.

Approving runs that exact call once; the same call again asks again. Changes
that snapshots or the journal cover run without asking, because you can undo
them.

## Files

| Path | What |
|---|---|
| `/usr/lib/atenia/atenia-capd` | the service |
| `/usr/lib/systemd/system/atenia-capd.service` | its hardened unit; started by the bus on first use |
| `/usr/lib/sysusers.d/atenia-capd.conf` | its system user, `atenia-capd` |
| `/usr/share/dbus-1/system.d/org.atenia.Capabilities1.conf` | who may own and call the bus name |
| `/usr/share/dbus-1/system-services/org.atenia.Capabilities1.service` | bus activation |
| `/usr/share/polkit-1/actions/org.atenia.capabilities.policy` | the polkit action `org.atenia.capabilities.grant-privileged` |
| `/usr/share/atenia/capd.toml` | vendor configuration (do not edit) |
| `/etc/atenia/capd.toml` | your additions |
| `/usr/share/atenia/tools/*.toml`, `/etc/atenia/tools/*.toml` | trusted tool manifests (ADR-0006); a file in `/etc` replaces the vendor file with the same name |
| `/var/lib/atenia-capd/grants.sqlite` | every user's grants; the directory is `0700` and the file `0600`, readable by capd alone |

capd reads only manifests owned by root that neither group nor others can
write. A manifest that breaks a rule of ADR-0006 is ignored as a whole and
logged; its tool is then unknown and every call to it is refused.
`systemctl reload atenia-capd` reads the manifests again.

## Configuration

`/etc/atenia/capd.toml` takes the same keys as the vendor file:

```toml
# Add protected entries, relative to the home or an XDG directory.
protected = ["~/scripts", "$XDG_CONFIG_HOME/kitty"]

# Paths outside the home a grant may name without polkit.
allowed_outside_home = ["/srv/shared"]

[limits]
max_active_grants = 64        # per user
max_pending_approvals = 256   # per user
max_calls_per_second = 50     # per user
max_grant_seconds = 86400     # at most 24 hours
```

Unlike other AtenIA configuration files
([configuration.md](configuration.md)), the lists `protected` and
`allowed_outside_home` are **added** to the vendor's, never replaced: you can
protect more, not less. The `limits` replace the vendor's values. An unknown
key, a malformed entry or a limit out of range stops capd from starting, and
the journal names the file. Restart capd after a change
(`systemctl restart atenia-capd`).

Beyond a limit, capd refuses with `org.atenia.Error.PolicyDenied` and a
message that starts with `rate_limited` or `too_many_grants`. Other users are
not affected.

## Reading the audit trail

Every grant, check, charge, approval, escalation, revocation and expiry is one
journal entry. So is every one of these calls that capd refuses, for example
a check from a program other than taskd or from another user: its
`ATENIA_RESULT` is `refused` and its `ATENIA_REASON` the error's code
(`access_denied`, `invalid_argument`, `rate_limited`, ...). Arguments are
never logged; the entry of a check that was evaluated carries their SHA-256
digest.

```sh
journalctl _SYSTEMD_UNIT=atenia-capd.service ATENIA_GRANT=<grant id> \
    -o verbose --output-fields=ATENIA_OPERATION,ATENIA_RESULT,ATENIA_REASON,ATENIA_TOOL,ATENIA_ACTION,ATENIA_CHECK
```

Trust an entry only when `_SYSTEMD_UNIT` is `atenia-capd.service` and `_UID`
is the `atenia-capd` user: the journal sets those fields itself.

## What capd does not do yet

* It does not check hosts per call: the manifest format has no way to say
  where a call's host is. Hosts in a grant are enforced by the egress proxy
  (T020).
* Whether polkit shows its password dialog in your desktop session for a
  request from taskd (a user service) has not been verified; the VM test has
  no desktop.
* Grants are checked against names, as ADR-0005 says. taskd makes the names
  true (it resolves every path without following links); until taskd exists,
  nothing does.
