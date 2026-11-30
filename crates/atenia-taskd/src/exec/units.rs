//! The units of a task and their properties (ADR-0004), as data.
//!
//! Everything taskd asks the user manager to create is decided here, in pure
//! functions, so that the unit tests can hold the property lists against
//! ADR-0004's tables without a service manager. [`super::systemd`] turns a
//! [`Property`] into the `(sv)` pair `StartTransientUnit` takes.
//!
//! A task with ID `<id>` gets the slice `app-atenia-task-<id>.slice`, with the
//! budget's limits, and the agent service `atenia-agent-<id>.service` in it.
//! The tools and egress services of ADR-0004 (and the four settings ADR-0018
//! changes for the tools unit) need an issued grant and the toolhost; they are
//! not started by this version of taskd (see the module documentation of
//! [`super`]).

use std::time::Duration;

use atenia_proto::capability::Budget;
use atenia_proto::id::TaskId;

/// Where AtenIA's programs are installed (ADR-0004, OVERVIEW §3).
pub const LIB_DIR: &str = "/usr/lib/atenia";

/// The launcher that applies the Landlock domain of every task unit's main
/// process before `exec` (ADR-0004, ADR-0006).
pub const LAUNCHER: &str = "/usr/lib/atenia/atenia-sandbox-exec";

/// The agent loop (T014).
pub const AGENT: &str = "/usr/lib/atenia/atenia-agent";

/// `env(1)`, which starts every task unit with an empty environment.
pub const ENV: &str = "/usr/bin/env";

/// How long systemd waits for a task service to exit after `SIGTERM` before
/// it sends `SIGKILL`. A compromised agent that ignores `SIGTERM` is gone
/// within this time of a cancel.
pub const STOP_TIMEOUT: Duration = Duration::from_secs(10);

/// `EPERM`, the error a system call refused by a unit's filter returns
/// (`SystemCallErrorNumber=`), instead of killing the process with `SIGSYS`.
const EPERM: i32 = 1;

/// The system calls of `io_uring`, refused in every task unit (ADR-0015 §4).
const IO_URING: [&str; 3] = ["io_uring_setup", "io_uring_enter", "io_uring_register"];

/// The names of a task's units.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitNames {
    /// `app-atenia-task-<id>.slice`.
    pub slice: String,
    /// `atenia-agent-<id>.service`.
    pub agent: String,
}

impl UnitNames {
    /// The names of task `id`'s units. Task IDs are lower-case ULIDs without
    /// dashes, so the slice nests exactly in `app-atenia-task.slice`.
    #[must_use]
    pub fn of(id: &TaskId) -> Self {
        Self {
            slice: format!("app-atenia-task-{id}.slice"),
            agent: format!("atenia-agent-{id}.service"),
        }
    }
}

/// The glob patterns that match every unit taskd creates, for finding the
/// units left by an earlier taskd (`ListUnitsByPatterns`, ADR-0004).
pub const UNIT_PATTERNS: [&str; 4] = [
    "app-atenia-task-*.slice",
    "atenia-agent-*.service",
    "atenia-tools-*.service",
    "atenia-egress-*.service",
];

/// The task ID in the name of a unit that [`UNIT_PATTERNS`] matches, if the
/// rest of the name is a valid task ID.
#[must_use]
pub fn task_of_unit(unit: &str) -> Option<TaskId> {
    let id = [
        ("app-atenia-task-", ".slice"),
        ("atenia-agent-", ".service"),
        ("atenia-tools-", ".service"),
        ("atenia-egress-", ".service"),
    ]
    .iter()
    .find_map(|(prefix, suffix)| unit.strip_prefix(prefix)?.strip_suffix(suffix))?;
    id.parse().ok()
}

/// A property value, in the D-Bus types `org.freedesktop.systemd1(5)`
/// documents for transient units.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// `b`.
    Bool(bool),
    /// `s`.
    Str(String),
    /// `u`.
    U32(u32),
    /// `t`.
    U64(u64),
    /// `i`.
    I32(i32),
    /// `as`.
    Strv(Vec<String>),
    /// `a(ss)`: `TemporaryFileSystem=` path and options.
    Mounts(Vec<(String, String)>),
    /// `a(sasb)`: the command of `ExecStart=`, `(path, argv, ignore_failure)`.
    Exec(String, Vec<String>, bool),
    /// `(bas)`: an allow (`true`) or deny (`false`) list, as
    /// `SystemCallFilter=` and `RestrictAddressFamilies=` take it.
    List(bool, Vec<String>),
    /// `h`: the unit's end of its channel to taskd (ADR-0004,
    /// "Communication"), filled in when the call is sent.
    Channel,
}

/// One property of a transient unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Property {
    /// The D-Bus property name (`MemoryMax`, `RuntimeMaxUSec`, ...).
    pub name: &'static str,
    /// Its value.
    pub value: Value,
}

const fn prop(name: &'static str, value: Value) -> Property {
    Property { name, value }
}

fn strv(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// The limits of a task's slice and agent service, from its budget or, before
/// a grant exists, from the planning limits of `taskd.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// `MemoryMax=` of the slice, in bytes; `MemoryHigh=` is 90 % of it.
    pub memory_max_bytes: u64,
    /// `CPUQuota=` of the slice, in percent of one CPU.
    pub cpu_quota_percent: u32,
    /// `TasksMax=` of the slice.
    pub tasks_max: u32,
    /// `RuntimeMaxSec=` of the agent service: what is left of the wall-time
    /// budget for this active period (ADR-0004, "Lifecycle").
    pub runtime: Duration,
}

impl Limits {
    /// The limits of a task with a grant's `budget`, of which
    /// `used_wall_seconds` were spent in earlier active periods. `None`
    /// when no wall time is left.
    #[must_use]
    pub fn from_budget(budget: &Budget, used_wall_seconds: u32) -> Option<Self> {
        let left = budget.wall_seconds.checked_sub(used_wall_seconds)?;
        (left > 0).then(|| Self {
            memory_max_bytes: budget.memory_max_bytes,
            cpu_quota_percent: budget.cpu_quota_percent,
            tasks_max: budget.tasks_max,
            runtime: Duration::from_secs(u64::from(left)),
        })
    }

    /// `MemoryHigh=`: 90 % of `MemoryMax=` (ADR-0004), where the kernel
    /// starts reclaiming before it kills.
    #[must_use]
    pub const fn memory_high_bytes(&self) -> u64 {
        self.memory_max_bytes / 10 * 9
    }
}

/// The properties of the slice `app-atenia-task-<id>.slice`: the budget's
/// limits for every process of the task (ADR-0004, "Limits on the slice").
#[must_use]
pub fn slice_properties(id: &TaskId, limits: &Limits) -> Vec<Property> {
    vec![
        prop("Description", Value::Str(format!("AtenIA task {id}"))),
        prop("MemoryMax", Value::U64(limits.memory_max_bytes)),
        prop("MemoryHigh", Value::U64(limits.memory_high_bytes())),
        // CPUQuota= in microseconds of CPU time per second of wall time.
        prop(
            "CPUQuotaPerSecUSec",
            Value::U64(u64::from(limits.cpu_quota_percent) * 10_000),
        ),
        prop("TasksMax", Value::U64(u64::from(limits.tasks_max))),
    ]
}

/// The top-level directories that every task unit sees as an empty,
/// read-only tmpfs (ADR-0004, "a minimal system view").
pub const HIDDEN_SYSTEM_DIRS: [&str; 5] = ["/var", "/srv", "/opt", "/mnt", "/media"];

/// The directories of [`HIDDEN_SYSTEM_DIRS`] for which `is_dir` holds, in
/// that order: the ones to cover with a tmpfs on this system.
///
/// `TemporaryFileSystem=` fails the whole unit (`226/NAMESPACE`) when a path
/// does not exist, and some systems lack one of them (Arch Linux's
/// `filesystem` package has no `/media`). A directory that does not exist
/// holds nothing to hide; only root can create it, and a unit started after
/// that covers it. The remaining case, root creating the directory and
/// mounting something on it while a task runs, is a residual risk:
/// removable media are mounted under `/run/media` (udisks2), which is empty
/// in every task unit.
#[must_use]
pub fn hidden_system_dirs(is_dir: impl Fn(&str) -> bool) -> Vec<&'static str> {
    HIDDEN_SYSTEM_DIRS
        .iter()
        .copied()
        .filter(|d| is_dir(d))
        .collect()
}

/// The confinement every task service shares (ADR-0004, "Confinement"):
/// standard hardening, no core dumps, a read-only system, an empty home and
/// `/tmp`, a minimal system view (the directories `hidden` covered with an
/// empty read-only tmpfs, see [`hidden_system_dirs`]) and `/dev`, an empty
/// `/run`, its own PID and IPC namespaces, no cgroup file system, protected
/// kernel and clock, no `io_uring` (ADR-0015 §4), and refused system calls
/// failing with `EPERM`.
///
/// `ProtectControlGroups=strict` is an extra layer under
/// `InaccessiblePaths=/sys/fs/cgroup` (ADR-0004, "Cgroup file system"): the
/// unit gets its own cgroup namespace, rooted at its own cgroup, and a
/// read-only cgroup file system, which the mask then hides. systemd 262
/// honours it in the user manager (checked in the VM scenario
/// `task-units`); on the bus it is the string property
/// `ProtectControlGroupsEx`, as `ProtectControlGroups` is the boolean.
fn baseline(hidden: &[&str]) -> Vec<Property> {
    vec![
        prop("NoNewPrivileges", Value::Bool(true)),
        prop("RestrictSUIDSGID", Value::Bool(true)),
        prop("LockPersonality", Value::Bool(true)),
        prop("RestrictRealtime", Value::Bool(true)),
        prop("SystemCallArchitectures", Value::Strv(strv(&["native"]))),
        prop("UMask", Value::U32(0o077)),
        prop("LimitCORE", Value::U64(0)),
        prop("LimitCORESoft", Value::U64(0)),
        prop("ProtectSystem", Value::Str("strict".to_owned())),
        prop("ProtectHome", Value::Str("tmpfs".to_owned())),
        prop("PrivateTmp", Value::Bool(true)),
        prop(
            "TemporaryFileSystem",
            Value::Mounts(
                hidden
                    .iter()
                    .map(|p| (*p, "ro"))
                    .chain([("/dev/shm", ""), ("/run", "")])
                    .map(|(p, o)| (p.to_owned(), o.to_owned()))
                    .collect(),
            ),
        ),
        prop(
            "InaccessiblePaths",
            Value::Strv(strv(&[
                "-/var/lib/systemd/coredump",
                "-/var/log/journal",
                "/dev/pts",
                "-/dev/mqueue",
                "-/dev/hugepages",
                "/sys/fs/cgroup",
            ])),
        ),
        prop("ProtectControlGroupsEx", Value::Str("strict".to_owned())),
        prop("PrivateDevices", Value::Bool(true)),
        prop("PrivatePIDs", Value::Str("yes".to_owned())),
        prop("ProtectKernelTunables", Value::Bool(true)),
        prop("ProtectKernelModules", Value::Bool(true)),
        prop("ProtectKernelLogs", Value::Bool(true)),
        prop("ProtectHostname", Value::Bool(true)),
        prop("ProtectClock", Value::Bool(true)),
        prop("PrivateIPC", Value::Bool(true)),
    ]
}

/// The system-call filter of a task service: `allowed` first, because the
/// first `SystemCallFilter=` decides whether the filter is an allow-list
/// [systemd.exec(5)], then `io_uring` removed from it (ADR-0015 §4), and a
/// refused call fails with `EPERM`.
fn syscall_filter(allowed: &[&str]) -> [Property; 3] {
    [
        prop("SystemCallFilter", Value::List(true, strv(allowed))),
        prop("SystemCallFilter", Value::List(false, strv(&IO_URING))),
        prop("SystemCallErrorNumber", Value::I32(EPERM)),
    ]
}

/// The command line of the agent service: an empty environment (`env -i`),
/// then the launcher with a Landlock domain that allows reading and executing
/// `/usr` and nothing else, after it has checked that the cgroup file system
/// and the terminals are masked (`InaccessiblePaths=`), then the agent with
/// the task ID.
#[must_use]
pub fn agent_command(id: &TaskId) -> Vec<String> {
    [
        ENV,
        "-i",
        LAUNCHER,
        "unit",
        "--ro",
        "/usr",
        "--masked",
        "/sys/fs/cgroup",
        "--masked",
        "/dev/pts",
        "--",
        AGENT,
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .chain(std::iter::once(id.to_string()))
    .collect()
}

/// The properties of `atenia-agent-<id>.service` (ADR-0004, "Per service",
/// the agent column): the baseline with the system directories `hidden`
/// ([`hidden_system_dirs`]), no network and no socket of any family, no
/// namespaces, no writable executable memory, and the channel to taskd as
/// standard input and output.
#[must_use]
pub fn agent_properties(
    id: &TaskId,
    names: &UnitNames,
    limits: &Limits,
    hidden: &[&str],
) -> Vec<Property> {
    let command = agent_command(id);
    let mut p = vec![
        prop(
            "Description",
            Value::Str(format!("AtenIA agent of task {id}")),
        ),
        prop("Slice", Value::Str(names.slice.clone())),
        prop("Type", Value::Str("exec".to_owned())),
        // Collected once inactive or failed; until taskd has read the
        // outcome, its reference (AddRef) keeps the unit loaded.
        prop("CollectMode", Value::Str("inactive-or-failed".to_owned())),
        prop("AddRef", Value::Bool(true)),
        prop("ExecStart", Value::Exec(command[0].clone(), command, false)),
        prop("StandardInputFileDescriptor", Value::Channel),
        prop("StandardOutputFileDescriptor", Value::Channel),
        // systemd gives standard error a copy of standard output whenever
        // StandardError= equals StandardOutput= (journal by default in the
        // user manager), even when standard output is a passed descriptor:
        // the agent's messages would then go into the channel. A
        // StandardOutput= other than journal keeps them apart; the passed
        // descriptor still wins for standard output itself.
        prop("StandardOutput", Value::Str("null".to_owned())),
        prop("StandardError", Value::Str("journal".to_owned())),
        prop(
            "RuntimeMaxUSec",
            Value::U64(u64::try_from(limits.runtime.as_micros()).unwrap_or(u64::MAX)),
        ),
        prop(
            "TimeoutStopUSec",
            Value::U64(u64::try_from(STOP_TIMEOUT.as_micros()).unwrap_or(u64::MAX)),
        ),
    ];
    p.extend(baseline(hidden));
    p.extend([
        prop("PrivateNetwork", Value::Bool(true)),
        prop("RestrictAddressFamilies", Value::List(true, Vec::new())),
        // An empty set of allowed namespace types: RestrictNamespaces=yes.
        prop("RestrictNamespaces", Value::U64(0)),
        prop("MemoryDenyWriteExecute", Value::Bool(true)),
    ]);
    // @sandbox holds the Landlock calls the launcher makes before exec.
    p.extend(syscall_filter(&["@system-service", "@sandbox"]));
    p
}

#[cfg(test)]
mod tests {
    use atenia_proto::capability::{Budget, Money};

    use super::*;

    fn id() -> TaskId {
        "01jd8x3k2m4n5p6q7r8s9t0v1w".parse().unwrap()
    }

    fn limits() -> Limits {
        Limits {
            memory_max_bytes: 1 << 30,
            cpu_quota_percent: 150,
            tasks_max: 64,
            runtime: Duration::from_secs(600),
        }
    }

    fn find<'a>(props: &'a [Property], name: &str) -> Vec<&'a Value> {
        props
            .iter()
            .filter(|p| p.name == name)
            .map(|p| &p.value)
            .collect()
    }

    #[test]
    fn names_nest_the_slice_and_round_trip_the_id() {
        let n = UnitNames::of(&id());
        assert_eq!(n.slice, "app-atenia-task-01jd8x3k2m4n5p6q7r8s9t0v1w.slice");
        assert_eq!(n.agent, "atenia-agent-01jd8x3k2m4n5p6q7r8s9t0v1w.service");
        assert_eq!(task_of_unit(&n.slice), Some(id()));
        assert_eq!(task_of_unit(&n.agent), Some(id()));
        assert_eq!(
            task_of_unit("atenia-tools-01jd8x3k2m4n5p6q7r8s9t0v1w.service"),
            Some(id())
        );
        assert_eq!(task_of_unit("atenia-agent-x.service"), None);
        assert_eq!(task_of_unit("atenia-taskd.service"), None);
        assert_eq!(
            task_of_unit("app-atenia-task-01jd8x3k2m4n5p6q7r8s9t0v1w.service"),
            None
        );
    }

    #[test]
    fn the_slice_carries_the_budget() {
        let p = slice_properties(&id(), &limits());
        assert_eq!(find(&p, "MemoryMax"), [&Value::U64(1 << 30)]);
        // 90 % of MemoryMax, rounded down to a multiple of ten bytes' share.
        assert_eq!(find(&p, "MemoryHigh"), [&Value::U64((1 << 30) / 10 * 9)]);
        assert_eq!(find(&p, "CPUQuotaPerSecUSec"), [&Value::U64(1_500_000)]);
        assert_eq!(find(&p, "TasksMax"), [&Value::U64(64)]);
    }

    #[test]
    fn the_agent_has_the_adr_0004_baseline_and_its_own_column() {
        let n = UnitNames::of(&id());
        let p = agent_properties(&id(), &n, &limits(), &HIDDEN_SYSTEM_DIRS);
        let yes = |name: &str| {
            assert_eq!(find(&p, name), [&Value::Bool(true)], "{name}");
        };
        for name in [
            "NoNewPrivileges",
            "RestrictSUIDSGID",
            "LockPersonality",
            "RestrictRealtime",
            "PrivateTmp",
            "PrivateDevices",
            "ProtectKernelTunables",
            "ProtectKernelModules",
            "ProtectKernelLogs",
            "ProtectHostname",
            "ProtectClock",
            "PrivateIPC",
            "PrivateNetwork",
            "MemoryDenyWriteExecute",
            "AddRef",
        ] {
            yes(name);
        }
        assert_eq!(find(&p, "PrivatePIDs"), [&Value::Str("yes".into())]);
        // Its own cgroup namespace and a read-only cgroup file system under
        // the mask; never the boolean ProtectControlGroups, which cannot say
        // strict.
        assert_eq!(
            find(&p, "ProtectControlGroupsEx"),
            [&Value::Str("strict".into())]
        );
        assert_eq!(find(&p, "ProtectControlGroups"), Vec::<&Value>::new());
        assert_eq!(find(&p, "ProtectSystem"), [&Value::Str("strict".into())]);
        assert_eq!(find(&p, "ProtectHome"), [&Value::Str("tmpfs".into())]);
        assert_eq!(find(&p, "LimitCORE"), [&Value::U64(0)]);
        assert_eq!(find(&p, "LimitCORESoft"), [&Value::U64(0)]);
        assert_eq!(find(&p, "UMask"), [&Value::U32(0o077)]);
        assert_eq!(find(&p, "Slice"), [&Value::Str(n.slice.clone())]);
        assert_eq!(find(&p, "Type"), [&Value::Str("exec".into())]);
        assert_eq!(find(&p, "RuntimeMaxUSec"), [&Value::U64(600_000_000)]);
        // RestrictAddressFamilies=none and RestrictNamespaces=yes.
        assert_eq!(
            find(&p, "RestrictAddressFamilies"),
            [&Value::List(true, Vec::new())]
        );
        assert_eq!(find(&p, "RestrictNamespaces"), [&Value::U64(0)]);
        // Empty /run, a minimal /dev and system view, no cgroup file system.
        let Value::Mounts(tmpfs) = find(&p, "TemporaryFileSystem")[0] else {
            panic!("TemporaryFileSystem is a(ss)");
        };
        for (path, opts) in [
            ("/run", ""),
            ("/dev/shm", ""),
            ("/var", "ro"),
            ("/srv", "ro"),
            ("/opt", "ro"),
            ("/mnt", "ro"),
            ("/media", "ro"),
        ] {
            assert!(
                tmpfs.contains(&(path.to_owned(), opts.to_owned())),
                "{path}"
            );
        }
        let Value::Strv(hidden) = find(&p, "InaccessiblePaths")[0] else {
            panic!("InaccessiblePaths is as");
        };
        for path in [
            "/sys/fs/cgroup",
            "/dev/pts",
            "-/dev/mqueue",
            "-/dev/hugepages",
            "-/var/lib/systemd/coredump",
            "-/var/log/journal",
        ] {
            assert!(hidden.iter().any(|h| h == path), "{path}");
        }
        // The allow-list first, then io_uring taken out of it and refused
        // with EPERM (ADR-0015 §4).
        assert_eq!(
            find(&p, "SystemCallFilter"),
            [
                &Value::List(true, strv(&["@system-service", "@sandbox"])),
                &Value::List(false, strv(&IO_URING)),
            ]
        );
        assert_eq!(find(&p, "SystemCallErrorNumber"), [&Value::I32(1)]);
        // The channel is standard input and output; errors go to the journal.
        assert_eq!(find(&p, "StandardInputFileDescriptor"), [&Value::Channel]);
        assert_eq!(find(&p, "StandardOutputFileDescriptor"), [&Value::Channel]);
        assert_eq!(find(&p, "StandardError"), [&Value::Str("journal".into())]);
        // Not journal, or systemd copies the channel to standard error.
        assert_eq!(find(&p, "StandardOutput"), [&Value::Str("null".into())]);
        // No environment is passed on: the command starts with env -i.
        assert_eq!(find(&p, "Environment"), Vec::<&Value>::new());
    }

    #[test]
    fn the_agent_runs_under_the_launcher_with_an_empty_environment() {
        let n = UnitNames::of(&id());
        let p = agent_properties(&id(), &n, &limits(), &HIDDEN_SYSTEM_DIRS);
        let [Value::Exec(path, argv, false)] = find(&p, "ExecStart")[..] else {
            panic!("one ExecStart that must succeed");
        };
        assert_eq!(path, "/usr/bin/env");
        assert_eq!(
            argv,
            &[
                "/usr/bin/env",
                "-i",
                "/usr/lib/atenia/atenia-sandbox-exec",
                "unit",
                "--ro",
                "/usr",
                "--masked",
                "/sys/fs/cgroup",
                "--masked",
                "/dev/pts",
                "--",
                "/usr/lib/atenia/atenia-agent",
                "01jd8x3k2m4n5p6q7r8s9t0v1w",
            ]
        );
    }

    #[test]
    fn a_missing_system_directory_is_left_out_of_the_tmpfs_list() {
        // Arch Linux has no /media: listing it would fail the unit at
        // NAMESPACE.
        let hidden = hidden_system_dirs(|d| d != "/media");
        assert_eq!(hidden, ["/var", "/srv", "/opt", "/mnt"]);
        assert_eq!(hidden_system_dirs(|_| true), HIDDEN_SYSTEM_DIRS);
        let n = UnitNames::of(&id());
        let p = agent_properties(&id(), &n, &limits(), &hidden);
        let Value::Mounts(tmpfs) = find(&p, "TemporaryFileSystem")[0] else {
            panic!("TemporaryFileSystem is a(ss)");
        };
        let paths: Vec<&str> = tmpfs.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(paths, ["/var", "/srv", "/opt", "/mnt", "/dev/shm", "/run"]);
    }

    #[test]
    fn the_wall_time_left_is_the_runtime_limit() {
        let budget = Budget {
            steps: 10,
            input_tokens: 1,
            output_tokens: 1,
            money: Money {
                micros: 0,
                currency: "EUR".parse().unwrap(),
            },
            wall_seconds: 300,
            memory_max_bytes: 1 << 29,
            cpu_quota_percent: 50,
            tasks_max: 32,
        };
        let l = Limits::from_budget(&budget, 100).unwrap();
        assert_eq!(l.runtime, Duration::from_secs(200));
        assert_eq!(l.memory_max_bytes, 1 << 29);
        assert_eq!(l.cpu_quota_percent, 50);
        assert_eq!(l.tasks_max, 32);
        assert_eq!(Limits::from_budget(&budget, 300), None);
        assert_eq!(Limits::from_budget(&budget, 301), None);
    }
}
