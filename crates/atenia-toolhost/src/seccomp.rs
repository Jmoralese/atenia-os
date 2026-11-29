//! The default seccomp profile of tool servers (ADR-0006, step 2; threat
//! model C11, C13).
//!
//! The profile is two classic BPF programs compiled with `seccompiler`, which
//! bubblewrap installs, one after the other, with `--add-seccomp-fd` just
//! before it runs the launcher (and with it the tool). The kernel runs every
//! installed filter on each system call and the most restrictive answer
//! wins (`seccomp(2)`, "If multiple filters exist ... the return value ...
//! with the highest precedence"); between two `SECCOMP_RET_ERRNO` answers the
//! later filter's errno is returned, which only happens here for calls both
//! filters refuse.
//!
//! 1. **The allow-list.** Every system call that is not listed fails with
//!    `EPERM`. The list is systemd's `@system-service` set minus what
//!    ADR-0006 and ADR-0015 §4 deny: `ptrace`, `process_vm_readv`,
//!    `process_vm_writev`, `kcmp`, `pidfd_getfd` (the ptrace family), `bpf`,
//!    `perf_event_open`, `userfaultfd`, `add_key`, `keyctl`, `request_key`,
//!    the mount family, `pivot_root`, `chroot`, `setns`, `unshare`,
//!    `kexec_*`, module loading, `personality`, `name_to_handle_at`,
//!    `open_by_handle_at`, `io_uring_setup`, `io_uring_enter`,
//!    `io_uring_register`, `link` and `linkat`. Calls of other
//!    architectures (x32 numbers) match nothing and fail too. Two listed
//!    calls carry conditions:
//!    * `ioctl` is allowed except for `TIOCSTI` and `TIOCLINUX` on the low 32
//!      bits of the request (the kernel compares the request as an
//!      `unsigned int`), which bubblewrap's manual asks to filter with
//!      `--new-session`, and which could inject input into a terminal;
//!    * `clone` is allowed only without any `CLONE_NEW*` flag. `clone3` keeps
//!      its flags in memory, where seccomp cannot read them; it stays
//!      allowed because glibc creates threads with it, and a new namespace
//!      needs capabilities the sandbox does not have (`--cap-drop ALL`,
//!      `--disable-userns`).
//! 2. **The address families.** `socket` with a family other than `AF_UNIX`,
//!    and with `network = "proxy"` also `AF_INET` and `AF_INET6`, fails with
//!    `EAFNOSUPPORT`, so a tool without network cannot create an IP socket at
//!    all and no tool can create an `AF_NETLINK` one.
//! 3. **Set-ID bits** ([`set_id`]): no file is created with, or given, the
//!    set-user-ID or set-group-ID bit (`EPERM`).
//! 4. **`openat2`** ([`no_openat2`]) fails with `ENOSYS`, so callers fall back
//!    to `openat`, whose mode program 3 can read. Programs 3 and 4 are
//!    systemd's `RestrictSUIDSGID=yes`, which the tools unit cannot have
//!    because bubblewrap needs `openat2` (ADR-0018); the toolhost loads
//!    program 3 on itself.
//!
//! The launcher (`atenia-sandbox-exec`) runs under the same filters, so the
//! list includes the Landlock system calls it needs; a tool calling them can
//! only restrict itself further.

use std::collections::BTreeMap;
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::OwnedFd;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};

use crate::manifest::Network;

/// `TIOCSTI` (`asm-generic/ioctls.h`).
pub const TIOCSTI: u64 = 0x5412;
/// `TIOCLINUX` (`asm-generic/ioctls.h`).
pub const TIOCLINUX: u64 = 0x541C;

/// Every `CLONE_NEW*` flag `clone(2)` accepts.
const CLONE_NEW_FLAGS: u64 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET) as u64
    | 0x80; // CLONE_NEWTIME, which only clone3 and unshare accept, refused anyway.

/// The system calls the default profile allows (x86-64 numbers), by name for
/// review. Grouped as systemd's `systemd.exec(5)` groups that make up
/// `@system-service`, minus the denied calls listed in the module
/// documentation.
const ALLOWED: &[(&str, i64)] = &[
    // @default
    ("arch_prctl", libc::SYS_arch_prctl),
    ("brk", libc::SYS_brk),
    ("clock_getres", libc::SYS_clock_getres),
    ("clock_gettime", libc::SYS_clock_gettime),
    ("clock_nanosleep", libc::SYS_clock_nanosleep),
    ("execve", libc::SYS_execve),
    ("exit", libc::SYS_exit),
    ("exit_group", libc::SYS_exit_group),
    ("futex", libc::SYS_futex),
    ("futex_waitv", libc::SYS_futex_waitv),
    ("get_robust_list", libc::SYS_get_robust_list),
    ("getegid", libc::SYS_getegid),
    ("geteuid", libc::SYS_geteuid),
    ("getgid", libc::SYS_getgid),
    ("getgroups", libc::SYS_getgroups),
    ("getpgid", libc::SYS_getpgid),
    ("getpgrp", libc::SYS_getpgrp),
    ("getpid", libc::SYS_getpid),
    ("getppid", libc::SYS_getppid),
    ("getrandom", libc::SYS_getrandom),
    ("getresgid", libc::SYS_getresgid),
    ("getresuid", libc::SYS_getresuid),
    ("getrlimit", libc::SYS_getrlimit),
    ("getsid", libc::SYS_getsid),
    ("gettid", libc::SYS_gettid),
    ("gettimeofday", libc::SYS_gettimeofday),
    ("getuid", libc::SYS_getuid),
    ("membarrier", libc::SYS_membarrier),
    ("mmap", libc::SYS_mmap),
    ("mprotect", libc::SYS_mprotect),
    ("munmap", libc::SYS_munmap),
    ("nanosleep", libc::SYS_nanosleep),
    ("pause", libc::SYS_pause),
    ("prlimit64", libc::SYS_prlimit64),
    ("restart_syscall", libc::SYS_restart_syscall),
    ("rseq", libc::SYS_rseq),
    ("rt_sigreturn", libc::SYS_rt_sigreturn),
    ("sched_getaffinity", libc::SYS_sched_getaffinity),
    ("sched_yield", libc::SYS_sched_yield),
    ("set_robust_list", libc::SYS_set_robust_list),
    ("set_tid_address", libc::SYS_set_tid_address),
    ("time", libc::SYS_time),
    // @aio, without io_uring (ADR-0015 §4)
    ("io_cancel", libc::SYS_io_cancel),
    ("io_destroy", libc::SYS_io_destroy),
    ("io_getevents", libc::SYS_io_getevents),
    ("io_setup", libc::SYS_io_setup),
    ("io_submit", libc::SYS_io_submit),
    // @basic-io
    ("close", libc::SYS_close),
    ("close_range", libc::SYS_close_range),
    ("dup", libc::SYS_dup),
    ("dup2", libc::SYS_dup2),
    ("dup3", libc::SYS_dup3),
    ("lseek", libc::SYS_lseek),
    ("pread64", libc::SYS_pread64),
    ("preadv", libc::SYS_preadv),
    ("preadv2", libc::SYS_preadv2),
    ("pwrite64", libc::SYS_pwrite64),
    ("pwritev", libc::SYS_pwritev),
    ("pwritev2", libc::SYS_pwritev2),
    ("read", libc::SYS_read),
    ("readv", libc::SYS_readv),
    ("write", libc::SYS_write),
    ("writev", libc::SYS_writev),
    // @chown
    ("chown", libc::SYS_chown),
    ("fchown", libc::SYS_fchown),
    ("fchownat", libc::SYS_fchownat),
    ("lchown", libc::SYS_lchown),
    // @file-system, without link and linkat (ADR-0006)
    ("access", libc::SYS_access),
    ("chdir", libc::SYS_chdir),
    ("chmod", libc::SYS_chmod),
    ("creat", libc::SYS_creat),
    ("faccessat", libc::SYS_faccessat),
    ("faccessat2", libc::SYS_faccessat2),
    ("fallocate", libc::SYS_fallocate),
    ("fchdir", libc::SYS_fchdir),
    ("fchmod", libc::SYS_fchmod),
    ("fchmodat", libc::SYS_fchmodat),
    ("fchmodat2", libc::SYS_fchmodat2),
    ("fcntl", libc::SYS_fcntl),
    ("fgetxattr", libc::SYS_fgetxattr),
    ("flistxattr", libc::SYS_flistxattr),
    ("fremovexattr", libc::SYS_fremovexattr),
    ("fsetxattr", libc::SYS_fsetxattr),
    ("fstat", libc::SYS_fstat),
    ("fstatfs", libc::SYS_fstatfs),
    ("ftruncate", libc::SYS_ftruncate),
    ("futimesat", libc::SYS_futimesat),
    ("getcwd", libc::SYS_getcwd),
    ("getdents", libc::SYS_getdents),
    ("getdents64", libc::SYS_getdents64),
    ("getxattr", libc::SYS_getxattr),
    ("inotify_add_watch", libc::SYS_inotify_add_watch),
    ("inotify_init", libc::SYS_inotify_init),
    ("inotify_init1", libc::SYS_inotify_init1),
    ("inotify_rm_watch", libc::SYS_inotify_rm_watch),
    ("lgetxattr", libc::SYS_lgetxattr),
    ("listxattr", libc::SYS_listxattr),
    ("llistxattr", libc::SYS_llistxattr),
    ("lremovexattr", libc::SYS_lremovexattr),
    ("lsetxattr", libc::SYS_lsetxattr),
    ("lstat", libc::SYS_lstat),
    ("mkdir", libc::SYS_mkdir),
    ("mkdirat", libc::SYS_mkdirat),
    ("mknod", libc::SYS_mknod),
    ("mknodat", libc::SYS_mknodat),
    ("newfstatat", libc::SYS_newfstatat),
    ("open", libc::SYS_open),
    ("openat", libc::SYS_openat),
    ("openat2", libc::SYS_openat2),
    ("readlink", libc::SYS_readlink),
    ("readlinkat", libc::SYS_readlinkat),
    ("removexattr", libc::SYS_removexattr),
    ("rename", libc::SYS_rename),
    ("renameat", libc::SYS_renameat),
    ("renameat2", libc::SYS_renameat2),
    ("rmdir", libc::SYS_rmdir),
    ("setxattr", libc::SYS_setxattr),
    ("stat", libc::SYS_stat),
    ("statfs", libc::SYS_statfs),
    ("statx", libc::SYS_statx),
    ("symlink", libc::SYS_symlink),
    ("symlinkat", libc::SYS_symlinkat),
    ("truncate", libc::SYS_truncate),
    ("unlink", libc::SYS_unlink),
    ("unlinkat", libc::SYS_unlinkat),
    ("utime", libc::SYS_utime),
    ("utimensat", libc::SYS_utimensat),
    ("utimes", libc::SYS_utimes),
    // @io-event
    ("epoll_create", libc::SYS_epoll_create),
    ("epoll_create1", libc::SYS_epoll_create1),
    ("epoll_ctl", libc::SYS_epoll_ctl),
    ("epoll_pwait", libc::SYS_epoll_pwait),
    ("epoll_pwait2", libc::SYS_epoll_pwait2),
    ("epoll_wait", libc::SYS_epoll_wait),
    ("eventfd", libc::SYS_eventfd),
    ("eventfd2", libc::SYS_eventfd2),
    ("poll", libc::SYS_poll),
    ("ppoll", libc::SYS_ppoll),
    ("pselect6", libc::SYS_pselect6),
    ("select", libc::SYS_select),
    // @ipc, without process_vm_readv and process_vm_writev
    ("memfd_create", libc::SYS_memfd_create),
    ("mq_getsetattr", libc::SYS_mq_getsetattr),
    ("mq_notify", libc::SYS_mq_notify),
    ("mq_open", libc::SYS_mq_open),
    ("mq_timedreceive", libc::SYS_mq_timedreceive),
    ("mq_timedsend", libc::SYS_mq_timedsend),
    ("mq_unlink", libc::SYS_mq_unlink),
    ("msgctl", libc::SYS_msgctl),
    ("msgget", libc::SYS_msgget),
    ("msgrcv", libc::SYS_msgrcv),
    ("msgsnd", libc::SYS_msgsnd),
    ("pipe", libc::SYS_pipe),
    ("pipe2", libc::SYS_pipe2),
    ("semctl", libc::SYS_semctl),
    ("semget", libc::SYS_semget),
    ("semop", libc::SYS_semop),
    ("semtimedop", libc::SYS_semtimedop),
    ("shmat", libc::SYS_shmat),
    ("shmctl", libc::SYS_shmctl),
    ("shmdt", libc::SYS_shmdt),
    ("shmget", libc::SYS_shmget),
    // @memlock
    ("mlock", libc::SYS_mlock),
    ("mlock2", libc::SYS_mlock2),
    ("mlockall", libc::SYS_mlockall),
    ("munlock", libc::SYS_munlock),
    ("munlockall", libc::SYS_munlockall),
    // @network-io; socket is narrowed by the second filter
    ("accept", libc::SYS_accept),
    ("accept4", libc::SYS_accept4),
    ("bind", libc::SYS_bind),
    ("connect", libc::SYS_connect),
    ("getpeername", libc::SYS_getpeername),
    ("getsockname", libc::SYS_getsockname),
    ("getsockopt", libc::SYS_getsockopt),
    ("listen", libc::SYS_listen),
    ("recvfrom", libc::SYS_recvfrom),
    ("recvmmsg", libc::SYS_recvmmsg),
    ("recvmsg", libc::SYS_recvmsg),
    ("sendmmsg", libc::SYS_sendmmsg),
    ("sendmsg", libc::SYS_sendmsg),
    ("sendto", libc::SYS_sendto),
    ("setsockopt", libc::SYS_setsockopt),
    ("shutdown", libc::SYS_shutdown),
    ("socket", libc::SYS_socket),
    ("socketpair", libc::SYS_socketpair),
    // @process, without setns, unshare and the ptrace family
    ("capget", libc::SYS_capget),
    ("clone3", libc::SYS_clone3),
    ("execveat", libc::SYS_execveat),
    ("fork", libc::SYS_fork),
    ("getrusage", libc::SYS_getrusage),
    ("kill", libc::SYS_kill),
    ("pidfd_open", libc::SYS_pidfd_open),
    ("pidfd_send_signal", libc::SYS_pidfd_send_signal),
    ("prctl", libc::SYS_prctl),
    ("rt_sigqueueinfo", libc::SYS_rt_sigqueueinfo),
    ("rt_tgsigqueueinfo", libc::SYS_rt_tgsigqueueinfo),
    ("tgkill", libc::SYS_tgkill),
    ("times", libc::SYS_times),
    ("tkill", libc::SYS_tkill),
    ("vfork", libc::SYS_vfork),
    ("wait4", libc::SYS_wait4),
    ("waitid", libc::SYS_waitid),
    // @resources
    ("ioprio_set", libc::SYS_ioprio_set),
    ("mbind", libc::SYS_mbind),
    ("migrate_pages", libc::SYS_migrate_pages),
    ("move_pages", libc::SYS_move_pages),
    ("sched_setaffinity", libc::SYS_sched_setaffinity),
    ("sched_setattr", libc::SYS_sched_setattr),
    ("sched_setparam", libc::SYS_sched_setparam),
    ("sched_setscheduler", libc::SYS_sched_setscheduler),
    ("set_mempolicy", libc::SYS_set_mempolicy),
    ("setpriority", libc::SYS_setpriority),
    ("setrlimit", libc::SYS_setrlimit),
    // @setuid (without capabilities they can only drop privileges)
    ("setgid", libc::SYS_setgid),
    ("setgroups", libc::SYS_setgroups),
    ("setregid", libc::SYS_setregid),
    ("setresgid", libc::SYS_setresgid),
    ("setresuid", libc::SYS_setresuid),
    ("setreuid", libc::SYS_setreuid),
    ("setuid", libc::SYS_setuid),
    // @signal
    ("rt_sigaction", libc::SYS_rt_sigaction),
    ("rt_sigpending", libc::SYS_rt_sigpending),
    ("rt_sigprocmask", libc::SYS_rt_sigprocmask),
    ("rt_sigsuspend", libc::SYS_rt_sigsuspend),
    ("rt_sigtimedwait", libc::SYS_rt_sigtimedwait),
    ("sigaltstack", libc::SYS_sigaltstack),
    ("signalfd", libc::SYS_signalfd),
    ("signalfd4", libc::SYS_signalfd4),
    // @sync
    ("fdatasync", libc::SYS_fdatasync),
    ("fsync", libc::SYS_fsync),
    ("msync", libc::SYS_msync),
    ("sync", libc::SYS_sync),
    ("sync_file_range", libc::SYS_sync_file_range),
    ("syncfs", libc::SYS_syncfs),
    // @timer
    ("alarm", libc::SYS_alarm),
    ("getitimer", libc::SYS_getitimer),
    ("setitimer", libc::SYS_setitimer),
    ("timer_create", libc::SYS_timer_create),
    ("timer_delete", libc::SYS_timer_delete),
    ("timer_getoverrun", libc::SYS_timer_getoverrun),
    ("timer_gettime", libc::SYS_timer_gettime),
    ("timer_settime", libc::SYS_timer_settime),
    ("timerfd_create", libc::SYS_timerfd_create),
    ("timerfd_gettime", libc::SYS_timerfd_gettime),
    ("timerfd_settime", libc::SYS_timerfd_settime),
    // The rest of @system-service
    ("capset", libc::SYS_capset),
    ("copy_file_range", libc::SYS_copy_file_range),
    ("fadvise64", libc::SYS_fadvise64),
    ("flock", libc::SYS_flock),
    ("get_mempolicy", libc::SYS_get_mempolicy),
    ("getcpu", libc::SYS_getcpu),
    ("getpriority", libc::SYS_getpriority),
    ("ioprio_get", libc::SYS_ioprio_get),
    ("madvise", libc::SYS_madvise),
    ("mremap", libc::SYS_mremap),
    ("readahead", libc::SYS_readahead),
    ("remap_file_pages", libc::SYS_remap_file_pages),
    ("sched_get_priority_max", libc::SYS_sched_get_priority_max),
    ("sched_get_priority_min", libc::SYS_sched_get_priority_min),
    ("sched_getattr", libc::SYS_sched_getattr),
    ("sched_getparam", libc::SYS_sched_getparam),
    ("sched_getscheduler", libc::SYS_sched_getscheduler),
    ("sched_rr_get_interval", libc::SYS_sched_rr_get_interval),
    ("sendfile", libc::SYS_sendfile),
    ("setfsgid", libc::SYS_setfsgid),
    ("setfsuid", libc::SYS_setfsuid),
    ("setpgid", libc::SYS_setpgid),
    ("setsid", libc::SYS_setsid),
    ("splice", libc::SYS_splice),
    ("sysinfo", libc::SYS_sysinfo),
    ("tee", libc::SYS_tee),
    ("umask", libc::SYS_umask),
    ("uname", libc::SYS_uname),
    ("vmsplice", libc::SYS_vmsplice),
    // Memory protection keys, which allocators use
    ("pkey_alloc", libc::SYS_pkey_alloc),
    ("pkey_free", libc::SYS_pkey_free),
    ("pkey_mprotect", libc::SYS_pkey_mprotect),
    // The launcher's Landlock domain (a tool can only restrict itself more)
    ("landlock_create_ruleset", libc::SYS_landlock_create_ruleset),
    ("landlock_add_rule", libc::SYS_landlock_add_rule),
    ("landlock_restrict_self", libc::SYS_landlock_restrict_self),
];

/// System calls the profile denies by name; a test checks that none of them
/// is in [`ALLOWED`] and that each fails with `EPERM`.
pub const DENIED: &[(&str, i64)] = &[
    ("ptrace", libc::SYS_ptrace),
    ("process_vm_readv", libc::SYS_process_vm_readv),
    ("process_vm_writev", libc::SYS_process_vm_writev),
    ("kcmp", libc::SYS_kcmp),
    ("pidfd_getfd", libc::SYS_pidfd_getfd),
    ("bpf", libc::SYS_bpf),
    ("perf_event_open", libc::SYS_perf_event_open),
    ("userfaultfd", libc::SYS_userfaultfd),
    ("add_key", libc::SYS_add_key),
    ("keyctl", libc::SYS_keyctl),
    ("request_key", libc::SYS_request_key),
    ("mount", libc::SYS_mount),
    ("umount2", libc::SYS_umount2),
    ("pivot_root", libc::SYS_pivot_root),
    ("chroot", libc::SYS_chroot),
    ("open_tree", libc::SYS_open_tree),
    ("move_mount", libc::SYS_move_mount),
    ("fsopen", libc::SYS_fsopen),
    ("fsconfig", libc::SYS_fsconfig),
    ("fsmount", libc::SYS_fsmount),
    ("fspick", libc::SYS_fspick),
    ("mount_setattr", libc::SYS_mount_setattr),
    ("setns", libc::SYS_setns),
    ("unshare", libc::SYS_unshare),
    ("kexec_load", libc::SYS_kexec_load),
    ("kexec_file_load", libc::SYS_kexec_file_load),
    ("init_module", libc::SYS_init_module),
    ("finit_module", libc::SYS_finit_module),
    ("delete_module", libc::SYS_delete_module),
    ("personality", libc::SYS_personality),
    ("name_to_handle_at", libc::SYS_name_to_handle_at),
    ("open_by_handle_at", libc::SYS_open_by_handle_at),
    ("io_uring_setup", libc::SYS_io_uring_setup),
    ("io_uring_enter", libc::SYS_io_uring_enter),
    ("io_uring_register", libc::SYS_io_uring_register),
    ("link", libc::SYS_link),
    ("linkat", libc::SYS_linkat),
    ("seccomp", libc::SYS_seccomp),
    ("reboot", libc::SYS_reboot),
    ("swapon", libc::SYS_swapon),
    ("swapoff", libc::SYS_swapoff),
    ("syslog", libc::SYS_syslog),
    ("acct", libc::SYS_acct),
    ("quotactl", libc::SYS_quotactl),
    ("sethostname", libc::SYS_sethostname),
    ("setdomainname", libc::SYS_setdomainname),
    ("settimeofday", libc::SYS_settimeofday),
    ("clock_settime", libc::SYS_clock_settime),
    ("clock_adjtime", libc::SYS_clock_adjtime),
    ("adjtimex", libc::SYS_adjtimex),
    ("iopl", libc::SYS_iopl),
    ("ioperm", libc::SYS_ioperm),
    ("fanotify_init", libc::SYS_fanotify_init),
    ("vhangup", libc::SYS_vhangup),
    ("lookup_dcookie", libc::SYS_lookup_dcookie),
];

/// Why a profile could not be built or written.
#[derive(Debug, thiserror::Error)]
pub enum SeccompError {
    /// seccompiler refused the filter (a bug in this module).
    #[error("seccomp filter: {0}")]
    Compile(#[from] seccompiler::BackendError),
    /// Writing the program to its file descriptor failed.
    #[error("seccomp program: {0}")]
    Io(#[from] std::io::Error),
    /// The kernel refused to load a program on the calling thread.
    #[error("seccomp load: {0}")]
    Load(#[from] seccompiler::Error),
}

fn cond(arg: u8, len: SeccompCmpArgLen, op: SeccompCmpOp, value: u64) -> SeccompCondition {
    // Only fails for an argument index above 5, which no call here uses.
    SeccompCondition::new(arg, len, op, value).unwrap_or_else(|_| unreachable!("arg {arg}"))
}

/// The allow-list program.
///
/// # Errors
///
/// [`SeccompError::Compile`] if seccompiler refuses the filter.
pub fn allow_list() -> Result<BpfProgram, SeccompError> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for (_, nr) in ALLOWED {
        rules.insert(*nr, Vec::new());
    }
    rules.insert(
        libc::SYS_ioctl,
        vec![SeccompRule::new(vec![
            cond(1, SeccompCmpArgLen::Dword, SeccompCmpOp::Ne, TIOCSTI),
            cond(1, SeccompCmpArgLen::Dword, SeccompCmpOp::Ne, TIOCLINUX),
        ])?],
    );
    rules.insert(
        libc::SYS_clone,
        vec![SeccompRule::new(vec![cond(
            0,
            SeccompCmpArgLen::Qword,
            SeccompCmpOp::MaskedEq(CLONE_NEW_FLAGS),
            0,
        )])?],
    );
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Errno(libc::EPERM as u32),
        SeccompAction::Allow,
        TargetArch::x86_64,
    )?;
    Ok(filter.try_into()?)
}

/// The address families a tool with `network` may create sockets for.
#[must_use]
pub fn allowed_families(network: Network) -> Vec<i32> {
    match network {
        Network::None => vec![libc::AF_UNIX],
        Network::Proxy => vec![libc::AF_UNIX, libc::AF_INET, libc::AF_INET6],
    }
}

/// The address-family program: `socket` with any family outside
/// [`allowed_families`] fails with `EAFNOSUPPORT`; everything else passes
/// this filter (the allow-list decides).
///
/// # Errors
///
/// [`SeccompError::Compile`] if seccompiler refuses the filter.
pub fn address_families(network: Network) -> Result<BpfProgram, SeccompError> {
    let conditions = allowed_families(network)
        .into_iter()
        .map(|f| {
            cond(
                0,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::Ne,
                u64::from(f.unsigned_abs()),
            )
        })
        .collect();
    let mut rules = BTreeMap::new();
    rules.insert(libc::SYS_socket, vec![SeccompRule::new(conditions)?]);
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EAFNOSUPPORT as u32),
        TargetArch::x86_64,
    )?;
    Ok(filter.try_into()?)
}

/// `S_ISUID` and `S_ISGID`, each refused on its own.
const SET_ID_BITS: [u64; 2] = [libc::S_ISUID as u64, libc::S_ISGID as u64];

/// `__O_TMPFILE`, the bit `O_TMPFILE` adds to `O_DIRECTORY`: with it, `open`
/// creates a file and takes a mode, as with `O_CREAT`.
const O_TMPFILE_BIT: u64 = 0o20_000_000;

/// The set-ID program: what systemd's `RestrictSUIDSGID=yes` does
/// (`systemd.exec(5)`; the rules of `seccomp_restrict_sxid` in systemd's
/// `seccomp-util.c`), except for `openat2`. A call that would create a file
/// or directory with the set-user-ID or set-group-ID bit, or add one of them,
/// fails with `EPERM`: `chmod`, `fchmod`, `fchmodat`, `fchmodat2`, `mkdir`,
/// `mkdirat`, `mknod`, `mknodat` and `creat` with either bit in the mode,
/// and `open` and `openat` with `O_CREAT` or `O_TMPFILE` and either bit in
/// the mode. Everything else passes this filter.
///
/// The tools unit cannot have `RestrictSUIDSGID=yes` (ADR-0018): systemd
/// implements it by making `openat2` fail with `ENOSYS`, and bubblewrap
/// needs `openat2` to build the sandbox. The toolhost loads this program on
/// itself, which bubblewrap inherits, and every tool sandbox gets it with
/// [`no_openat2`], which together are the whole of `RestrictSUIDSGID=yes`.
///
/// # Errors
///
/// [`SeccompError::Compile`] if seccompiler refuses the filter.
pub fn set_id() -> Result<BpfProgram, SeccompError> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for (nr, mode) in [
        (libc::SYS_chmod, 1),
        (libc::SYS_fchmod, 1),
        (libc::SYS_fchmodat, 2),
        (libc::SYS_fchmodat2, 2),
        (libc::SYS_mkdir, 1),
        (libc::SYS_mkdirat, 2),
        (libc::SYS_creat, 1),
        (libc::SYS_mknod, 1),
        (libc::SYS_mknodat, 2),
    ] {
        let mut list = Vec::new();
        for bit in SET_ID_BITS {
            list.push(SeccompRule::new(vec![cond(
                mode,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::MaskedEq(bit),
                bit,
            )])?);
        }
        rules.insert(nr, list);
    }
    for (nr, flags, mode) in [(libc::SYS_open, 1, 2), (libc::SYS_openat, 2, 3)] {
        let mut list = Vec::new();
        for creates in [libc::O_CREAT.unsigned_abs().into(), O_TMPFILE_BIT] {
            for bit in SET_ID_BITS {
                list.push(SeccompRule::new(vec![
                    cond(
                        flags,
                        SeccompCmpArgLen::Dword,
                        SeccompCmpOp::MaskedEq(creates),
                        creates,
                    ),
                    cond(
                        mode,
                        SeccompCmpArgLen::Dword,
                        SeccompCmpOp::MaskedEq(bit),
                        bit,
                    ),
                ])?);
            }
        }
        rules.insert(nr, list);
    }
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        TargetArch::x86_64,
    )?;
    Ok(filter.try_into()?)
}

/// Loads [`set_id`] on the calling thread, and so on every thread and
/// process it later creates: what the toolhost does first, before its
/// runtime starts any other thread (ADR-0018, point 2). [`no_openat2`] is
/// not loaded, because bubblewrap, which inherits the filter, needs
/// `openat2`; that is the gap threat model R34 records. Loading a filter
/// without `CAP_SYS_ADMIN` needs `no_new_privs`, which the tools unit's
/// `NoNewPrivileges=yes` sets.
///
/// # Errors
///
/// [`SeccompError::Compile`] if seccompiler refuses the filter, and
/// [`SeccompError::Load`] if the kernel refuses to load it.
pub fn restrict_self_set_id() -> Result<(), SeccompError> {
    seccompiler::apply_filter(&set_id()?)?;
    Ok(())
}

/// The `openat2` program: `openat2` fails with `ENOSYS`, as under systemd's
/// `RestrictSUIDSGID=yes`, because its mode is inside a structure seccomp
/// cannot read; callers fall back to `openat`, whose mode [`set_id`]
/// checks. Everything else passes this filter.
///
/// # Errors
///
/// [`SeccompError::Compile`] if seccompiler refuses the filter.
pub fn no_openat2() -> Result<BpfProgram, SeccompError> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    rules.insert(libc::SYS_openat2, Vec::new());
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        TargetArch::x86_64,
    )?;
    Ok(filter.try_into()?)
}

/// The program as the bytes of an array of `struct sock_filter`, the form
/// bubblewrap reads from `--add-seccomp-fd`.
#[must_use]
pub fn to_bytes(program: &BpfProgram) -> Vec<u8> {
    let mut out = Vec::with_capacity(program.len() * 8);
    for ins in program {
        out.extend_from_slice(&ins.code.to_ne_bytes());
        out.push(ins.jt);
        out.push(ins.jf);
        out.extend_from_slice(&ins.k.to_ne_bytes());
    }
    out
}

/// The four programs of the profile for `network` ([`allow_list`],
/// [`address_families`], [`set_id`], [`no_openat2`]), each in its own sealed
/// memory file positioned at its start, ready to be inherited by bubblewrap.
/// The descriptors are close-on-exec; the caller clears that flag only for
/// the spawn that needs them.
///
/// # Errors
///
/// [`SeccompError`] if a program cannot be built or written.
pub fn profile_fds(network: Network) -> Result<[OwnedFd; 4], SeccompError> {
    Ok([
        program_fd("atenia-seccomp-allow", &allow_list()?)?,
        program_fd("atenia-seccomp-families", &address_families(network)?)?,
        program_fd("atenia-seccomp-set-id", &set_id()?)?,
        program_fd("atenia-seccomp-openat2", &no_openat2()?)?,
    ])
}

fn program_fd(name: &str, program: &BpfProgram) -> Result<OwnedFd, SeccompError> {
    use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};
    let fd = memfd_create(name, MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)
        .map_err(std::io::Error::from)?;
    let mut file = std::fs::File::from(fd);
    file.write_all(&to_bytes(program))?;
    file.seek(SeekFrom::Start(0))?;
    // The program cannot change after it was written, whoever else holds
    // the descriptor.
    fcntl_add_seals(
        &file,
        SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
    )
    .map_err(std::io::Error::from)?;
    Ok(OwnedFd::from(file))
}

#[cfg(test)]
pub(crate) mod bpf {
    //! A classic-BPF interpreter for seccomp programs, enough for what
    //! seccompiler emits, so the tests can run every system call of interest
    //! through the compiled profile without a kernel.

    use seccompiler::BpfProgram;

    pub const RET_ALLOW: u32 = 0x7fff_0000;
    pub const RET_ERRNO: u32 = 0x0005_0000;
    pub const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;

    /// What the program returns for a call with number `nr` and `args`.
    pub fn run(program: &BpfProgram, arch: u32, nr: i64, args: [u64; 6]) -> u32 {
        let mut data = Vec::with_capacity(64);
        data.extend_from_slice(&u32::try_from(nr).unwrap().to_le_bytes());
        data.extend_from_slice(&arch.to_le_bytes());
        data.extend_from_slice(&0u64.to_le_bytes());
        for a in args {
            data.extend_from_slice(&a.to_le_bytes());
        }
        let word = |off: u32| {
            let o = off as usize;
            u32::from_le_bytes(data[o..o + 4].try_into().unwrap())
        };
        let mut acc: u32 = 0;
        let mut pc = 0usize;
        loop {
            let ins = &program[pc];
            pc += 1;
            match ins.code {
                // BPF_LD | BPF_W | BPF_ABS
                0x20 => acc = word(ins.k),
                // BPF_ALU | BPF_AND | BPF_K
                0x54 => acc &= ins.k,
                // BPF_JMP | BPF_JA
                0x05 => pc += ins.k as usize,
                // BPF_JMP | BPF_JEQ | BPF_K, JGT, JGE, JSET
                0x15 | 0x25 | 0x35 | 0x45 => {
                    let taken = match ins.code {
                        0x15 => acc == ins.k,
                        0x25 => acc > ins.k,
                        0x35 => acc >= ins.k,
                        _ => acc & ins.k != 0,
                    };
                    pc += usize::from(if taken { ins.jt } else { ins.jf });
                }
                // BPF_RET | BPF_K
                0x06 => return ins.k,
                other => panic!("unexpected BPF instruction {other:#x}"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::bpf::{AUDIT_ARCH_X86_64, RET_ALLOW, RET_ERRNO, run};
    use super::{
        ALLOWED, DENIED, TIOCLINUX, TIOCSTI, address_families, allow_list, no_openat2, set_id,
        to_bytes,
    };
    use crate::manifest::Network;

    /// The four programs, in the order bubblewrap installs them, combined as
    /// the kernel combines them: the answer with the highest precedence wins
    /// (ALLOW is the lowest), and between two errors the later program's.
    fn verdict(network: Network, nr: i64, args: [u64; 6]) -> u32 {
        [
            allow_list().unwrap(),
            address_families(network).unwrap(),
            set_id().unwrap(),
            no_openat2().unwrap(),
        ]
        .iter()
        .map(|p| run(p, AUDIT_ARCH_X86_64, nr, args))
        .fold(RET_ALLOW, |acc, r| match (acc, r) {
            (RET_ALLOW, x) | (x, RET_ALLOW) => x,
            (_, later) => later,
        })
    }

    #[test]
    fn set_id_bits_are_refused_and_openat2_is_enosys() {
        let set_uid = u64::from(libc::S_ISUID);
        let set_gid = u64::from(libc::S_ISGID);
        let creat = u64::from(libc::O_CREAT.unsigned_abs());
        let tmpfile = u64::from(libc::O_TMPFILE.unsigned_abs());
        let wronly = u64::from(libc::O_WRONLY.unsigned_abs());
        for net in [Network::None, Network::Proxy] {
            for bits in [set_uid | 0o755, set_gid | 0o755, set_uid | set_gid] {
                for (nr, args) in [
                    (libc::SYS_chmod, [0, bits, 0, 0, 0, 0]),
                    (libc::SYS_fchmod, [3, bits, 0, 0, 0, 0]),
                    (libc::SYS_fchmodat, [3, 0, bits, 0, 0, 0]),
                    (libc::SYS_fchmodat2, [3, 0, bits, 0, 0, 0]),
                    (libc::SYS_mkdir, [0, bits, 0, 0, 0, 0]),
                    (libc::SYS_mkdirat, [3, 0, bits, 0, 0, 0]),
                    (libc::SYS_creat, [0, bits, 0, 0, 0, 0]),
                    (libc::SYS_mknod, [0, bits | 0o100_000, 0, 0, 0, 0]),
                    (libc::SYS_mknodat, [3, 0, bits | 0o100_000, 0, 0, 0]),
                    (libc::SYS_open, [0, creat | wronly, bits, 0, 0, 0]),
                    (libc::SYS_open, [0, tmpfile | wronly, bits, 0, 0, 0]),
                    (libc::SYS_openat, [3, 0, creat | wronly, bits, 0, 0]),
                    (libc::SYS_openat, [3, 0, tmpfile | wronly, bits, 0, 0]),
                ] {
                    assert_eq!(verdict(net, nr, args), errno(libc::EPERM), "{nr} {bits:o}");
                }
            }
            // Ordinary modes, and a mode argument open ignores without
            // O_CREAT or O_TMPFILE, pass.
            for (nr, args) in [
                (libc::SYS_chmod, [0, 0o755, 0, 0, 0, 0]),
                (libc::SYS_fchmodat, [3, 0, 0o1777, 0, 0, 0]),
                (libc::SYS_creat, [0, 0o644, 0, 0, 0, 0]),
                (libc::SYS_mkdir, [0, 0o1777, 0, 0, 0, 0]),
                (libc::SYS_open, [0, creat | wronly, 0o644, 0, 0, 0]),
                (libc::SYS_open, [0, 0, set_uid | 0o755, 0, 0, 0]),
                (libc::SYS_openat, [3, 0, creat | wronly, 0o600, 0, 0]),
                (libc::SYS_openat, [3, 0, 0, set_uid, 0, 0]),
            ] {
                assert_eq!(verdict(net, nr, args), RET_ALLOW, "{nr} {args:?}");
            }
            assert_eq!(
                verdict(net, libc::SYS_openat2, [3, 0, 0, 24, 0, 0]),
                errno(libc::ENOSYS)
            );
        }
        // The toolhost's own program refuses the same calls and lets
        // openat2 through, which bubblewrap needs.
        let own = set_id().unwrap();
        assert_eq!(
            run(
                &own,
                AUDIT_ARCH_X86_64,
                libc::SYS_chmod,
                [0, set_uid, 0, 0, 0, 0]
            ),
            errno(libc::EPERM)
        );
        assert_eq!(
            run(
                &own,
                AUDIT_ARCH_X86_64,
                libc::SYS_openat2,
                [3, 0, 0, 24, 0, 0]
            ),
            RET_ALLOW
        );
    }

    fn errno(e: i32) -> u32 {
        RET_ERRNO | e.unsigned_abs()
    }

    #[test]
    fn denied_calls_are_not_allowed_and_fail_with_eperm() {
        let allowed: HashSet<i64> = ALLOWED.iter().map(|(_, n)| *n).collect();
        for (name, nr) in DENIED {
            assert!(!allowed.contains(nr), "{name} is in the allow-list");
            for net in [Network::None, Network::Proxy] {
                assert_eq!(verdict(net, *nr, [0; 6]), errno(libc::EPERM), "{name}");
            }
        }
    }

    #[test]
    fn io_uring_link_and_ptrace_fail_with_eperm() {
        for nr in [
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
            libc::SYS_link,
            libc::SYS_linkat,
            libc::SYS_ptrace,
        ] {
            assert_eq!(verdict(Network::Proxy, nr, [0; 6]), errno(libc::EPERM));
        }
    }

    #[test]
    fn allowed_calls_pass_and_names_are_unique() {
        let mut names = HashSet::new();
        let mut numbers = HashSet::new();
        for (name, nr) in ALLOWED {
            assert!(names.insert(*name), "{name} twice");
            assert!(numbers.insert(*nr), "{name}: number twice");
            // socket depends on the family; openat2 is in the allow-list
            // only so that the set-ID rule decides it (ENOSYS, tested above).
            if *nr == libc::SYS_socket || *nr == libc::SYS_openat2 {
                continue;
            }
            assert_eq!(verdict(Network::None, *nr, [0; 6]), RET_ALLOW, "{name}");
        }
    }

    #[test]
    fn sockets_are_limited_by_family() {
        let socket = |net, family: i32| {
            verdict(
                net,
                libc::SYS_socket,
                [u64::from(family.unsigned_abs()), 1, 0, 0, 0, 0],
            )
        };
        assert_eq!(socket(Network::None, libc::AF_UNIX), RET_ALLOW);
        for family in [
            libc::AF_INET,
            libc::AF_INET6,
            libc::AF_NETLINK,
            libc::AF_PACKET,
        ] {
            assert_eq!(socket(Network::None, family), errno(libc::EAFNOSUPPORT));
        }
        for family in [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6] {
            assert_eq!(socket(Network::Proxy, family), RET_ALLOW);
        }
        for family in [libc::AF_NETLINK, libc::AF_PACKET, libc::AF_VSOCK] {
            assert_eq!(socket(Network::Proxy, family), errno(libc::EAFNOSUPPORT));
        }
        // The family is an int: high bits do not smuggle AF_UNIX past the
        // check, and a family with AF_UNIX in its low bits is not AF_UNIX.
        let tricky = (1u64 << 32) | u64::from(libc::AF_INET.unsigned_abs());
        assert_eq!(
            verdict(Network::None, libc::SYS_socket, [tricky, 1, 0, 0, 0, 0]),
            errno(libc::EAFNOSUPPORT)
        );
    }

    #[test]
    fn tiocsti_and_tioclinux_are_refused_whatever_the_high_bits() {
        for req in [TIOCSTI, TIOCLINUX, TIOCSTI | (0xdead_u64 << 32)] {
            assert_eq!(
                verdict(Network::None, libc::SYS_ioctl, [0, req, 0, 0, 0, 0]),
                errno(libc::EPERM),
                "{req:#x}"
            );
        }
        // FIONREAD and TCGETS are ordinary.
        for req in [0x541Bu64, 0x5401] {
            assert_eq!(
                verdict(Network::None, libc::SYS_ioctl, [0, req, 0, 0, 0, 0]),
                RET_ALLOW
            );
        }
    }

    #[test]
    fn clone_with_a_namespace_flag_is_refused() {
        let thread = (libc::CLONE_VM | libc::CLONE_FS | libc::CLONE_THREAD) as u64;
        assert_eq!(
            verdict(Network::None, libc::SYS_clone, [thread, 0, 0, 0, 0, 0]),
            RET_ALLOW
        );
        for flag in [libc::CLONE_NEWUSER, libc::CLONE_NEWNS, libc::CLONE_NEWNET] {
            assert_eq!(
                verdict(
                    Network::None,
                    libc::SYS_clone,
                    [thread | u64::from(flag.cast_unsigned()), 0, 0, 0, 0, 0]
                ),
                errno(libc::EPERM)
            );
        }
    }

    #[test]
    fn x32_numbers_and_other_architectures_are_refused() {
        let x32_read = 0x4000_0000 | libc::SYS_read;
        assert_eq!(verdict(Network::None, x32_read, [0; 6]), errno(libc::EPERM));
        let i386 = 0x4000_0003;
        let r = run(&allow_list().unwrap(), i386, libc::SYS_read, [0; 6]);
        assert_ne!(r, RET_ALLOW);
    }

    #[test]
    fn serialized_programs_have_eight_bytes_per_instruction() {
        let p = allow_list().unwrap();
        let bytes = to_bytes(&p);
        assert_eq!(bytes.len(), p.len() * 8);
        assert_eq!(u16::from_ne_bytes([bytes[0], bytes[1]]), p[0].code);
        // A cBPF program has at most BPF_MAXINSNS (4096) instructions.
        assert!(p.len() < 4096, "{} instructions", p.len());
    }
}
