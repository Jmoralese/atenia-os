//! The audit trail (ADR-0005 "Audit", threat model C32).
//!
//! Every `Issue`, `Check` result, `Charge`, `RecordApproval`, `Escalate`,
//! `Revoke` and expiry is one journal entry with the fields `ATENIA_GRANT`,
//! `ATENIA_TASK`, `ATENIA_TOOL`, `ATENIA_ACTION`, `ATENIA_RESULT`,
//! `ATENIA_REASON`, `ATENIA_ARGS_DIGEST` and `ATENIA_CHECK` of ADR-0005, and
//! two more: `ATENIA_OPERATION` (which method) and `ATENIA_CALLER_UID`.
//! A call to one of these methods that capd refuses once it knows the
//! caller's uid is an entry too, with `ATENIA_RESULT=refused` and the
//! error's catalog code as `ATENIA_REASON`. Fields that do not apply are
//! left out. Arguments are never logged.
//!
//! The entries go through `tracing` with target `atenia_capd::audit`, which
//! `atenia_common::logging` writes to the journal with each field as a
//! journal field. Readers trust an entry when the journal's own fields say
//! it came from capd: `_SYSTEMD_UNIT=atenia-capd.service` and the `_UID` of
//! the `atenia-capd` user, which client code cannot set.

/// One audit record.
#[derive(Debug, Clone, Copy, Default)]
pub struct Record<'a> {
    /// The method: `issue`, `check`, `charge`, `record_approval`,
    /// `escalate`, `revoke` or `expire`.
    pub operation: &'a str,
    /// The caller's uid; `None` for capd's own expiry.
    pub caller_uid: Option<u32>,
    /// The grant.
    pub grant: Option<&'a str>,
    /// Its task.
    pub task: Option<&'a str>,
    /// The tool of a check.
    pub tool: Option<&'a str>,
    /// The action of a check.
    pub action: Option<&'a str>,
    /// `allow`, `deny`, `needs_decision`, `ok` or `refused`.
    pub result: &'a str,
    /// The catalog code or reasons, comma-separated.
    pub reason: Option<&'a str>,
    /// The digest of a checked call.
    pub args_digest: Option<&'a str>,
    /// The check.
    pub check: Option<&'a str>,
}

/// The `tracing` target of audit records.
pub const TARGET: &str = "atenia_capd::audit";

/// Writes `r` to the journal.
pub fn write(r: &Record<'_>) {
    tracing::info!(
        target: TARGET,
        atenia_operation = r.operation,
        atenia_caller_uid = r.caller_uid,
        atenia_grant = r.grant,
        atenia_task = r.task,
        atenia_tool = r.tool,
        atenia_action = r.action,
        atenia_result = r.result,
        atenia_reason = r.reason,
        atenia_args_digest = r.args_digest,
        atenia_check = r.check,
        "capd {} {}",
        r.operation,
        r.result
    );
}
