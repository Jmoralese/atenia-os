//! How the end of a task's agent service becomes the task's state
//! (ADR-0004, "Lifecycle").
//!
//! The agent reads untrusted content and may be compromised, so its exit
//! status is a claim, not a fact. It can report only the reasons in
//! [`AGENT_REPORTABLE`]; every other status names [`Code::AgentFailed`], so
//! a compromised agent cannot make its task look cancelled by the person, out
//! of budget, timed out or refused a grant (issue #49). What the agent cannot
//! fake comes from systemd: `Result=timeout` for `RuntimeMaxSec=`,
//! `Result=oom-kill`, and taskd's own record that the person cancelled.

use atenia_proto::Code;
use atenia_proto::task::TaskState;

/// `CLD_EXITED`: `ExecMainCode=` of a main process that called `exit`.
pub const CLD_EXITED: i32 = 1;

/// The reasons an agent may give with its exit status. `unavailable` is also
/// what `atenia-sandbox-exec` exits with when the kernel lacks the Landlock
/// ABI it needs, and `internal` and `agent_failed` cover the agent's own
/// faults. Reasons that only the person (`cancelled`, `grant_denied`),
/// taskd (budgets, decisions, `trace_limit`, `taskd_stopped`), systemd
/// (`oom`, `wall_time_exceeded`) or the launcher of a tools unit
/// (`root_identity_mismatch`, `mask_not_applied`) may assert are not here.
pub const AGENT_REPORTABLE: [Code; 6] = [
    Code::ProviderError,
    Code::ProtocolMismatch,
    Code::AgentFailed,
    Code::PlanInvalid,
    Code::Internal,
    Code::Unavailable,
];

/// How an agent service ended, as systemd reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct End {
    /// `Result=` of the service (`success`, `exit-code`, `signal`,
    /// `timeout`, `oom-kill`, ...).
    pub result: String,
    /// `ExecMainCode=`: `CLD_EXITED`, or `CLD_KILLED`/`CLD_DUMPED` for a
    /// signal; `0` when the main process never ran.
    pub exec_main_code: i32,
    /// `ExecMainStatus=`: the exit status, or the signal number.
    pub exec_main_status: i32,
}

/// What the agent said in `TaskRuntime1.Finish`, if it called it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finished {
    /// `Finish("done", …)`.
    Done,
    /// `Finish("failed", …)`; the reason is its exit status.
    Failed,
}

/// The reason an agent's exit status names: a reportable code, `unavailable`
/// for systemd's own statuses (200 and above: the program could not be
/// started, for example because it is not installed or a sandbox setting
/// cannot be applied), and `agent_failed` for anything else.
#[must_use]
pub fn reason_of_exit_status(status: i32) -> Code {
    if (200..=255).contains(&status) {
        return Code::Unavailable;
    }
    u8::try_from(status)
        .ok()
        .and_then(Code::from_number)
        .filter(|c| AGENT_REPORTABLE.contains(c))
        .unwrap_or(Code::AgentFailed)
}

/// The state and reason a task in state `during` reaches when its agent
/// service ends with `end`, after the agent reported `finished`.
///
/// Only a `running` task becomes `done`, and only when the agent finished
/// with `done` and exited 0. A `planning` task needs a plan to go on, which
/// is handed over by the planning flow, not by an exit status, so any end of
/// its agent without one fails it.
#[must_use]
pub fn task_end(
    during: TaskState,
    end: &End,
    finished: Option<Finished>,
) -> (TaskState, Option<Code>) {
    let failed = |code| (TaskState::Failed, Some(code));
    match end.result.as_str() {
        "timeout" => return (TaskState::TimedOut, Some(Code::WallTimeExceeded)),
        "oom-kill" => return failed(Code::Oom),
        _ => {}
    }
    match end.exec_main_code {
        CLD_EXITED => {}
        // The main process never ran: systemd could not create it.
        0 => return failed(Code::Unavailable),
        // Killed or dumped by a signal.
        _ => return failed(Code::AgentFailed),
    }
    match (end.exec_main_status, finished) {
        (0, Some(Finished::Done)) if during == TaskState::Running => (TaskState::Done, None),
        (0, _) => failed(Code::AgentFailed),
        (status, _) => failed(reason_of_exit_status(status)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exited(status: i32) -> End {
        End {
            result: if status == 0 { "success" } else { "exit-code" }.to_owned(),
            exec_main_code: CLD_EXITED,
            exec_main_status: status,
        }
    }

    #[test]
    fn systemd_results_win_over_anything_the_agent_says() {
        let timeout = End {
            result: "timeout".to_owned(),
            exec_main_code: 2,
            exec_main_status: 15,
        };
        for during in [TaskState::Planning, TaskState::Running] {
            assert_eq!(
                task_end(during, &timeout, Some(Finished::Done)),
                (TaskState::TimedOut, Some(Code::WallTimeExceeded))
            );
        }
        let oom = End {
            result: "oom-kill".to_owned(),
            exec_main_code: 2,
            exec_main_status: 9,
        };
        assert_eq!(
            task_end(TaskState::Running, &oom, None),
            (TaskState::Failed, Some(Code::Oom))
        );
    }

    #[test]
    fn only_a_running_task_that_finished_done_and_exited_0_is_done() {
        assert_eq!(
            task_end(TaskState::Running, &exited(0), Some(Finished::Done)).0,
            TaskState::Done
        );
        for (during, finished) in [
            (TaskState::Running, None),
            (TaskState::Running, Some(Finished::Failed)),
            (TaskState::Planning, Some(Finished::Done)),
            (TaskState::Planning, None),
        ] {
            assert_eq!(
                task_end(during, &exited(0), finished),
                (TaskState::Failed, Some(Code::AgentFailed)),
                "{during} {finished:?}"
            );
        }
    }

    #[test]
    fn an_agent_cannot_assert_what_only_others_may() {
        // Issue #49: cancelled and grant_denied never come from an exit
        // status, nor do the budget, decision, system and launcher reasons.
        for code in [
            Code::Cancelled,
            Code::GrantDenied,
            Code::DecisionExpired,
            Code::BudgetExhausted,
            Code::StepsExhausted,
            Code::TokensExhausted,
            Code::MoneyExhausted,
            Code::WallTimeExceeded,
            Code::Oom,
            Code::TaskdStopped,
            Code::RootIdentityMismatch,
            Code::MaskNotApplied,
            Code::TraceLimit,
            Code::DecisionLimit,
            Code::PolicyDenied,
            Code::OutOfScope,
        ] {
            let status = i32::from(code.number());
            assert_eq!(
                task_end(TaskState::Running, &exited(status), Some(Finished::Failed)),
                (TaskState::Failed, Some(Code::AgentFailed)),
                "{code}"
            );
        }
        for code in AGENT_REPORTABLE {
            let status = i32::from(code.number());
            assert_eq!(
                task_end(TaskState::Planning, &exited(status), None),
                (TaskState::Failed, Some(code)),
                "{code}"
            );
        }
    }

    #[test]
    fn every_status_maps_to_a_failure_reason() {
        for status in -1..=300 {
            if status == 0 {
                continue;
            }
            let (state, code) = task_end(TaskState::Running, &exited(status), None);
            assert_eq!(state, TaskState::Failed);
            assert!(
                code.is_some_and(|c| AGENT_REPORTABLE.contains(&c)),
                "status {status} gave {code:?}"
            );
        }
        // systemd's own statuses: 203 is EXEC (no such program).
        assert_eq!(reason_of_exit_status(203), Code::Unavailable);
        assert_eq!(reason_of_exit_status(226), Code::Unavailable);
        assert_eq!(reason_of_exit_status(1), Code::AgentFailed);
        assert_eq!(reason_of_exit_status(256), Code::AgentFailed);
    }

    #[test]
    fn signals_and_failed_starts_are_agent_failures() {
        let killed = End {
            result: "signal".to_owned(),
            exec_main_code: 2,
            exec_main_status: 9,
        };
        assert_eq!(
            task_end(TaskState::Running, &killed, Some(Finished::Done)),
            (TaskState::Failed, Some(Code::AgentFailed))
        );
        let never = End {
            result: "resources".to_owned(),
            exec_main_code: 0,
            exec_main_status: 0,
        };
        assert_eq!(
            task_end(TaskState::Planning, &never, None),
            (TaskState::Failed, Some(Code::Unavailable))
        );
    }
}
