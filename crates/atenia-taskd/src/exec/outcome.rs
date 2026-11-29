//! How the end of a task's agent service becomes the task's state
//! (ADR-0004, "Lifecycle").
//!
//! The agent reads untrusted content and may be compromised, so its exit
//! status and its `Finish` outcome are claims, not facts. Through either it
//! can report only the reasons in [`AGENT_REPORTABLE`]; every other code
//! becomes [`Code::AgentFailed`], so a compromised agent cannot make its task
//! look cancelled by the person, out of budget, timed out or refused a grant
//! (issues #49 and #125). What the agent cannot fake comes from systemd:
//! `Result=timeout` for `RuntimeMaxSec=`, `Result=oom-kill`, and taskd's own
//! record that the person cancelled.
//!
//! `Finish` and the exit status are two reports of one outcome: the agent
//! calls `Finish` and then exits with the matching status (0 for `done`,
//! otherwise the code's number). Neither wins over the other. When the agent
//! called `Finish` and the two disagree, after both are limited to the
//! reportable reasons, the task fails with `agent_failed`: an agent that
//! contradicts itself is broken or compromised, and taking either side would
//! let it pick. Without `Finish` the exit status alone gives the reason.

use std::str::FromStr;

use atenia_proto::task::TaskState;
use atenia_proto::{Code, UnknownValue};

/// `CLD_EXITED`: `ExecMainCode=` of a main process that called `exit`.
pub const CLD_EXITED: i32 = 1;

/// The reasons an agent may give, with its exit status or in `Finish`.
/// `unavailable` is also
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
    /// `Finish("<code>", …)`: the agent says the task failed with this
    /// catalog code. It is the agent's claim, any code of the catalog;
    /// [`task_end`] keeps it only if an agent may report it.
    Failed(Code),
}

impl Finished {
    /// The wire string: `done` or the code's name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::Failed(code) => code.name(),
        }
    }
}

impl FromStr for Finished {
    type Err = UnknownValue;

    /// `done`, or the name of any catalog code (`steps_exhausted`), as
    /// docs/architecture/dbus/internal.md defines `Finish`'s `outcome`.
    fn from_str(s: &str) -> Result<Self, UnknownValue> {
        if s == "done" {
            Ok(Self::Done)
        } else {
            s.parse().map(Self::Failed)
        }
    }
}

/// `code` if an agent may report it, else `agent_failed`.
#[must_use]
pub fn reportable(code: Code) -> Code {
    if AGENT_REPORTABLE.contains(&code) {
        code
    } else {
        Code::AgentFailed
    }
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
        .map_or(Code::AgentFailed, reportable)
}

/// The state and reason a task in state `during` reaches when its agent
/// service ends with `end`, after the agent reported `finished`.
///
/// Only a `running` task becomes `done`, and only when the agent finished
/// with `done` and exited 0. A `planning` task needs a plan to go on, which
/// is handed over by the planning flow, not by an exit status, so any end of
/// its agent without one fails it.
///
/// A failure's reason is the reportable reason that both `Finish` and the
/// exit status name, or the exit status's alone when the agent did not call
/// `Finish`; when they disagree it is `agent_failed` (module
/// documentation).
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
        (status, None) => failed(reason_of_exit_status(status)),
        (status, Some(Finished::Failed(code)))
            if reportable(code) == reason_of_exit_status(status) =>
        {
            failed(reportable(code))
        }
        // Finish(done) with a non-zero status, or two different reasons.
        (_, Some(_)) => failed(Code::AgentFailed),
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
            (
                TaskState::Running,
                Some(Finished::Failed(Code::PlanInvalid)),
            ),
            (TaskState::Running, Some(Finished::Failed(Code::Internal))),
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

    /// Codes that only the person, taskd, systemd or a launcher may assert.
    const NOT_THE_AGENTS: [Code; 16] = [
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
    ];

    #[test]
    fn an_agent_cannot_assert_what_only_others_may() {
        // Issues #49 and #125: cancelled and grant_denied never come from an
        // exit status or from Finish, nor do the budget, decision, system
        // and launcher reasons, even when the two agree.
        for code in NOT_THE_AGENTS {
            let status = i32::from(code.number());
            for finished in [None, Some(Finished::Failed(code))] {
                for during in [TaskState::Planning, TaskState::Running] {
                    assert_eq!(
                        task_end(during, &exited(status), finished),
                        (TaskState::Failed, Some(Code::AgentFailed)),
                        "{code} {finished:?} {during}"
                    );
                }
            }
            // Nor does Finish make a reportable exit status into it.
            assert_eq!(
                task_end(
                    TaskState::Running,
                    &exited(i32::from(Code::PlanInvalid.number())),
                    Some(Finished::Failed(code))
                ),
                (TaskState::Failed, Some(Code::AgentFailed)),
                "{code}"
            );
        }
        for code in AGENT_REPORTABLE {
            let status = i32::from(code.number());
            for finished in [None, Some(Finished::Failed(code))] {
                assert_eq!(
                    task_end(TaskState::Planning, &exited(status), finished),
                    (TaskState::Failed, Some(code)),
                    "{code} {finished:?}"
                );
            }
        }
    }

    #[test]
    fn finish_and_an_exit_status_that_disagree_are_an_agent_failure() {
        let status = |c: Code| exited(i32::from(c.number()));
        for (finished, end) in [
            (
                Finished::Failed(Code::PlanInvalid),
                status(Code::ProviderError),
            ),
            (
                Finished::Failed(Code::Internal),
                status(Code::ProtocolMismatch),
            ),
            (Finished::Failed(Code::ProviderError), exited(1)),
            (Finished::Done, status(Code::PlanInvalid)),
            (Finished::Done, status(Code::Internal)),
        ] {
            assert_eq!(
                task_end(TaskState::Running, &end, Some(finished)),
                (TaskState::Failed, Some(Code::AgentFailed)),
                "{finished:?} {end:?}"
            );
        }
    }

    #[test]
    fn finish_takes_done_or_any_catalog_code_name() {
        assert_eq!("done".parse::<Finished>().unwrap(), Finished::Done);
        for &code in Code::ALL {
            let finished: Finished = code.name().parse().unwrap();
            assert_eq!(finished, Finished::Failed(code));
            assert_eq!(finished.as_str(), code.name());
        }
        assert_eq!(
            "steps_exhausted".parse::<Finished>().unwrap(),
            Finished::Failed(Code::StepsExhausted)
        );
        for bad in ["failed", "", "Done", "maybe", "internal "] {
            assert!(bad.parse::<Finished>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn reportable_keeps_only_the_agents_codes() {
        for &code in Code::ALL {
            let kept = reportable(code);
            if AGENT_REPORTABLE.contains(&code) {
                assert_eq!(kept, code);
            } else {
                assert_eq!(kept, Code::AgentFailed, "{code}");
            }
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
