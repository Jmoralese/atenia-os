//! Acceptance check of T010: "State machine has a test for every legal and
//! illegal transition."
//!
//! The expected tables below are written out independently of the
//! implementation, one line per source state. Every ordered pair of states
//! (11 × 11 = 121 for tasks) is checked in both `can_transition_to` and
//! `transition`, so adding, removing or misplacing a transition fails here.

mod common;

use atenia_proto::capability::GrantState;
use atenia_proto::catalog::{Code, Error};
use atenia_proto::decision::DecisionState;
use atenia_proto::task::{IllegalTransition, TaskState};

use TaskState::{
    AwaitingApproval, BudgetExhausted, Cancelled, Created, Done, Failed, Interrupted, Planning,
    Running, TimedOut, WaitingDecision,
};

/// The legal successors of each task state, as `docs/architecture/dbus/Tasks1.md`
/// documents them.
const LEGAL: &[(TaskState, &[TaskState])] = &[
    (Created, &[Planning, Failed, Cancelled]),
    (
        Planning,
        &[AwaitingApproval, Failed, Cancelled, TimedOut, Interrupted],
    ),
    (
        AwaitingApproval,
        &[Running, Failed, Cancelled, TimedOut, Interrupted],
    ),
    (
        Running,
        &[
            AwaitingApproval,
            WaitingDecision,
            Done,
            Failed,
            Cancelled,
            TimedOut,
            BudgetExhausted,
            Interrupted,
        ],
    ),
    (
        WaitingDecision,
        &[Running, Failed, Cancelled, TimedOut, Interrupted],
    ),
    (Interrupted, &[Planning, Running, Failed, Cancelled]),
    (Done, &[]),
    (Failed, &[]),
    (Cancelled, &[]),
    (TimedOut, &[]),
    (BudgetExhausted, &[]),
];

fn expected_legal(from: TaskState, to: TaskState) -> bool {
    LEGAL
        .iter()
        .find(|(f, _)| *f == from)
        .is_some_and(|(_, succ)| succ.contains(&to))
}

#[test]
fn the_table_names_every_state_once() {
    assert_eq!(LEGAL.len(), TaskState::ALL.len());
    for &state in TaskState::ALL {
        assert_eq!(
            LEGAL.iter().filter(|(f, _)| *f == state).count(),
            1,
            "{state}"
        );
    }
}

#[test]
fn every_task_transition_is_legal_or_illegal_as_documented() {
    let mut legal = 0;
    let mut illegal = 0;
    for &from in TaskState::ALL {
        for &to in TaskState::ALL {
            let expected = expected_legal(from, to);
            assert_eq!(
                from.can_transition_to(to),
                expected,
                "can_transition_to({from} -> {to})"
            );
            match from.transition(to) {
                Ok(next) => {
                    assert!(expected, "{from} -> {to} must be refused");
                    assert_eq!(next, to);
                    legal += 1;
                }
                Err(e) => {
                    assert!(!expected, "{from} -> {to} must be allowed");
                    assert_eq!(e, IllegalTransition { from, to });
                    illegal += 1;
                }
            }
        }
    }
    assert_eq!(legal, 3 + 5 + 5 + 8 + 5 + 4, "number of legal transitions");
    assert_eq!(illegal, 121 - 30, "number of illegal transitions");
}

/// The states in which the task's units may be alive (ADR-0004): planning,
/// running, and both waiting states during their grace period.
const UNITS_MAY_BE_ALIVE: &[TaskState] = &[Planning, AwaitingApproval, Running, WaitingDecision];

#[test]
fn a_unit_timeout_ends_every_state_whose_units_may_be_alive() {
    for &state in TaskState::ALL {
        assert_eq!(
            state.can_transition_to(TimedOut),
            UNITS_MAY_BE_ALIVE.contains(&state),
            "{state} -> timed_out"
        );
    }
}

#[test]
fn a_restart_interrupts_every_state_whose_units_may_be_alive() {
    for &state in TaskState::ALL {
        assert_eq!(
            state.can_transition_to(Interrupted),
            UNITS_MAY_BE_ALIVE.contains(&state),
            "{state} -> interrupted"
        );
    }
}

/// ADR-0004: an agent asks for a wider grant, taskd is killed during the
/// grace period, and on restart marks the task interrupted; Resume runs it
/// again with the grant it already has, and the agent repeats its request.
#[test]
fn taskd_killed_while_a_wider_grant_is_pending() {
    let mut task = common::task();
    task.state = Running;
    task.state_reason = None;
    task.finished_at = None;

    task.transition(AwaitingApproval, None, common::ts(50))
        .unwrap();
    task.transition(Interrupted, None, common::ts(55)).unwrap();
    assert_eq!(task.finished_at, None, "interrupted is not final");
    task.transition(Running, None, common::ts(60)).unwrap();
    task.transition(AwaitingApproval, None, common::ts(61))
        .unwrap();
    assert_eq!(task.state, AwaitingApproval);
}

/// `RuntimeMaxSec=` fires during the grace period of either waiting state.
#[test]
fn wall_time_runs_out_during_a_grace_period() {
    for waiting in [AwaitingApproval, WaitingDecision] {
        let mut task = common::task();
        task.state = Running;
        task.state_reason = None;
        task.finished_at = None;

        task.transition(waiting, None, common::ts(50)).unwrap();
        task.transition(TimedOut, Some(Code::WallTimeExceeded), common::ts(70))
            .unwrap();
        assert_eq!(task.state, TimedOut, "{waiting}");
        assert_eq!(task.finished_at, Some(common::ts(70)), "{waiting}");
    }
}

/// taskd is killed while the first grant decision is pending: no grant was
/// issued, so taskd resumes the task to planning (choosing between planning
/// and running is taskd's, T012; the state machine allows both).
#[test]
fn taskd_killed_while_the_first_grant_is_pending() {
    let mut task = common::task();
    task.state = Planning;
    task.state_reason = None;
    task.finished_at = None;
    task.grant_id = None;

    task.transition(AwaitingApproval, None, common::ts(10))
        .unwrap();
    task.transition(Interrupted, None, common::ts(20)).unwrap();
    task.transition(Planning, None, common::ts(30)).unwrap();
    assert_eq!(task.state, Planning);
}

#[test]
fn final_states_have_no_successors_and_interrupted_is_not_final() {
    for &state in TaskState::ALL {
        assert_eq!(
            state.is_final(),
            matches!(
                state,
                Done | Failed | Cancelled | TimedOut | BudgetExhausted
            ),
            "{state}"
        );
        if state.is_final() {
            assert!(state.successors().is_empty(), "{state}");
        }
        assert!(!state.can_transition_to(state), "{state} -> itself");
    }
    assert!(!Interrupted.is_final());
}

#[test]
fn every_non_final_state_can_fail_and_be_cancelled() {
    for &state in TaskState::ALL.iter().filter(|s| !s.is_final()) {
        assert!(state.can_transition_to(Failed), "{state}");
        assert!(state.can_transition_to(Cancelled), "{state}");
    }
}

#[test]
fn running_is_reached_only_through_approval_or_resumption() {
    for &from in TaskState::ALL {
        if from.can_transition_to(Running) {
            assert!(
                matches!(from, AwaitingApproval | WaitingDecision | Interrupted),
                "{from} -> running"
            );
        }
    }
    assert!(
        !Planning.can_transition_to(Running),
        "no grant without approval"
    );
    assert!(!Created.can_transition_to(Running));
}

#[test]
fn every_task_state_is_reachable_from_created() {
    let mut seen = vec![Created];
    let mut i = 0;
    while i < seen.len() {
        for &next in seen[i].successors() {
            if !seen.contains(&next) {
                seen.push(next);
            }
        }
        i += 1;
    }
    for &state in TaskState::ALL {
        assert!(seen.contains(&state), "{state} is unreachable");
    }
}

#[test]
fn task_record_transitions_update_the_record_or_nothing() {
    let mut task = common::task();
    task.state = Running;
    task.state_reason = None;
    task.finished_at = None;

    task.transition(WaitingDecision, None, common::ts(50))
        .unwrap();
    assert_eq!(task.state, WaitingDecision);
    assert_eq!(task.updated_at, common::ts(50));
    assert_eq!(task.finished_at, None);

    let before = task.clone();
    let err = task.transition(Done, None, common::ts(60)).unwrap_err();
    assert_eq!(
        err,
        IllegalTransition {
            from: WaitingDecision,
            to: Done
        }
    );
    assert_eq!(task, before, "a refused transition changes nothing");

    task.transition(Running, None, common::ts(70)).unwrap();
    task.transition(BudgetExhausted, Some(Code::StepsExhausted), common::ts(80))
        .unwrap();
    assert_eq!(task.state_reason, Some(Code::StepsExhausted));
    assert_eq!(task.finished_at, Some(common::ts(80)));
}

#[test]
fn an_illegal_transition_is_the_illegal_transition_dbus_error() {
    let e: Error = Done.transition(Running).unwrap_err().into();
    assert_eq!(e.code(), Some(Code::IllegalTransition));
}

#[test]
fn every_decision_transition() {
    for &from in DecisionState::ALL {
        for &to in DecisionState::ALL {
            let expected = from == DecisionState::Pending && to != DecisionState::Pending;
            assert_eq!(from.can_transition_to(to), expected, "{from} -> {to}");
        }
        assert_eq!(from.is_final(), from != DecisionState::Pending);
    }
}

#[test]
fn every_grant_transition() {
    for &from in GrantState::ALL {
        for &to in GrantState::ALL {
            let expected = from == GrantState::Active && to != GrantState::Active;
            assert_eq!(from.can_transition_to(to), expected, "{from} -> {to}");
        }
    }
}
