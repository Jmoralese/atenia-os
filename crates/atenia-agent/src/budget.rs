//! The agent's own count of the task's budget (ADR-0005, threat model C30,
//! AG-6).
//!
//! capd is the authority: it debits a step for every allowed tool call and
//! routerd charges tokens and money after every model call, so an exhausted
//! grant fails every later check whatever the agent does. The agent counts
//! too, so that it stops by itself before the next call instead of looping
//! until a refusal, and so that it ends the task with the dimension that ran
//! out. Its count is never more generous than capd's:
//!
//! * **steps**: every tool call the agent asks taskd for counts, also those
//!   capd denies or that wait for a decision (capd debits allowed calls
//!   only);
//! * **tokens and money**: what each model call's `usage` events report; a
//!   cost in a currency other than the budget's counts as the whole money
//!   budget, because it cannot be compared (fail closed);
//! * **wall time**: what `Hello` reports for earlier active periods,
//!   rounded up to whole seconds, plus this process's own active time; a
//!   wait for a decision is not active (ADR-0004).
//!
//! **Which dimensions stop which call.** ADR-0005 rule 4 checks "the
//! dimension the call consumes", and the agent follows it:
//!
//! * a **model call** ([`Next::Model`]) consumes tokens, money and time,
//!   never a step: capd allows it with every step spent (`Target::Model`
//!   checks tokens, and money for remote calls). So a task whose grant has
//!   exactly the tool calls it needs still gets the model call that gives
//!   the final answer;
//! * a **tool call** ([`Next::Tool`]) consumes a step and time, and its
//!   result is only of use to a later model call. So it is stopped by every
//!   dimension: with no tokens or money left, no model call could read it.
//!
//! **Money** only counts once a cost has been reported. Local calls report
//! none (`CallUsage::estimated_cost`) and capd checks money for remote calls
//! only, so a grant with no money still runs on the local model. Once
//! reported costs reach the budget, a remote provider is in use and capd
//! would refuse the next remote call; the agent cannot see whether the
//! router would send the next call to the local model instead, so it stops
//! (fail closed).
//!
//! Memory, CPU and processes are the kernel's (the slice's limits, C07) and
//! are not counted here.

use std::time::Duration;

use atenia_proto::capability::{Budget, Usage};
use atenia_proto::catalog::Code;
use tokio::time::Instant;

use crate::session::ReplyUsage;

/// The call the agent is about to make, for [`Tracker::exhausted_before`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// A model call: tokens, money (once spent) and wall time.
    Model,
    /// A tool call: steps, then everything a model call needs.
    Tool,
}

/// The budget and what the task has used of it.
#[derive(Debug, Clone)]
pub struct Tracker {
    budget: Budget,
    used: Usage,
    /// Whether some model call reported a cost, in this period or (money
    /// used) in an earlier one.
    spent: bool,
    started: Instant,
}

impl Tracker {
    /// Starts counting at `started` from `before`, what earlier active
    /// periods used.
    #[must_use]
    pub const fn new(budget: Budget, before: Usage, started: Instant) -> Self {
        Self {
            spent: before.money_micros > 0,
            budget,
            used: before,
            started,
        }
    }

    /// The budget.
    #[must_use]
    pub const fn budget(&self) -> &Budget {
        &self.budget
    }

    /// What has been used, wall time up to `now` in whole seconds rounded
    /// down. The budget is whole seconds too, so "used at least the budget"
    /// is exact with this rounding: 59.9 s of 60 is not exhausted, 60.0 s
    /// is.
    #[must_use]
    pub fn usage(&self, now: Instant) -> Usage {
        let elapsed = now.saturating_duration_since(self.started);
        let secs = u32::try_from(elapsed.as_secs()).unwrap_or(u32::MAX);
        Usage {
            wall_seconds: self.used.wall_seconds.saturating_add(secs),
            ..self.used
        }
    }

    /// The first dimension a tool call needs that is used up at `now`
    /// (steps, tokens, money, wall time): the same as
    /// `exhausted_before(Next::Tool, now)`.
    #[must_use]
    pub fn exhausted(&self, now: Instant) -> Option<Code> {
        self.exhausted_before(Next::Tool, now)
    }

    /// The first dimension that `next` needs and that is used up at `now`,
    /// as the catalog code the task ends with. The order is
    /// `Budget::exhausted`'s: steps, tokens, money, wall time.
    #[must_use]
    pub fn exhausted_before(&self, next: Next, now: Instant) -> Option<Code> {
        let used = self.usage(now);
        let budget = &self.budget;
        if next == Next::Tool && used.steps >= budget.steps {
            Some(Code::StepsExhausted)
        } else if used.input_tokens >= budget.input_tokens
            || used.output_tokens >= budget.output_tokens
        {
            Some(Code::TokensExhausted)
        } else if self.spent && used.money_micros >= budget.money.micros {
            Some(Code::MoneyExhausted)
        } else if used.wall_seconds >= budget.wall_seconds {
            Some(Code::WallTimeExceeded)
        } else {
            None
        }
    }

    /// Leaves `waited` out of the wall time: a wait for the person's
    /// decision is not an active period (ADR-0004).
    pub fn exclude(&mut self, waited: Duration) {
        self.started += waited;
    }

    /// Counts one tool call.
    pub const fn record_step(&mut self) {
        self.used.steps = self.used.steps.saturating_add(1);
    }

    /// Counts what one model call reported: its tokens, and each of its
    /// costs, a cost in another currency than the budget's as the whole
    /// money budget.
    pub fn record_model(&mut self, usage: &ReplyUsage) {
        self.used.input_tokens = self.used.input_tokens.saturating_add(usage.input_tokens);
        self.used.output_tokens = self.used.output_tokens.saturating_add(usage.output_tokens);
        for cost in &usage.costs {
            let micros = if cost.currency == self.budget.money.currency {
                cost.micros
            } else {
                self.budget.money.micros
            };
            self.used.money_micros = self.used.money_micros.saturating_add(micros);
            self.spent = true;
        }
    }

    /// The most output tokens the next model call may ask for: what is left
    /// of the output budget, at most `cap`, at least 1 (the router refuses
    /// 0; an exhausted budget stops the loop before it calls).
    #[must_use]
    pub fn max_output_tokens(&self, cap: u32) -> u32 {
        let left = self
            .budget
            .output_tokens
            .saturating_sub(self.used.output_tokens);
        u32::try_from(left).unwrap_or(u32::MAX).clamp(1, cap.max(1))
    }

    /// The wall time left at `now`.
    #[must_use]
    pub fn wall_left(&self, now: Instant) -> Duration {
        let before = Duration::from_secs(u64::from(self.used.wall_seconds));
        let total = Duration::from_secs(u64::from(self.budget.wall_seconds));
        total
            .saturating_sub(before)
            .saturating_sub(now.saturating_duration_since(self.started))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atenia_proto::capability::{Budget, Currency, Money, Usage};
    use atenia_proto::catalog::Code;
    use tokio::time::Instant;

    use super::{Next, Tracker};
    use crate::session::ReplyUsage;

    fn budget() -> Budget {
        Budget {
            steps: 2,
            input_tokens: 100,
            output_tokens: 50,
            money: Money {
                micros: 1000,
                currency: Currency::parse("EUR").unwrap(),
            },
            wall_seconds: 60,
            memory_max_bytes: 1 << 30,
            cpu_quota_percent: 100,
            tasks_max: 64,
        }
    }

    fn cost(micros: u64, currency: &str) -> Money {
        Money {
            micros,
            currency: Currency::parse(currency).unwrap(),
        }
    }

    fn model(input_tokens: u64, output_tokens: u64, costs: Vec<Money>) -> ReplyUsage {
        ReplyUsage {
            input_tokens,
            output_tokens,
            costs,
        }
    }

    #[test]
    fn each_dimension_runs_out() {
        let t0 = Instant::now();
        let mut t = Tracker::new(budget(), Usage::default(), t0);
        assert_eq!(t.exhausted(t0), None);
        t.record_step();
        t.record_step();
        assert_eq!(t.exhausted(t0), Some(Code::StepsExhausted));

        let mut t = Tracker::new(budget(), Usage::default(), t0);
        t.record_model(&model(10, 50, Vec::new()));
        assert_eq!(t.exhausted(t0), Some(Code::TokensExhausted));

        let mut t = Tracker::new(budget(), Usage::default(), t0);
        t.record_model(&model(1, 1, vec![cost(1000, "EUR")]));
        assert_eq!(t.exhausted(t0), Some(Code::MoneyExhausted));

        let t = Tracker::new(budget(), Usage::default(), t0);
        assert_eq!(
            t.exhausted(t0 + Duration::from_secs(60)),
            Some(Code::WallTimeExceeded)
        );
        assert_eq!(t.exhausted(t0 + Duration::from_millis(59_999)), None);
        assert_eq!(t.exhausted(t0 + Duration::from_millis(1)), None);
    }

    #[test]
    fn a_model_call_does_not_need_a_step() {
        let t0 = Instant::now();
        let mut t = Tracker::new(budget(), Usage::default(), t0);
        t.record_step();
        t.record_step();
        assert_eq!(
            t.exhausted_before(Next::Tool, t0),
            Some(Code::StepsExhausted)
        );
        assert_eq!(t.exhausted_before(Next::Model, t0), None);
        // Every other dimension stops a model call too.
        t.record_model(&model(100, 0, Vec::new()));
        assert_eq!(
            t.exhausted_before(Next::Model, t0),
            Some(Code::TokensExhausted)
        );
        let t = Tracker::new(budget(), Usage::default(), t0);
        assert_eq!(
            t.exhausted_before(Next::Model, t0 + Duration::from_secs(60)),
            Some(Code::WallTimeExceeded)
        );
    }

    #[test]
    fn money_counts_once_a_cost_is_reported() {
        let t0 = Instant::now();
        let none = Budget {
            money: cost(0, "EUR"),
            ..budget()
        };
        // No money and only local calls (no cost): nothing runs out.
        let mut t = Tracker::new(none.clone(), Usage::default(), t0);
        t.record_model(&model(1, 1, Vec::new()));
        assert_eq!(t.exhausted_before(Next::Model, t0), None);
        assert_eq!(t.exhausted_before(Next::Tool, t0), None);
        // A reported cost, even of zero, shows a remote provider in use.
        t.record_model(&model(1, 1, vec![cost(0, "EUR")]));
        assert_eq!(
            t.exhausted_before(Next::Model, t0),
            Some(Code::MoneyExhausted)
        );
        // Money spent in an earlier period counts as reported.
        let before = Usage {
            money_micros: 1000,
            ..Usage::default()
        };
        let t = Tracker::new(budget(), before, t0);
        assert_eq!(
            t.exhausted_before(Next::Model, t0),
            Some(Code::MoneyExhausted)
        );
        // Below the budget, a cost does not stop anything.
        let mut t = Tracker::new(budget(), Usage::default(), t0);
        t.record_model(&model(1, 1, vec![cost(999, "EUR")]));
        assert_eq!(t.exhausted_before(Next::Model, t0), None);
    }

    #[test]
    fn earlier_periods_count_and_foreign_currency_fails_closed() {
        let t0 = Instant::now();
        let before = Usage {
            wall_seconds: 59,
            ..Usage::default()
        };
        let t = Tracker::new(budget(), before, t0);
        assert_eq!(t.wall_left(t0), Duration::from_secs(1));
        assert_eq!(t.exhausted(t0 + Duration::from_millis(999)), None);
        assert_eq!(
            t.exhausted(t0 + Duration::from_secs(1)),
            Some(Code::WallTimeExceeded)
        );
        // Decision waits are left out.
        let mut t = Tracker::new(budget(), before, t0);
        t.exclude(Duration::from_secs(30));
        assert_eq!(t.exhausted(t0 + Duration::from_secs(30)), None);

        for costs in [
            vec![cost(1, "USD")],
            vec![cost(1, "USD"), cost(1, "EUR")],
            vec![cost(1, "EUR"), cost(1, "USD")],
        ] {
            let mut t = Tracker::new(budget(), Usage::default(), t0);
            t.record_model(&model(0, 0, costs.clone()));
            assert_eq!(t.exhausted(t0), Some(Code::MoneyExhausted), "{costs:?}");
        }
    }

    #[test]
    fn output_tokens_are_capped_by_what_is_left() {
        let t0 = Instant::now();
        let mut t = Tracker::new(budget(), Usage::default(), t0);
        assert_eq!(t.max_output_tokens(4096), 50);
        assert_eq!(t.max_output_tokens(8), 8);
        t.record_model(&model(0, 49, Vec::new()));
        assert_eq!(t.max_output_tokens(4096), 1);
    }
}
