//! Effects and reversibility (ADR-0005 rule 5, ADR-0006, ADR-0009).
//!
//! A tool manifest declares one [`Effect`] per action. capd computes the
//! call's effective [`Reversibility`] from it and from what the action's
//! pointers can change: **a declared effect can raise the class, never lower
//! it**. [`Reversibility::join`] is that rule, and
//! [`Reversibility::of_declared`] is where a declaration starts.
//!
//! Egress is not a step on the reversibility scale: whether a call can send
//! data out is decided separately (an `egress` effect, or a tool with
//! `network = "proxy"`, ADR-0006), and policy treats it in its own row of the
//! ADR-0012 table.

use crate::enums::wire_enum;

wire_enum! {
    /// The effect an action's manifest declares (ADR-0006).
    pub enum Effect ("effect") {
        /// The action changes nothing.
        ReadOnly = "read_only",
        /// The action changes only state that is in no grant path and ends
        /// with the task.
        Reversible = "reversible",
        /// The action changes paths its pointers name, and is reversible only
        /// where AtenIA's undo covers them.
        ReversibleIfUndo = "reversible_if_undo",
        /// No undo can bring it back.
        Irreversible = "irreversible",
        /// The action sends data off the machine.
        Egress = "egress",
    }
}

wire_enum! {
    /// How far a call can be undone, from best to worst. The derived order is
    /// that order: `ReadOnly < Reversible < ReversibleIfUndo < Irreversible`.
    #[derive(PartialOrd, Ord)]
    pub enum Reversibility ("reversibility") {
        /// Nothing changes.
        ReadOnly = "read_only",
        /// Changes that end with the task.
        Reversible = "reversible",
        /// File changes that snapshots or the journal cover.
        ReversibleIfUndo = "reversible_if_undo",
        /// Cannot be undone.
        Irreversible = "irreversible",
    }
}

impl Reversibility {
    /// The worse of the two: a class can only be raised.
    #[must_use]
    pub fn join(self, other: Self) -> Self {
        self.max(other)
    }

    /// Where a declared effect puts an action before capd looks at its
    /// paths. `egress` says nothing about reversibility and starts at
    /// `read_only`; the egress rule applies to it on its own.
    #[must_use]
    pub const fn of_declared(effect: Effect) -> Self {
        match effect {
            Effect::ReadOnly | Effect::Egress => Self::ReadOnly,
            Effect::Reversible => Self::Reversible,
            Effect::ReversibleIfUndo => Self::ReversibleIfUndo,
            Effect::Irreversible => Self::Irreversible,
        }
    }

    /// The class of a call that writes, creates or deletes a path: at least
    /// `reversible_if_undo` whatever the action declares, and `irreversible`
    /// if undo does not cover the path (ADR-0005 rule 5).
    #[must_use]
    pub fn with_file_change(self, covered: bool) -> Self {
        self.join(if covered {
            Self::ReversibleIfUndo
        } else {
            Self::Irreversible
        })
    }
}

impl Effect {
    /// Whether the declaration alone makes the action egress-capable.
    #[must_use]
    pub const fn is_egress(self) -> bool {
        matches!(self, Self::Egress)
    }
}

#[cfg(test)]
mod tests {
    use super::{Effect, Reversibility};

    #[test]
    fn a_declared_effect_never_lowers_the_class() {
        for &effect in Effect::ALL {
            let declared = Reversibility::of_declared(effect);
            for covered in [true, false] {
                let class = declared.with_file_change(covered);
                assert!(class >= declared, "{effect}");
                assert!(class >= Reversibility::ReversibleIfUndo, "{effect}");
                if !covered {
                    assert_eq!(class, Reversibility::Irreversible, "{effect}");
                }
            }
        }
        assert_eq!(
            Reversibility::of_declared(Effect::Irreversible).with_file_change(true),
            Reversibility::Irreversible
        );
    }

    #[test]
    fn join_is_the_maximum() {
        for &a in Reversibility::ALL {
            for &b in Reversibility::ALL {
                assert_eq!(a.join(b), a.max(b));
                assert_eq!(a.join(b), b.join(a));
            }
        }
    }
}
