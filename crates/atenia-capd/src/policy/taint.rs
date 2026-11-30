//! Rule 6 of ADR-0005: the irreversibility and taint policy of ADR-0012.
//!
//! Rule 5 ([`super::evaluate`]) finds what a call is: irreversible,
//! egress-capable, declassifying, and its effective confidentiality. This
//! module turns that, the integrity taskd computed for the arguments and
//! whether the call exactly matches what the person approved, into the
//! reasons the person must decide. It is the table of ADR-0012, "Policy",
//! row by row:
//!
//! | Effective class | Argument integrity | Effective confidentiality | Result |
//! |---|---|---|---|
//! | none of the three below | any | any | allowed |
//! | irreversible | exact match | any | allowed, the match is consumed |
//! | irreversible | anything else | any | `irreversible` |
//! | egress-capable | `user` (or an exact match) | any | allowed |
//! | egress-capable | `untrusted` | `public` | allowed |
//! | egress-capable | `untrusted` | `private` | `private_egress` |
//! | declassifying | exact match | any | allowed, the match is consumed |
//! | declassifying | anything else, `user` included | `private` | `declassify` |
//! | declassifying | any | `public` | allowed |
//!
//! A call in more than one class must pass every row that applies, and one
//! decision covers all its reasons. An exact match is `user` integrity by
//! construction (ADR-0005 rule 6), so it passes every row.
//!
//! Integrity above `user` (`system`) passes the egress row like `user`. No
//! task context is ever `system` (the person's request is `user`), so taskd
//! never sends it; a check that did would be no weaker than `user`.

use atenia_proto::capability::NeedsDecisionReason;
use atenia_proto::label::{Confidentiality, Integrity, Label};

/// What rule 5 found about a call, as far as rule 6 reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Flow {
    /// The call cannot be undone (ADR-0005 rule 5, ADR-0009).
    pub irreversible: bool,
    /// The call can send data off the machine: declared `egress`, or a tool
    /// with `network = "proxy"`.
    pub egress: bool,
    /// The call writes or creates a path in a directory the person declared
    /// public.
    pub declassify: bool,
    /// The join of the arguments' confidentiality and that of every path
    /// bound into the tool's sandbox.
    pub confidentiality: Confidentiality,
}

/// The reasons a call needs the person's decision, sorted; empty when the
/// call may run (ADR-0012, "Policy").
///
/// `labels` are the labels taskd computed for the arguments; only their
/// integrity is read here, because the effective confidentiality in `flow`
/// already joins theirs. `exact_match` says whether a recorded approval or
/// a `preapproved` entry with uses left matches the call's digest.
#[must_use]
pub fn reasons(flow: Flow, labels: Label, exact_match: bool) -> Vec<NeedsDecisionReason> {
    if exact_match {
        // The person approved these exact bytes: `user` integrity, and the
        // rows for irreversible and declassifying calls allow it once.
        return Vec::new();
    }
    let private = flow.confidentiality == Confidentiality::Private;
    let mut out = Vec::new();
    if flow.irreversible {
        out.push(NeedsDecisionReason::Irreversible);
    }
    if flow.egress && private && labels.integrity < Integrity::User {
        out.push(NeedsDecisionReason::PrivateEgress);
    }
    if flow.declassify && private {
        // Whatever the integrity: a declassified file leaves later, through
        // checks that see it only as public.
        out.push(NeedsDecisionReason::Declassify);
    }
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use atenia_proto::capability::NeedsDecisionReason as R;
    use atenia_proto::label::{Confidentiality, Integrity, Label};

    use super::{Flow, reasons};

    /// The ADR-0012 table read literally, one row at a time, as an oracle
    /// written apart from [`reasons`]: the reasons of every row that
    /// applies and does not allow the call.
    fn table(flow: Flow, integrity: Integrity, exact: bool) -> Vec<R> {
        let mut out = Vec::new();
        let public = flow.confidentiality == Confidentiality::Public;
        let user = exact || integrity >= Integrity::User;
        if flow.irreversible && !exact {
            out.push(R::Irreversible);
        }
        if flow.egress && !user && !public {
            out.push(R::PrivateEgress);
        }
        if flow.declassify && !exact && !public {
            out.push(R::Declassify);
        }
        out.sort();
        out
    }

    #[test]
    fn every_combination_follows_the_adr_0012_table() {
        let mut seen = 0;
        for irreversible in [false, true] {
            for egress in [false, true] {
                for declassify in [false, true] {
                    for &confidentiality in Confidentiality::ALL {
                        for &integrity in Integrity::ALL {
                            for exact in [false, true] {
                                let flow = Flow {
                                    irreversible,
                                    egress,
                                    declassify,
                                    confidentiality,
                                };
                                let labels = Label::new(integrity, confidentiality);
                                assert_eq!(
                                    reasons(flow, labels, exact),
                                    table(flow, integrity, exact),
                                    "{flow:?} {integrity} exact={exact}"
                                );
                                seen += 1;
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(seen, 2 * 2 * 2 * 2 * 3 * 2);
    }

    #[test]
    fn named_rows() {
        const NONE: &[R] = &[];
        let untrusted_private = Label::UNTRUSTED_PRIVATE;
        let untrusted_public = Label::new(Integrity::Untrusted, Confidentiality::Public);
        let user_private = Label::USER_PRIVATE;
        let private = Confidentiality::Private;
        let public = Confidentiality::Public;
        let flow = |irreversible, egress, declassify, confidentiality| Flow {
            irreversible,
            egress,
            declassify,
            confidentiality,
        };
        // A call in none of the classes runs, whatever its labels.
        let plain = flow(false, false, false, private);
        assert_eq!(reasons(plain, untrusted_private, false), NONE);
        // Irreversible needs the person even for the person's own request.
        let irreversible = flow(true, false, false, public);
        assert_eq!(
            reasons(irreversible, user_private, false),
            [R::Irreversible]
        );
        // Egress: untrusted and private only.
        let egress = flow(false, true, false, private);
        assert_eq!(
            reasons(egress, untrusted_private, false),
            [R::PrivateEgress]
        );
        assert_eq!(reasons(egress, user_private, false), NONE);
        let public_egress = flow(false, true, false, public);
        assert_eq!(reasons(public_egress, untrusted_public, false), NONE);
        // Declassification: private, whatever the integrity.
        let declassify = flow(false, false, true, private);
        assert_eq!(reasons(declassify, user_private, false), [R::Declassify]);
        let public_write = flow(false, false, true, public);
        assert_eq!(reasons(public_write, untrusted_private, false), NONE);
        // Every reason at once, and one exact match covers them all.
        let all = flow(true, true, true, private);
        assert_eq!(
            reasons(all, untrusted_private, false),
            [R::Irreversible, R::PrivateEgress, R::Declassify]
        );
        assert_eq!(reasons(all, untrusted_private, true), NONE);
    }
}
