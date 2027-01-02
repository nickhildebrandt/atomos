// SPDX-License-Identifier: Apache-2.0

//! The inhibitions the session holds, held to any sequence of asks
//! (decision 0209; §7's property tests).
//!
//! Technique: model-based property test. Oracle: a plain list of what was
//! asked and not given back -- the specification of holding -- against
//! which every answer of [`Held`] is compared after each step: cookies are
//! never 0 and never shared, what is held off together is the union of
//! what is held, a connection's leaving takes exactly its own, and the
//! bounds refuse exactly where they are reached.

use atomos_session_manager::inhibition::{Held, Inhibition, Limits, Refusal, logind_what};
use atomos_session_manager_interface::Flags;
use proptest::prelude::*;

/// A step of a session.
#[derive(Debug, Clone)]
enum Step {
    /// Holder `0..3` asks for an inhibition of these bits.
    Hold(usize, u32),
    /// Holder `0..3` gives back the `n`th cookie handed out, whoever's.
    GiveBack(usize, usize),
    /// Holder `0..3` leaves the bus.
    Leave(usize),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        4 => (0..3_usize, 1..32_u32).prop_map(|(holder, bits)| Step::Hold(holder, bits)),
        2 => (0..3_usize, 0..64_usize).prop_map(|(holder, n)| Step::GiveBack(holder, n)),
        1 => (0..3_usize).prop_map(Step::Leave),
    ]
}

const LIMITS: Limits = Limits {
    per_holder: 4,
    per_session: 9,
    identifier: 255,
    reason: 1024,
};

fn holder(index: usize) -> String {
    format!(":1.{index}")
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: R23.15. Technique: property. Oracle: invariant.
    #[test]
    fn what_is_held_is_what_was_asked_and_not_given_back(steps in prop::collection::vec(step(), 0..80)) {
        let mut held = Held::new(LIMITS);
        // The model: (cookie, holder, bits) of what is held.
        let mut model: Vec<(u32, String, u32)> = Vec::new();
        let mut handed: Vec<u32> = Vec::new();
        for step in steps {
            match step {
                Step::Hold(index, bits) => {
                    let asked = Inhibition {
                        holder: holder(index),
                        application: "de.ts13.atomos.Files".to_owned(),
                        reason: "Copying".to_owned(),
                        flags: Flags::of(bits).expect("defined bits"),
                        toplevel: 0,
                    };
                    let by_holder = model.iter().filter(|(_, who, _)| *who == holder(index)).count();
                    match held.hold(asked) {
                        Ok(cookie) => {
                            prop_assert!(model.len() < LIMITS.per_session);
                            prop_assert!(by_holder < LIMITS.per_holder);
                            prop_assert_ne!(cookie, 0);
                            prop_assert!(model.iter().all(|(other, _, _)| *other != cookie));
                            model.push((cookie, holder(index), bits));
                            handed.push(cookie);
                        }
                        Err(Refusal::Session(_)) => prop_assert_eq!(model.len(), LIMITS.per_session),
                        Err(Refusal::Holder(_)) => prop_assert_eq!(by_holder, LIMITS.per_holder),
                        Err(other) => prop_assert!(false, "refused as {other:?}"),
                    }
                }
                Step::GiveBack(index, n) => {
                    let Some(cookie) = handed.get(n).copied() else { continue };
                    let owner = model.iter().position(|(held, _, _)| *held == cookie);
                    match (held.give_back(cookie, &holder(index)), owner) {
                        (Ok(_), Some(at)) => {
                            prop_assert_eq!(&model[at].1, &holder(index));
                            model.remove(at);
                        }
                        (Err(Refusal::NotTheHolder(_)), Some(at)) => prop_assert_ne!(&model[at].1, &holder(index)),
                        (Err(Refusal::Unknown(_)), None) => {}
                        (answer, owner) => prop_assert!(false, "{answer:?} where the model holds {owner:?}"),
                    }
                }
                Step::Leave(index) => {
                    let mut left: Vec<u32> = held
                        .left(&holder(index))
                        .into_iter()
                        .map(|(cookie, inhibition)| {
                            assert_eq!(inhibition.holder, holder(index));
                            cookie
                        })
                        .collect();
                    let mut expected: Vec<u32> = model
                        .iter()
                        .filter(|(_, who, _)| *who == holder(index))
                        .map(|(cookie, _, _)| *cookie)
                        .collect();
                    left.sort_unstable();
                    expected.sort_unstable();
                    prop_assert_eq!(left, expected);
                    model.retain(|(_, who, _)| *who != holder(index));
                }
            }
            let union = model.iter().fold(0, |all, (_, _, bits)| all | bits);
            prop_assert_eq!(held.inhibited().bits(), union);
            prop_assert_eq!(held.iter().count(), model.len());
            for flag in Flags::ALL {
                let mut holding = held.holding(flag);
                let mut expected: Vec<u32> = model
                    .iter()
                    .filter(|(_, _, bits)| bits & flag.bits() != 0)
                    .map(|(cookie, _, _)| *cookie)
                    .collect();
                holding.sort_unstable();
                expected.sort_unstable();
                prop_assert_eq!(&holding, &expected);
                prop_assert_eq!(held.inhibits(flag), !expected.is_empty());
            }
        }
    }

    /// Verifies: R23.15. Technique: exhaustive. Oracle: specification.
    #[test]
    fn logind_is_told_decision_0209_s_mapping_of_any_flags(bits in 1..32_u32) {
        // Oracle: decision 0209's table -- LOGOUT to shutdown, SUSPEND to
        // sleep, IDLE to idle, in logind's order; SWITCH and AUTOMOUNT to
        // nothing.
        let flags = Flags::of(bits).expect("defined bits");
        let expected: Vec<&str> = [(1, "shutdown"), (4, "sleep"), (8, "idle")]
            .into_iter()
            .filter(|(bit, _)| bits & bit != 0)
            .map(|(_, word)| word)
            .collect();
        prop_assert_eq!(logind_what(flags), (!expected.is_empty()).then(|| expected.join(":")));
    }
}

/// Verifies: R23.15. Technique: boundary. Oracle: specification.
#[test]
fn flags_are_gtk_s_defined_bits_and_at_least_one() {
    // Boundaries: 0, each bit, all five, the first undefined bit.
    assert_eq!(Flags::of(0), None);
    for flag in Flags::ALL {
        assert_eq!(Flags::of(flag.bits()), Some(flag));
    }
    assert_eq!(Flags::of(31).map(Flags::bits), Some(31));
    assert_eq!(Flags::of(32), None);
    assert_eq!(Flags::of(33), None);
}

/// Verifies: R23.15. Technique: boundary. Oracle: specification.
#[test]
fn an_identifier_or_a_reason_past_its_bound_is_refused() {
    let mut held = Held::new(Limits::SESSION);
    let asked = |application: usize, reason: usize| Inhibition {
        holder: ":1.1".to_owned(),
        application: "a".repeat(application),
        reason: "r".repeat(reason),
        flags: Flags::LOGOUT,
        toplevel: 0,
    };
    assert!(held.hold(asked(255, 1024)).is_ok());
    assert_eq!(held.hold(asked(256, 1)), Err(Refusal::Identifier(255)));
    assert_eq!(held.hold(asked(1, 1025)), Err(Refusal::Reason(1024)));
}
