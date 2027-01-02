// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The ledger: a holder's bound, a charge grown, shrunk and given back as
//! it goes, and one holder's count apart from another's; and the
//! descriptors kept, counted in one.

#![cfg(test)]

use std::fs::File;

use super::{Charge, Descriptors, Kept, Ledger};
use crate::ClientId;
use crate::bounds::DESCRIPTORS;
use crate::state::locked;

/// Two clients, as a display numbers them.
fn clients() -> [ClientId; 2] {
    [
        ClientId {
            index: 0,
            serial: 1,
        },
        ClientId {
            index: 1,
            serial: 2,
        },
    ]
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
#[test]
fn a_client_keeps_its_bound_and_not_one_more_and_another_keeps_its_own() {
    let clients = clients();
    let file = File::open("/dev/null").expect("a descriptor");
    let descriptors = Descriptors::new();
    let kept: Vec<_> = (0..DESCRIPTORS)
        .map(|_| {
            descriptors
                .admit(&clients[0], &file)
                .expect("within the bound")
        })
        .collect();
    assert_eq!(descriptors.held(&clients[0]), DESCRIPTORS);
    assert!(descriptors.admit(&clients[0], &file).is_none());
    assert_eq!(descriptors.held(&clients[0]), DESCRIPTORS);
    // The other client's count is its own, and a clone of the ledger is the
    // same ledger.
    let shared = descriptors.clone();
    let other = shared.admit(&clients[1], &file).expect("the other's first");
    assert_eq!(descriptors.held(&clients[1]), 1);
    assert_eq!(locked(&descriptors.ledger.book.held).len(), 2);
    assert!(std::ptr::eq(*other.get(), &raw const file));
    drop(kept);
    assert_eq!(descriptors.held(&clients[0]), 0);
    drop(other);
    assert_eq!(locked(&descriptors.ledger.book.held).len(), 0);
}

/// Verifies: R22.33. Technique: state-transition. Oracle: specification.
#[test]
fn a_descriptor_released_is_handed_on_and_counted_no_more() {
    let [client, _] = clients();
    let descriptors = Descriptors::new();
    let file = File::open("/dev/null").expect("a descriptor");
    let kept = descriptors.admit(&client, file).expect("the first");
    assert_eq!(descriptors.held(&client), 1);
    let file = kept.release();
    assert_eq!(descriptors.held(&client), 0);
    assert!(locked(&descriptors.ledger.book.held).is_empty());
    // Handed on whole: still a readable file.
    assert!(file.metadata().is_ok());
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification (a
/// descriptor a request took is kept as it was admitted, its one count
/// going with it: kept whatever it is made, never counted again).
#[test]
fn a_descriptor_a_request_took_is_kept_with_the_count_it_was_admitted_with() {
    let [client, _] = clients();
    let descriptors = Descriptors::new();
    let file = File::open("/dev/null").expect("a descriptor");
    let mut waiting: Vec<_> = (0..DESCRIPTORS)
        .map(|_| descriptors.admit(&client, &file).expect("within the bound"))
        .collect();
    assert!(descriptors.admit(&client, &file).is_none());
    // Taken by a request, and kept by its handler as what it makes of it.
    let kept = waiting
        .pop()
        .expect("one waits")
        .map(|file| file.metadata().is_ok());
    assert!(*kept.get());
    assert_eq!(descriptors.held(&client), DESCRIPTORS);
    assert!(descriptors.admit(&client, &file).is_none());
    drop(kept);
    assert_eq!(descriptors.held(&client), DESCRIPTORS - 1);
    drop(waiting);
    assert_eq!(descriptors.held(&client), 0);
}

/// Verifies: R22.33. Technique: state-transition. Oracle: specification.
#[test]
fn a_count_given_back_after_its_client_was_forgotten_takes_nothing_from_another() {
    let [client, other] = clients();
    let descriptors = Descriptors::new();
    let first = descriptors.admit(&client, ()).expect("the first");
    let second = descriptors.admit(&client, ()).expect("the second");
    let others = descriptors.admit(&other, ()).expect("another's");
    // The count went missing: its client's entry is gone before its last
    // descriptor is.
    locked(&descriptors.ledger.book.held).remove(&client);
    drop(first);
    drop(second);
    assert_eq!(descriptors.held(&client), 0);
    assert_eq!(descriptors.held(&other), 1);
    drop(others);
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
///
/// A charge grows to its holder's bound and not a unit past it, where the
/// charge stays as it was; it shrinks whatever the others hold; and a
/// first charge past the bound leaves its holder counted for nothing.
#[test]
fn a_charge_grows_to_its_holder_s_bound_shrinks_always_and_a_refused_one_counts_nothing() {
    let ledger: Ledger<&str> = Ledger::new(10);
    assert_eq!(ledger.bound(), 10);
    assert!(ledger.charge(&"a", 11).is_none());
    assert!(locked(&ledger.book.held).is_empty());
    let mut first = ledger.charge(&"a", 4).expect("within the bound");
    let second = ledger.charge(&"a", 6).expect("to the bound");
    assert_eq!(ledger.held(&"a"), 10);
    assert!(!first.resize(5));
    assert_eq!(first.units(), 4);
    assert_eq!(ledger.held(&"a"), 10);
    let other = ledger.charge(&"b", 10).expect("another holder's own bound");
    assert!(first.resize(1));
    assert_eq!((first.units(), ledger.held(&"a")), (1, 7));
    assert!(first.resize(4));
    drop(second);
    assert!(first.resize(0));
    assert_eq!(ledger.held(&"a"), 0);
    assert_eq!(
        locked(&ledger.book.held).len(),
        1,
        "a holder at nought is forgotten"
    );
    drop(first);
    drop(other);
    assert!(locked(&ledger.book.held).is_empty());
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
///
/// A ticket is one unit, counted beside a holder's charges, refused at the
/// bound, and given back as it goes; a ledger bounded to nothing refuses
/// the first and counts nothing.
#[test]
fn a_ticket_is_one_unit_refused_at_the_bound_and_given_back_as_it_goes() {
    let ledger: Ledger<u8> = Ledger::new(3);
    let charge = ledger.charge(&1, 2).expect("within the bound");
    let ticket = ledger.take(&1).expect("the last unit");
    assert_eq!((ticket.units(), ledger.held(&1)), (1, 3));
    assert!(ledger.take(&1).is_none());
    drop(charge);
    assert_eq!(ledger.held(&1), 1);
    drop(ticket);
    assert!(locked(&ledger.book.held).is_empty());
    let none: Ledger<u8> = Ledger::new(0);
    assert!(none.take(&1).is_none());
    assert!(locked(&none.book.held).is_empty());
}

/// Verifies: R22.33. Technique: state-transition. Oracle: specification.
///
/// A charge resized after its holder's count went missing counts itself
/// alone, and takes nothing from another holder.
#[test]
fn a_charge_resized_after_its_holder_was_forgotten_counts_itself_alone() {
    let ledger: Ledger<u8> = Ledger::new(8);
    let mut charge = ledger.charge(&1, 3).expect("within the bound");
    let other = ledger.charge(&2, 8).expect("the other's");
    locked(&ledger.book.held).remove(&1);
    assert!(charge.resize(5));
    assert_eq!((ledger.held(&1), ledger.held(&2)), (5, 8));
    drop(charge);
    drop(other);
    assert!(locked(&ledger.book.held).is_empty());
}

mod properties {
    //! A client keeps at most `DESCRIPTORS`, each given back as it goes,
    //! whatever it keeps and closes: the bound's property test; and a
    //! ledger's count is what its charges hold, whatever they are made,
    //! resized and let go of.

    use std::collections::BTreeMap;
    use std::fs::File;

    use proptest::prelude::*;

    use super::{ClientId, DESCRIPTORS, Descriptors, Kept, Ledger, clients, locked};

    /// What one step does to the charges of two holders.
    #[derive(Debug, Clone)]
    enum Step {
        /// A charge of so many units made for a holder.
        Charge(usize, usize),
        /// A holder's newest charge resized to so many units.
        Resize(usize, usize),
        /// A holder's oldest charge let go of.
        Drop(usize),
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            (0usize..2, 0usize..12).prop_map(|(holder, units)| Step::Charge(holder, units)),
            (0usize..2, 0usize..12).prop_map(|(holder, units)| Step::Resize(holder, units)),
            (0usize..2).prop_map(Step::Drop),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: R22.33. Technique: property, state-transition. Oracle:
        /// invariant -- each holder's count is the units of its charges
        /// alive, never past the bound, and a holder at nought is forgotten.
        #[test]
        fn a_ledger_counts_what_its_charges_hold_and_never_past_the_bound(
            steps in prop::collection::vec(step(), 0..400),
        ) {
            const BOUND: usize = 20;
            let ledger: Ledger<usize> = Ledger::new(BOUND);
            let mut charges: Vec<Vec<_>> = vec![Vec::new(), Vec::new()];
            for step in steps {
                match step {
                    Step::Charge(holder, units) => {
                        let held: usize = charges[holder].iter().map(super::Charge::units).sum();
                        let charge = ledger.charge(&holder, units);
                        prop_assert_eq!(charge.is_some(), held + units <= BOUND);
                        charges[holder].extend(charge);
                    }
                    Step::Resize(holder, units) => {
                        let held: usize = charges[holder].iter().map(super::Charge::units).sum();
                        if let Some(newest) = charges[holder].last_mut() {
                            let before = newest.units();
                            let fits = units <= before || held - before + units <= BOUND;
                            prop_assert_eq!(newest.resize(units), fits);
                            prop_assert_eq!(newest.units(), if fits { units } else { before });
                        }
                    }
                    Step::Drop(holder) => {
                        if !charges[holder].is_empty() {
                            charges[holder].remove(0);
                        }
                    }
                }
                let expected: BTreeMap<usize, usize> = charges
                    .iter()
                    .enumerate()
                    .map(|(holder, held)| (holder, held.iter().map(super::Charge::units).sum()))
                    .filter(|(_, units)| *units > 0)
                    .collect();
                prop_assert!(expected.values().all(|units| *units <= BOUND));
                prop_assert_eq!(&*locked(&ledger.book.held), &expected);
            }
            charges.clear();
            prop_assert!(locked(&ledger.book.held).is_empty());
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: R22.33. Technique: property, state-transition. Oracle: invariant.
        #[test]
        fn a_client_keeps_up_to_the_bound_and_no_count_outlives_its_descriptors(
            steps in prop::collection::vec((0usize..2, prop::bool::weighted(0.8)), 0..1000),
        ) {
            let clients = clients();
            let file = File::open("/dev/null").expect("a descriptor");
            let descriptors = Descriptors::new();
            let mut kept: Vec<Vec<Kept<&File>>> = vec![Vec::new(), Vec::new()];
            for (client, keeping) in steps {
                if keeping {
                    let taken = descriptors.admit(&clients[client], &file);
                    prop_assert_eq!(taken.is_some(), kept[client].len() < DESCRIPTORS);
                    kept[client].extend(taken);
                } else {
                    kept[client].pop();
                }
                let expected: BTreeMap<ClientId, usize> = clients
                    .iter()
                    .zip(&kept)
                    .filter(|(_, held)| !held.is_empty())
                    .map(|(id, held)| (id.clone(), held.len()))
                    .collect();
                prop_assert_eq!(&*locked(&descriptors.ledger.book.held), &expected);
            }
            kept.clear();
            prop_assert!(locked(&descriptors.ledger.book.held).is_empty());
        }
    }
}
