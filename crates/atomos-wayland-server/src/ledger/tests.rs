// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The ledger of the descriptors kept: a client's bound, its count given
//! back as each goes, and one client's count apart from another's.

#![cfg(test)]

use std::fs::File;

use super::{Descriptors, Kept};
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
    assert_eq!(locked(&descriptors.held).len(), 2);
    assert!(std::ptr::eq(*other.get(), &raw const file));
    drop(kept);
    assert_eq!(descriptors.held(&clients[0]), 0);
    drop(other);
    assert_eq!(locked(&descriptors.held).len(), 0);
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
    assert!(locked(&descriptors.held).is_empty());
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
    locked(&descriptors.held).remove(&client);
    drop(first);
    drop(second);
    assert_eq!(descriptors.held(&client), 0);
    assert_eq!(descriptors.held(&other), 1);
    drop(others);
}

mod properties {
    //! A client keeps at most `DESCRIPTORS`, each given back as it goes,
    //! whatever it keeps and closes: the bound's property test.

    use std::collections::BTreeMap;
    use std::fs::File;

    use proptest::prelude::*;

    use super::{ClientId, DESCRIPTORS, Descriptors, Kept, clients, locked};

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
                prop_assert_eq!(&*locked(&descriptors.held), &expected);
            }
            kept.clear();
            prop_assert!(locked(&descriptors.held).is_empty());
        }
    }
}
