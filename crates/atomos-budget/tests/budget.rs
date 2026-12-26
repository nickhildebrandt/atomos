// SPDX-License-Identifier: Apache-2.0

//! The account of bytes and work units: what a reservation and a draw of
//! work may take at each limit, how a child account draws on its parent,
//! and that no sequence of reservations draws past a limit and every
//! released reservation gives its bytes back (REQ-PDF-14).

mod common;

use atomos_budget::{
    Budget, Cancellation, Cancelled, Exhausted, Limits, Reservation, Resource, Stop,
};
use proptest::prelude::*;

use common::limits;

/// Verifies: REQ-PDF-14. Technique: boundary value analysis. Oracle: specification (the account's byte limit).
#[test]
fn a_reservation_of_exactly_the_limit_is_granted_and_one_more_is_refused() {
    let budget = Budget::new(limits(100, 0));
    let whole = budget.reserve(100).expect("exactly the limit fits");
    assert_eq!(whole.bytes(), 100);
    assert_eq!(budget.drawn(Resource::Bytes), 100);
    assert_eq!(budget.available(Resource::Bytes), 0);
    drop(whole);

    assert_eq!(
        budget.reserve(101).map(|reservation| reservation.bytes()),
        Err(Exhausted {
            resource: Resource::Bytes,
            asked: 101,
            available: 100,
        })
    );
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}

/// Verifies: REQ-PDF-157. Technique: state-transition. Oracle: specification.
/// (The most bytes held at once rises with each draw that holds more --
/// a reservation, a child's, a growth -- stays where it was when bytes are
/// given back or a draw is refused, and is each account's own: a child's
/// is what it held, its parent's what the two held together.)
#[test]
fn the_most_held_at_once_is_each_account_s_peak() {
    let budget = Budget::new(limits(100, 0));
    let child = budget.child(Limits::UNLIMITED);
    assert_eq!((budget.most_held(), child.most_held()), (0, 0));
    let mut own = budget.reserve(10).expect("10 of 100");
    let theirs = child.reserve(30).expect("30 more");
    assert_eq!((budget.most_held(), child.most_held()), (40, 30));
    drop(theirs);
    assert_eq!(budget.drawn(Resource::Bytes), 10);
    assert_eq!((budget.most_held(), child.most_held()), (40, 30));
    own.grow(20).expect("30 of 100");
    assert_eq!(budget.most_held(), 40);
    let more = child.reserve(25).expect("55 of 100");
    assert_eq!((budget.most_held(), child.most_held()), (55, 30));
    assert!(child.reserve(46).is_err());
    assert_eq!((budget.most_held(), child.most_held()), (55, 30));
    drop((own, more));
    assert_eq!(budget.drawn(Resource::Bytes), 0);
    assert_eq!(budget.most_held(), 55);
}

/// Verifies: REQ-PDF-14. Technique: boundary value analysis. Oracle: specification (a reservation of nothing is never refused).
#[test]
fn a_reservation_of_zero_bytes_is_granted_on_a_full_account() {
    let budget = Budget::new(limits(10, 0));
    let whole = budget.reserve(10).expect("the whole account");
    let empty = budget.reserve(0).expect("zero bytes fit a full account");
    assert_eq!(empty.bytes(), 0);
    let nothing = budget.nothing();
    assert_eq!(nothing.bytes(), 0);
    assert_eq!(budget.drawn(Resource::Bytes), 10);
    drop((whole, empty, nothing));
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}

/// Verifies: REQ-PDF-14. Technique: boundary value analysis. Oracle: specification (a reservation grows to the limit and no further).
#[test]
fn a_reservation_grows_to_the_limit_and_is_refused_past_it() {
    let budget = Budget::new(limits(64, 0));
    let mut reservation = budget.nothing();
    reservation.grow(60).expect("below the limit");
    reservation.grow(4).expect("exactly to the limit");
    assert_eq!(reservation.bytes(), 64);
    assert_eq!(
        reservation.grow(1),
        Err(Exhausted {
            resource: Resource::Bytes,
            asked: 1,
            available: 0,
        })
    );
    assert_eq!(reservation.bytes(), 64);
    assert_eq!(budget.drawn(Resource::Bytes), 64);
    reservation
        .grow(0)
        .expect("growing by nothing on a full account");
    assert_eq!(reservation.bytes(), 64);
}

/// Verifies: REQ-PDF-14. Technique: boundary value analysis. Oracle: specification (no count wraps past `u64::MAX`; the refusal says what the account had left).
#[test]
fn a_growth_past_the_largest_count_is_refused_with_what_was_left() {
    let budget = Budget::new(Limits::UNLIMITED);
    let mut reservation = budget
        .reserve(u64::MAX - 1)
        .expect("one short of the largest count");
    reservation.grow(1).expect("exactly the largest count");
    assert_eq!(reservation.bytes(), u64::MAX);
    assert_eq!(
        reservation.grow(1),
        Err(Exhausted {
            resource: Resource::Bytes,
            asked: 1,
            available: 0,
        })
    );
    assert_eq!(reservation.bytes(), u64::MAX);
    drop(reservation);
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}

/// Verifies: REQ-PDF-14. Technique: boundary value analysis. Oracle: specification (a shrink gives back what is held beyond its size, and never grows).
#[test]
fn a_shrink_gives_back_only_what_is_held_beyond_its_size() {
    let parent = Budget::new(limits(100, 0));
    let child = parent.child(Limits::UNLIMITED);
    let mut reservation = child.reserve(50).expect("within both");
    reservation.shrink_to(50);
    assert_eq!(reservation.bytes(), 50);
    reservation.shrink_to(80);
    assert_eq!(reservation.bytes(), 50);
    assert_eq!(parent.drawn(Resource::Bytes), 50);
    reservation.shrink_to(49);
    assert_eq!(reservation.bytes(), 49);
    assert_eq!(child.drawn(Resource::Bytes), 49);
    assert_eq!(parent.drawn(Resource::Bytes), 49);
    reservation.shrink_to(0);
    assert_eq!(parent.drawn(Resource::Bytes), 0);
    assert_eq!(child.drawn(Resource::Bytes), 0);
}

/// Verifies: REQ-PDF-14. Technique: boundary value analysis. Oracle: specification (a child is held to its own limit when that is the lower).
#[test]
fn a_child_limit_below_its_parent_refuses_at_its_own_limit() {
    let parent = Budget::new(limits(100, 0));
    let child = parent.child(limits(40, 0));
    assert_eq!(child.limits(), limits(40, 0));
    assert_eq!(child.available(Resource::Bytes), 40);
    let held = child.reserve(40).expect("exactly the child's limit");
    assert_eq!(parent.drawn(Resource::Bytes), 40);
    assert_eq!(
        child.reserve(1).map(|reservation| reservation.bytes()),
        Err(Exhausted {
            resource: Resource::Bytes,
            asked: 1,
            available: 0,
        })
    );
    assert_eq!(parent.drawn(Resource::Bytes), 40);
    assert_eq!(parent.available(Resource::Bytes), 60);
    drop(held);
    assert_eq!(parent.drawn(Resource::Bytes), 0);
}

/// Verifies: REQ-PDF-14. Technique: boundary value analysis. Oracle: specification (a child draws on its parent too; a refusal above leaves the child as it was).
#[test]
fn a_child_limit_above_its_parent_refuses_at_the_parent_limit() {
    let parent = Budget::new(limits(30, 0));
    let child = parent.child(limits(50, 0));
    assert_eq!(child.available(Resource::Bytes), 30);
    let held = child.reserve(30).expect("exactly the parent's limit");
    drop(held);
    assert_eq!(
        child.reserve(31).map(|reservation| reservation.bytes()),
        Err(Exhausted {
            resource: Resource::Bytes,
            asked: 31,
            available: 30,
        })
    );
    assert_eq!(child.drawn(Resource::Bytes), 0);
    assert_eq!(parent.drawn(Resource::Bytes), 0);
}

/// Verifies: REQ-PDF-14. Technique: equivalence partitioning. Oracle: specification (a grandchild draws on every ancestor, and its refusal by the root is taken back from each account below).
#[test]
fn a_refusal_by_the_root_is_taken_back_from_every_account_below() {
    let root = Budget::new(limits(10, 0));
    let middle = root.child(Limits::UNLIMITED);
    let leaf = middle.child(limits(20, 0));
    let held = root.reserve(5).expect("half the root");
    assert_eq!(leaf.available(Resource::Bytes), 5);
    assert_eq!(
        leaf.reserve(6).map(|reservation| reservation.bytes()),
        Err(Exhausted {
            resource: Resource::Bytes,
            asked: 6,
            available: 5,
        })
    );
    assert_eq!(leaf.drawn(Resource::Bytes), 0);
    assert_eq!(middle.drawn(Resource::Bytes), 0);
    assert_eq!(root.drawn(Resource::Bytes), 5);
    let fits = leaf.reserve(5).expect("the rest of the root");
    assert_eq!(middle.drawn(Resource::Bytes), 5);
    assert_eq!(root.drawn(Resource::Bytes), 10);
    drop((held, fits));
    assert_eq!(root.drawn(Resource::Bytes), 0);
}

/// Verifies: REQ-PDF-14. Technique: equivalence partitioning. Oracle: specification (clones of a budget share one account).
#[test]
fn clones_of_a_budget_share_one_account() {
    let budget = Budget::new(limits(10, 10));
    let clone = budget.clone();
    let held = clone.reserve(7).expect("within the limit");
    assert_eq!(budget.drawn(Resource::Bytes), 7);
    assert_eq!(budget.available(Resource::Bytes), 3);
    drop(held);
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}

/// Verifies: REQ-PDF-5. Technique: boundary value analysis. Oracle: specification (work units are spent for good, up to the work limit).
#[test]
fn work_is_spent_up_to_exactly_the_work_limit() {
    let parent = Budget::new(limits(0, 100));
    let child = parent.child(limits(0, 60));
    child.spend(60).expect("exactly the child's work");
    assert_eq!(child.drawn(Resource::Work), 60);
    assert_eq!(parent.drawn(Resource::Work), 60);
    assert_eq!(
        child.spend(1),
        Err(Stop::Exhausted(Exhausted {
            resource: Resource::Work,
            asked: 1,
            available: 0,
        }))
    );
    child.spend(0).expect("no work on a spent account");
    parent.spend(40).expect("the rest of the parent's work");
    assert_eq!(parent.available(Resource::Work), 0);
    assert_eq!(
        parent.spend(1),
        Err(Stop::Exhausted(Exhausted {
            resource: Resource::Work,
            asked: 1,
            available: 0,
        }))
    );
    assert_eq!(parent.drawn(Resource::Work), 100);
}

/// Verifies: REQ-PDF-6. Technique: state transition. Oracle: specification (work for a stale request stops at its next check, and spends nothing).
#[test]
fn a_budget_carrying_a_stale_ticket_stops_its_work() {
    let cancellation = Cancellation::new();
    let document = Budget::new(limits(0, 10));
    assert_eq!(document.check(), Ok(()));
    let request = document.with_ticket(cancellation.ticket());
    let decode = request.child(Limits::UNLIMITED);
    assert_eq!(decode.check(), Ok(()));
    decode.spend(3).expect("a current request");
    assert_eq!(cancellation.advance(), 1);
    let stale = Stop::Cancelled(Cancelled {
        generation: 0,
        current: 1,
    });
    assert_eq!(request.check(), Err(stale));
    assert_eq!(decode.check(), Err(stale));
    assert_eq!(decode.spend(1), Err(stale));
    assert_eq!(document.drawn(Resource::Work), 3);
    assert_eq!(document.check(), Ok(()));
    assert_eq!(document.spend(1), Ok(()));
}

/// Verifies: REQ-PDF-14. Technique: equivalence partitioning. Oracle: specification (each resource has its word).
#[test]
fn each_resource_is_said_by_its_word() {
    assert_eq!(Resource::Bytes.to_string(), "bytes");
    assert_eq!(Resource::Work.to_string(), "work units");
}

/// Verifies: REQ-PDF-14. Technique: decision table. Oracle: specification (only a limit of work, its own or an ancestor's, or a request's ticket can stop work).
#[test]
fn a_budget_may_stop_work_by_a_limit_of_work_or_a_ticket_alone() {
    let unlimited = Budget::new(limits(100, u64::MAX));
    assert!(!unlimited.may_stop());
    assert!(!unlimited.child(limits(10, u64::MAX)).may_stop());
    assert!(unlimited.child(limits(10, 5)).may_stop());
    let limited = Budget::new(limits(u64::MAX, u64::MAX - 1));
    assert!(limited.may_stop());
    assert!(limited.child(limits(10, u64::MAX)).may_stop());
    let cancellation = Cancellation::new();
    assert!(unlimited.with_ticket(cancellation.ticket()).may_stop());
    assert!(
        unlimited
            .with_ticket(cancellation.ticket())
            .child(limits(10, u64::MAX))
            .may_stop()
    );
}

/// Verifies: REQ-PDF-14. Technique: equivalence partitioning. Oracle: specification (a budget's debug form shows its limits, its draws and its parent).
#[test]
fn a_budget_shows_its_limits_draws_and_parent_when_debugged() {
    let parent = Budget::new(limits(9, 8));
    let child = parent.child(limits(7, 6));
    let held = child.reserve(5).expect("within both");
    let shown = format!("{child:?}");
    assert!(
        shown.contains("limits: Limits { bytes: 7, work: 6 }"),
        "{shown}"
    );
    assert!(
        shown.contains("limits: Limits { bytes: 9, work: 8 }"),
        "{shown}"
    );
    assert!(
        shown.contains("drawn: Counters { bytes: 5, work: 0, most_bytes: 5 }"),
        "{shown}"
    );
    let reserved = format!("{held:?}");
    assert!(reserved.contains("bytes: 5 }"), "{reserved}");
}

/// One step of a sequence of reservations: on which account or which
/// reservation, and by how much.
#[derive(Debug, Clone)]
enum Step {
    /// Reserve bytes of an account.
    Reserve(usize, u64),
    /// Grow a held reservation.
    Grow(usize, u64),
    /// Shrink a held reservation.
    Shrink(usize, u64),
    /// Drop a held reservation.
    Drop(usize),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        (0..4_usize, 0..80_u64).prop_map(|(account, bytes)| Step::Reserve(account, bytes)),
        (0..8_usize, 0..40_u64).prop_map(|(held, bytes)| Step::Grow(held, bytes)),
        (0..8_usize, 0..80_u64).prop_map(|(held, bytes)| Step::Shrink(held, bytes)),
        (0..8_usize).prop_map(Step::Drop),
    ]
}

/// The tree of the property: a root, two children of it, and a grandchild
/// below the first child, with the limits given.
fn tree(bytes: [u64; 4]) -> (Vec<Budget>, Vec<Option<usize>>) {
    let root = Budget::new(limits(bytes[0], 0));
    let first = root.child(limits(bytes[1], 0));
    let second = root.child(limits(bytes[2], 0));
    let grandchild = first.child(limits(bytes[3], 0));
    (
        vec![root, first, second, grandchild],
        vec![None, Some(0), Some(0), Some(1)],
    )
}

/// Whether account `account` is `ancestor` or below it.
fn at_or_below(parents: &[Option<usize>], account: usize, ancestor: usize) -> bool {
    let mut current = Some(account);
    while let Some(index) = current {
        if index == ancestor {
            return true;
        }
        current = parents[index];
    }
    false
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PDF-14. Technique: property-based (invariant). Oracle: invariant (every account's drawn bytes are the sum of the live reservations at or below it, never past its limit, and zero once all are dropped).
    #[test]
    fn no_sequence_of_reservations_draws_past_any_limit(
        bytes in proptest::array::uniform4(0..200_u64),
        steps in proptest::collection::vec(step(), 0..60),
    ) {
        let (accounts, parents) = tree(bytes);
        let mut held: Vec<(usize, Reservation)> = Vec::new();
        for step in steps {
            match step {
                Step::Reserve(account, amount) => {
                    let before: Vec<u64> = accounts.iter().map(|budget| budget.drawn(Resource::Bytes)).collect();
                    match accounts[account].reserve(amount) {
                        Ok(reservation) => {
                            prop_assert_eq!(reservation.bytes(), amount);
                            held.push((account, reservation));
                        }
                        Err(refusal) => {
                            prop_assert_eq!(refusal.resource, Resource::Bytes);
                            prop_assert_eq!(refusal.asked, amount);
                            prop_assert!(refusal.available < amount);
                            let after: Vec<u64> = accounts.iter().map(|budget| budget.drawn(Resource::Bytes)).collect();
                            prop_assert_eq!(after, before);
                        }
                    }
                }
                Step::Grow(position, amount) => {
                    if let Some((_, reservation)) = held.get_mut(position) {
                        let was = reservation.bytes();
                        let grown = reservation.grow(amount).is_ok();
                        let expected = if grown { was + amount } else { was };
                        prop_assert_eq!(reservation.bytes(), expected);
                    }
                }
                Step::Shrink(position, amount) => {
                    if let Some((_, reservation)) = held.get_mut(position) {
                        let was = reservation.bytes();
                        reservation.shrink_to(amount);
                        prop_assert_eq!(reservation.bytes(), was.min(amount));
                    }
                }
                Step::Drop(position) => {
                    if position < held.len() {
                        drop(held.remove(position));
                    }
                }
            }
            for (index, account) in accounts.iter().enumerate() {
                let expected: u64 = held
                    .iter()
                    .filter(|(at, _)| at_or_below(&parents, *at, index))
                    .map(|(_, reservation)| reservation.bytes())
                    .sum();
                prop_assert_eq!(account.drawn(Resource::Bytes), expected);
                prop_assert!(account.drawn(Resource::Bytes) <= bytes[index]);
            }
        }
        held.clear();
        for account in &accounts {
            prop_assert_eq!(account.drawn(Resource::Bytes), 0);
        }
    }

    /// Verifies: REQ-PDF-5. Technique: property-based (invariant). Oracle: invariant (the work spent is the sum of the draws granted, never past the work limit; a refused draw spends nothing).
    #[test]
    fn no_sequence_of_spending_exceeds_the_work_limit(
        work in 0..500_u64,
        child_work in 0..500_u64,
        draws in proptest::collection::vec((any::<bool>(), 0..100_u64), 0..60),
    ) {
        let parent = Budget::new(limits(0, work));
        let child = parent.child(limits(0, child_work));
        let mut granted = [0_u64; 2];
        for (on_child, units) in draws {
            let account = if on_child { &child } else { &parent };
            let before = parent.drawn(Resource::Work);
            match account.spend(units) {
                Ok(()) => {
                    granted[0] += units;
                    if on_child {
                        granted[1] += units;
                    }
                }
                Err(stop) => {
                    let refused_work = matches!(
                        stop,
                        Stop::Exhausted(Exhausted { resource: Resource::Work, .. })
                    );
                    prop_assert!(refused_work);
                    prop_assert_eq!(parent.drawn(Resource::Work), before);
                }
            }
            prop_assert_eq!(parent.drawn(Resource::Work), granted[0]);
            prop_assert_eq!(child.drawn(Resource::Work), granted[1]);
            prop_assert!(granted[0] <= work);
            prop_assert!(granted[1] <= child_work);
        }
    }
}
