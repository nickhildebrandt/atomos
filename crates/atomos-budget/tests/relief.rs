// SPDX-License-Identifier: Apache-2.0

//! The relief of an account: when an account refuses bytes, it asks each
//! relief named on it or on an account below it for the shortfall and
//! tries again after each (decision 0254 section 1, `MuPDF`'s scavenger as
//! the model).
//!
//! The draw of a child is a decision table over three conditions: does the
//! child grant, does its parent grant, and is there a relief, and does it
//! free enough. A child that refuses ends the draw, so its parent's answer
//! does not matter then; those rules are merged. The compound condition
//! that decides whether a relief is asked -- the account refused, the
//! resource is bytes, a relief is alive -- has its MC/DC set below.

mod common;

use std::sync::{Arc, Mutex, Weak};

use atomos_budget::{Budget, Exhausted, Limits, Relief, Reservation, Resource, Stop};

use common::limits;

/// A relief for the tests: it holds reservations, gives them back oldest
/// first until it has given back what it was asked, and records each ask.
#[derive(Default)]
struct Holder {
    held: Mutex<Vec<Reservation>>,
    asks: Mutex<Vec<u64>>,
}

impl Holder {
    /// A holder of `reservations`, named as the relief of `budget`.
    fn named_on(budget: &Budget, reservations: Vec<Reservation>) -> Arc<Self> {
        let holder = Arc::new(Self {
            held: Mutex::new(reservations),
            asks: Mutex::new(Vec::new()),
        });
        let relief: Weak<dyn Relief> = Arc::downgrade(&holder) as Weak<dyn Relief>;
        budget.set_relief(relief);
        holder
    }

    /// The shortfalls the holder was asked for, in order.
    fn asks(&self) -> Vec<u64> {
        self.asks.lock().expect("the asks").clone()
    }

    /// The bytes the holder still holds.
    fn holds(&self) -> u64 {
        self.held
            .lock()
            .expect("the held")
            .iter()
            .map(Reservation::bytes)
            .sum()
    }
}

impl Relief for Holder {
    fn relieve(&self, bytes: u64) -> u64 {
        self.asks.lock().expect("the asks").push(bytes);
        let mut held = self.held.lock().expect("the held");
        let mut freed = 0;
        while freed < bytes && !held.is_empty() {
            freed += held.remove(0).bytes();
        }
        freed
    }
}

/// A parent of `parent` bytes and its child of `child` bytes.
fn pair(parent: u64, child: u64) -> (Budget, Budget) {
    let parent = Budget::new(limits(parent, 0));
    let child = parent.child(limits(child, 0));
    (parent, child)
}

/// Verifies: REQ-PDF-14. Technique: decision table (rule 1: child grants, parent grants). Oracle: specification (a draw both accounts grant asks no relief).
#[test]
fn a_draw_both_accounts_grant_asks_no_relief() {
    let (parent, child) = pair(100, 50);
    let holder = Holder::named_on(&child, vec![child.reserve(10).expect("held")]);
    let reservation = child.reserve(40).expect("granted by both");
    assert_eq!(reservation.bytes(), 40);
    assert_eq!(holder.asks(), Vec::<u64>::new());
    assert_eq!(holder.holds(), 10);
    assert_eq!(parent.drawn(Resource::Bytes), 50);
}

/// Verifies: REQ-PDF-14. Technique: decision table (rule 2: child refuses, no relief). Oracle: specification (the refusal names the child's remainder and the parent is not drawn).
#[test]
fn a_child_refusing_without_relief_leaves_its_parent_undrawn() {
    let (parent, child) = pair(100, 20);
    let held = child.reserve(15).expect("within both");
    assert_eq!(
        child.reserve(6).map(|reservation| reservation.bytes()),
        Err(Exhausted {
            resource: Resource::Bytes,
            asked: 6,
            available: 5,
        })
    );
    assert_eq!(parent.drawn(Resource::Bytes), 15);
    drop(held);
}

/// Verifies: REQ-PDF-14. Technique: decision table (rule 3: child refuses, its relief frees enough). Oracle: specification (the relief is asked for the shortfall once and the retry is granted).
#[test]
fn a_child_refusing_is_granted_after_its_relief_frees_enough() {
    let (parent, child) = pair(100, 20);
    let holder = Holder::named_on(
        &child,
        vec![
            child.reserve(5).expect("held"),
            child.reserve(5).expect("held"),
            child.reserve(5).expect("held"),
        ],
    );
    let reservation = child.reserve(12).expect("granted after relief");
    assert_eq!(holder.asks(), vec![7]);
    assert_eq!(holder.holds(), 5);
    assert_eq!(child.drawn(Resource::Bytes), 17);
    assert_eq!(parent.drawn(Resource::Bytes), 17);
    drop(reservation);
}

/// Verifies: REQ-PDF-14. Technique: decision table (rule 4: child refuses, its relief frees too little). Oracle: specification (the refusal names what the child had left after the relief).
#[test]
fn a_child_refusing_stays_refused_when_its_relief_frees_too_little() {
    let (parent, child) = pair(100, 20);
    let other = child.reserve(15).expect("held by no relief");
    let holder = Holder::named_on(&child, vec![child.reserve(5).expect("held")]);
    assert_eq!(
        child.reserve(10).map(|reservation| reservation.bytes()),
        Err(Exhausted {
            resource: Resource::Bytes,
            asked: 10,
            available: 5,
        })
    );
    assert_eq!(holder.asks(), vec![10]);
    assert_eq!(holder.holds(), 0);
    assert_eq!(parent.drawn(Resource::Bytes), 15);
    drop(other);
}

/// Verifies: REQ-PDF-14. Technique: decision table (rule 5: child grants, parent refuses, no relief). Oracle: specification (the child's draw is taken back before the refusal).
#[test]
fn a_parent_refusing_without_relief_takes_back_the_child_draw() {
    let (parent, child) = pair(10, 50);
    let held = parent.reserve(8).expect("most of the parent");
    assert_eq!(
        child.reserve(3).map(|reservation| reservation.bytes()),
        Err(Exhausted {
            resource: Resource::Bytes,
            asked: 3,
            available: 2,
        })
    );
    assert_eq!(child.drawn(Resource::Bytes), 0);
    assert_eq!(parent.drawn(Resource::Bytes), 8);
    drop(held);
}

/// Verifies: REQ-PDF-14. Technique: decision table (rule 6: child grants, parent refuses, a relief named on the child frees enough). Oracle: specification (a relief's reservations of the child hold bytes of the parent, so the parent's refusal asks it).
#[test]
fn a_parent_refusing_is_relieved_by_a_relief_named_on_the_child() {
    let (parent, child) = pair(20, 100);
    let holder = Holder::named_on(&child, vec![child.reserve(15).expect("held")]);
    let reservation = child.reserve(10).expect("granted after the child's relief");
    assert_eq!(holder.asks(), vec![5]);
    assert_eq!(holder.holds(), 0);
    assert_eq!(child.drawn(Resource::Bytes), 10);
    assert_eq!(parent.drawn(Resource::Bytes), 10);
    drop(reservation);
}

/// Verifies: REQ-PDF-14. Technique: decision table (rule 7: child grants, parent refuses, the relief frees too little). Oracle: specification (the child's draw is taken back; the refusal names the parent's remainder).
#[test]
fn a_parent_refusing_stays_refused_when_the_relief_frees_too_little() {
    let (parent, child) = pair(20, 100);
    let other = parent.reserve(15).expect("held by no relief");
    let holder = Holder::named_on(&child, vec![child.reserve(2).expect("held")]);
    assert_eq!(
        child.reserve(8).map(|reservation| reservation.bytes()),
        Err(Exhausted {
            resource: Resource::Bytes,
            asked: 8,
            available: 5,
        })
    );
    assert_eq!(holder.asks(), vec![5]);
    assert_eq!(child.drawn(Resource::Bytes), 0);
    assert_eq!(parent.drawn(Resource::Bytes), 15);
    drop(other);
}

/// Verifies: REQ-PDF-14. Technique: decision table (rule 8: child grants, parent refuses, a relief named on the parent frees enough). Oracle: specification (the refusing account asks its own relief).
#[test]
fn a_parent_refusing_is_relieved_by_its_own_relief() {
    let (parent, child) = pair(20, 100);
    let holder = Holder::named_on(&parent, vec![parent.reserve(20).expect("held")]);
    let reservation = child.reserve(4).expect("granted after the parent's relief");
    assert_eq!(holder.asks(), vec![4]);
    assert_eq!(parent.drawn(Resource::Bytes), 4);
    drop(reservation);
}

/// Verifies: REQ-PDF-14. Technique: decision table (rule 9: child refuses, a relief named on the parent only). Oracle: specification (a relief holding none of the child's bytes is not asked by the child's refusal).
#[test]
fn a_child_refusing_does_not_ask_a_relief_named_on_its_parent() {
    let (parent, child) = pair(100, 10);
    let holder = Holder::named_on(&parent, vec![parent.reserve(50).expect("held")]);
    assert_eq!(
        child.reserve(11).map(|reservation| reservation.bytes()),
        Err(Exhausted {
            resource: Resource::Bytes,
            asked: 11,
            available: 10,
        })
    );
    assert_eq!(holder.asks(), Vec::<u64>::new());
    assert_eq!(holder.holds(), 50);
}

/// Verifies: REQ-PDF-14. Technique: decision table (a parent refusing a sibling's draw). Oracle: specification (a relief named on one child relieves the parent for the other child as well).
#[test]
fn a_relief_named_on_one_child_relieves_its_sibling() {
    let parent = Budget::new(limits(30, 0));
    let cache = parent.child(limits(20, 0));
    let decode = parent.child(Limits::UNLIMITED);
    let holder = Holder::named_on(
        &cache,
        vec![
            cache.reserve(10).expect("held"),
            cache.reserve(10).expect("held"),
        ],
    );
    let reservation = decode
        .reserve(25)
        .expect("granted after the cache's relief");
    assert_eq!(holder.asks(), vec![15]);
    assert_eq!(holder.holds(), 0);
    assert_eq!(cache.drawn(Resource::Bytes), 0);
    assert_eq!(parent.drawn(Resource::Bytes), 25);
    drop(reservation);
}

/// Verifies: REQ-PDF-14. Technique: equivalence partitioning. Oracle: specification (reliefs are asked in the order named, each once, until the draw is granted).
#[test]
fn reliefs_are_asked_in_the_order_named_until_the_draw_fits() {
    let budget = Budget::new(limits(30, 0));
    let first = Holder::named_on(&budget, vec![budget.reserve(5).expect("held")]);
    let second = Holder::named_on(&budget, vec![budget.reserve(10).expect("held")]);
    let third = Holder::named_on(&budget, vec![budget.reserve(15).expect("held")]);
    let reservation = budget.reserve(12).expect("granted after two reliefs");
    assert_eq!(first.asks(), vec![12]);
    assert_eq!(second.asks(), vec![7]);
    assert_eq!(third.asks(), Vec::<u64>::new());
    assert_eq!(third.holds(), 15);
    assert_eq!(budget.drawn(Resource::Bytes), 27);
    drop(reservation);
}

/// Verifies: REQ-PDF-14. Technique: MC/DC (the account refused: false, with bytes and a live relief). Oracle: specification (a granted draw asks no relief).
#[test]
fn a_granted_draw_of_bytes_asks_no_live_relief() {
    let budget = Budget::new(limits(10, 10));
    let holder = Holder::named_on(&budget, vec![budget.reserve(5).expect("held")]);
    let reservation = budget.reserve(5).expect("fits beside the held");
    assert_eq!(holder.asks(), Vec::<u64>::new());
    drop(reservation);
}

/// Verifies: REQ-PDF-5. Technique: MC/DC (the resource is bytes: false, the account refused, with a live relief). Oracle: specification (a relief gives bytes back, never work, so a refused draw of work does not ask it).
#[test]
fn a_refused_draw_of_work_asks_no_live_relief() {
    let budget = Budget::new(limits(10, 3));
    let holder = Holder::named_on(&budget, vec![budget.reserve(10).expect("held")]);
    assert_eq!(
        budget.spend(4),
        Err(Stop::Exhausted(Exhausted {
            resource: Resource::Work,
            asked: 4,
            available: 3,
        }))
    );
    assert_eq!(holder.asks(), Vec::<u64>::new());
    assert_eq!(holder.holds(), 10);
}

/// Verifies: REQ-PDF-14. Technique: MC/DC (a relief is alive: false, the account refused bytes). Oracle: specification (a relief that is gone is not asked, and a relief named after it is).
#[test]
fn a_refused_draw_of_bytes_with_its_relief_gone_is_refused() {
    let budget = Budget::new(limits(10, 0));
    let holder = Holder::named_on(&budget, vec![budget.reserve(10).expect("held")]);
    drop(holder);
    assert_eq!(budget.drawn(Resource::Bytes), 0);
    let blocker = budget.reserve(10).expect("the whole account");
    let refused = Err(Exhausted {
        resource: Resource::Bytes,
        asked: 1,
        available: 0,
    });
    assert_eq!(
        budget.reserve(1).map(|reservation| reservation.bytes()),
        refused
    );
    let replacement = Holder::named_on(&budget, Vec::new());
    assert_eq!(
        budget.reserve(1).map(|reservation| reservation.bytes()),
        refused
    );
    assert_eq!(replacement.asks(), vec![1]);
    drop(blocker);
}

/// Verifies: REQ-PDF-14. Technique: MC/DC (all three true: the account refused bytes with a live relief). Oracle: specification (the relief is asked for the shortfall).
#[test]
fn a_refused_draw_of_bytes_asks_its_live_relief_for_the_shortfall() {
    let budget = Budget::new(limits(10, 0));
    let holder = Holder::named_on(&budget, vec![budget.reserve(8).expect("held")]);
    let reservation = budget.reserve(5).expect("granted after relief");
    assert_eq!(holder.asks(), vec![3]);
    drop(reservation);
}
