// SPDX-License-Identifier: Apache-2.0

//! Reservations from many threads at once keep the sum (REQ-PDF-14).
//!
//! Every draw and give-back of an account is a sequentially consistent
//! atomic operation, so the interleavings of threads are those of a total
//! order of these operations, and a run on real threads samples them. A
//! model check with loom is required only for orderings weaker than
//! `SeqCst` (decision 0259 section 10); the crate uses none.

use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use atomos_budget::{Budget, EntryKind, Key, Limits, Reservation, Resource, Store};

/// The threads that reserve at once.
const THREADS: u64 = 8;

/// The reservations each thread makes.
const ROUNDS: u64 = 5_000;

/// The parent's byte limit, a little more than three threads' largest.
const PARENT: u64 = 1_000;

/// The size of thread `thread`'s reservation in round `round`: spread over
/// 0 to 299, differently in each thread.
fn size(thread: u64, round: u64) -> u64 {
    (round * 37 + thread * 101) % 300
}

/// Verifies: REQ-PDF-14. Technique: property-based (invariant, under concurrency). Oracle: invariant (the parent's drawn bytes, sampled by a watcher thread, never exceed its limit, and end at zero).
#[test]
fn threads_reserving_through_children_never_overdraw_their_parent() {
    let parent = Budget::new(Limits {
        bytes: PARENT,
        work: 0,
    });
    let done = AtomicBool::new(false);
    let (highest, granted) = thread::scope(|scope| {
        let watcher = scope.spawn(|| {
            let mut highest = 0;
            while !done.load(Ordering::SeqCst) {
                highest = highest.max(parent.drawn(Resource::Bytes));
            }
            highest
        });
        let workers: Vec<_> = (0..THREADS)
            .map(|thread| {
                let child = parent.child(Limits {
                    bytes: 400,
                    work: 0,
                });
                scope.spawn(move || {
                    let mut granted = 0_u64;
                    let mut kept: Option<Reservation> = None;
                    for round in 0..ROUNDS {
                        if let Ok(mut reservation) = child.reserve(size(thread, round)) {
                            granted += 1;
                            if reservation.grow(size(thread, round + 1) / 4).is_ok() {
                                reservation.shrink_to(size(thread, round) / 2);
                            }
                            assert!(child.drawn(Resource::Bytes) <= 400);
                            kept = (round % 3 == 0).then_some(reservation);
                        }
                    }
                    drop(kept);
                    assert_eq!(child.drawn(Resource::Bytes), 0);
                    granted
                })
            })
            .collect();
        let granted: u64 = workers
            .into_iter()
            .map(|worker| worker.join().expect("a worker"))
            .sum();
        done.store(true, Ordering::SeqCst);
        (watcher.join().expect("the watcher"), granted)
    });
    assert!(highest <= PARENT, "{highest}");
    assert!(granted > 0);
    assert_eq!(parent.drawn(Resource::Bytes), 0);
}

/// Verifies: REQ-PDF-16. Technique: property-based (invariant, under concurrency). Oracle: invariant (with a store relieving the budget, threads storing, holding values and reserving at once never overdraw it, and every byte comes back once the store is gone).
#[test]
fn threads_storing_and_reserving_never_overdraw_the_budget() {
    let budget = Budget::new(Limits {
        bytes: PARENT,
        work: 0,
    });
    let store = Store::new(&budget);
    let done = AtomicBool::new(false);
    let highest = thread::scope(|scope| {
        let watcher = scope.spawn(|| {
            let mut highest = 0;
            while !done.load(Ordering::SeqCst) {
                highest = highest.max(budget.drawn(Resource::Bytes));
            }
            highest
        });
        let workers: Vec<_> = (0..THREADS)
            .map(|thread| {
                let store = &store;
                let budget = &budget;
                scope.spawn(move || {
                    for round in 0..ROUNDS / 5 {
                        let key = Key {
                            kind: EntryKind::DecodedStream,
                            object: round % 16,
                            part: thread,
                        };
                        let _ = store.insert(key, round, size(thread, round));
                        // Held across a reservation beside the store: an
                        // entry a user holds keeps its bytes.
                        let held = store.get::<u64>(&key);
                        drop(budget.reserve(size(thread, round + 7)));
                        drop(held);
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().expect("a worker");
        }
        done.store(true, Ordering::SeqCst);
        watcher.join().expect("the watcher")
    });
    assert!(highest <= PARENT, "{highest}");
    assert_eq!(budget.drawn(Resource::Bytes), store.bytes());
    drop(store);
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}
