// SPDX-License-Identifier: Apache-2.0

//! The one byte-bounded store: its entries hold reservations of the
//! budget, and the least recently used of them are evicted, in the same
//! order for the same calls, when the budget runs short (REQ-PDF-16).

mod common;

use std::sync::{Arc, Weak};

use atomos_budget::{Budget, EntryKind, Exhausted, Key, Limits, Resource, Store, Stored};
use proptest::prelude::*;

use common::limits;

/// The key of object `object`'s parsed form.
fn key(object: u64) -> Key {
    Key {
        kind: EntryKind::Object,
        object,
        part: 0,
    }
}

/// Stores `value` under object `object`'s key, holding `bytes`, and lets
/// go of what the store hands out.
fn put(store: &Store, object: u64, value: u64, bytes: u64) {
    drop(
        store
            .insert(key(object), value, bytes)
            .expect("the entry fits"),
    );
}

/// The value stored under object `object`'s key, as a number.
fn got(store: &Store, object: u64) -> Option<u64> {
    store.get::<u64>(&key(object)).map(|value| **value)
}

/// The text stored under `key`, if a text is stored there.
fn text(store: &Store, key: &Key) -> Option<String> {
    store.get::<String>(key).map(|value| String::clone(&value))
}

/// Verifies: REQ-PDF-16. Technique: equivalence partitioning. Oracle: specification (an entry is got back under its key and of its type only).
#[test]
fn an_entry_is_got_back_under_its_key_and_type_only() {
    let budget = Budget::new(limits(100, 0));
    let store = Store::new(&budget);
    assert!(store.is_empty());
    put(&store, 7, 70, 10);
    assert_eq!(got(&store, 7), Some(70));
    assert_eq!(text(&store, &key(7)), None);
    assert_eq!(got(&store, 8), None);
    let image = Key {
        kind: EntryKind::Image,
        object: 7,
        part: 0,
    };
    assert!(store.get::<u64>(&image).is_none());
    let tile = Key { part: 1, ..key(7) };
    assert!(store.get::<u64>(&tile).is_none());
    let stored = store
        .insert(image, String::from("pixels"), 5)
        .expect("the entry fits");
    assert_eq!((stored.as_str(), stored.bytes()), ("pixels", 5));
    drop(stored);
    assert!(store.get::<u64>(&image).is_none());
    assert_eq!(text(&store, &image).as_deref(), Some("pixels"));
    assert_eq!(store.len(), 2);
    assert!(!store.is_empty());
    assert_eq!(store.bytes(), 15);
    assert_eq!(budget.drawn(Resource::Bytes), 15);
}

/// Verifies: REQ-PDF-16. Technique: state transition (use order changed by gets). Oracle: specification (pressure evicts the least recently used entry first).
#[test]
fn gets_make_an_entry_the_most_recently_used() {
    let budget = Budget::new(limits(30, 0));
    let store = Store::new(&budget);
    put(&store, 1, 10, 10);
    put(&store, 2, 20, 10);
    put(&store, 3, 30, 10);
    assert_eq!(got(&store, 1), Some(10));
    let first = budget.reserve(10).expect("granted after one eviction");
    assert_eq!(got(&store, 2), None);
    assert_eq!(store.len(), 2);
    let second = budget.reserve(10).expect("granted after another eviction");
    assert_eq!(got(&store, 3), None);
    assert_eq!(got(&store, 1), Some(10));
    assert_eq!(store.bytes(), 10);
    assert_eq!(budget.drawn(Resource::Bytes), 30);
    drop((first, second));
}

/// Verifies: REQ-PDF-16. Technique: equivalence partitioning. Oracle: specification (a get of the wrong type is a miss and leaves the use order as it was).
#[test]
fn a_get_of_the_wrong_type_leaves_the_use_order() {
    let budget = Budget::new(limits(20, 0));
    let store = Store::new(&budget);
    put(&store, 1, 10, 10);
    put(&store, 2, 20, 10);
    assert_eq!(text(&store, &key(1)), None);
    let pressure = budget.reserve(10).expect("granted after one eviction");
    assert_eq!(got(&store, 1), None);
    assert_eq!(got(&store, 2), Some(20));
    drop(pressure);
}

/// Verifies: REQ-PDF-16. Technique: equivalence partitioning. Oracle: specification (the store relieves every ancestor of its budget, so a sibling's reservation evicts its entries).
#[test]
fn a_sibling_reservation_evicts_a_child_store_entries() {
    let document = Budget::new(limits(40, 0));
    let cache = document.child(limits(30, 0));
    let decode = document.child(Limits::UNLIMITED);
    let store = Store::new(&cache);
    put(&store, 1, 10, 15);
    put(&store, 2, 20, 15);
    let reservation = decode.reserve(20).expect("granted after one eviction");
    assert_eq!(got(&store, 1), None);
    assert_eq!(got(&store, 2), Some(20));
    assert_eq!(cache.drawn(Resource::Bytes), 15);
    assert_eq!(document.drawn(Resource::Bytes), 35);
    drop(reservation);
}

/// Verifies: REQ-PDF-16. Technique: equivalence partitioning. Oracle: specification (the store is no relief of a child of its budget: its entries hold none of the child's bytes).
#[test]
fn a_child_refusing_its_own_limit_evicts_nothing() {
    let document = Budget::new(limits(100, 0));
    let decode = document.child(limits(10, 0));
    let store = Store::new(&document);
    put(&store, 1, 10, 50);
    assert_eq!(
        decode.reserve(11).map(|reservation| reservation.bytes()),
        Err(Exhausted {
            resource: Resource::Bytes,
            asked: 11,
            available: 10,
        })
    );
    assert_eq!(got(&store, 1), Some(10));
}

/// Verifies: REQ-PDF-16. Technique: state transition (an entry replaced). Oracle: specification (the replaced entry's bytes come back; the new value and bytes stand).
#[test]
fn replacing_a_key_holds_the_new_entry_only() {
    let budget = Budget::new(limits(100, 0));
    let store = Store::new(&budget);
    put(&store, 1, 10, 10);
    put(&store, 1, 11, 4);
    assert_eq!(store.len(), 1);
    assert_eq!(store.bytes(), 4);
    assert_eq!(budget.drawn(Resource::Bytes), 4);
    assert_eq!(got(&store, 1), Some(11));
}

/// Verifies: REQ-PDF-16. Technique: boundary value analysis (a replacement on a full budget). Oracle: specification (the replaced entry gives its bytes back before the new one asks, so no other entry is evicted).
#[test]
fn a_replacement_on_a_full_budget_evicts_no_other_entry() {
    let budget = Budget::new(limits(20, 0));
    let store = Store::new(&budget);
    put(&store, 1, 10, 10);
    put(&store, 2, 20, 10);
    put(&store, 2, 21, 10);
    assert_eq!(got(&store, 1), Some(10));
    assert_eq!(got(&store, 2), Some(21));
    assert_eq!(budget.drawn(Resource::Bytes), 20);
}

/// Verifies: REQ-PDF-16. Technique: boundary value analysis (an entry larger than the whole budget). Oracle: specification (refused after every entry was evicted; nothing stored under the key).
#[test]
fn an_entry_larger_than_the_budget_is_refused_after_evicting_all() {
    let budget = Budget::new(limits(20, 0));
    let store = Store::new(&budget);
    put(&store, 1, 10, 10);
    put(&store, 2, 20, 10);
    assert_eq!(
        store.insert(key(2), 22_u64, 21).map(|value| **value),
        Err(Exhausted {
            resource: Resource::Bytes,
            asked: 21,
            available: 20,
        })
    );
    assert!(store.is_empty());
    assert_eq!(budget.drawn(Resource::Bytes), 0);
    put(&store, 2, 23, 20);
    assert_eq!(got(&store, 2), Some(23));
}

/// Verifies: REQ-PDF-16. Technique: equivalence partitioning. Oracle: specification (a removal says whether there was an entry and gives its bytes back).
#[test]
fn a_removal_gives_the_entry_bytes_back() {
    let budget = Budget::new(limits(100, 0));
    let store = Store::new(&budget);
    put(&store, 1, 10, 30);
    put(&store, 2, 20, 12);
    assert_eq!(store.bytes(), 42);
    assert!(store.remove(&key(1)));
    assert!(!store.remove(&key(1)));
    assert_eq!(got(&store, 1), None);
    assert_eq!(store.bytes(), 12);
    assert_eq!(budget.drawn(Resource::Bytes), 12);
}

/// Verifies: REQ-PDF-14, REQ-PDF-16. Technique: state transition (a
/// reservation made as a value grew, handed to the store, then the entry
/// replaced and evicted). Oracle: specification (the entry holds the
/// reservation's bytes and no more, they are never given back between the
/// reservation and the store, and the entry gives them back as any other).
#[test]
fn an_adopted_reservation_is_the_entry_bytes() {
    let budget = Budget::new(limits(100, 0));
    let store = Store::new(&budget);
    let grown = budget.reserve(40).expect("room for the decode");
    let adopted = store.adopt(key(1), Stored::new(10_u64, grown));
    assert_eq!((**adopted, adopted.bytes()), (10, 40));
    drop(adopted);
    assert_eq!(budget.drawn(Resource::Bytes), 40);
    assert_eq!(store.bytes(), 40);
    assert_eq!(got(&store, 1), Some(10));
    let again = budget.reserve(25).expect("room beside the entry");
    drop(store.adopt(key(1), Stored::new(11_u64, again)));
    assert_eq!(budget.drawn(Resource::Bytes), 25);
    assert_eq!(got(&store, 1), Some(11));
    let _beside = budget.reserve(90).expect("the entry evicted to make room");
    assert!(store.is_empty());
    assert_eq!(budget.drawn(Resource::Bytes), 90);
}

/// Verifies: REQ-PDF-16. Technique: boundary value analysis (evict nothing, part of an entry, exactly two, more than held). Oracle: specification (eviction stops once the bytes asked are given back and returns the bytes it gave back).
#[test]
fn an_eviction_returns_the_bytes_it_gave_back() {
    let budget = Budget::new(limits(100, 0));
    let store = Store::new(&budget);
    put(&store, 1, 10, 3);
    put(&store, 2, 20, 4);
    put(&store, 3, 30, 5);
    put(&store, 4, 40, 6);
    assert_eq!(store.evict(0), 0);
    assert_eq!(store.len(), 4);
    assert_eq!(store.evict(1), 3);
    assert_eq!(got(&store, 1), None);
    assert_eq!(store.evict(9), 9);
    assert_eq!(store.len(), 1);
    assert_eq!(got(&store, 4), Some(40));
    assert_eq!(store.evict(100), 6);
    assert!(store.is_empty());
    assert_eq!(store.evict(1), 0);
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}

/// Verifies: REQ-PDF-5, REQ-PDF-16. Technique: state transition (an entry
/// held by a user under the budget's pressure, let go, then pressed
/// again). Oracle: specification of decision 0254 (a value's bytes stay
/// held for as long as anyone holds it, so an entry a user holds is passed
/// over and a reservation that only its eviction could make room for is
/// refused; once let go, it is evicted as any other).
#[test]
fn an_entry_a_user_holds_keeps_its_bytes_and_is_not_evicted() {
    let budget = Budget::new(limits(100, 0));
    let store = Store::new(&budget);
    put(&store, 1, 10, 50);
    put(&store, 2, 20, 30);
    let value = store.get::<u64>(&key(1)).expect("stored");
    let _ = got(&store, 2);
    assert_eq!(store.evict(1), 30, "the held entry passed over");
    assert_eq!(got(&store, 1), Some(10));
    assert_eq!(store.evict(1), 0);
    assert_eq!(
        budget.reserve(51).map(|reservation| reservation.bytes()),
        Err(Exhausted {
            resource: Resource::Bytes,
            asked: 51,
            available: 50,
        })
    );
    assert_eq!((**value, store.len()), (10, 1));
    assert_eq!(budget.drawn(Resource::Bytes), 50);
    drop(value);
    let beside = budget.reserve(51).expect("the entry evicted, let go");
    assert!(store.is_empty());
    drop(beside);
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}

/// Verifies: REQ-PDF-5, REQ-PDF-16. Technique: state transition (an entry
/// removed, and one replaced, while a user holds each value). Oracle:
/// specification of decision 0254 (the store lets go of the entry at once;
/// the value's bytes stay held until its last holder lets go).
#[test]
fn a_value_removed_or_replaced_while_held_keeps_its_bytes_until_let_go() {
    let budget = Budget::new(limits(100, 0));
    let store = Store::new(&budget);
    put(&store, 1, 10, 40);
    let removed = store.get::<u64>(&key(1)).expect("stored");
    assert!(store.remove(&key(1)));
    assert_eq!((store.bytes(), budget.drawn(Resource::Bytes)), (0, 40));
    put(&store, 2, 20, 30);
    let replaced = store.get::<u64>(&key(2)).expect("stored");
    put(&store, 2, 21, 25);
    assert_eq!((**removed, **replaced), (10, 20));
    assert_eq!(store.bytes(), 25);
    assert_eq!(budget.drawn(Resource::Bytes), 95);
    drop(removed);
    assert_eq!(budget.drawn(Resource::Bytes), 55);
    drop(replaced);
    assert_eq!(budget.drawn(Resource::Bytes), 25);
}

/// Verifies: REQ-PDF-16. Technique: equivalence partitioning. Oracle: specification (a store gone gives its bytes back and is asked no more).
#[test]
fn a_store_dropped_gives_its_bytes_back_and_relieves_no_more() {
    let budget = Budget::new(limits(10, 0));
    let store = Store::new(&budget);
    put(&store, 1, 10, 10);
    drop(store);
    assert_eq!(budget.drawn(Resource::Bytes), 0);
    let held = budget.reserve(10).expect("the whole budget");
    assert!(budget.reserve(1).is_err());
    let again = Store::new(&budget);
    assert!(again.insert(key(1), 1_u64, 1).is_err());
    drop(held);
    put(&again, 1, 1, 10);
    assert_eq!(budget.drawn(Resource::Bytes), 10);
}

/// Verifies: REQ-PDF-16. Technique: equivalence partitioning. Oracle: specification (two stores of one budget are asked in the order made).
#[test]
fn two_stores_of_one_budget_are_relieved_in_the_order_made() {
    let budget = Budget::new(limits(20, 0));
    let first = Store::new(&budget);
    let second = Store::new(&budget);
    put(&first, 1, 10, 10);
    put(&second, 2, 20, 10);
    let one = budget.reserve(10).expect("granted after the first store");
    assert!(first.is_empty());
    assert_eq!(got(&second, 2), Some(20));
    let two = budget.reserve(10).expect("granted after the second store");
    assert!(second.is_empty());
    drop((one, two));
}

/// Verifies: REQ-PDF-16. Technique: equivalence partitioning. Oracle: specification (a store's debug form shows its budget and how many entries it holds).
#[test]
fn a_store_shows_its_budget_and_entry_count_when_debugged() {
    let budget = Budget::new(limits(100, 0));
    let store = Store::new(&budget);
    put(&store, 1, 10, 3);
    put(&store, 2, 20, 4);
    let shown = format!("{store:?}");
    assert!(shown.starts_with("Store { budget: Budget {"), "{shown}");
    assert!(shown.ends_with("entries: 2 }"), "{shown}");
}

/// A value whose drop stores another entry in its store: a value's drop
/// reaching the store while the store held its lock would deadlock.
struct Reentrant {
    store: Weak<Store>,
    object: u64,
}

impl Drop for Reentrant {
    fn drop(&mut self) {
        if let Some(store) = self.store.upgrade() {
            put(&store, self.object, self.object, 1);
        }
    }
}

/// Stores a [`Reentrant`] value under object 1's key that, dropped,
/// stores object `object`.
fn put_reentrant(store: &Arc<Store>, object: u64) {
    let value = Reentrant {
        store: Arc::downgrade(store),
        object,
    };
    drop(store.insert(key(1), value, 1).expect("the entry fits"));
}

/// Verifies: REQ-PDF-16. Technique: fault injection (a value's drop calls back into the store on each path that drops an entry). Oracle: specification (entries are dropped outside the store's lock).
#[test]
fn a_value_dropped_by_the_store_may_use_the_store_again() {
    let budget = Budget::new(limits(100, 0));
    let store = Store::new(&budget);
    put_reentrant(&store, 10);
    assert_eq!(store.evict(1), 1);
    assert_eq!(got(&store, 10), Some(10));
    put_reentrant(&store, 11);
    assert!(store.remove(&key(1)));
    assert_eq!(got(&store, 11), Some(11));
    put_reentrant(&store, 12);
    put(&store, 1, 1, 1);
    assert_eq!(got(&store, 12), Some(12));
    assert_eq!(got(&store, 1), Some(1));
    put_reentrant(&store, 13);
    drop(store);
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}

/// One call on a store in the properties.
#[derive(Debug, Clone)]
enum Call {
    /// Store an entry of so many bytes under a key.
    Insert(u64, u64),
    /// Get a key's entry.
    Get(u64),
    /// Get a key's entry and hold its value, as a reader holds what it
    /// reads for the work at hand.
    Hold(u64),
    /// Let go of the value held longest, if one is held.
    LetGo,
    /// Remove a key's entry.
    Remove(u64),
    /// Reserve so many bytes of the budget beside the store, and let them go.
    Pressure(u64),
}

fn call() -> impl Strategy<Value = Call> {
    prop_oneof![
        (0..6_u64, 0..40_u64).prop_map(|(object, bytes)| Call::Insert(object, bytes)),
        (0..6_u64).prop_map(Call::Get),
        (0..6_u64).prop_map(Call::Hold),
        Just(Call::LetGo),
        (0..6_u64).prop_map(Call::Remove),
        (0..120_u64).prop_map(Call::Pressure),
    ]
}

/// The least-recently-used model of a store: entries `(object, value,
/// bytes)`, least recently used first, within a budget of `limit` bytes,
/// and the values `(value, bytes)` users hold, held longest first; a value
/// is unique to its insert.
struct Model {
    limit: u64,
    entries: Vec<(u64, u64, u64)>,
    holds: Vec<(u64, u64)>,
}

impl Model {
    /// The bytes held: each entry's, and each value held that is no
    /// longer an entry, once.
    fn drawn(&self) -> u64 {
        let mut values: Vec<(u64, u64)> = self
            .entries
            .iter()
            .map(|entry| (entry.1, entry.2))
            .chain(self.holds.iter().copied())
            .collect();
        values.sort_unstable();
        values.dedup();
        values.iter().map(|value| value.1).sum()
    }

    fn stored(&self) -> u64 {
        self.entries.iter().map(|entry| entry.2).sum()
    }

    fn is_held(&self, value: u64) -> bool {
        self.holds.iter().any(|held| held.0 == value)
    }

    /// Makes room for `bytes` as the store's relief does: evicts from the
    /// front, passing over the entries held, until the shortfall is given
    /// back or none is left; returns whether `bytes` fit then.
    fn room(&mut self, bytes: u64) -> bool {
        let available = self.limit - self.drawn();
        if bytes > available {
            let shortfall = bytes - available;
            let mut freed = 0;
            let mut index = 0;
            while freed < shortfall
                && let Some(entry) = self.entries.get(index).copied()
            {
                if self.is_held(entry.1) {
                    index += 1;
                } else {
                    freed += self.entries.remove(index).2;
                }
            }
        }
        bytes <= self.limit - self.drawn()
    }

    fn remove(&mut self, object: u64) -> Option<(u64, u64, u64)> {
        let position = self.entries.iter().position(|entry| entry.0 == object)?;
        Some(self.entries.remove(position))
    }

    /// The call applied to the model: whether it was granted, where that
    /// is said.
    fn apply(&mut self, call: &Call, value: u64) -> Option<bool> {
        match *call {
            Call::Insert(object, bytes) => {
                self.remove(object);
                let fits = self.room(bytes);
                if fits {
                    self.entries.push((object, value, bytes));
                }
                Some(fits)
            }
            Call::Get(object) | Call::Hold(object) => {
                if let Some(entry) = self.remove(object) {
                    self.entries.push(entry);
                    if matches!(call, Call::Hold(_)) {
                        self.holds.push((entry.1, entry.2));
                    }
                }
                None
            }
            Call::LetGo => {
                if !self.holds.is_empty() {
                    self.holds.remove(0);
                }
                None
            }
            Call::Remove(object) => {
                self.remove(object);
                None
            }
            Call::Pressure(bytes) => Some(self.room(bytes)),
        }
    }
}

/// Applies `call` to the store, the values held kept in `holds`, and
/// returns whether it was granted, where that is said: an insert's or a
/// pressure's reservation.
fn apply(
    store: &Store,
    budget: &Budget,
    holds: &mut Vec<Arc<Stored<u64>>>,
    call: &Call,
    value: u64,
) -> Option<bool> {
    match *call {
        Call::Insert(object, bytes) => Some(store.insert(key(object), value, bytes).is_ok()),
        Call::Get(object) => {
            let _ = got(store, object);
            None
        }
        Call::Hold(object) => {
            holds.extend(store.get::<u64>(&key(object)));
            None
        }
        Call::LetGo => {
            if !holds.is_empty() {
                drop(holds.remove(0));
            }
            None
        }
        Call::Remove(object) => {
            store.remove(&key(object));
            None
        }
        Call::Pressure(bytes) => Some(budget.reserve(bytes).is_ok()),
    }
}

/// Every object's presence in `store`, read without changing its use
/// order: the model's entries in use order first, then the others.
fn contents(store: &Store, order: &[u64]) -> Vec<(u64, Option<u64>)> {
    let mut objects: Vec<u64> = order.to_vec();
    objects.extend((0..6).filter(|object| !order.contains(object)));
    objects
        .into_iter()
        .map(|object| (object, got(store, object)))
        .collect()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PDF-5, REQ-PDF-16. Technique: property-based (invariant). Oracle: reference implementation (the least-recently-used model above, a list in use order that evicts from its front for the shortfall, passing over the values users hold, and whose bytes are every value still held, by the store or a user).
    #[test]
    fn the_store_evicts_as_the_least_recently_used_model(
        limit in 0..100_u64,
        calls in proptest::collection::vec(call(), 0..60),
    ) {
        let budget = Budget::new(limits(limit, 0));
        let store = Store::new(&budget);
        let mut holds = Vec::new();
        let mut model = Model { limit, entries: Vec::new(), holds: Vec::new() };
        for (value, call) in (0_u64..).zip(calls) {
            let granted = apply(&store, &budget, &mut holds, &call, value);
            prop_assert_eq!(granted, model.apply(&call, value));
            prop_assert_eq!(store.len(), model.entries.len());
            prop_assert_eq!(store.bytes(), model.stored());
            prop_assert_eq!(budget.drawn(Resource::Bytes), model.drawn());
            prop_assert!(model.drawn() <= limit);
            let held: Vec<(u64, u64)> = holds.iter().map(|held| (***held, held.bytes())).collect();
            prop_assert_eq!(&held, &model.holds);
            let order: Vec<u64> = model.entries.iter().map(|entry| entry.0).collect();
            let present: Vec<(u64, Option<u64>)> = contents(&store, &order);
            let modelled: Vec<(u64, Option<u64>)> = present
                .iter()
                .map(|(object, _)| (*object, model.entries.iter().find(|entry| entry.0 == *object).map(|entry| entry.1)))
                .collect();
            prop_assert_eq!(present, modelled);
        }
        drop(holds);
        drop(store);
        prop_assert_eq!(budget.drawn(Resource::Bytes), 0);
    }

    /// Verifies: REQ-PDF-16. Technique: property-based (metamorphic). Oracle: metamorphic relation (two stores given the same calls hold the same entries after each).
    #[test]
    fn the_same_calls_evict_the_same_keys(
        limit in 0..100_u64,
        calls in proptest::collection::vec(call(), 0..60),
    ) {
        let one = Budget::new(limits(limit, 0));
        let two = Budget::new(limits(limit, 0));
        let first = Store::new(&one);
        let second = Store::new(&two);
        let (mut first_holds, mut second_holds) = (Vec::new(), Vec::new());
        for (value, call) in (0_u64..).zip(calls) {
            prop_assert_eq!(
                apply(&first, &one, &mut first_holds, &call, value),
                apply(&second, &two, &mut second_holds, &call, value)
            );
            prop_assert_eq!(first.bytes(), second.bytes());
            let order: Vec<u64> = (0..6).collect();
            prop_assert_eq!(contents(&first, &order), contents(&second, &order));
        }
    }
}
