// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A client's objects: its ids taken in order, the server's from its own
//! range, and a reserved id never an object.

#![cfg(test)]

use super::{Entry, ObjectMap, Role, SERVER_IDS, Untaken, server_id};
use crate::core::{WL_CALLBACK_INTERFACE, WL_DISPLAY_INTERFACE};

/// An object of `wl_callback`, or an id reserved for one.
fn entry(role: Option<Role<()>>) -> Entry<()> {
    Entry {
        interface: &WL_CALLBACK_INTERFACE,
        version: 1,
        serial: 7,
        role,
    }
}

/// The ids of each side the tests' maps keep where no test meets the
/// bound.
const IDS: usize = 64;

/// A client's map holding its display, at most `ids` ids of each side.
fn map(ids: usize) -> ObjectMap<()> {
    let mut display = entry(Some(Role::Display));
    display.interface = &WL_DISPLAY_INTERFACE;
    ObjectMap::new(display, ids)
}

/// Verifies: R22.32. Technique: boundary. Oracle: specification.
#[test]
fn a_client_s_id_is_its_next_or_one_freed_and_no_other() {
    let mut map = map(IDS);
    let unavailable = Err(Untaken::Unavailable);
    assert_eq!(map.insert_at(0, entry(Some(Role::Registry))), unavailable);
    // Its display holds 1 from the start.
    assert_eq!(map.insert_at(1, entry(Some(Role::Registry))), unavailable);
    assert_eq!(map.insert_at(3, entry(Some(Role::Registry))), unavailable);
    assert_eq!(
        map.insert_at(SERVER_IDS, entry(Some(Role::Registry))),
        unavailable
    );
    assert_eq!(map.insert_at(2, entry(Some(Role::Registry))), Ok(()));
    assert_eq!(map.insert_at(3, entry(Some(Role::Registry))), Ok(()));
    assert!(map.remove(2).is_some());
    assert!(map.remove(2).is_none());
    assert_eq!(map.insert_at(5, entry(Some(Role::Registry))), unavailable);
    assert_eq!(map.insert_at(2, entry(Some(Role::Registry))), Ok(()));
    assert_eq!(map.len(), 3);
    // 0 is no id.
    assert!(map.entry(0).is_none());
    assert!(map.remove(0).is_none());
    assert!(map.entry_mut(0).is_none());
}

/// Verifies: R22.33. Technique: boundary -- a client's side at its bound,
/// one id below it, at it and one past it, and an id freed below it.
/// Oracle: specification -- a client takes its next id or one freed, and
/// none past the ids the display keeps for one; its slots never grow past
/// them (archreview-r168-2).
#[test]
fn a_client_s_next_id_past_its_bound_is_refused_and_a_freed_one_below_it_taken_again() {
    let bound = 4;
    let mut map = map(bound);
    // The display's 1, then 2 to 4: the bound's last id is taken.
    for id in 2..=4 {
        assert_eq!(map.insert_at(id, entry(Some(Role::Registry))), Ok(()));
    }
    let past = Err(Untaken::PastBound);
    assert_eq!(map.insert_at(5, entry(Some(Role::Registry))), past);
    // One past the next is no id of the client's, bound or none.
    assert_eq!(
        map.insert_at(6, entry(Some(Role::Registry))),
        Err(Untaken::Unavailable)
    );
    // A freed id below the bound is taken again; the next stays past it.
    assert!(map.remove(3).is_some());
    assert!(map.remove(4).is_some());
    assert_eq!(map.insert_at(4, entry(Some(Role::Registry))), Ok(()));
    assert_eq!(map.insert_at(5, entry(Some(Role::Registry))), past);
    assert_eq!(map.insert_at(3, entry(Some(Role::Registry))), Ok(()));
    assert_eq!(map.client.len(), bound);
    assert_eq!(map.len(), bound);
}

/// Verifies: R22.32. Technique: state-transition. Oracle: specification.
#[test]
fn the_server_s_ids_are_its_own_and_reused_once_free() {
    let mut map = map(IDS);
    assert_eq!(map.insert_new(entry(Some(Role::Registry))), Ok(SERVER_IDS));
    assert_eq!(
        map.insert_new(entry(Some(Role::Registry))),
        Ok(SERVER_IDS + 1)
    );
    assert!(map.remove(SERVER_IDS).is_some());
    assert_eq!(map.insert_new(entry(Some(Role::Registry))), Ok(SERVER_IDS));
    assert!(map.entry(SERVER_IDS + 2).is_none());
    let ids: Vec<u32> = map.all().map(|(id, _)| id).collect();
    assert_eq!(ids, [1, SERVER_IDS, SERVER_IDS + 1]);
    map.entry_mut(SERVER_IDS + 1).expect("an object").version = 3;
    assert_eq!(
        map.entry(SERVER_IDS + 1).map(|object| object.version),
        Some(3)
    );
}

/// Verifies: R22.33. Technique: boundary -- the server's side full at its
/// bound, then one of its ids freed. Oracle: specification -- the server
/// takes no id past the ids the display keeps for one client, and takes a
/// freed one again.
#[test]
fn the_server_s_side_holds_no_more_ids_than_the_bound_gives_it() {
    let mut map = map(2);
    assert_eq!(map.insert_new(entry(Some(Role::Registry))), Ok(SERVER_IDS));
    assert_eq!(
        map.insert_new(entry(Some(Role::Registry))),
        Ok(SERVER_IDS + 1)
    );
    assert_eq!(
        map.insert_new(entry(Some(Role::Registry))),
        Err(Untaken::PastBound)
    );
    assert!(map.remove(SERVER_IDS + 1).is_some());
    assert_eq!(
        map.insert_new(entry(Some(Role::Registry))),
        Ok(SERVER_IDS + 1)
    );
    assert_eq!(map.server.len(), 2);
}

/// Verifies: R22.33. Technique: boundary -- the last slot of the server's
/// range and the one past it. Oracle: specification -- the server's ids end
/// at the protocol's last, `u32::MAX`.
#[test]
fn the_server_s_range_ends_at_the_protocol_s_last_id() {
    let last = usize::try_from(u32::MAX - SERVER_IDS).expect("an index");
    assert_eq!(server_id(0), Some(SERVER_IDS));
    assert_eq!(server_id(last), Some(u32::MAX));
    assert_eq!(server_id(last + 1), None);
}

/// Verifies: R22.32. Technique: partition. Oracle: specification.
#[test]
fn a_reserved_id_is_an_entry_and_no_object() {
    let mut map = map(IDS);
    assert_eq!(map.insert_at(2, entry(None)), Ok(()));
    assert!(map.entry(2).is_some());
    assert!(map.object(2).is_none());
    assert!(map.object(1).is_some());
    let ids: Vec<u32> = map.all().map(|(id, _)| id).collect();
    assert_eq!(ids, [1, 2]);
}

/// Verifies: R22.32. Technique: partition. Oracle: specification.
#[test]
fn an_entry_and_the_map_say_what_they_hold() {
    let map = map(IDS);
    assert_eq!(format!("{map:?}"), "ObjectMap { objects: 1, .. }");
    let said: Vec<String> = [Role::Display, Role::Registry]
        .into_iter()
        .map(|role| format!("{:?}", entry(Some(role)).clone()))
        .collect();
    assert_eq!(
        said,
        [
            "Entry { interface: \"wl_callback\", version: 1, serial: 7, role: Some(Display) }",
            "Entry { interface: \"wl_callback\", version: 1, serial: 7, role: Some(Registry) }",
        ]
    );
}

/// A client's library as it takes its next id: an id it held is free
/// again once it destroyed the object and read the server's
/// `wl_display.delete_id` for it, never before.
mod library {
    use std::collections::VecDeque;

    /// The order a library takes a free id in.
    #[derive(Debug, Clone, Copy)]
    pub(super) enum Order {
        /// libwayland 1.23's `wl_map_insert_new`: the id freed last, of
        /// its free list, else one past the highest.
        LastFreed,
        /// wayland-backend 0.3.17's client (`rs/map.rs`, `insert_in`): the
        /// lowest id free, else one past the highest.
        LowestFree,
    }

    /// What a library holds at one of its ids.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Held {
        /// No object: an id to take.
        Free,
        /// An object it holds.
        Live,
        /// An object it destroyed, the server's `delete_id` for it not read
        /// yet.
        Awaiting,
    }

    /// A client's ids, as its library keeps them.
    #[derive(Debug)]
    pub(super) struct Library {
        order: Order,
        /// What each id from 1 holds: the display at 1.
        ids: Vec<Held>,
        /// The ids freed, the last at the end.
        freed: Vec<u32>,
        /// The ids whose `delete_id` the server sent, in its order.
        deleted: VecDeque<u32>,
    }

    impl Library {
        /// A client holding its display.
        pub(super) fn new(order: Order) -> Self {
            Self {
                order,
                ids: vec![Held::Live],
                freed: Vec::new(),
                deleted: VecDeque::new(),
            }
        }

        /// The objects it holds, its display among them.
        pub(super) fn live(&self) -> usize {
            self.count(Held::Live)
        }

        /// The ids it destroyed whose `delete_id` it has not read.
        pub(super) fn awaiting(&self) -> usize {
            self.count(Held::Awaiting)
        }

        /// How many of its ids hold `held`.
        fn count(&self, held: Held) -> usize {
            self.ids.iter().filter(|at| **at == held).count()
        }

        /// What its `id` holds, to change.
        fn at(&mut self, id: u32) -> &mut Held {
            let index = usize::try_from(id - 1).expect("an index");
            self.ids.get_mut(index).expect("an id it took")
        }

        /// The id its next object takes, held from now.
        pub(super) fn make(&mut self) -> u32 {
            let free = match self.order {
                Order::LastFreed => self.freed.pop(),
                Order::LowestFree => {
                    let lowest = self.freed.iter().copied().min();
                    self.freed.retain(|id| Some(*id) != lowest);
                    lowest
                }
            };
            let id = free.unwrap_or_else(|| {
                self.ids.push(Held::Free);
                u32::try_from(self.ids.len()).expect("an id")
            });
            *self.at(id) = Held::Live;
            id
        }

        /// The `pick`th object it holds past its display destroyed -- the
        /// server freed its id and sent `delete_id` -- or none where it
        /// holds only its display.
        pub(super) fn destroy(&mut self, pick: usize) -> Option<u32> {
            let held: Vec<u32> = (2_u32..)
                .zip(self.ids.iter().skip(1))
                .filter(|(_, at)| **at == Held::Live)
                .map(|(id, _)| id)
                .collect();
            let id = *held.get(pick % held.len().max(1))?;
            *self.at(id) = Held::Awaiting;
            self.deleted.push_back(id);
            Some(id)
        }

        /// The next `delete_id` the server sent read: its id free again.
        pub(super) fn read(&mut self) {
            if let Some(id) = self.deleted.pop_front() {
                *self.at(id) = Held::Free;
                self.freed.push(id);
            }
        }
    }
}

/// The bound against what a client's library does.
mod properties {
    use proptest::prelude::*;

    use super::library::{Library, Order};
    use super::{Role, entry, map};

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: R22.33. Technique: property, state-transition -- a
        /// client that makes, destroys and reads its `delete_id`s in any
        /// order, its ids taken as libwayland's or wayland-rs' client takes
        /// them, holding at most `objects` objects and as many awaiting
        /// their `delete_id`. Oracle: invariant -- the highest id a library
        /// takes is the most ids it held at once, so twice the objects it
        /// may hold bound every id it names: the server takes each, and its
        /// map never grows past them (`atomos_wayland::quota::IDS`).
        #[test]
        fn a_client_within_its_objects_names_no_id_past_twice_their_bound(
            objects in 1_usize..=16,
            last_freed in any::<bool>(),
            steps in prop::collection::vec((0_u8..3, any::<usize>()), 0..600),
        ) {
            let order = if last_freed { Order::LastFreed } else { Order::LowestFree };
            let mut library = Library::new(order);
            let mut map = map(2 * objects);
            for (step, pick) in steps {
                match step {
                    0 if library.live() < objects => {
                        let id = library.make();
                        prop_assert_eq!(map.insert_at(id, entry(Some(Role::Registry))), Ok(()));
                    }
                    1 if library.awaiting() < objects => {
                        if let Some(id) = library.destroy(pick) {
                            prop_assert!(map.remove(id).is_some());
                        }
                    }
                    2 => library.read(),
                    _ => {}
                }
                prop_assert!(map.client.len() <= 2 * objects);
            }
        }
    }
}
