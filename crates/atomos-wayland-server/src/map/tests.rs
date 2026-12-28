// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A client's objects: its ids taken in order, the server's from its own
//! range, and a reserved id never an object.

#![cfg(test)]

use super::{Entry, ObjectMap, Role, SERVER_IDS};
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

/// Verifies: R22.32. Technique: boundary. Oracle: specification.
#[test]
fn a_client_s_id_is_its_next_or_one_freed_and_no_other() {
    let mut map = ObjectMap::<()>::new();
    assert!(map.insert_at(0, entry(Some(Role::Registry))).is_err());
    assert!(map.insert_at(2, entry(Some(Role::Registry))).is_err());
    assert!(
        map.insert_at(SERVER_IDS, entry(Some(Role::Registry)))
            .is_err()
    );
    assert!(map.insert_at(1, entry(Some(Role::Display))).is_ok());
    assert!(map.insert_at(1, entry(Some(Role::Registry))).is_err());
    assert!(map.insert_at(2, entry(Some(Role::Registry))).is_ok());
    assert!(map.insert_at(3, entry(Some(Role::Registry))).is_ok());
    assert!(map.remove(2).is_some());
    assert!(map.remove(2).is_none());
    assert!(map.insert_at(5, entry(Some(Role::Registry))).is_err());
    assert!(map.insert_at(2, entry(Some(Role::Registry))).is_ok());
    assert_eq!(map.len(), 3);
    // 0 is no id.
    assert!(map.entry(0).is_none());
    assert!(map.remove(0).is_none());
    assert!(map.entry_mut(0).is_none());
}

/// Verifies: R22.32. Technique: state-transition. Oracle: specification.
#[test]
fn the_server_s_ids_are_its_own_and_reused_once_free() {
    let mut map = ObjectMap::<()>::new();
    assert_eq!(
        map.insert_new(entry(Some(Role::Registry))),
        Some(SERVER_IDS)
    );
    assert_eq!(
        map.insert_new(entry(Some(Role::Registry))),
        Some(SERVER_IDS + 1)
    );
    assert!(map.remove(SERVER_IDS).is_some());
    assert_eq!(
        map.insert_new(entry(Some(Role::Registry))),
        Some(SERVER_IDS)
    );
    assert!(map.entry(SERVER_IDS + 2).is_none());
    let ids: Vec<u32> = map.all().map(|(id, _)| id).collect();
    assert_eq!(ids, [SERVER_IDS, SERVER_IDS + 1]);
    map.entry_mut(SERVER_IDS + 1).expect("an object").version = 3;
    assert_eq!(
        map.entry(SERVER_IDS + 1).map(|object| object.version),
        Some(3)
    );
}

/// Verifies: R22.32. Technique: partition. Oracle: specification.
#[test]
fn a_reserved_id_is_an_entry_and_no_object() {
    let mut map = ObjectMap::<()>::new();
    assert!(map.insert_at(1, entry(Some(Role::Display))).is_ok());
    assert!(map.insert_at(2, entry(None)).is_ok());
    assert!(map.entry(2).is_some());
    assert!(map.object(2).is_none());
    assert!(map.object(1).is_some());
    let ids: Vec<u32> = map.all().map(|(id, _)| id).collect();
    assert_eq!(ids, [1, 2]);
}

/// Verifies: R22.32. Technique: partition. Oracle: specification.
#[test]
fn an_entry_and_the_map_say_what_they_hold() {
    let mut map = ObjectMap::<()>::new();
    let mut display = entry(Some(Role::Display));
    display.interface = &WL_DISPLAY_INTERFACE;
    assert!(map.insert_at(1, display).is_ok());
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
