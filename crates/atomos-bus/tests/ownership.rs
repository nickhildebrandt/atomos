// SPDX-License-Identifier: Apache-2.0

//! Who may own a well-known name (decision 0240): `RequestName` held to the
//! bus's ownership policy, refused with `AccessDenied` -- the breaker of
//! QA's finding that any connection could own any name.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use atomos_bus::broker::{Limits, Ownership, Unlisted};
use atomos_dbus::value::Value;

use common::driven::{Driven, error, number};

/// The name only the superuser may own in these tests.
const SYSTEM_NAME: &str = "org.freedesktop.NetworkManager";

/// A policy that lets the superuser alone own [`SYSTEM_NAME`], treating
/// every other name as `unlisted` says.
fn policy(unlisted: Unlisted) -> Ownership {
    Ownership {
        unlisted,
        grants: BTreeMap::from([(SYSTEM_NAME.to_owned(), BTreeSet::from([0]))]),
    }
}

/// `RequestName` of `name` with `flags`.
fn request(name: &str, flags: u32) -> Vec<Value> {
    vec![name.into(), Value::Uint32(flags)]
}

/// Verifies: REQ-PERM-110, REQ-PERM-111. Technique: decision-table. Oracle: specification.
#[test]
fn the_system_bus_refuses_every_name_its_policy_does_not_give() {
    let mut bus = Driven::new(policy(Unlisted::Refused), Limits::default());
    let root = bus.join(0);
    let person = bus.join(1000);
    // Its user's name, granted.
    assert_eq!(
        number(&bus.ask(root, "RequestName", request(SYSTEM_NAME, 0))),
        1
    );
    // Another user's, refused -- not even a place in its queue.
    let refused = bus.ask(person, "RequestName", request(SYSTEM_NAME, 0));
    assert_eq!(error(&refused), "org.freedesktop.DBus.Error.AccessDenied");
    assert_eq!(
        refused.body().expect("a body")[0].string(),
        Some(
            "the connection :1.2 of the user 1000 may not own the name \
             org.freedesktop.NetworkManager: the bus's ownership policy does not let it"
        )
    );
    assert_eq!(bus.usage(person).names, 0);
    // A name nobody is given, refused to everybody, the superuser too.
    for peer in [root, person] {
        let refused = bus.ask(peer, "RequestName", request("org.example.Squatter", 0));
        assert_eq!(error(&refused), "org.freedesktop.DBus.Error.AccessDenied");
    }
    let owner = bus.ask(person, "GetNameOwner", vec![SYSTEM_NAME.into()]);
    assert_eq!(owner.body().expect("a body")[0].string(), Some(":1.1"));
}

/// Verifies: REQ-PERM-110, REQ-PERM-111. Technique: decision-table. Oracle: specification.
#[test]
fn a_session_bus_permits_unlisted_names_and_keeps_listed_ones_to_their_users() {
    let mut bus = Driven::new(policy(Unlisted::Permitted), Limits::default());
    let person = bus.join(1000);
    assert_eq!(
        number(&bus.ask(person, "RequestName", request("org.example.App", 0))),
        1
    );
    let refused = bus.ask(person, "RequestName", request(SYSTEM_NAME, 4));
    assert_eq!(error(&refused), "org.freedesktop.DBus.Error.AccessDenied");
    // Releasing is never refused.
    assert_eq!(
        number(&bus.ask(person, "ReleaseName", vec!["org.example.App".into()])),
        1
    );
}
