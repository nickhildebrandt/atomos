// SPDX-License-Identifier: Apache-2.0

//! The neighbours table of a link's engine: a neighbour told when first
//! heard of or told otherwise, gone when it leaves or its time to live
//! passes, and 32 at most (IEEE 802.1AB-2016 §9.2.7.7).

use std::collections::BTreeMap;
use std::num::NonZeroU16;
use std::time::{Duration, Instant};

use atomos_network_manager::engine::lldp::{
    ChassisIdentifier, ChassisSubtype, Heard, Msap, Neighbour, PortIdentifier, PortSubtype,
};
use atomos_network_manager::engine::neighbours::{Change, MOST, Neighbours, latest};
use proptest::collection::vec;
use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

/// The key of the neighbour on port `port` of chassis `chassis`.
fn msap_of(chassis: u8, port: u8) -> Msap {
    Msap {
        chassis: ChassisIdentifier {
            subtype: ChassisSubtype::MacAddress,
            value: vec![2, 0, 0, 0, 0, chassis],
        },
        port: PortIdentifier {
            subtype: PortSubtype::InterfaceName,
            value: format!("port{port}").into_bytes(),
        },
    }
}

/// The neighbour of `msap`, holding for `seconds`, named `name`.
fn named_neighbour(msap: Msap, seconds: u16, name: &str) -> Neighbour {
    Neighbour {
        msap,
        time_to_live: NonZeroU16::new(seconds).unwrap(),
        port_description: None,
        system_name: Some(name.to_owned()),
        system_description: None,
        capabilities: None,
        management_addresses: Vec::new(),
        organisational: 0,
        unrecognised: 0,
    }
}

/// Verifies: REQ-NET-11. Technique: state-transition. Oracle: specification.
#[test]
fn a_neighbour_is_told_when_first_heard_and_when_told_otherwise() {
    let start = Instant::now();
    let mut table = Neighbours::default();
    let first = named_neighbour(msap_of(1, 1), 120, "a");
    assert_eq!(
        table.heard(Heard::Present(first.clone()), start),
        Some(Change::Present(first.clone()))
    );
    assert_eq!(
        table.heard(Heard::Present(first.clone()), start),
        None,
        "told as before, it is no change"
    );
    let renamed = named_neighbour(msap_of(1, 1), 120, "b");
    assert_eq!(
        table.heard(Heard::Present(renamed.clone()), start),
        Some(Change::Present(renamed))
    );
    assert_eq!(
        table.expired(start + Duration::from_secs(120)),
        [Change::Gone(msap_of(1, 1))],
        "one neighbour held"
    );
}

/// Verifies: REQ-NET-11. Technique: state-transition. Oracle: specification.
#[test]
fn a_neighbour_that_leaves_is_gone_once() {
    let start = Instant::now();
    let mut table = Neighbours::default();
    table.heard(
        Heard::Present(named_neighbour(msap_of(1, 1), 120, "a")),
        start,
    );
    assert_eq!(
        table.heard(Heard::Leaving(msap_of(1, 1)), start),
        Some(Change::Gone(msap_of(1, 1)))
    );
    assert_eq!(table.heard(Heard::Leaving(msap_of(1, 1)), start), None);
    assert_eq!(table.next_expiry(), None, "none held");
}

/// Verifies: REQ-NET-11. Technique: boundary. Oracle: specification.
#[test]
fn a_neighbour_is_gone_the_moment_its_time_to_live_passes_and_a_frame_counts_it_again() {
    let start = Instant::now();
    let mut table = Neighbours::default();
    table.heard(
        Heard::Present(named_neighbour(msap_of(1, 1), 10, "a")),
        start,
    );
    assert_eq!(table.next_expiry(), Some(start + Duration::from_secs(10)));
    let later = start + Duration::from_secs(5);
    assert_eq!(
        table.heard(
            Heard::Present(named_neighbour(msap_of(1, 1), 10, "a")),
            later
        ),
        None
    );
    assert_eq!(table.next_expiry(), Some(later + Duration::from_secs(10)));
    assert_eq!(
        table.expired(later + Duration::from_secs(10).saturating_sub(Duration::from_nanos(1))),
        Vec::new()
    );
    assert_eq!(
        table.expired(later + Duration::from_secs(10)),
        vec![Change::Gone(msap_of(1, 1))]
    );
    assert_eq!(table.next_expiry(), None, "none held");
}

/// Verifies: REQ-NET-11. Technique: boundary. Oracle: specification.
#[test]
fn the_table_holds_its_most_and_passes_over_one_more_until_one_leaves() {
    let start = Instant::now();
    let mut table = Neighbours::default();
    for index in 0..MOST {
        let present = named_neighbour(msap_of(u8::try_from(index).unwrap(), 1), 120, "a");
        assert_eq!(
            table.heard(Heard::Present(present.clone()), start),
            Some(Change::Present(present))
        );
    }
    let one_more = named_neighbour(msap_of(200, 1), 120, "a");
    assert_eq!(table.heard(Heard::Present(one_more.clone()), start), None);
    assert_eq!(table.overflowed(), 1);
    let held = named_neighbour(msap_of(0, 1), 120, "renamed");
    assert_eq!(
        table.heard(Heard::Present(held.clone()), start),
        Some(Change::Present(held)),
        "a neighbour held is told otherwise while the table is full"
    );
    table.heard(Heard::Leaving(msap_of(0, 1)), start);
    assert_eq!(
        table.heard(Heard::Present(one_more.clone()), start),
        Some(Change::Present(one_more))
    );
    assert_eq!(table.overflowed(), 1);
    assert_eq!(
        table.expired(start + Duration::from_secs(120)).len(),
        MOST,
        "the table full again"
    );
}

/// Verifies: REQ-NET-11. Technique: partition. Oracle: specification.
///
/// A turn's changes keep each neighbour's last alone, in the order the
/// changes came: renamed twice, its last name; gone and back, present;
/// present and then gone, gone.
#[test]
fn a_turn_tells_each_neighbour_s_last_change_alone() {
    let renamed = |name| Change::Present(named_neighbour(msap_of(1, 1), 120, name));
    let other = Change::Present(named_neighbour(msap_of(2, 1), 120, "other"));
    let third = Change::Present(named_neighbour(msap_of(3, 1), 120, "third"));
    assert_eq!(
        latest([
            renamed("a"),
            Change::Gone(msap_of(3, 1)),
            other.clone(),
            renamed("b"),
            third.clone(),
            Change::Gone(msap_of(2, 1)),
            renamed("c"),
        ]),
        [third, Change::Gone(msap_of(2, 1)), renamed("c")]
    );
    assert_eq!(latest([]), Vec::new());
    assert_eq!(latest([other.clone()]), [other]);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-NET-11. Technique: property. Oracle: invariant.
    #[test]
    fn the_changes_told_rebuild_the_table(
        frames in vec((0_u8..40, 0_u8..2, 1_u16..30, 0_u8..2, any::<bool>(), 0_u64..40), 0..120),
    ) {
        let start = Instant::now();
        let mut table = Neighbours::default();
        let mut told: BTreeMap<Msap, Neighbour> = BTreeMap::new();
        for (chassis, port, seconds, name, leaves, at) in frames {
            let now = start + Duration::from_secs(at);
            let heard = if leaves {
                Heard::Leaving(msap_of(chassis, port))
            } else {
                Heard::Present(named_neighbour(msap_of(chassis, port), seconds, if name == 0 { "a" } else { "b" }))
            };
            for change in table.expired(now).into_iter().chain(table.heard(heard, now)) {
                match change {
                    Change::Present(present) => {
                        told.insert(present.msap.clone(), present);
                    }
                    Change::Gone(gone) => {
                        prop_assert!(told.remove(&gone).is_some(), "only a neighbour told is gone");
                    }
                }
            }
            prop_assert_eq!(table.next_expiry().is_none(), told.is_empty());
        }
        // What the table still holds, all of it taken away at once: the
        // neighbours told and not gone, never more than its most.
        let held: Vec<Msap> = table
            .expired(start + Duration::from_secs(3600))
            .into_iter()
            .map(|change| match change {
                Change::Gone(msap) => msap,
                Change::Present(present) => present.msap,
            })
            .collect();
        prop_assert!(held.len() <= MOST);
        prop_assert_eq!(held, told.into_keys().collect::<Vec<_>>());
    }
}
