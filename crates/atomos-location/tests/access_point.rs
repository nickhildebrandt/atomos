// SPDX-License-Identifier: Apache-2.0

//! What may leave the machine of what a scan saw: never a withheld access
//! point, never fewer than two, never more than the most, each address
//! once -- and the same whatever order the scan listed them in.

use std::time::Duration;

use atomos_location::access_point::{AccessPoint, FEWEST_SENT, MOST_SENT, selected};
use proptest::prelude::{Just, Strategy, prop_assert, prop_assert_eq, prop_oneof, proptest};

/// An access point as any scan might list it: addresses of every kind,
/// hidden and opted-out names among them.
fn any_point() -> impl Strategy<Value = AccessPoint> {
    (
        proptest::array::uniform6(prop_oneof![
            Just(0_u8),
            Just(1),
            Just(2),
            Just(3),
            Just(0x1a)
        ]),
        prop_oneof![
            Just(Vec::new()),
            Just(vec![0; 4]),
            Just(b"office".to_vec()),
            Just(b"cafe_nomap".to_vec()),
            Just(b"Home_OptOut".to_vec()),
            proptest::collection::vec(proptest::num::u8::ANY, 0..33),
        ],
        -100_i16..0,
        0_u64..240,
        proptest::bool::ANY,
    )
        .prop_map(|(bssid, ssid, signal, age, hotspot)| AccessPoint {
            bssid,
            ssid,
            signal,
            age: Duration::from_secs(age),
            hotspot,
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn nothing_withheld_and_never_fewer_than_two_leave(
        seen in proptest::collection::vec(any_point(), 0..40),
    ) {
        let sent = selected(&seen);
        prop_assert!(sent.is_empty() || (FEWEST_SENT..=MOST_SENT).contains(&sent.len()));
        for point in &sent {
            prop_assert!(point.withheld().is_none(), "{point:?}");
            prop_assert!(point.bssid[0].trailing_zeros() >= 2);
            let lower = point.ssid.to_ascii_lowercase();
            prop_assert!(!lower.windows(6).any(|window| window == b"_nomap"));
        }
        let mut addresses: Vec<[u8; 6]> = sent.iter().map(|point| point.bssid).collect();
        addresses.sort_unstable();
        addresses.dedup();
        prop_assert_eq!(addresses.len(), sent.len());
    }

    #[test]
    fn the_selection_is_the_same_in_every_order(
        (seen, shuffled) in proptest::collection::vec(any_point(), 0..20)
            .prop_flat_map(|seen| (Just(seen.clone()), Just(seen).prop_shuffle())),
    ) {
        prop_assert_eq!(selected(&seen), selected(&shuffled));
    }
}
