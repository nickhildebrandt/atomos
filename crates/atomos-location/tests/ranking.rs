// SPDX-License-Identifier: Apache-2.0

//! The ranking over everything the service may know: an approximate grant
//! never causes access points to leave, and nothing at all where the
//! project places the machine; nothing is asked where the project chose no
//! service, nor again while an answer holds; and nothing is ever given
//! where nothing was allowed.

use std::time::Duration;

use atomos_location::access_point::AccessPoint;
use atomos_location::accuracy::{Accuracy, Grant};
use atomos_location::position::Position;
use atomos_location::ranking::{Ask, HELD, Known, Looked, SOONEST, Source, Step, next};
use proptest::prelude::{Just, Strategy, prop_assert, prop_oneof, proptest};

fn any_place_on_a_meridian() -> impl Strategy<Value = Option<Position>> {
    proptest::option::of(
        (-90.0_f64..=90.0)
            .prop_map(|latitude| Position::new(latitude, 0.0, 100.0).expect("a place")),
    )
}

fn any_looked() -> impl Strategy<Value = Option<Looked>> {
    proptest::option::of(
        (
            any_place_on_a_meridian(),
            0_u64..8_000,
            prop_oneof![Just(HELD), Just(SOONEST), Just(SOONEST * 8)],
            proptest::bool::ANY,
        )
            .prop_map(|(found, age, hold, apart)| Looked {
                found,
                age: Duration::from_secs(age),
                hold,
                apart,
            }),
    )
}

fn points(count: u8) -> Vec<AccessPoint> {
    (0..count)
        .map(|last| AccessPoint {
            bssid: [0x00, 0x1a, 0x2b, 0x3c, 0x4d, last],
            ssid: b"office".to_vec(),
            signal: -60,
            age: Duration::ZERO,
            hotspot: false,
        })
        .collect()
}

proptest! {
    #[test]
    fn the_ranking_keeps_the_grant_s_promises(
        precise in proptest::bool::ANY,
        asked in 0_u32..=5,
        site in any_place_on_a_meridian(),
        zone in any_place_on_a_meridian(),
        looks_up in proptest::bool::ANY,
        count in 0_u8..5,
        wireless in any_looked(),
        address in any_looked(),
    ) {
        let grant = if precise { Grant::Precise } else { Grant::Approximate };
        let asked = Accuracy::of_portal(asked).expect("a level");
        let seen = points(count);
        let known = Known { site, zone, looks_up, seen: &seen, wireless, address };
        let step = next(grant, asked, &known);
        if grant.allows(asked) <= Accuracy::City {
            prop_assert!(step != Step::Ask(Ask::Wireless));
        }
        if !looks_up {
            prop_assert!(!matches!(step, Step::Ask(_)));
        }
        if asked == Accuracy::None {
            prop_assert!(step == Step::Nothing);
        }
        if let Step::Give(_, Source::Wireless) = step {
            prop_assert!(wireless.is_some_and(|looked| looked.holds() && looked.found.is_some()));
            // Never a fix of the access points for a city's worth.
            prop_assert!(grant.allows(asked) > Accuracy::City);
        }
        // Nothing leaves for a city's worth where the project places the
        // machine.
        if grant.allows(asked) <= Accuracy::City && (site.is_some() || zone.is_some()) {
            prop_assert!(!matches!(step, Step::Ask(_)));
        }
        // An answer that holds is not asked again.
        if wireless.is_some_and(|looked| looked.holds()) {
            prop_assert!(step != Step::Ask(Ask::Wireless));
        }
        if address.is_some_and(|looked| looked.holds()) {
            prop_assert!(step != Step::Ask(Ask::Address));
        }
    }
}
