// SPDX-License-Identifier: Apache-2.0

//! The file the build writes: what is written reads back as itself, and any
//! text is read or refused, never a panic.

use atomos_location::position::Position;
use atomos_location::settings::{Caller, Lookup, Method, Service, Settings};
use proptest::prelude::{Strategy, prop_assert_eq, proptest};

fn any_place() -> impl Strategy<Value = Option<Position>> {
    proptest::option::of(
        (-90.0_f64..=90.0, -180.0_f64..=180.0, 1.0_f64..1e6).prop_map(
            |(latitude, longitude, radius)| {
                Position::new(latitude, longitude, radius).expect("a place")
            },
        ),
    )
}

proptest! {
    #[test]
    fn written_settings_read_back_as_themselves(
        lookup in proptest::option::of(proptest::bool::ANY),
        callers in proptest::collection::btree_map("[a-z][-a-z0-9_.@:]{0,20}", 1_u8..=3, 0..4),
        site in any_place(),
        zone in any_place(),
    ) {
        let settings = Settings {
            lookup: lookup.map(|google| Lookup {
                service: if google { Service::Google } else { Service::BeaconDb },
                url: "https://geolocation.example.org/v1/geolocate".to_owned(),
            }),
            callers: callers
                .into_iter()
                .map(|(unit, methods)| Caller {
                    unit: format!("{unit}.service"),
                    methods: [Method::Watch, Method::Uses]
                        .into_iter()
                        .enumerate()
                        .filter(|(index, _)| methods & (1 << index) != 0)
                        .map(|(_, method)| method)
                        .collect(),
                })
                .collect(),
            site,
            zone,
        };
        prop_assert_eq!(Settings::read(&settings.written()), Ok(settings));
    }

    #[test]
    fn any_settings_text_is_read_or_written_back(text in "(service|url|caller|site|zone|x)( [-0-9a-z.:/@]{0,12}){0,4}(\n(service|url|caller|site|zone)( [-0-9a-z.]{0,8}){0,4}){0,4}") {
        let _ = Settings::read(&text);
    }
}
