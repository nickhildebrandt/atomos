// SPDX-License-Identifier: Apache-2.0

//! The file the build writes: what is written reads back as itself; any
//! text is read or refused, never a panic, and what is read is written back
//! as itself; a line that would place the machine where the project
//! says it stands -- its site's position or its timezone's -- is refused,
//! and so is a file that names no lookup service.

use atomos_location::settings::{Caller, Lookup, Method, Service, Settings};
use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn written_settings_read_back_as_themselves(
        google in proptest::bool::ANY,
        callers in proptest::collection::btree_map("[a-z][-a-z0-9_.@:]{0,20}", 1_u8..=3, 0..4),
    ) {
        let settings = Settings {
            lookup: Lookup {
                service: if google { Service::Google } else { Service::BeaconDb },
                url: "https://geolocation.example.org/v1/geolocate".to_owned(),
            },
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
        };
        prop_assert_eq!(Settings::read(&settings.written()), Ok(settings));
    }

    #[test]
    fn any_settings_text_is_read_and_written_back_or_refused(text in "(service|url|caller|site|zone|x)( [-0-9a-z.:/@]{0,12}){0,4}(\n(service|url|caller|site|zone)( [-0-9a-z.]{0,8}){0,4}){0,4}") {
        let places = text
            .lines()
            .any(|line| matches!(line.split(' ').next(), Some("site" | "zone")));
        if let Ok(settings) = Settings::read(&text) {
            prop_assert!(!places, "{text:?}");
            prop_assert!(text.lines().any(|line| line.starts_with("service ")), "{text:?}");
            prop_assert_eq!(Settings::read(&settings.written()), Ok(settings));
        }
    }
}
