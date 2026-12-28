// SPDX-License-Identifier: Apache-2.0

//! The file the build writes: what is written reads back as itself, and
//! the writer refuses what the service would refuse; any
//! text is read or refused, never a panic, and what is read is written back
//! as itself; a line that would place the machine where the project
//! says it stands -- its site's position or its timezone's -- is refused,
//! and so is a file that names no lookup service.

use atomos_location::settings::{Caller, Lookup, Method, Service, Settings};
use proptest::prelude::{prop_assert, prop_assert_eq, prop_assert_ne, proptest};

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-SETTINGLINES-7. Technique: property. Oracle: relation
    /// -- any lookup and any callers, written by the build's writer, read
    /// back as themselves.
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
        let written = settings.written().expect("written");
        prop_assert_eq!(Settings::read(written.as_bytes()), Ok(settings));
    }

    /// Verifies: REQ-SETTINGLINES-7, REQ-SETTINGLINES-5. Technique:
    /// property. Oracle: relation -- any text of the file's words is read
    /// and written back as itself, or refused, and a line of a place is
    /// always refused.
    #[test]
    fn any_settings_text_is_read_and_written_back_or_refused(text in "(service|url|caller|site|zone|x)( [-0-9a-z.:/@]{0,12}){0,4}(\n(service|url|caller|site|zone)( [-0-9a-z.]{0,8}){0,4}){0,4}") {
        // Every line ends with its line feed, as the build writes it.
        let text = format!("{text}\n");
        let places = text
            .lines()
            .any(|line| matches!(line.split(' ').next(), Some("site" | "zone")));
        if let Ok(settings) = Settings::read(text.as_bytes()) {
            prop_assert!(!places, "{text:?}");
            prop_assert!(text.lines().any(|line| line.starts_with("service ")), "{text:?}");
            let written = settings.written().expect("written");
            prop_assert_eq!(Settings::read(written.as_bytes()), Ok(settings));
        }
    }

    /// Verifies: REQ-SETTINGLINES-7. Technique:
    /// property. Oracle: relation -- for any lookup and any callers, of the
    /// service's kinds or not -- an address of any scheme, a unit of any
    /// name, methods in any order, twice or none, a caller twice --, what
    /// the writer writes the service reads back as the same settings, and
    /// what it refuses is a file the service refuses, or reads as other
    /// settings, where the values are laid out by hand as the form says.
    #[test]
    fn the_writer_writes_exactly_what_the_service_reads_back(
        lookup in (proptest::bool::ANY, "(https?://)?[a-z.?# \\r\\u{e9}]{0,6}"),
        callers in proptest::collection::vec(
            (
                "[a-z/ \\n]{0,3}(\\.service)?",
                proptest::collection::vec(proptest::bool::ANY, 0..3),
            ),
            0..3,
        ),
    ) {
        let settings = Settings {
            lookup: Lookup {
                service: if lookup.0 { Service::Google } else { Service::BeaconDb },
                url: lookup.1,
            },
            callers: callers
                .into_iter()
                .map(|(unit, methods)| Caller {
                    unit,
                    methods: methods
                        .into_iter()
                        .map(|watch| if watch { Method::Watch } else { Method::Uses })
                        .collect(),
                })
                .collect(),
        };
        let mut by_hand = vec![format!(
            "service {}\nurl {}\n",
            settings.lookup.service.word(),
            settings.lookup.url
        )];
        by_hand.extend(settings.callers.iter().map(|caller| {
            let methods: Vec<&str> = caller.methods.iter().map(|method| method.word()).collect();
            format!("caller {} {}\n", caller.unit, methods.join(" "))
        }));
        let by_hand = by_hand.concat();
        if let Ok(written) = settings.written() {
            prop_assert_eq!(Settings::read(written.as_bytes()), Ok(settings));
        } else {
            prop_assert_ne!(Settings::read(by_hand.as_bytes()), Ok(settings));
        }
    }
}
