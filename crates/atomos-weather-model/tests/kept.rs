// SPDX-License-Identifier: GPL-3.0-or-later

//! The kept places: the setting read against the table -- unknown and
//! repeated identifiers reported, more than the limit refused rather than
//! cut (`src/shared/world.ts:139-145` cut to ten silently) -- a place added
//! at the front as upstream unshifts it (`world.ts:338`), removed whatever
//! it is (gw#291), moved; and the list a popover shows.

use atomos_places::Table;
use atomos_weather_model::kept::{Error, Kept, LIMIT, Row};
use proptest::prelude::*;

fn table() -> &'static Table {
    Table::embedded().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn owned(identifiers: &[&str]) -> Vec<String> {
    identifiers
        .iter()
        .map(|identifier| (*identifier).to_owned())
        .collect()
}

const OSLO: &str = "NO/Oslo";
const BERLIN: &str = "DE/Berlin/Berlin";
const LONDON: &str = "GB/East and South East England/London";

#[test]
fn the_setting_is_read_against_the_table() {
    let reading = Kept::of(
        &owned(&[OSLO, "XX/Atlantis", BERLIN, OSLO, "XX/Atlantis", OSLO]),
        table(),
    );
    assert_eq!(reading.kept.identifiers(), owned(&[OSLO, BERLIN]));
    assert_eq!(reading.unknown, owned(&["XX/Atlantis"]));
    assert_eq!(reading.repeated, owned(&[OSLO]));
    assert_eq!(reading.beyond.len(), 0);
    let zone = Kept::of(&owned(&["@UTC", OSLO]), table());
    assert_eq!(zone.kept.identifiers(), owned(&[OSLO]));
    assert_eq!(zone.unknown, owned(&["@UTC"]), "a zone has no weather");
    let long = "x".repeat(100);
    let reading = Kept::of(&[long], table());
    assert_eq!(reading.unknown, ["x".repeat(64)]);
}

#[test]
fn places_beyond_the_limit_are_reported_not_kept() {
    let all: Vec<String> = table()
        .places()
        .iter()
        .filter(|place| place.coordinates.is_some())
        .take(LIMIT + 3)
        .map(|place| place.identifier.to_owned())
        .collect();
    let reading = Kept::of(&all, table());
    assert_eq!(reading.kept.identifiers().len(), LIMIT);
    assert_eq!(reading.beyond, all[LIMIT..]);
    let mut kept = reading.kept;
    assert_eq!(kept.add(&all[LIMIT], table()), Err(Error::Full));
    assert_eq!(Error::Full.to_string(), "64 places are kept already");
    assert_eq!(
        kept.add(&all[3], table()),
        Ok(()),
        "one kept moves to the front"
    );
    assert_eq!(kept.identifiers().first(), Some(&all[3]));
}

#[test]
fn a_place_is_added_at_the_front_removed_and_moved() {
    let mut kept = Kept::default();
    assert_eq!(kept.add(OSLO, table()), Ok(()));
    assert_eq!(kept.add(BERLIN, table()), Ok(()));
    assert_eq!(kept.add(LONDON, table()), Ok(()));
    assert_eq!(kept.identifiers(), owned(&[LONDON, BERLIN, OSLO]));
    assert_eq!(kept.add(OSLO, table()), Ok(()));
    assert_eq!(kept.identifiers(), owned(&[OSLO, LONDON, BERLIN]));
    let refused = kept.add("XX/Atlantis", table());
    assert_eq!(
        refused,
        Err(Error::Unknown {
            identifier: "XX/Atlantis".to_owned()
        })
    );
    assert_eq!(
        refused.expect_err("unknown").to_string(),
        "\"XX/Atlantis\" names no place of the table with a position"
    );
    assert_eq!(
        kept.add("@UTC", table()),
        Err(Error::Unknown {
            identifier: "@UTC".to_owned()
        })
    );
    assert!(kept.move_to(OSLO, 99));
    assert_eq!(kept.identifiers(), owned(&[LONDON, BERLIN, OSLO]));
    assert!(kept.move_to(BERLIN, 0));
    assert_eq!(kept.identifiers(), owned(&[BERLIN, LONDON, OSLO]));
    assert!(!kept.move_to("XX/Atlantis", 0));
    assert!(kept.holds(OSLO));
    assert!(kept.remove(OSLO), "any place, the one shown too");
    assert!(!kept.remove(OSLO));
    assert!(!kept.holds(OSLO));
}

#[test]
fn the_list_puts_the_current_location_first_where_it_is_on() {
    let reading = Kept::of(&owned(&[OSLO, BERLIN]), table());
    assert_eq!(
        reading.kept.rows(true),
        [
            Row::Current,
            Row::Place(OSLO.to_owned()),
            Row::Place(BERLIN.to_owned())
        ]
    );
    assert_eq!(reading.kept.rows(false).len(), 2);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn any_setting_keeps_known_places_once_within_the_limit(
        picks in proptest::collection::vec(0..5000_usize, 0..150),
    ) {
        let places = table().places();
        let setting: Vec<String> = picks
            .iter()
            .map(|pick| places.get(*pick).map_or_else(|| format!("XX/{pick}"), |place| place.identifier.to_owned()))
            .collect();
        let reading = Kept::of(&setting, table());
        let kept = reading.kept.identifiers();
        prop_assert!(kept.len() <= LIMIT);
        prop_assert!(kept.iter().all(|identifier| table()
            .find(identifier)
            .is_some_and(|place| place.coordinates.is_some())));
        let mut unique = kept.to_vec();
        unique.sort();
        unique.dedup();
        prop_assert_eq!(unique.len(), kept.len());
        let refused = |identifier: &String| {
            identifier.starts_with("XX/")
                || table().find(identifier).is_some_and(|place| place.coordinates.is_none())
        };
        prop_assert!(reading.unknown.iter().all(refused));
    }
}
