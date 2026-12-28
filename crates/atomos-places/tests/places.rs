// SPDX-License-Identifier: GPL-3.0-or-later

//! The table of places compiled in and the search over it: every
//! identifier once, every zone in the system's tz database, and the search
//! ranked and folded where upstream's was neither
//! (`src/world-location-dialog.vala:146-185`; the porting specification's
//! F9 to F11): "Lon" finds London first, "Sao Paulo" finds the city written
//! with a tilde, and no search returns more than its limit or a place that
//! does not match.

mod common;

use atomos_matching::{Candidate, Pattern};
use atomos_places::{Kind, Name, Place, QUERY_LIMIT, SEARCH_LIMIT};
use proptest::prelude::*;

use common::embedded::table;

/// A name in English: the catalogue of a reader without a translation.
fn english(name: &Name) -> String {
    name.english.to_owned()
}

/// The identifiers a search finds.
fn found(query: &str) -> Vec<&'static str> {
    table()
        .search(query, &english, SEARCH_LIMIT)
        .into_iter()
        .map(|place| place.identifier)
        .collect()
}

#[test]
fn the_table_holds_libgweather_s_cities_and_named_zones_once_each() {
    let places = table().places();
    assert_eq!(places.len(), 4348);
    assert_eq!(
        places
            .iter()
            .filter(|place| place.kind == Kind::NamedZone)
            .count(),
        2
    );
    for place in places {
        assert_eq!(
            table().find(place.identifier).map(|found| found.identifier),
            Some(place.identifier)
        );
        assert_eq!(place.kind == Kind::City, place.coordinates.is_some());
        assert_eq!(place.kind == Kind::City, place.country.is_some());
    }
    assert!(table().find("XX/Nowhere").is_none());
}

#[test]
fn every_zone_of_the_table_is_in_the_system_s_tz_database() {
    let missing: Vec<&str> = table()
        .places()
        .iter()
        .filter(|place| place.time_zone().is_err())
        .map(|place| place.zone)
        .collect();
    assert!(missing.is_empty(), "{missing:?}");
}

#[test]
fn a_zone_the_database_lacks_is_said_by_its_name() {
    let mut place: Place = table().places()[0].clone();
    place.zone = "Nowhere/Nothing";
    let error = place.time_zone().err().map(|error| error.to_string());
    assert_eq!(
        error.as_deref(),
        Some("the time zone Nowhere/Nothing is not in the system's tz database")
    );
}

#[test]
fn places_are_found_by_their_identifiers() {
    let berlin = table().find("DE/Berlin/Berlin");
    assert_eq!(berlin.map(|place| place.zone), Some("Europe/Berlin"));
    let utc = table().find("@UTC");
    assert_eq!(
        utc.map(|place| (place.kind, place.zone)),
        Some((Kind::NamedZone, "UTC"))
    );
    let portland = table().find("US/Oregon/Portland");
    assert_eq!(
        portland
            .and_then(|place| place.state)
            .map(|state| state.english),
        Some("Oregon")
    );
}

#[test]
fn lon_finds_london_first() {
    // F9, issue 146: upstream showed the first twelve in the database's
    // order.
    let found = found("Lon");
    assert_eq!(
        found[..4],
        [
            "CA/Ontario/London",
            "GB/East and South East England/London",
            "KI/London",
            "US/Kentucky/London"
        ],
        "every London first, by identifier"
    );
    assert_eq!(found.len(), SEARCH_LIMIT);
}

#[test]
fn a_name_is_found_without_its_accents() {
    // F10, issue 192.
    let found = found("Sao Paulo");
    assert_eq!(
        found.first().copied(),
        Some("BR/S\u{e3}o Paulo/S\u{e3}o Paulo"),
        "{found:?}"
    );
    assert!(found.contains(&"BR/S\u{e3}o Paulo/S\u{e3}o Paulo"));
    assert_eq!(
        self::found("ZURICH").first().copied(),
        Some("CH/Z\u{fc}rich")
    );
}

#[test]
fn a_named_zone_is_found_by_its_name() {
    assert_eq!(found("Coordinated Universal"), ["@UTC"]);
    assert_eq!(found("Anywhere"), ["@AoE"]);
}

#[test]
fn a_city_is_found_by_its_country_in_the_reader_s_language() {
    let german = |name: &Name| match name.english {
        "Iceland" => "Island".to_owned(),
        other => other.to_owned(),
    };
    let found = table().search("Island", &german, SEARCH_LIMIT);
    assert!(
        found
            .iter()
            .any(|place| place.country.map(|country| country.english) == Some("Iceland")),
        "{:?}",
        found
            .iter()
            .map(|place| place.identifier)
            .collect::<Vec<_>>()
    );
}

/// Whether a place matches a query by the names the search reads -- its
/// own, and a city's state's and country's: every word of it in one of
/// them.
fn matches(place: &Place, pattern: &Pattern) -> bool {
    let holds = |name: Option<Name>| {
        name.is_some_and(|name| pattern.contained(&Candidate::new(name.english)).is_some())
    };
    holds(Some(place.name))
        || (place.kind == Kind::City && (holds(place.state) || holds(place.country)))
}

#[test]
fn a_query_of_two_words_finds_the_places_that_hold_both() {
    let found = found("york new");
    assert_eq!(
        found.first().copied(),
        Some("US/New York/New York"),
        "{found:?}"
    );
}

/// The cases the property below draws since its class is Unicode's,
/// pinned: words apart at a no-break or an ideographic space find what
/// the same words apart at a space find, and a query of such space alone
/// finds nothing. Technique: equivalence partition (ASCII's white space and
/// Unicode's). Oracle: specification -- a query's words lie apart at white
/// space.
#[test]
fn unicode_s_white_space_parts_a_query_s_words_as_a_space_does() {
    let spaced = found("york new");
    assert_eq!(spaced.first().copied(), Some("US/New York/New York"));
    for space in ['\u{a0}', '\u{3000}'] {
        assert_eq!(found(&format!("york{space}new")), spaced, "{space:?}");
    }
    assert_eq!(found("\u{a0}\u{3000}"), [] as [&str; 0]);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_search_returns_its_limit_at_most_and_places_that_match(
        // Unicode's white space parts a query's words as a space does.
        query in "[a-zA-Z \u{e3}\u{fc}\u{a0}\u{3000}]{0,6}",
        limit in 0_usize..30,
    ) {
        let found = table().search(&query, &english, limit);
        prop_assert!(found.len() <= limit);
        let cut: String = query.chars().take(QUERY_LIMIT).collect();
        let pattern = Pattern::new(&cut);
        prop_assert!(pattern.is_some() || found.is_empty());
        for place in found {
            let pattern = pattern.as_ref().expect("a query with a word");
            prop_assert!(matches(place, pattern), "{} for {:?}", place.identifier, query);
        }
    }

    /// Technique: property (any query, any list of the table's places in
    /// any order, with identifiers it does not hold). Oracle: specification
    /// (a place matches when one of its names holds every word, `matches`)
    /// and relation (exactly the given places the table's search without a
    /// limit finds, in the order given).
    #[test]
    fn a_search_within_places_keeps_those_that_match_in_their_order(
        query in "[a-zA-Z \u{e3}]{0,5}",
        drawn in proptest::collection::vec(
            proptest::option::weighted(0.9, any::<proptest::sample::Index>()),
            0..16,
        ),
    ) {
        let places = table().places();
        let chosen: Vec<Option<usize>> = drawn
            .iter()
            .map(|index| index.map(|index| index.index(places.len())))
            .collect();
        let identifiers: Vec<String> = chosen
            .iter()
            .map(|index| {
                index.map_or_else(
                    || "XX/Nowhere".to_owned(),
                    |index| places[index].identifier.to_owned(),
                )
            })
            .collect();
        let kept: Vec<&str> = table()
            .matching(&identifiers, &query, &english)
            .into_iter()
            .map(|place| place.identifier)
            .collect();
        let pattern = Pattern::new(&query);
        let every: Vec<&str> = table()
            .search(&query, &english, usize::MAX)
            .into_iter()
            .map(|place| place.identifier)
            .collect();
        let expected: Vec<&str> = chosen
            .iter()
            .flatten()
            .map(|&index| &places[index])
            .filter(|place| pattern.as_ref().is_some_and(|pattern| matches(place, pattern)))
            .map(|place| place.identifier)
            .collect();
        prop_assert_eq!(&kept, &expected);
        let found: Vec<&str> = expected
            .iter()
            .copied()
            .filter(|identifier| every.contains(identifier))
            .collect();
        prop_assert_eq!(kept, found);
    }

    #[test]
    fn no_query_panics(query: String) {
        let found = table().search(&query, &english, SEARCH_LIMIT);
        prop_assert!(found.len() <= SEARCH_LIMIT);
    }
}
