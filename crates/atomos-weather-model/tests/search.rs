// SPDX-License-Identifier: GPL-3.0-or-later

//! The search provider's matching (`src/service/searchProvider.ts:94-228`):
//! a kept place by every term in its name, state or country, folded, ranked
//! name before state before country; the app's keywords; results named by
//! what they are, read back; the subsearch; and the description from the
//! held forecast, "Clear sky, 14 °C" (`:211-214`).

mod common;

use atomos_places::{Name, Place, Table};
use atomos_quantity_notation::{Measurement, Numbers};
use atomos_weather_model::search::{Candidate, Found, Searched, TERMS, Unnamed, description, name};
use atomos_weather_model::text::Domain;
use atomos_weather_model::units::Units;
use proptest::prelude::*;

use common::forecasts::{oslo, utc};

fn place(identifier: &str) -> &'static Place {
    Table::embedded()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .find(identifier)
        .unwrap_or_else(|| panic!("{identifier} is a place of the table"))
}

/// Libgweather's English, and German for Germany's names.
fn german(name: &Name) -> String {
    match name.english {
        "Germany" => "Deutschland".to_owned(),
        "Munich" => "M\u{fc}nchen".to_owned(),
        other => other.to_owned(),
    }
}

fn terms(query: &str) -> Vec<String> {
    query.split_whitespace().map(str::to_owned).collect()
}

const KEYWORDS: [&str; 2] = ["weather", "forecast"];

fn keywords() -> Vec<String> {
    KEYWORDS
        .iter()
        .map(|keyword| (*keyword).to_owned())
        .collect()
}

fn searched<'a>(keywords: &'a [String], current: Option<&'a Place>) -> Searched<'a> {
    let mut candidates: Vec<Candidate<'a>> = current
        .map(|place| Candidate {
            current: true,
            place,
        })
        .into_iter()
        .collect();
    for identifier in [
        "NO/Oslo",
        "DE/Bavaria/Munich",
        "US/Oregon/Portland",
        "US/Maine/Portland",
        "DE/Berlin/Berlin",
    ] {
        candidates.push(Candidate {
            current: false,
            place: place(identifier),
        });
    }
    Searched {
        candidates,
        shown: Some(Found::Place("NO/Oslo".to_owned())),
        keywords,
    }
}

fn words(found: &[Found]) -> Vec<String> {
    found.iter().map(Found::word).collect()
}

#[test]
fn a_place_matches_by_its_name_state_or_country_folded() {
    let keywords = keywords();
    let search = searched(&keywords, None);
    assert_eq!(
        words(&search.results(&terms("muenchen"), &german)),
        Vec::<String>::new()
    );
    assert_eq!(
        words(&search.results(&terms("MUNCHEN"), &german)),
        ["place:DE/Bavaria/Munich"],
        "folded by the desktop's one matching: the umlaut dropped"
    );
    assert_eq!(
        words(&search.results(&terms("munich"), &german)),
        ["place:DE/Bavaria/Munich"],
        "libgweather's English name too"
    );
    assert_eq!(
        words(&search.results(&terms("portland maine"), &german)),
        ["place:US/Maine/Portland"],
        "every term must match"
    );
    // Berlin's name holds it, and no other place's state or country does.
    assert_eq!(
        words(&search.results(&terms("berlin"), &german)),
        ["place:DE/Berlin/Berlin"]
    );
    assert_eq!(
        words(&search.results(&terms("deutsch"), &german)),
        ["place:DE/Bavaria/Munich", "place:DE/Berlin/Berlin"],
        "by country, in the places' order"
    );
    assert_eq!(
        words(&search.results(&terms("bavaria"), &german)),
        ["place:DE/Bavaria/Munich"]
    );
    assert_eq!(search.results(&terms("   "), &german).len(), 0);
}

/// Libgweather's English names alone.
fn english(name: &Name) -> String {
    name.english.to_owned()
}

#[test]
fn a_name_ranks_before_a_state_before_a_country_whatever_the_places_order() {
    let keywords = keywords();
    let search = searched(&keywords, None);
    // The places' order: Oslo, Munich, Portland (Oregon), Portland
    // (Maine), Berlin.
    assert_eq!(
        words(&search.results(&terms("in"), &english)),
        ["place:DE/Berlin/Berlin", "place:US/Maine/Portland"],
        "Berlin's name before Maine, a state"
    );
    assert_eq!(
        words(&search.results(&terms("ma"), &english)),
        [
            "place:US/Maine/Portland",
            "place:DE/Bavaria/Munich",
            "place:DE/Berlin/Berlin"
        ],
        "Maine, a state, before Germany, a country"
    );
}

#[test]
fn terms_past_the_bound_are_not_read() {
    let keywords = keywords();
    let search = searched(&keywords, None);
    let mut query = vec!["portland".to_owned(); TERMS];
    query.push("nowhere-at-all".to_owned());
    assert_eq!(
        words(&search.results(&query, &english)),
        ["place:US/Oregon/Portland", "place:US/Maine/Portland"],
        "the term after the first {TERMS} would match no place"
    );
}

#[test]
fn a_name_ranks_before_a_state_before_a_country() {
    let keywords = keywords();
    let search = searched(&keywords, None);
    let found = words(&search.results(&terms("oregon"), &german));
    assert_eq!(found, ["place:US/Oregon/Portland"]);
    let found = words(&search.results(&terms("land"), &german));
    assert_eq!(
        found,
        [
            "place:US/Oregon/Portland",
            "place:US/Maine/Portland",
            "place:DE/Bavaria/Munich",
            "place:DE/Berlin/Berlin"
        ],
        "Portland's name holds it, Deutschland's country after"
    );
    let found = words(&search.results(&terms("united"), &german));
    assert_eq!(
        found,
        ["place:US/Oregon/Portland", "place:US/Maine/Portland"]
    );
}

#[test]
fn the_keywords_alone_answer_the_place_shown_and_the_current_location() {
    let keywords = keywords();
    let mut search = searched(&keywords, Some(place("DE/Berlin/Berlin")));
    assert_eq!(
        words(&search.results(&terms("Weather"), &german)),
        ["place:NO/Oslo", "current"]
    );
    assert_eq!(
        words(&search.results(&terms("wea"), &german)),
        ["place:NO/Oslo", "current"],
        "three characters stand for a keyword"
    );
    assert!(
        search.results(&terms("we"), &german).is_empty(),
        "two do not"
    );
    assert_eq!(
        words(&search.results(&terms("weather berlin"), &german)),
        ["current", "place:DE/Berlin/Berlin"],
        "a keyword beside a place's name narrows nothing"
    );
    search.shown = Some(Found::Place("XX/Gone".to_owned()));
    assert_eq!(
        words(&search.results(&terms("weather"), &german)),
        ["current"],
        "a place shown last that is kept no longer is not answered"
    );
    search.shown = Some(Found::Current);
    assert_eq!(
        words(&search.results(&terms("forecast"), &german)),
        ["current"]
    );
    let search = searched(&keywords, None);
    assert_eq!(
        words(&search.results(&terms("forecast"), &german)),
        ["place:NO/Oslo"]
    );
}

#[test]
fn a_subsearch_keeps_the_previous_results_still_matched() {
    let keywords = keywords();
    let search = searched(&keywords, None);
    let previous: Vec<String> = [
        "place:US/Oregon/Portland",
        "place:US/Maine/Portland",
        "nonsense",
        "place:XX/Gone",
    ]
    .iter()
    .map(|word| (*word).to_owned())
    .collect();
    assert_eq!(
        search.subsearch(&previous, &terms("portland ore"), &german),
        ["place:US/Oregon/Portland"]
    );
}

#[test]
fn a_result_s_name_reads_back() {
    for found in [Found::Current, Found::Place("NO/Oslo".to_owned())] {
        assert_eq!(found.word().parse::<Found>(), Ok(found.clone()));
        assert_eq!(found.to_string(), found.word());
    }
    assert_eq!("place:".parse::<Found>(), Err(Unnamed("place:".to_owned())));
    assert_eq!(
        "3".parse::<Found>(),
        Err(Unnamed("3".to_owned())),
        "no index, as upstream's"
    );
    assert_eq!(
        Unnamed("3".to_owned()).to_string(),
        "\"3\" names no result of the Weather's"
    );
    let keywords = keywords();
    let search = searched(&keywords, Some(place("DE/Berlin/Berlin")));
    assert_eq!(
        search.place(&Found::Current).map(|place| place.identifier),
        Some("DE/Berlin/Berlin")
    );
    assert_eq!(
        search
            .place(&Found::Place("NO/Oslo".to_owned()))
            .map(|place| place.identifier),
        Some("NO/Oslo")
    );
    assert!(search.place(&Found::Place("XX/Gone".to_owned())).is_none());
}

#[test]
fn a_result_is_described_by_the_held_forecast() {
    let forecast = oslo();
    let metric = Units {
        measurement: Measurement::Metric,
        numbers: Numbers::C,
    };
    let (text, icon) = description(&forecast, forecast.fetched, metric).expect("a step in force");
    assert_eq!(text.to_string(), "Cloudy, 3\u{a0}\u{b0}C");
    assert_eq!(icon, "weather-overcast-symbolic");
    assert!(description(&forecast, utc("2027-02-01T00:00:00Z"), metric).is_none());
    let mut silent = forecast.clone();
    silent.steps[0].periods.clear();
    assert!(description(&silent, forecast.fetched, metric).is_none());
    let mut added = forecast.clone();
    for period in &mut added.steps[0].periods {
        period.symbol = "sandstorm".parse().expect("a symbol's form");
    }
    let (text, icon) = description(&added, forecast.fetched, metric).expect("a step in force");
    assert_eq!(
        (text.to_string(), icon),
        (
            "Unknown, 3\u{a0}\u{b0}C".to_owned(),
            "weather-overcast-symbolic"
        ),
        "a symbol MET adds is described as unknown"
    );
}

#[test]
fn a_place_s_name_is_looked_up_in_libgweather_s_places() {
    let berlin = name(place("DE/Berlin/Berlin"));
    let atomos_weather_model::text::Text::Message {
        domain, message, ..
    } = &berlin
    else {
        panic!("a message");
    };
    assert_eq!(*domain, Domain::Places);
    assert_eq!(message.context, Some("City in Berlin, Germany"));
    assert_eq!(berlin.to_string(), "Berlin");
    let oslo = name(place("NO/Oslo"));
    assert_eq!(oslo.to_string(), "Oslo");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn any_query_is_answered_within_bounds(query in proptest::collection::vec(".{0,40}", 0..40)) {
        let keywords = keywords();
        let search = searched(&keywords, Some(place("NO/Oslo")));
        let found = search.results(&query, &german);
        prop_assert!(found.len() <= 6);
        let words: Vec<String> = found.iter().map(Found::word).collect();
        prop_assert_eq!(search.subsearch(&words, &query, &german), words);
    }
}
