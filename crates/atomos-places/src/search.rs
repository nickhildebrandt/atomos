// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/world-location-dialog.vala`; ported to Rust, ranked and folded
//! by the desktop's one matching, a city's state read too.
//!
//! The search for a place: GNOME Clocks'
//! `World.LocationDialog.query_locations`
//! (`src/world-location-dialog.vala:107-185`), ranked and folded.
//!
//! Upstream walked libgweather's tree and kept the first twelve cities, in
//! the tree's order, whose name or country contained the text: "Lon" need
//! not find London (issue 146, F9). It folded only the English name to
//! ASCII, so "Sao Paulo" did not find the city written with a tilde (issue
//! 192, F10), and it never looked at a city's state, so "Bavaria" found no
//! Munich (GNOME Weather's gw#285). Here the text and every name are
//! matched by the desktop's one matching (`atomos-matching`, decision
//! 0205): each word of the text must be contained in a name, case, accents
//! and compatibility forms aside. Each place is ranked by the first of its
//! names that holds every word -- the name in the reader's language, then
//! the English name, then, for a city, its country's name, then its
//! state's -- and within each by the match's
//! [`Rank`](atomos_matching::Rank): a match at the start of the name before
//! one at a word's start, before one inside a word, and the shorter name
//! first. The state comes last so that it only adds places and never
//! pushes out of the limit one the other names find: a German reader's
//! "Island", Iceland, would lose Iceland's cities to those of the states
//! named for islands. A named zone matches by its name alone, as upstream's
//! did. Ties go by the name in the reader's language in the desktop's one
//! order of names, by its key made once
//! ([`atomos_matching::collation_key`]), then by the identifier, so the
//! order is the same for every run.
//!
//! A search within places already found ([`Table::matching`]) judges
//! those places alone by the same rule, as GNOME Clocks' search provider
//! judges a narrower query's previous results alone
//! (`src/search-provider.vala`, `get_subsearch_result_set`).

use std::cmp::Reverse;

use atomos_matching::{Candidate, Match, Pattern, Rank, collation_key};

use super::{Kind, Name, Place, QUERY_LIMIT, Table};

/// Which of a place's names a query matched, the first the better.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Source {
    /// The name in the reader's language.
    Local,
    /// The English name.
    English,
    /// The country's name in the reader's language, for a city.
    Country,
    /// The state's name in the reader's language, for a city.
    State,
}

impl Table {
    /// The places whose names match `query`, best first, `limit` at most;
    /// nothing for a query with no word. `localised` gives a name in the
    /// reader's language, as libgweather's catalogue translates it
    /// ([`super::DOMAIN`]). The query is cut to [`QUERY_LIMIT`]
    /// characters.
    #[must_use]
    pub fn search(
        &self,
        query: &str,
        localised: &dyn Fn(&Name) -> String,
        limit: usize,
    ) -> Vec<&Place> {
        let Some(pattern) = pattern(query) else {
            return Vec::new();
        };
        let english = self.english.get_or_init(|| {
            self.places()
                .iter()
                .map(|place| Candidate::new(place.name.english))
                .collect()
        });
        let mut found: Vec<(Source, Reverse<Rank>, String, &Place)> = self
            .places()
            .iter()
            .zip(english)
            .filter_map(|(place, english)| {
                let (source, matched, name) = matched(&pattern, place, english, localised)?;
                Some((source, Reverse(matched.rank()), collation_key(&name), place))
            })
            .collect();
        found.sort_by(|one, other| {
            (one.0, one.1, &one.2, one.3.identifier).cmp(&(
                other.0,
                other.1,
                &other.2,
                other.3.identifier,
            ))
        });
        found
            .into_iter()
            .take(limit)
            .map(|(_, _, _, place)| place)
            .collect()
    }

    /// The places of `identifiers` -- each looked up in the table, one it
    /// does not hold left out -- whose names match `query` by the rule
    /// [`Table::search`] finds a place by, in the order of `identifiers`;
    /// nothing for a query with no word. The query is cut to
    /// [`QUERY_LIMIT`] characters. Only those places' names are read and
    /// folded, so its work grows with `identifiers`, not with the table.
    #[must_use]
    pub fn matching<'t>(
        &'t self,
        identifiers: &[String],
        query: &str,
        localised: &dyn Fn(&Name) -> String,
    ) -> Vec<&'t Place> {
        let Some(pattern) = pattern(query) else {
            return Vec::new();
        };
        identifiers
            .iter()
            .filter_map(|identifier| self.find(identifier))
            .filter(|place| {
                let english = Candidate::new(place.name.english);
                matched(&pattern, place, &english, localised).is_some()
            })
            .collect()
    }
}

/// The words of `query`, its first [`QUERY_LIMIT`] characters; none for a
/// query with no word.
fn pattern(query: &str) -> Option<Pattern> {
    let cut: String = query.chars().take(QUERY_LIMIT).collect();
    Pattern::new(&cut)
}

/// The first of `place`'s names -- in the reader's language by
/// `localised`, in English as `english` holds it folded, then a city's
/// country's and its state's in the reader's language -- that holds every
/// word of `pattern`: which name, the match, and the name in the reader's
/// language.
fn matched(
    pattern: &Pattern,
    place: &Place,
    english: &Candidate,
    localised: &dyn Fn(&Name) -> String,
) -> Option<(Source, Match, String)> {
    let name = localised(&place.name);
    let (source, matched) = pattern
        .contained(&Candidate::new(&name))
        .map(|matched| (Source::Local, matched))
        .or_else(|| {
            pattern
                .contained(english)
                .map(|matched| (Source::English, matched))
        })
        .or_else(|| {
            place
                .country
                .filter(|_| place.kind == Kind::City)
                .and_then(|country| pattern.contained(&Candidate::new(&localised(&country))))
                .map(|matched| (Source::Country, matched))
        })
        .or_else(|| {
            place
                .state
                .filter(|_| place.kind == Kind::City)
                .and_then(|state| pattern.contained(&Candidate::new(&localised(&state))))
                .map(|matched| (Source::State, matched))
        })?;
    Some((source, matched, name))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use crate::{COLUMNS, Name, Table};

    /// The test's table: a few cities and a named zone.
    fn table() -> Table {
        let text = format!(
            "{}\n\
             GB/London\tcity\tLondon\t\t\t\tUnited Kingdom\t\tGB\tEurope/London\t51.5\t-0.1\n\
             ZA/East London\tcity\tEast London\t\t\t\tSouth Africa\t\tZA\tAfrica/Johannesburg\t-33\t27.9\n\
             ES/Barcelona\tcity\tBarcelona\t\t\t\tSpain\t\tES\tEurope/Madrid\t41.4\t2.2\n\
             GB/Londonderry\tcity\tLondonderry\t\t\t\tUnited Kingdom\t\tGB\tEurope/London\t55.0\t-7.3\n\
             DE/Cologne\tcity\tCologne\t\t\t\tGermany\t\tDE\tEurope/Berlin\t50.9\t7.0\n\
             DE/Bonn\tcity\tBonn\t\t\t\tGermany\t\tDE\tEurope/Berlin\t50.7\t7.1\n\
             US/New York\tcity\tNew York\t\t\t\tUnited States\t\tUS\tAmerica/New_York\t40.7\t-74.0\n\
             US/Oregon/Portland\tcity\tPortland\t\tOregon\t\tUnited States\t\tUS\tAmerica/Los_Angeles\t45.5\t-122.7\n\
             KR/Seoul\tcity\tSeoul\t\t\t\tSouth Korea\t\tKR\tAsia/Seoul\t37.6\t127.0\n\
             @AoE\tnamed-zone\tAnywhere on Earth (AoE)\t\t\t\t\t\t\tEtc/GMT+12\t\t",
            COLUMNS.join("\t")
        );
        let read = Table::read(Box::leak(text.into_boxed_str()));
        let Ok(table) = read else {
            panic!("the test's table reads");
        };
        table
    }

    /// A reader of German: two names translated.
    fn german(name: &Name) -> String {
        match name.english {
            "Cologne" => "K\u{f6}ln".to_owned(),
            "Germany" => "Deutschland".to_owned(),
            other => other.to_owned(),
        }
    }

    /// The identifiers a search of the test's table finds.
    fn found(table: &Table, query: &str, limit: usize) -> Vec<&'static str> {
        table
            .search(query, &german, limit)
            .into_iter()
            .map(|place| place.identifier)
            .collect()
    }

    #[test]
    fn a_search_ranks_the_name_s_start_then_a_word_s_then_its_inside() {
        let table = table();
        assert_eq!(
            found(&table, "Lon", 12),
            [
                "GB/London",
                "GB/Londonderry",
                "ZA/East London",
                "ES/Barcelona"
            ],
            "the shorter of two names that start with it first"
        );
        assert_eq!(found(&table, "lon", 2), ["GB/London", "GB/Londonderry"]);
    }

    #[test]
    fn the_reader_s_name_then_the_english_then_the_country_is_searched() {
        let table = table();
        assert_eq!(
            found(&table, "koln", 12),
            ["DE/Cologne"],
            "the reader's name, folded"
        );
        assert_eq!(
            found(&table, "colog", 12),
            ["DE/Cologne"],
            "the English name"
        );
        assert_eq!(
            found(&table, "deutsch", 12),
            ["DE/Bonn", "DE/Cologne"],
            "by the country, then by name"
        );
        assert_eq!(found(&table, "earth", 12), ["@AoE"]);
    }

    #[test]
    fn a_city_s_state_is_searched_after_its_names_and_its_country() {
        let table = table();
        assert_eq!(
            found(&table, "oregon", 12),
            ["US/Oregon/Portland"],
            "by its state"
        );
        // "ore" begins Oregon, Portland's state, and is inside South Korea,
        // Seoul's country: the match's rank alone would put Portland first.
        assert_eq!(
            found(&table, "ore", 12),
            ["KR/Seoul", "US/Oregon/Portland"],
            "the country before the state"
        );
    }

    #[test]
    fn every_word_of_a_query_must_be_in_one_name() {
        let table = table();
        assert_eq!(found(&table, "york new", 12), ["US/New York"]);
        assert_eq!(found(&table, "new  YORK", 12), ["US/New York"]);
        assert_eq!(found(&table, "new london", 12), [] as [&str; 0]);
    }

    /// The identifiers of `identifiers` that `query` matches in the test's
    /// table.
    fn matching(table: &Table, identifiers: &[&str], query: &str) -> Vec<&'static str> {
        let identifiers: Vec<String> = identifiers.iter().map(|&id| id.to_owned()).collect();
        table
            .matching(&identifiers, query, &german)
            .into_iter()
            .map(|place| place.identifier)
            .collect()
    }

    #[test]
    fn a_search_within_places_keeps_their_order_and_judges_each_by_every_name() {
        let table = table();
        let given = [
            "DE/Cologne",
            "US/Oregon/Portland",
            "GB/London",
            "DE/Bonn",
            "@AoE",
        ];
        assert_eq!(matching(&table, &given, "koln"), ["DE/Cologne"], "reader's");
        assert_eq!(matching(&table, &given, "colog"), ["DE/Cologne"], "English");
        assert_eq!(
            matching(&table, &given, "deutsch"),
            ["DE/Cologne", "DE/Bonn"],
            "by the country, in the order given, not the search's"
        );
        assert_eq!(matching(&table, &given, "oregon"), ["US/Oregon/Portland"]);
        assert_eq!(matching(&table, &given, "earth"), ["@AoE"]);
        assert_eq!(matching(&table, &given, "o"), given, "all, in order");
        assert_eq!(matching(&table, &given, "seoul"), [] as [&str; 0]);
    }

    #[test]
    fn a_search_within_places_leaves_out_an_unknown_one_and_needs_a_word() {
        let table = table();
        assert_eq!(
            matching(&table, &["XX/Nowhere", "GB/London", "GB/London"], "lon"),
            ["GB/London", "GB/London"],
            "each given place once per mention"
        );
        assert_eq!(matching(&table, &["GB/London"], " "), [] as [&str; 0]);
        assert_eq!(matching(&table, &[], "lon"), [] as [&str; 0]);
        let padded = format!("London{}", " ".repeat(10_000));
        assert_eq!(matching(&table, &["GB/London"], &padded), ["GB/London"]);
        let long = format!("{}London", " ".repeat(10_000));
        assert_eq!(matching(&table, &["GB/London"], &long), [] as [&str; 0]);
    }

    /// A generated place: a city or a named zone, its name, its state and
    /// its country.
    type Row = (bool, String, Option<String>, Option<String>);

    /// A table of `rows`, the `n`th named `XX/n`.
    fn generated(rows: &[Row]) -> Table {
        let lines: Vec<String> = std::iter::once(COLUMNS.join("\t"))
            .chain(
                rows.iter()
                    .enumerate()
                    .map(|(n, (city, name, state, country))| {
                        let kind = if *city { "city" } else { "named-zone" };
                        let state = state.as_deref().unwrap_or_default();
                        let country = country.as_deref().unwrap_or_default();
                        format!("XX/{n}\t{kind}\t{name}\t\t{state}\t\t{country}\t\t\tEtc/UTC\t\t")
                    }),
            )
            .collect();
        let text = lines.join("\n").leak();
        Table::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// A name as written.
    fn written(name: &Name) -> String {
        name.english.to_owned()
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Technique: property (any table of a few places, any query of
        /// one or two words, any list of its identifiers, in any order,
        /// with one it does not hold). Oracle: specification (a place
        /// matches where one of its names -- a named zone's own alone --
        /// holds every word of the query; lower-case ASCII, so the
        /// matching's folding is containment), in the order given.
        #[test]
        fn a_search_within_places_of_any_table_keeps_those_that_match(
            rows in proptest::collection::vec(
                (
                    proptest::bool::ANY,
                    "[a-c]{1,3}( [a-c]{1,2})?",
                    proptest::option::of("[a-c]{1,3}"),
                    proptest::option::of("[a-c]{1,3}"),
                ),
                1..8,
            ),
            query in "[a-c]{1,2}( [a-c]{1,2})?",
            order in proptest::collection::vec(0_usize..9, 0..12),
        ) {
            let table = generated(&rows);
            let identifiers: Vec<String> = order.iter().map(|n| format!("XX/{n}")).collect();
            let kept: Vec<&str> = table
                .matching(&identifiers, &query, &written)
                .into_iter()
                .map(|place| place.identifier)
                .collect();
            let holds = |name: &str| query.split(' ').all(|word| name.contains(word));
            let expected: Vec<&str> = order
                .iter()
                .filter_map(|&n| rows.get(n).map(|row| (n, row)))
                .filter(|(_, (city, name, state, country))| {
                    holds(name)
                        || (*city
                            && (state.as_deref().is_some_and(holds)
                                || country.as_deref().is_some_and(holds)))
                })
                .filter_map(|(n, _)| table.places().get(n).map(|place| place.identifier))
                .collect();
            prop_assert_eq!(kept, expected);
        }
    }

    #[test]
    fn a_query_with_no_word_finds_nothing_and_a_long_one_is_cut() {
        let table = table();
        assert_eq!(found(&table, "   ", 12), [] as [&str; 0]);
        assert_eq!(found(&table, "", 12), [] as [&str; 0]);
        let long = "l".repeat(10_000);
        assert_eq!(found(&table, &long, 12), [] as [&str; 0]);
        // Cut to its first characters, a long query of one place's name
        // still finds it.
        let padded = format!("London{}", " ".repeat(10_000));
        assert_eq!(found(&table, &padded, 1), ["GB/London"]);
    }
}
