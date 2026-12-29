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
//! did. Ties
//! go by the folded name in the reader's language, then by the identifier,
//! so the order is the same for every run.

use std::cmp::Reverse;

use atomos_matching::{Candidate, Pattern, Rank, folded};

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
        let cut: String = query.chars().take(QUERY_LIMIT).collect();
        let Some(pattern) = Pattern::new(&cut) else {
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
                            .and_then(|country| {
                                pattern.contained(&Candidate::new(&localised(&country)))
                            })
                            .map(|matched| (Source::Country, matched))
                    })
                    .or_else(|| {
                        place
                            .state
                            .filter(|_| place.kind == Kind::City)
                            .and_then(|state| {
                                pattern.contained(&Candidate::new(&localised(&state)))
                            })
                            .map(|matched| (Source::State, matched))
                    })?;
                Some((source, Reverse(matched.rank()), folded(&name), place))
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
}

#[cfg(test)]
mod tests {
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
