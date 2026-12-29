// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/search-provider.vala`; ported to Rust over the one table of
//! places, a query in words or naming a zone.
//!
//! What the shell's search asks of the Clocks (decision 0262; the owner,
//! 2026-12-20 ~23:42: "Clocks provides times and zones"): the places whose
//! time a query asks for, from the one table of places
//! ([`atomos_places::Table`], decision 0206) -- never a second list.
//!
//! GNOME Clocks' `src/search-provider.vala` matched a query against
//! libgweather's cities alone. Here a query may also ask in words --
//! "time in Berlin", "Berlin time" -- and name a zone: the words that
//! only say what is asked (the Clocks' search keywords, such as "time",
//! and the word that joins a time to its place, "in") are set aside, in
//! English and in the person's language, and the rest is the place's name
//! as the table's search reads it; a zone of the tz database written out
//! (`Europe/Berlin`) is the city it stands for. A query of such words
//! alone asks for no place, and finds none.
//!
//! As upstream's, a narrower query -- the shell's next keystroke --
//! judges only the places the wider one found ([`narrowed`]), by the same
//! rule, and keeps every one that still matches. The whole table is read
//! again only where the wider query found no place (a new search, as
//! upstream's) or the terms are a written-out zone (its city looked up
//! among every place).

use atomos_matching::folded;
use atomos_places::{Name, Place, SEARCH_LIMIT, Table};

/// The words of a query that only say what is asked, folded: the Clocks'
/// search keywords and the joining words, each list in English and in
/// the person's language.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Asking {
    /// The words, folded.
    words: Vec<String>,
}

impl Asking {
    /// The words of `lists`: each a list of keywords as a desktop entry
    /// writes them (`time;world clock;`) or a single word, parted at
    /// semicolons and white space, folded by the desktop's one folding.
    #[must_use]
    pub fn of(lists: &[&str]) -> Self {
        let mut words: Vec<String> = lists
            .iter()
            .flat_map(|list| list.split(|c: char| c == ';' || c.is_whitespace()))
            .filter(|word| !word.is_empty())
            .map(folded)
            .collect();
        words.sort();
        words.dedup();
        Self { words }
    }

    /// Whether `term` is one of the words.
    #[must_use]
    pub fn says(&self, term: &str) -> bool {
        self.words.binary_search(&folded(term)).is_ok()
    }
}

/// What `terms` ask for.
enum Asked<'t> {
    /// The city a written-out zone of the tz database stands for, where
    /// `terms` are one such zone.
    Zone(&'t Place),
    /// The terms that are not words of the asking, joined by spaces: the
    /// query the table's search reads.
    Named(String),
}

impl<'t> Asked<'t> {
    /// What `terms` ask for of `table`, the words of `asking` set aside.
    fn of(table: &'t Table, terms: &[String], asking: &Asking) -> Self {
        if let [term] = terms
            && term.contains('/')
            && let Some(city) = table.of_zone(term)
        {
            return Self::Zone(city);
        }
        let named: Vec<&str> = terms
            .iter()
            .map(String::as_str)
            .filter(|term| !asking.says(term))
            .collect();
        Self::Named(named.join(" "))
    }
}

/// The places whose time `terms` ask for, best first, [`SEARCH_LIMIT`] at
/// most: the city a written-out zone of the tz database stands for, where
/// `terms` are one such zone; otherwise the table's search over the terms
/// that are not words of `asking`, the names read in the person's language
/// by `localised`. Nothing where every term is a word of `asking`.
#[must_use]
pub fn found<'a>(
    table: &'a Table,
    terms: &[String],
    asking: &Asking,
    localised: &dyn Fn(&Name) -> String,
) -> Vec<&'a Place> {
    match Asked::of(table, terms, asking) {
        Asked::Zone(city) => vec![city],
        Asked::Named(named) => table.search(&named, localised, SEARCH_LIMIT),
    }
}

/// The places of a wider search's results, `previous` -- each by its
/// identifier, one the table does not hold left out -- that the narrower
/// `terms` ask for by the rule of [`found`], in their order
/// (`GetSubsearchResultSet`): only those places are judged by the names,
/// and every one the narrower terms still ask for is kept, however far
/// down the table's search would rank it. The whole table is read only
/// where `previous` is empty, which is answered as [`found`] answers
/// `terms` (a new search), or where `terms` are a written-out zone, whose
/// city is looked up among every place and kept where `previous` holds
/// it. So does GNOME
/// Clocks 51.0's `get_subsearch_result_set`
/// (`src/search-provider.vala:122-142`), by its own matching
/// (`location_matches`, each word in the city's or the country's name),
/// where here every word is in one name, as [`found`] matches.
#[must_use]
pub fn narrowed<'a>(
    table: &'a Table,
    previous: &[String],
    terms: &[String],
    asking: &Asking,
    localised: &dyn Fn(&Name) -> String,
) -> Vec<&'a Place> {
    if previous.is_empty() {
        return found(table, terms, asking, localised);
    }
    match Asked::of(table, terms, asking) {
        Asked::Zone(city) => previous
            .iter()
            .filter(|identifier| *identifier == city.identifier)
            .map(|_| city)
            .collect(),
        Asked::Named(named) => table.matching(previous, &named, localised),
    }
}

#[cfg(test)]
mod tests {
    use atomos_places::{Name, Place, SEARCH_LIMIT, Table};
    use proptest::prelude::*;

    use super::{Asking, found, narrowed};

    /// The table, read.
    fn table() -> &'static Table {
        Table::embedded().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// A name in English.
    fn english(name: &Name) -> String {
        name.english.to_owned()
    }

    /// The Clocks' keywords and the joining word, in English.
    fn asking() -> Asking {
        Asking::of(&["time;timer;alarm;world clock;stopwatch;time zone;", "in"])
    }

    /// The identifiers of the places `terms` find.
    fn identifiers(terms: &[&str]) -> Vec<&'static str> {
        let terms: Vec<String> = terms.iter().map(|&term| term.to_owned()).collect();
        found(table(), &terms, &asking(), &english)
            .into_iter()
            .map(|place| place.identifier)
            .collect()
    }

    /// Verifies: R21.6. Technique: partition (a city's name, the same
    /// asked in words before it and after it, a zone written out, a
    /// named zone, words alone, nothing that is a place). Oracle:
    /// specification (libgweather's table, `atomos-places`; the tz
    /// database's names).
    #[test]
    fn a_place_is_found_by_its_name_asked_in_words_or_by_its_zone() {
        let berlin = identifiers(&["berlin"]);
        assert_eq!(berlin.first(), Some(&"DE/Berlin/Berlin"));
        assert_eq!(identifiers(&["time", "in", "berlin"]), berlin);
        assert_eq!(identifiers(&["Berlin", "TIME"]), berlin);
        assert_eq!(identifiers(&["Europe/Berlin"]), ["DE/Berlin/Berlin"]);
        assert_eq!(identifiers(&["America/New_York"]).len(), 1);
        assert!(identifiers(&["utc"]).contains(&"@UTC"));
        assert_eq!(identifiers(&["time", "in"]), Vec::<&str>::new());
        assert_eq!(identifiers(&["world", "clock"]), Vec::<&str>::new());
        assert_eq!(identifiers(&["xqzzyv"]), Vec::<&str>::new());
        assert_eq!(identifiers(&["Etc/Nowhere"]), Vec::<&str>::new());
    }

    /// The identifiers of `places`.
    fn named(places: &[&'static Place]) -> Vec<&'static str> {
        places.iter().map(|place| place.identifier).collect()
    }

    /// `terms` as the shell sends them.
    fn owned(terms: &[&str]) -> Vec<String> {
        terms.iter().map(|&term| term.to_owned()).collect()
    }

    /// The places of `previous` that `terms` narrow to.
    fn kept(previous: &[&str], terms: &[&str]) -> Vec<&'static str> {
        named(&narrowed(
            table(),
            &owned(previous),
            &owned(terms),
            &asking(),
            &english,
        ))
    }

    /// Verifies: R21.6. Technique: state transition (a wider search,
    /// then a narrower one). Oracle: invariant (a subsequence of the
    /// wider's results, in their order).
    #[test]
    fn a_narrower_search_keeps_what_it_still_finds_of_the_wider() {
        let previous = identifiers(&["ber"]);
        assert!(previous.contains(&"DE/Berlin/Berlin"));
        let narrower = kept(&previous, &["berl"]);
        assert!(narrower.contains(&"DE/Berlin/Berlin"));
        let order: Vec<&str> = previous
            .iter()
            .copied()
            .filter(|identifier| narrower.contains(identifier))
            .collect();
        assert_eq!(narrower, order);
        assert_eq!(
            kept(&previous, &["time", "in", "berl"]),
            narrower,
            "the asking words set aside"
        );
        assert_eq!(kept(&previous, &["time"]), Vec::<&str>::new());
    }

    /// Verifies: R21.6. Technique: boundary (the twelve the wider search
    /// showed, of which the narrower search ranks some below its twelfth).
    /// Oracle: specification (GNOME Clocks 51.0's
    /// `get_subsearch_result_set`: every previous result that still
    /// matches is kept).
    #[test]
    fn a_narrower_search_keeps_a_place_ranked_below_its_twelfth() {
        let previous = identifiers(&["Sao", "P"]);
        assert_eq!(previous.len(), SEARCH_LIMIT);
        let campos = "BR/S\u{e3}o Paulo/S\u{e3}o Jos\u{e9} dos Campos";
        assert!(previous.contains(&campos), "{previous:?}");
        assert!(
            !identifiers(&["Sao", "Pa"]).contains(&campos),
            "ranked below the twelfth by the narrower search"
        );
        let narrower = kept(&previous, &["Sao", "Pa"]);
        assert!(narrower.contains(&campos), "{narrower:?}");
    }

    /// Verifies: R21.6. Technique: boundary (no previous results; a
    /// previous identifier the table does not hold; a written-out zone).
    /// Oracle: specification (GNOME Clocks 51.0's
    /// `get_subsearch_result_set` searches anew for an empty list and
    /// leaves out what it cannot read).
    #[test]
    fn a_narrowing_of_nothing_is_a_new_search_and_an_unknown_place_is_left_out() {
        assert_eq!(kept(&[], &["berl"]), identifiers(&["berl"]));
        assert!(kept(&[], &["berl"]).contains(&"DE/Berlin/Berlin"));
        assert_eq!(kept(&[], &["time"]), Vec::<&str>::new());
        assert_eq!(
            kept(&["XX/Nowhere", "DE/Berlin/Berlin"], &["berl"]),
            ["DE/Berlin/Berlin"]
        );
        assert_eq!(
            kept(&["DE/Berlin/Berlin", "DE/Bonn"], &["Europe/Berlin"]),
            ["DE/Berlin/Berlin"]
        );
        assert_eq!(kept(&["DE/Bonn"], &["Europe/Berlin"]), Vec::<&str>::new());
    }

    /// Verifies: R21.6. Technique: partition (a list, a word, folding).
    /// Oracle: specification (a desktop entry's `Keywords`, semicolons).
    #[test]
    fn the_asking_words_are_parted_and_folded() {
        let asking = Asking::of(&["Time;World Clock;", "in", ""]);
        assert!(asking.says("time"));
        assert!(asking.says("TIME"));
        assert!(asking.says("clock"));
        assert!(asking.says("In"));
        assert!(!asking.says("berlin"));
        assert!(!Asking::default().says("time"));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: R21.6. Technique: property. Oracle: relation (words
        /// that only ask change nothing of what a place's name finds).
        #[test]
        fn the_asking_words_change_nothing_of_what_a_name_finds(
            name in "[a-z]{3,8}",
            before in proptest::bool::ANY,
        ) {
            let asked = if before {
                vec!["time", "in", name.as_str()]
            } else {
                vec![name.as_str(), "time"]
            };
            prop_assert_eq!(identifiers(&asked), identifiers(&[name.as_str()]));
        }

        /// Verifies: R21.6. Technique: property (any wider query, any
        /// narrower one that extends it, by letters or by a word, an
        /// asking word among them). Oracle: relation (a previous place is
        /// kept exactly when the table's search without a limit finds it
        /// for the narrower terms, the asking words set aside; nothing else
        /// is kept, in the previous order), the meaning of the
        /// `SearchProvider2` contract's subsearch and of GNOME Clocks
        /// 51.0's `get_subsearch_result_set`. The matching rule itself is
        /// held by `atomos-places`' own tests.
        #[test]
        fn a_narrowing_keeps_exactly_the_previous_places_the_narrower_terms_find(
            wider in "[a-z]{1,3}",
            more in "[a-z]{0,2}( ([a-z]{1,2}|in|time))?",
        ) {
            let previous = identifiers(&[wider.as_str()]);
            let narrower = format!("{wider}{more}");
            let terms: Vec<&str> = narrower.split_whitespace().collect();
            let narrowed = kept(&previous, &terms);
            let named_terms: Vec<&str> = terms
                .iter()
                .copied()
                .filter(|term| !asking().says(term))
                .collect();
            let every = named(&table().search(&named_terms.join(" "), &english, usize::MAX));
            let expected: Vec<&str> = if previous.is_empty() {
                identifiers(&terms)
            } else {
                previous
                    .iter()
                    .copied()
                    .filter(|identifier| every.contains(identifier))
                    .collect()
            };
            prop_assert_eq!(narrowed, expected);
        }
    }
}
