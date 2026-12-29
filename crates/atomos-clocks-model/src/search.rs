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
    if let [term] = terms
        && term.contains('/')
        && let Some(city) = table.of_zone(term)
    {
        return vec![city];
    }
    let named: Vec<&str> = terms
        .iter()
        .map(String::as_str)
        .filter(|term| !asking.says(term))
        .collect();
    table.search(&named.join(" "), localised, SEARCH_LIMIT)
}

/// The places of a wider search's results, `previous` -- each by its
/// identifier -- that the narrower `terms` still find, in their order
/// (`GetSubsearchResultSet`): a narrower query finds nothing the wider did
/// not.
#[must_use]
pub fn narrowed<'a>(
    table: &'a Table,
    previous: &[String],
    terms: &[String],
    asking: &Asking,
    localised: &dyn Fn(&Name) -> String,
) -> Vec<&'a Place> {
    let found = found(table, terms, asking, localised);
    previous
        .iter()
        .filter_map(|identifier| {
            found
                .iter()
                .find(|place| place.identifier == identifier)
                .copied()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_places::{Name, Table};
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

    /// Verifies: R21.6. Technique: state transition (a wider search,
    /// then a narrower one). Oracle: invariant (a subset of the wider's
    /// results, in their order).
    #[test]
    fn a_narrower_search_keeps_what_it_still_finds_of_the_wider() {
        let previous: Vec<String> = identifiers(&["ber"])
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert!(previous.contains(&"DE/Berlin/Berlin".to_owned()));
        let narrower = narrowed(
            table(),
            &previous,
            &["berl".to_owned()],
            &asking(),
            &english,
        );
        let kept: Vec<&str> = narrower.iter().map(|place| place.identifier).collect();
        assert_ne!(kept, Vec::<&str>::new());
        let order: Vec<&str> = previous
            .iter()
            .map(String::as_str)
            .filter(|identifier| kept.contains(identifier))
            .collect();
        assert_eq!(kept, order);
        assert!(kept.contains(&"DE/Berlin/Berlin"));
        assert_eq!(
            narrowed(table(), &[], &["berl".to_owned()], &asking(), &english),
            Vec::<&atomos_places::Place>::new()
        );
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
    }
}
