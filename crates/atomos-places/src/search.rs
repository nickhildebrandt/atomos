// SPDX-License-Identifier: GPL-3.0-or-later

//! The search for a place: GNOME Clocks'
//! `World.LocationDialog.query_locations`
//! (`src/world-location-dialog.vala:107-185`), ranked and folded.
//!
//! Upstream walked libgweather's tree and kept the first twelve cities, in
//! the tree's order, whose name or country contained the text: "Lon" need
//! not find London (issue 146, F9). It folded only the English name to
//! ASCII, so "Sao Paulo" did not find the city written with a tilde (issue
//! 192, F10). Here the
//! text and every name are folded alike ([`folded`]), each place is ranked
//! by how its name matches -- the name in the reader's language starting
//! with the text, a word of it starting with it, containing it; then the
//! English name the same three ways; then the country's name containing it
//! -- and the best are taken. A named zone matches by its name alone, as
//! upstream's did. Ties go by the folded name in the reader's language, then
//! by the identifier, so the order is the same for every run.

use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;

use super::{Kind, Name, Place, QUERY_LIMIT, Table};

/// A text folded for comparing: decomposed (Unicode's canonical
/// decomposition, NFD), its combining marks removed, and lower case --
/// folded again after the lower case, whose letters may decompose too.
/// `"S\u{e3}o Paulo"` folds to `"sao paulo"`, `"\u{130}stanbul"` to
/// `"istanbul"`.
#[must_use]
pub fn folded(text: &str) -> String {
    let lower: String = text
        .nfd()
        .filter(|character| !is_combining_mark(*character))
        .flat_map(char::to_lowercase)
        .collect();
    lower
        .nfd()
        .filter(|character| !is_combining_mark(*character))
        .collect()
}

/// How well a folded name matches a folded query: 0 where it starts with
/// it, 1 where a word of it does, 2 where it contains it.
fn tier(name: &str, query: &str) -> Option<u8> {
    if name.starts_with(query) {
        Some(0)
    } else if name
        .split(|character: char| !character.is_alphanumeric())
        .any(|word| word.starts_with(query))
    {
        Some(1)
    } else if name.contains(query) {
        Some(2)
    } else {
        None
    }
}

impl Table {
    /// The places whose names match `query`, best first, `limit` at most;
    /// nothing for a query that folds to nothing. `localised` gives a name
    /// in the reader's language, as libgweather's catalogue translates it
    /// ([`super::DOMAIN`]). The query is cut to [`QUERY_LIMIT`] characters
    /// and trimmed.
    #[must_use]
    pub fn search(
        &self,
        query: &str,
        localised: &dyn Fn(&Name) -> String,
        limit: usize,
    ) -> Vec<&Place> {
        let cut: String = query.chars().take(QUERY_LIMIT).collect();
        let query = folded(&cut);
        let query = query.trim();
        if query.is_empty() {
            return Vec::new();
        }
        let english = self.english.get_or_init(|| {
            self.places()
                .iter()
                .map(|place| folded(place.name.english))
                .collect()
        });
        let mut found: Vec<(u8, String, &Place)> = self
            .places()
            .iter()
            .zip(english)
            .filter_map(|(place, english)| {
                let name = folded(&localised(&place.name));
                let rank = tier(&name, query)
                    .or_else(|| tier(english, query).map(|rank| rank + 3))
                    .or_else(|| {
                        place
                            .country
                            .filter(|_| place.kind == Kind::City)
                            .filter(|country| folded(&localised(country)).contains(query))
                            .map(|_| 6)
                    })?;
                Some((rank, name, place))
            })
            .collect();
        found.sort_by(|a, b| (a.0, &a.1, a.2.identifier).cmp(&(b.0, &b.1, b.2.identifier)));
        found
            .into_iter()
            .take(limit)
            .map(|(_, _, place)| place)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{folded, tier};
    use crate::{COLUMNS, Name, Table};

    #[test]
    fn folding_removes_marks_and_case() {
        assert_eq!(folded("S\u{e3}o Paulo"), "sao paulo");
        assert_eq!(folded("\u{130}stanbul"), "istanbul");
        assert_eq!(folded("Z\u{fc}RICH"), "zurich");
        assert_eq!(folded(""), "");
    }

    #[test]
    fn tiers_rank_start_word_and_inside() {
        assert_eq!(tier("london", "lon"), Some(0));
        assert_eq!(tier("east london", "lon"), Some(1));
        assert_eq!(tier("barcelona", "lon"), Some(2));
        assert_eq!(tier("paris", "lon"), None);
    }

    #[test]
    fn a_search_ranks_and_bounds_its_places() {
        let text = format!(
            "{}\n\
             GB/London\tcity\tLondon\t\t\t\tUnited Kingdom\t\tGB\tEurope/London\t51.5\t-0.1\n\
             ZA/East London\tcity\tEast London\t\t\t\tSouth Africa\t\tZA\tAfrica/Johannesburg\t-33\t27.9\n\
             ES/Barcelona\tcity\tBarcelona\t\t\t\tSpain\t\tES\tEurope/Madrid\t41.4\t2.2\n\
             DE/Cologne\tcity\tCologne\t\t\t\tGermany\t\tDE\tEurope/Berlin\t50.9\t7.0\n\
             DE/Bonn\tcity\tBonn\t\t\t\tGermany\t\tDE\tEurope/Berlin\t50.7\t7.1\n\
             @AoE\tnamed-zone\tAnywhere on Earth (AoE)\t\t\t\t\t\t\tEtc/GMT+12\t\t",
            COLUMNS.join("\t")
        );
        let read = Table::read(Box::leak(text.into_boxed_str()));
        let Ok(table) = read else {
            panic!("the test's table reads");
        };
        let german = |name: &Name| match name.english {
            "Cologne" => "K\u{f6}ln".to_owned(),
            "Germany" => "Deutschland".to_owned(),
            other => other.to_owned(),
        };
        let found = |query: &str, limit: usize| -> Vec<&str> {
            table
                .search(query, &german, limit)
                .into_iter()
                .map(|place| place.identifier)
                .collect()
        };
        assert_eq!(
            found("Lon", 12),
            ["GB/London", "ZA/East London", "ES/Barcelona"]
        );
        assert_eq!(found("lon", 2), ["GB/London", "ZA/East London"]);
        assert_eq!(
            found("koln", 12),
            ["DE/Cologne"],
            "the reader's name, folded"
        );
        assert_eq!(found("colog", 12), ["DE/Cologne"], "the English name");
        assert_eq!(
            found("deutsch", 12),
            ["DE/Bonn", "DE/Cologne"],
            "by the country, then by name"
        );
        assert_eq!(found("earth", 12), ["@AoE"]);
        assert_eq!(found("   ", 12), [] as [&str; 0]);
        assert_eq!(found("", 12), [] as [&str; 0]);
        let long = "l".repeat(10_000);
        assert_eq!(found(&long, 12), [] as [&str; 0]);
    }
}
