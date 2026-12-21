// SPDX-License-Identifier: GPL-3.0-or-later

//! The search of the panels, held to upstream's filter row by row
//! (`tests/fixtures/search/rows.tsv`): each query finds exactly the panels
//! the row names, by their English texts, in the sidebar's order.

use atomos_system_settings_model::panel::{self, ALL, Searched};

/// Every panel's English texts, as the search reads them.
fn english() -> Vec<Searched> {
    ALL.iter()
        .map(|&panel| Searched {
            panel,
            title: panel.title().identifier.to_owned(),
            description: panel.description().identifier.to_owned(),
            keywords: panel.keywords().identifier.to_owned(),
        })
        .collect()
}

/// The rows of the table: the query and the words of the panels found.
fn rows() -> Vec<(String, Vec<String>)> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/search/rows.tsv"
    );
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("{path}: {}", atomos_journal::said(&error)));
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let mut fields = line.split('\t');
            let query = fields
                .next()
                .unwrap_or_else(|| panic!("{line}: no query"))
                .to_owned();
            let found = fields.next().unwrap_or_else(|| panic!("{line}: no panels"));
            assert!(fields.next().is_some(), "{line}: a row says what it holds");
            let words = if found == "-" {
                Vec::new()
            } else {
                found.split(',').map(str::to_owned).collect()
            };
            (query, words)
        })
        .collect()
}

#[test]
fn every_row_of_the_search_finds_its_panels() {
    let searched = english();
    let rows = rows();
    assert_eq!(rows.len(), 10, "the table has its rows");
    for (query, words) in rows {
        let found: Vec<&str> = searched
            .iter()
            .filter(|texts| panel::matches(texts, &query))
            .map(|texts| texts.panel.word())
            .collect();
        assert_eq!(found, words, "{query:?}");
    }
}
