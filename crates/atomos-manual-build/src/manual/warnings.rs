// SPDX-License-Identifier: Apache-2.0

//! The warnings' reference: a page for every identifier of the one
//! catalogue -- each finding a command raises, each check a running machine
//! judges itself by, and each identifier no longer raised -- at an address
//! made from the identifier, `reference/warnings/<id>.md`, and the
//! catalogue's tables at the end of the chapter they are put under (roadmap
//! M14.8). Every page is written by the catalogue's one writer,
//! `atomos_catalogue::page`, from the same entry the repository's
//! `docs/warnings/` holds: one text, never written twice.

use std::collections::BTreeMap;

use atomos_catalogue::Entry;
use atomos_catalogue::page::{self, Place};
use atomos_config::warnings::{self, REMOVED};

use super::commands::Generated;

/// Every finding a command raises.
fn findings() -> Vec<&'static Entry> {
    warnings::catalogue().collect()
}

/// Every identifier's page, by its path in the book, each directly under
/// the chapter, in the order of the catalogue's table.
pub(super) fn pages() -> BTreeMap<String, Generated> {
    let entries = warnings::every().map(|entry| (entry.id, page::page(entry, Place::Manual)));
    let retired = REMOVED
        .iter()
        .map(|(id, why)| (*id, page::retired(id, why, Place::Manual)));
    entries
        .chain(retired)
        .map(|(id, content)| {
            (
                path(id),
                Generated {
                    title: id.to_owned(),
                    content,
                    under: None,
                },
            )
        })
        .collect()
}

/// What the chapter ends with: the catalogue's tables, each identifier
/// linked to its page, and the checks' part with the one table of
/// thresholds.
pub(super) fn tables() -> String {
    format!(
        "\n{}\n{}",
        page::catalogue(&findings(), REMOVED, Place::Manual),
        page::checks(Place::Manual)
    )
}

/// The path of the page of the identifier `id` in the book.
fn path(id: &str) -> String {
    format!("reference/warnings/{id}.md")
}

#[cfg(test)]
mod tests {
    use super::{pages, tables};

    /// Verifies: REQ-OBSERVE-376. Technique: exhaustive. Oracle:
    /// specification -- a page for every identifier of the catalogue, at
    /// the address made from it, and every page linked from the chapter.
    #[test]
    fn every_identifier_has_its_page_and_the_chapter_links_each() {
        let pages = pages();
        let tables = tables();
        let every: Vec<&str> = atomos_config::warnings::identifiers().collect();
        assert_eq!(pages.len(), every.len());
        for id in every {
            let page = &pages[&format!("reference/warnings/{id}.md")];
            assert_eq!(page.title, id);
            // Headed as the sidebar names it (§8a).
            assert!(page.content.starts_with(&format!("# `{id}`\n")), "{id}");
            assert!(page.under.is_none());
            assert!(
                tables.contains(&format!("(warnings/{id}.md)")),
                "the chapter links {id}"
            );
        }
        for section in [
            "## The catalogue",
            "## Raised no more",
            "## The runtime catalogue",
            "## The table of thresholds",
        ] {
            assert!(tables.contains(section), "{section}");
        }
    }
}
