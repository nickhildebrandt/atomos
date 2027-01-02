// SPDX-License-Identifier: Apache-2.0

//! The cards a page shows -- `{{#card <name>}}` -- drawn in from the one
//! text each card is (`atomos_status::card`), which its paper says too:
//! the page and the card cannot differ, as neither is written twice
//! (roadmap M18.28). An entry the card marks as not built yet names a row
//! of the roadmap that still carries it, as a page's `awaiting` does.

use std::collections::BTreeSet;
use std::path::Path;

use atomos_status::card::{COLD_START, Card, Standing};

use super::{directives, pages};
use crate::site::Roadmap;

/// Every card a page may show.
const CARDS: [Card; 1] = [COLD_START];

/// The page `content`, at `page` beneath `src/`, with each line
/// `{{#card <name>}}` made the card of that name; and every name that is
/// no card, that the page names twice (`directives::replaced`), or whose
/// card marks an entry as not built yet by a row of `rows` that no longer
/// carries it.
pub(super) fn inline(page: &Path, content: &str, rows: &Roadmap) -> (String, Vec<String>) {
    drawn(page, content, rows, &CARDS)
}

/// [`inline`], of the cards `cards`.
fn drawn(page: &Path, content: &str, rows: &Roadmap, cards: &[Card]) -> (String, Vec<String>) {
    directives::replaced(
        &page.display().to_string(),
        content,
        "card",
        &mut BTreeSet::new(),
        |name| {
            let Some(card) = cards.iter().find(|card| card.name == name) else {
                let names: Vec<&str> = cards.iter().map(|card| card.name).collect();
                return Err(vec![format!(
                    "{name} is no card: the cards are {}",
                    names.join(", ")
                )]);
            };
            let faults = unbuilt(card, rows);
            if faults.is_empty() {
                Ok(card.markdown())
            } else {
                Err(faults)
            }
        },
    )
}

/// Every entry of `card` marked as not built yet by a row of `rows` that
/// no longer carries it, a line each.
fn unbuilt(card: &Card, rows: &Roadmap) -> Vec<String> {
    card.parts
        .iter()
        .flat_map(|part| part.body.entries())
        .filter_map(|entry| match entry.standing {
            Standing::Awaits(Some(row)) => pages::unbuilt(rows, row).map(|why| {
                format!(
                    "the card {} marks \"{}\" as not built yet by {row}, which {why}: say it \
                     as it is now in atomos_status::card",
                    card.name, entry.name
                )
            }),
            Standing::Awaits(None) | Standing::Built => None,
        })
        .collect()
}

/// Every card's words, as a page Vale reads: its title, then the card as
/// the page shows it.
pub(super) fn worded() -> String {
    CARDS
        .iter()
        .map(|card| format!("# {}\n\n{}", card.title, card.markdown()))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_status::card::{Body, COLD_START, Card, Entry, Part, Standing};

    use super::{drawn, inline, worded};
    use crate::site::{Roadmap, roadmap};

    /// The page "When everything was off", beneath `src/`: the one that
    /// shows the cold-start card and explains it.
    const COLD_START_PAGE: &str = "concepts/when-everything-was-off.md";

    /// The roadmap of the workspace, as the build reads it.
    fn the_roadmap() -> Roadmap {
        let at = Path::new(crate::manual::SOURCE)
            .join("..")
            .join(atomos_roadmap::DIRECTORY);
        roadmap(
            &atomos_roadmap::Files::read(&at)
                .expect("the roadmap is there")
                .roadmap(),
        )
    }

    /// The roadmap of a milestone's page of `rows` and the ledger `done`.
    fn paged(rows: &str, done: &str) -> Roadmap {
        roadmap(&atomos_roadmap::Roadmap::new([
            ("docs/planning/roadmap/M1.md", rows),
            (atomos_roadmap::DONE, done),
        ]))
    }

    /// Verifies: REQ-STATUS-33. Technique: partition. Oracle: specification.
    #[test]
    fn a_page_shows_the_card_it_names_as_the_card_says_it_and_no_other() {
        let (page, faults) = inline(
            Path::new("guides/x.md"),
            "# A page\n\n## The card\n\n{{#card cold-start}}\n\n{{#card lost}}\n",
            &the_roadmap(),
        );
        assert_eq!(
            page,
            format!("# A page\n\n## The card\n\n{}\n", COLD_START.markdown())
        );
        assert_eq!(
            faults,
            ["guides/x.md: lost is no card: the cards are cold-start"]
        );
    }

    /// Verifies: REQ-STATUS-34. Technique: partition. Oracle: specification.
    #[test]
    fn a_card_marking_an_entry_by_a_row_that_no_longer_carries_it_is_refused() {
        // A card of three entries marked by a row, on a roadmap where M1.1
        // is done, M1.2 carries its share still and M1.3 is no row: the two
        // marks the roadmap no longer carries are named, and the card is
        // not drawn in.
        const MARKED: Card = Card {
            name: "marked",
            title: "A marked card",
            lead: "It holds no secret.",
            parts: &[Part {
                heading: "In order",
                body: Body::Steps(&[
                    Entry {
                        name: "Done",
                        text: "Done.",
                        standing: Standing::Awaits(Some("M1.1")),
                    },
                    Entry {
                        name: "Under way",
                        text: "Under way.",
                        standing: Standing::Awaits(Some("M1.2")),
                    },
                    Entry {
                        name: "Gone",
                        text: "Gone.",
                        standing: Standing::Awaits(Some("M1.3")),
                    },
                ]),
            }],
        };
        let rows = paged(
            "| M1.1 | Done | 1 | Q-1 |\n| M1.2 | Under way | 1 | Q-1 |\n",
            "M1.1\t100\nM1.2\t50\n",
        );
        let (page, faults) = drawn(Path::new("x.md"), "{{#card marked}}\n", &rows, &[MARKED]);
        assert_eq!(page, "");
        assert_eq!(
            faults,
            [
                "x.md: the card marked marks \"Done\" as not built yet by M1.1, which is done: \
                 say it as it is now in atomos_status::card",
                "x.md: the card marked marks \"Gone\" as not built yet by M1.3, which is no row \
                 of the roadmap: say it as it is now in atomos_status::card",
            ]
        );
        let (page, faults) = drawn(
            Path::new("x.md"),
            "{{#card marked}}\n",
            &paged(
                "| M1.1 | Done | 1 | Q-1 |\n| M1.2 | Under way | 1 | Q-1 |\n\
                 | M1.3 | Gone | 1 | Q-1 |\n",
                "M1.1\t50\nM1.2\t50\nM1.3\t50\n",
            ),
            &[MARKED],
        );
        assert!(faults.is_empty(), "{faults:?}");
        assert_eq!(page, MARKED.markdown());
    }

    /// Verifies: REQ-STATUS-33. Technique: partition. Oracle: specification.
    #[test]
    fn the_manual_s_page_when_everything_was_off_shows_the_cold_start_card_once() {
        // Oracle: the brief's test "the card's text equals the manual
        // page's" -- the page as written holds the card's line once, and as
        // built holds the card's text whole, and its line no more.
        let at = Path::new(crate::manual::SOURCE)
            .join("src")
            .join(COLD_START_PAGE);
        let written = std::fs::read_to_string(&at).expect("the page is there");
        assert_eq!(
            written.matches("{{#card cold-start}}\n").count(),
            1,
            "{}",
            at.display()
        );
        let (built, faults) = inline(Path::new(COLD_START_PAGE), &written, &the_roadmap());
        assert!(faults.is_empty(), "{faults:?}");
        assert!(built.contains(&COLD_START.markdown()));
        assert!(!built.contains("{{#card"));
    }

    /// Verifies: REQ-STATUS-33. Technique: partition. Oracle: specification.
    #[test]
    fn vale_reads_each_card_under_its_title() {
        assert_eq!(
            worded(),
            format!("# {}\n\n{}", COLD_START.title, COLD_START.markdown())
        );
    }
}
