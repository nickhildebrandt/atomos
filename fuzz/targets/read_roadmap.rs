// SPDX-License-Identifier: Apache-2.0

//! The roadmap, the pages of `docs/planning/roadmap/`, as its one reader
//! reads them (`atomos-roadmap`, REQ-CI-6096) for the repository's rules
//! and the manual's build: its rows, each milestone row's share done as its
//! ledger says it, the rows its table of what was dropped or changed names,
//! and its milestones' headings (§7: every parser boundary). The input is
//! cut into three pages at its first two NUL bytes: a milestone's page, the
//! table's page and the ledger of the shares done.
//!
//! The reader answers, never panics, and stops: every row it gives is an id
//! at a line of its page, in the order of the pages and of their lines, its
//! page the one it came from -- the milestone's for a row of the
//! milestones, the table's for a row of the table; every share it gives is
//! a milestone row's, a whole per cent from 0 to 100, the share of the
//! ledger's first entry that names the row with one, or nought where none
//! does; every row the table's page holds, its first cell an id alone, is
//! one the table names, whatever its digits -- a run held by its bounds, so
//! that no input lists more rows than it writes; every milestone's heading
//! it gives is a line of its page, `# ` and the milestone, in the order of
//! the lines; no row counts more dated marks than it holds stretches in
//! bold, nor more columns than its bars cut. A seed is a roadmap of every
//! form.
//!
//! Checksums: none.

use atomos_roadmap::{DONE, DROPPED_OR_CHANGED, Part, Roadmap, columns, dated_marks, done, is_id};

/// The pages the input is cut into, in its order: a milestone's page, the
/// table of what was dropped or changed, and the ledger of the shares done.
const PAGES: [&str; 3] = ["docs/planning/roadmap/M0.md", DROPPED_OR_CHANGED, DONE];

fn exercise(data: &[u8]) {
    let texts: Vec<String> = data
        .splitn(PAGES.len(), |byte| *byte == 0)
        .map(|page| String::from_utf8_lossy(page).into_owned())
        .collect();
    let given: Vec<(&str, &str)> = PAGES
        .into_iter()
        .zip(texts.iter().map(String::as_str))
        .collect();
    let text = |path: &str| {
        given
            .iter()
            .find(|(page, _)| *page == path)
            .map_or("", |(_, written)| *written)
    };
    let lines: Vec<Vec<&str>> = PAGES
        .iter()
        .map(|path| text(path).lines().collect())
        .collect();
    // The line `line` of the page `path`, from one, and the page's place
    // among the pages.
    let line_of = |path: &str, line: usize| {
        let place = PAGES.iter().position(|page| *page == path)?;
        let written = lines.get(place)?.get(line.checked_sub(1)?)?;
        Some((place, *written))
    };
    let roadmap = Roadmap::new(given.iter().copied());
    let rows = roadmap.rows();
    let mut previous = None;
    for row in &rows {
        assert!(is_id(row.id), "a row that is no id: {:?}", row.id);
        let page = match row.part {
            Part::Milestones => PAGES[0],
            Part::DroppedOrChanged => DROPPED_OR_CHANGED,
        };
        assert_eq!(row.path, page, "a row of another page: {}", row.id);
        let (place, line) = line_of(row.path, row.line)
            .unwrap_or_else(|| panic!("a row past its page's lines: {}", row.line));
        assert!(
            previous < Some((place, row.line)),
            "a row out of the pages' and the lines' order"
        );
        previous = Some((place, row.line));
        assert_eq!(line, row.text, "a row's text that is not its line");
        assert!(line.contains(row.id), "a row its line does not hold");
        assert!(
            dated_marks(row.text) <= row.text.matches("**").count() / 2,
            "more dated marks than stretches in bold: {:?}",
            row.text
        );
        assert!(
            columns(row.text) <= row.text.matches('|').count() + 1,
            "more columns than its bars cut: {:?}",
            row.text
        );
    }
    let entries: Vec<done::Entry<'_>> = done::entries(text(DONE)).into_iter().flatten().collect();
    for (id, milestone) in roadmap.milestones() {
        assert!(
            rows.iter()
                .any(|row| row.part == Part::Milestones && row.id == id),
            "a share of no milestone row: {id}"
        );
        assert!(milestone.share <= 100, "a share past a whole: {id}");
        let first = entries
            .iter()
            .filter(|entry| entry.row == id)
            .find_map(|entry| entry.share())
            .unwrap_or(0);
        assert_eq!(
            milestone.share, first,
            "a share not the ledger's first: {id}"
        );
    }
    let named = roadmap.dropped_or_changed();
    for row in rows.iter().filter(|row| row.part == Part::DroppedOrChanged) {
        assert!(
            named.contains(row.id),
            "a row of the table not named: {}",
            row.id
        );
    }
    let mut previous = 0;
    for heading in roadmap.headings() {
        assert_eq!(heading.path, PAGES[0], "a heading of no milestone's page");
        assert!(heading.line > previous, "a heading out of its lines' order");
        previous = heading.line;
        let (_, written) = line_of(heading.path, heading.line)
            .unwrap_or_else(|| panic!("a heading past its page's lines: {}", heading.line));
        let number = heading.milestone.strip_prefix('M').unwrap_or_default();
        assert!(
            !number.is_empty()
                && number.bytes().all(|byte| byte.is_ascii_digit())
                && written
                    .strip_prefix("# ")
                    .is_some_and(|title| title.split(' ').next() == Some(heading.milestone)),
            "a heading its line does not write: {}",
            heading.milestone
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
