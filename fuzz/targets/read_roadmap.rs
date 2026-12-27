// SPDX-License-Identifier: Apache-2.0

//! The roadmap, `docs/planning/roadmap.md`, as its one reader reads it
//! (`atomos-roadmap`, REQ-CI-6096) for the repository's rules and the
//! manual's build: its rows, each row's Done and share done, the rows its
//! table of what was dropped or changed names, and its milestones' headings
//! (§7: every parser boundary).
//!
//! The reader answers, never panics, and stops: every row it gives is an id
//! at a line of the text, in the order of the lines; a row's Done stands in
//! its line, and its share is a whole per cent from 0 to 100 written in
//! digits; the Done of every id is its first milestone row's; and every row
//! the table's part holds, its first cell an id alone, is one the table
//! names, whatever its digits -- a run held by its bounds, so that no input
//! lists more rows than it writes; and every milestone's heading it gives
//! is the line it names, `## ` and the milestone, in the order of the
//! lines, above every row of the table's part. A seed is a page of every
//! form.
//!
//! Checksums: none.

use atomos_roadmap::{Part, done, dropped_or_changed, is_id, milestone_headings, rows, share};

fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let lines: Vec<&str> = text.lines().collect();
    let read = rows(&text);
    let mut previous = 0;
    for row in &read {
        assert!(is_id(row.id), "a row that is no id: {:?}", row.id);
        assert!(row.line > previous, "a row out of the lines' order");
        previous = row.line;
        let line = lines
            .get(row.line - 1)
            .unwrap_or_else(|| panic!("a row past the text's lines: {}", row.line));
        assert!(line.contains(row.id), "a row its line does not hold");
        if let Some(written) = row.done {
            assert!(line.contains(written), "a Done its line does not hold");
            if let Some(per_cent) = share(written) {
                assert!(
                    per_cent <= 100 && written.bytes().all(|byte| byte.is_ascii_digit()),
                    "a share that is no whole per cent: {written:?}"
                );
            }
        }
    }
    let milestones: Vec<_> = read
        .iter()
        .filter(|row| row.part == Part::Milestones)
        .collect();
    let done = done(&text);
    for (id, written) in &done {
        let first = milestones
            .iter()
            .find(|row| row.id == id)
            .unwrap_or_else(|| panic!("a Done of no milestone row: {id}"));
        assert_eq!(first.done, written.as_deref(), "a Done not its first row's");
    }
    let named = dropped_or_changed(&text);
    for row in read.iter().filter(|row| row.part == Part::DroppedOrChanged) {
        assert!(
            named.contains(row.id),
            "a row of the table not named: {}",
            row.id
        );
    }
    let table = read
        .iter()
        .find(|row| row.part == Part::DroppedOrChanged)
        .map_or(usize::MAX, |row| row.line);
    let mut previous = 0;
    for (milestone, line) in milestone_headings(&text) {
        assert!(
            line > previous && line < table,
            "a heading out of the milestones' part"
        );
        previous = line;
        let written = lines
            .get(line - 1)
            .unwrap_or_else(|| panic!("a heading past the text's lines: {line}"));
        let number = milestone.strip_prefix('M').unwrap_or_default();
        assert!(
            !number.is_empty()
                && number.bytes().all(|byte| byte.is_ascii_digit())
                && written
                    .strip_prefix("## ")
                    .is_some_and(|heading| heading.split(' ').next() == Some(milestone)),
            "a heading its line does not write: {milestone}"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
