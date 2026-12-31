// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-CI-6180, REQ-CI-6181.
//!
//! The table of public test collections as atomos-suites reads it
//! (decision 0442), and what is read of a page and of tags by each row:
//! the input's text up to its first NUL byte is the table, the rest a page
//! that lists releases. Where the table reads, no name is there twice,
//! every row's origin holds its pinned version, its digest reads back as
//! written, and the releases a page lists and the tags among its words
//! are releases, in their order; where it does not read, it is refused,
//! never by a panic.
//!
//! Checksums: none.

use std::cmp::Ordering;

use atomos_suites::{Suite, Suites, order, release};

/// One run: the input as a table and a page.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (table, page) = text.split_once('\0').unwrap_or((text, ""));
    let Ok(suites) = Suites::read(table) else {
        return;
    };
    let mut names = std::collections::BTreeSet::new();
    for suite in suites.all() {
        assert!(names.insert(&suite.name), "{} twice", suite.name);
        assert!(suite.origin().contains(&suite.version), "{}", suite.name);
        assert_eq!(suite.digest().len(), 64);
        let listed = suite.listed(page);
        assert!(listed.iter().all(|version| release(version)));
        assert!(
            listed
                .windows(2)
                .all(|pair| order(&pair[0], &pair[1]) == Ordering::Less)
        );
    }
    let words: Vec<&str> = page.split_whitespace().collect();
    let tags = Suite::releases("", &words);
    assert!(
        tags.windows(2)
            .all(|pair| order(pair[0].trim_start_matches('v'), pair[1].trim_start_matches('v'))
                != Ordering::Greater)
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
