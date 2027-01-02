// SPDX-License-Identifier: Apache-2.0

//! What the mutation stage reads to take a unit's verdict from the gate's
//! record in place of a run (decision 0200, roadmap M0.220): the input's
//! first byte picks the reader -- the gate's record, `git log`'s records of
//! a block's commits, a unit's `git diff -U0`, the paths `git grep` found
//! its crates' sources naming -- and the rest is read by it. The record is
//! the run's own writing, and what a tree's code may have reached; a
//! commit's message, its files and its sources are whoever made the
//! commit's. Whatever they are, each is refused or read: each verdict of
//! the record is a line of it written as exactly the text it was read from,
//! a commit read has one parent, and a path named is a clean path of the
//! repository outside the crates' trees.
//!
//! Its seeds are an input of each reader's.
//!
//! Checksums: none.

use atomos_ci::mutation::recorded::{self, Recorded};
use atomos_ci::mutation::units;

/// The trees the paths a source names are taken against.
const TREES: [&str; 2] = ["crates/a", "crates/b"];

/// One run: read the input by the reader its first byte picks.
fn exercise(data: &[u8]) {
    let Some((pick, rest)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(rest);
    match pick % 4 {
        0 => {
            for read in recorded::kept(&text) {
                assert!(
                    text.lines().any(|line| line == read.written()),
                    "a verdict reads only as it is written: {read:?}"
                );
                assert_eq!(
                    recorded::at(std::slice::from_ref(&read), &read.key, &read.tool),
                    Some(&read)
                );
                assert_eq!(Recorded::read(&read.written()), Ok(read));
            }
        }
        1 => {
            if let Ok(read) = units::logged(&text) {
                for unit in &read {
                    assert!(!unit.parent.contains(char::is_whitespace), "{unit:?}");
                }
            }
        }
        2 => {
            if let Ok(read) = units::selected(&text) {
                assert!(read.iter().all(|file| !file.path.is_empty()), "{read:?}");
            }
        }
        _ => {
            let trees = TREES.map(str::to_owned);
            for path in units::climbing(&text, "HEAD", &trees) {
                assert!(
                    path.is_empty() || path.split('/').all(|part| !["", ".", ".."].contains(&part)),
                    "{path:?}"
                );
                assert!(
                    !trees
                        .iter()
                        .any(|tree| path == *tree || path.starts_with(&format!("{tree}/"))),
                    "{path:?}"
                );
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
