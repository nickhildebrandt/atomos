// SPDX-License-Identifier: Apache-2.0

//! A repository's tags, its commits and its commits with their whole
//! messages as Git lists them in the forms the upstream watch asks for
//! (`atomos_ci::watch::feeds::tags`, `commits` and `changes`; roadmap
//! M24.9; §7: every parser boundary): what a repository the watch fetched
//! says of itself.
//!
//! Each reader answers or refuses, never panics, and stops. What it answers
//! names commits of 40 lower-case hexadecimal digits alone, and written
//! again in the form it was read in reads back the same. Seeds are a tag
//! listing, a commit listing and one with messages as Git writes them, and
//! a listing cut short.
//!
//! Checksums: none.

use atomos_ci::watch::feeds::{changes, commits, is_commit, tags};

fn exercise(data: &[u8]) {
    if let Ok(read) = tags(data) {
        let mut again = String::new();
        for tag in &read {
            assert!(is_commit(&tag.commit), "a tag of no commit answered");
            again.push_str(&format!(
                "{}\t{}\t{}\n",
                tag.name, tag.commit, tag.published
            ));
        }
        assert_eq!(
            tags(again.as_bytes()).as_ref(),
            Ok(&read),
            "the tags answered, written again, read as others"
        );
    }
    if let Ok(read) = commits(data) {
        let mut again = String::new();
        for commit in &read {
            assert!(is_commit(&commit.id), "a commit of no identity answered");
            again.push_str(&format!(
                "\u{1}{}\t{}\t{}\n",
                commit.id, commit.published, commit.subject
            ));
            for path in &commit.paths {
                again.push_str(path);
                again.push('\n');
            }
        }
        assert_eq!(
            commits(again.as_bytes()).as_ref(),
            Ok(&read),
            "the commits answered, written again, read as others"
        );
    }
    if let Ok(read) = changes(data) {
        let mut again = String::new();
        for change in &read {
            assert!(is_commit(&change.id), "a change of no identity answered");
            again.push_str(&format!(
                "\u{1}{}\t{}\t{}\n",
                change.id, change.published, change.subject
            ));
            for line in change.body.split('\n').filter(|_| !change.body.is_empty()) {
                again.push(' ');
                again.push_str(line);
                again.push('\n');
            }
            for path in &change.paths {
                again.push_str(path);
                again.push('\n');
            }
        }
        assert_eq!(
            changes(again.as_bytes()).as_ref(),
            Ok(&read),
            "the changes answered, written again, read as others"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
