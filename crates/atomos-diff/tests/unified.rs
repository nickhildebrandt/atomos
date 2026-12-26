// SPDX-License-Identifier: Apache-2.0

//! The unified format held to its specification by its inverse: a patch
//! applied as `patch` applies one (POSIX.1-2024, `patch`, unified context
//! format) gives back the new text from the old, whatever two texts it is
//! written of, and every hunk's header counts the lines it holds.

use atomos_diff::{Labels, unified};
use proptest::prelude::*;

/// The hunks of `difference` applied to `old`, as `patch` applies a
/// unified difference: each hunk's old lines -- its context and what it
/// deletes -- found at the place its header names, and replaced by its new
/// lines. Panics where the difference does not apply.
fn applied(old: &str, difference: &str) -> String {
    let olds: Vec<&str> = old.split_inclusive('\n').collect();
    let mut made = String::new();
    let mut taken = 0;
    let mut lines = difference.split_inclusive('\n').peekable();
    if lines.peek().is_some() {
        assert!(lines.next().is_some_and(|line| line.starts_with("--- ")));
        assert!(lines.next().is_some_and(|line| line.starts_with("+++ ")));
    }
    while let Some(header) = lines.next() {
        let (old_range, new_range) = header
            .strip_prefix("@@ -")
            .and_then(|rest| rest.strip_suffix(" @@\n"))
            .and_then(|rest| rest.split_once(" +"))
            .unwrap_or_else(|| panic!("no hunk header: {header:?}"));
        let (old_start, old_count) = range(old_range);
        let (_, new_count) = range(new_range);
        let first = if old_count == 0 {
            old_start
        } else {
            old_start - 1
        };
        made.extend(olds[taken..first].iter().copied());
        taken = first;
        let (mut olds_seen, mut news_seen) = (0, 0);
        let mut last: Option<(char, String)> = None;
        let mut hunk: Vec<(char, String)> = Vec::new();
        while olds_seen < old_count
            || news_seen < new_count
            || lines.peek() == Some(&"\\ No newline at end of file\n")
        {
            let line = lines.next().unwrap_or_else(|| panic!("a hunk cut short"));
            if line == "\\ No newline at end of file\n" {
                let (mark, text) = last.take().unwrap_or_else(|| panic!("a mark of no line"));
                let text = text.strip_suffix('\n').unwrap_or(&text).to_owned();
                if let Some(entry) = hunk.last_mut() {
                    *entry = (mark, text);
                }
                continue;
            }
            let mut characters = line.chars();
            let mark = characters.next().unwrap_or_else(|| panic!("an empty line"));
            let text = characters.as_str().to_owned();
            match mark {
                ' ' => {
                    olds_seen += 1;
                    news_seen += 1;
                }
                '-' => olds_seen += 1,
                '+' => news_seen += 1,
                other => panic!("a line marked {other:?}"),
            }
            last = Some((mark, text.clone()));
            hunk.push((mark, text));
        }
        for (mark, text) in hunk {
            if mark != '+' {
                assert_eq!(olds[taken], text, "the old text at line {}", taken + 1);
                taken += 1;
            }
            if mark != '-' {
                made.push_str(&text);
            }
        }
    }
    made.extend(olds[taken..].iter().copied());
    made
}

/// A range of a hunk's header: its start and count, the count one where
/// it is left out.
fn range(written: &str) -> (usize, usize) {
    let number = |text: &str| {
        text.parse::<usize>()
            .unwrap_or_else(|_| panic!("no number: {text:?}"))
    };
    match written.split_once(',') {
        Some((start, count)) => (number(start), number(count)),
        None => (number(written), 1),
    }
}

/// A text of up to `lines` lines drawn from few, so that two texts share
/// many, its last line with or without its line feed.
fn text(lines: usize) -> impl Strategy<Value = String> {
    (
        proptest::collection::vec(proptest::sample::select(vec!["a", "b", "c", ""]), 0..lines),
        any::<bool>(),
    )
        .prop_map(|(lines, ended)| {
            let mut text = lines.join("\n");
            if ended && !text.is_empty() {
                text.push('\n');
            }
            text
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-CI-798. Technique: property. Oracle: `patch`'s application.
    #[test]
    fn a_difference_applied_to_the_old_text_gives_the_new(
        old in text(30),
        new in text(30),
        context in 0_usize..5,
    ) {
        // Property, with `patch`'s application as the oracle: the
        // difference is the edit it claims to be, for any two texts and any
        // context; and it is empty exactly where the two are the same.
        let difference = unified(&old, &new, Labels { old: "old", new: "new" }, context);
        prop_assert_eq!(difference.is_empty(), old == new);
        prop_assert_eq!(applied(&old, &difference), new);
    }
}
