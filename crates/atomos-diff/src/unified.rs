// SPDX-License-Identifier: Apache-2.0

//! Two texts' difference in the unified format, as POSIX `diff -u` writes
//! it (POSIX.1-2024, `diff`, "Unified Output Format") with GNU diffutils'
//! ranges and its mark of a last line without its line feed (GNU diffutils
//! manual, "Detailed Description of Unified Format" and "Incomplete
//! Lines"):
//!
//! ```text
//! --- <old>
//! +++ <new>
//! @@ -<start>,<count> +<start>,<count> @@
//!  a line both have
//! -a line only the old has
//! +a line only the new has
//! \ No newline at end of file
//! ```
//!
//! A range of one line is written without its count; a range of none
//! names the line before it, 0 before the first. A line is the text up to
//! and with its line feed, so a last line without one differs from the
//! same line with one, as it does to `diff`. Lines are matched by a
//! longest common subsequence ([`crate::matched`]); every line one text
//! has and the other has not is in a hunk, a hunk's changes have
//! `context` lines of both around them, and two hunks whose contexts would
//! touch or overlap are one.

use std::fmt::Write as _;

/// What the two texts are called on the header's two lines: the files'
/// paths, or what they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Labels<'a> {
    /// The old text's, after `--- `.
    pub old: &'a str,
    /// The new text's, after `+++ `.
    pub new: &'a str,
}

/// What a line of the script does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Edit {
    /// The old text's line at the first place is the new text's at the second.
    Kept(usize, usize),
    /// The old text's line at this place is not in the new text.
    Deleted(usize),
    /// The new text's line at this place is not in the old text.
    Inserted(usize),
}

/// `old` and `new`'s difference in the unified format, with `context`
/// lines around each change; empty where the two are the same.
#[must_use]
pub fn unified(old: &str, new: &str, labels: Labels<'_>, context: usize) -> String {
    let olds: Vec<&str> = old.split_inclusive('\n').collect();
    let news: Vec<&str> = new.split_inclusive('\n').collect();
    let script = script(&olds, &news);
    let mut written = String::new();
    for hunk in hunks(&script, context) {
        if written.is_empty() {
            let _ = writeln!(written, "--- {}\n+++ {}", labels.old, labels.new);
        }
        let edits = &script[hunk.0..hunk.1];
        let (old_start, new_start) = starts(&script, hunk.0);
        let old_count = edits
            .iter()
            .filter(|edit| !matches!(edit, Edit::Inserted(_)))
            .count();
        let new_count = edits
            .iter()
            .filter(|edit| !matches!(edit, Edit::Deleted(_)))
            .count();
        let _ = writeln!(
            written,
            "@@ -{} +{} @@",
            range(old_start, old_count),
            range(new_start, new_count)
        );
        for edit in edits {
            let (mark, line) = match *edit {
                Edit::Kept(at, _) => (' ', olds[at]),
                Edit::Deleted(at) => ('-', olds[at]),
                Edit::Inserted(at) => ('+', news[at]),
            };
            written.push(mark);
            written.push_str(line.strip_suffix('\n').unwrap_or(line));
            written.push('\n');
            // The last line of a text that ends without its line feed.
            if !line.ends_with('\n') {
                written.push_str("\\ No newline at end of file\n");
            }
        }
    }
    written
}

/// The edit script of `olds` into `news`: every line of either once, in
/// order, the old's lines deleted before the new's inserted between two
/// kept ones.
fn script(olds: &[&str], news: &[&str]) -> Vec<Edit> {
    let mut script = Vec::with_capacity(olds.len().max(news.len()));
    let (mut old, mut new) = (0, 0);
    let ends = std::iter::once((olds.len(), news.len()));
    for (at_old, at_new) in crate::matched(olds, news).into_iter().chain(ends) {
        script.extend((old..at_old).map(Edit::Deleted));
        script.extend((new..at_new).map(Edit::Inserted));
        if at_old < olds.len() {
            script.push(Edit::Kept(at_old, at_new));
        }
        (old, new) = (at_old + 1, at_new + 1);
    }
    script
}

/// The hunks of `script`, each the places of its first edit and the one
/// after its last: every change with up to `context` kept lines before and
/// after it, and two changes joined where no more than twice `context`
/// kept lines lie between them.
fn hunks(script: &[Edit], context: usize) -> Vec<(usize, usize)> {
    let mut hunks: Vec<(usize, usize)> = Vec::new();
    for (at, _) in script
        .iter()
        .enumerate()
        .filter(|(_, edit)| !matches!(edit, Edit::Kept(..)))
    {
        let start = at.saturating_sub(context);
        let end = (at + 1 + context).min(script.len());
        match hunks.last_mut() {
            Some(last) if start <= last.1 => last.1 = end,
            _ => hunks.push((start, end)),
        }
    }
    hunks
}

/// The places in the old text and the new of the edit at `at` of
/// `script`: the lines of each before it.
fn starts(script: &[Edit], at: usize) -> (usize, usize) {
    script[..at]
        .iter()
        .fold((0, 0), |(old, new), edit| match edit {
            Edit::Kept(..) => (old + 1, new + 1),
            Edit::Deleted(_) => (old + 1, new),
            Edit::Inserted(_) => (old, new + 1),
        })
}

/// A hunk's range of one text: `count` lines after the first `before`,
/// as `<first>,<count>` counted from one, the count left out where it is
/// one, and the line before named where it is none.
fn range(before: usize, count: usize) -> String {
    match count {
        0 => format!("{before},0"),
        1 => format!("{}", before + 1),
        _ => format!("{},{count}", before + 1),
    }
}

#[cfg(test)]
mod tests {
    use super::{Labels, unified};

    const LABELS: Labels<'static> = Labels {
        old: "golden",
        new: "made",
    };

    /// Verifies: REQ-CI-798. Technique: boundary. Oracle: specification.
    #[test]
    fn the_same_texts_have_no_difference() {
        // Boundary: no line differs, the empty texts among them.
        assert_eq!(unified("", "", LABELS, 3), "");
        assert_eq!(unified("a\nb\n", "a\nb\n", LABELS, 3), "");
        assert_eq!(unified("a", "a", LABELS, 0), "");
    }

    /// Verifies: REQ-CI-798. Technique: boundary. Oracle: specification (POSIX `diff -u`).
    #[test]
    fn a_changed_line_is_shown_with_its_context() {
        // The specification's example form: one line changed among seven,
        // three lines of context each side.
        let old = "1\n2\n3\n4\n5\n6\n7\n";
        let new = "1\n2\n3\nfour\n5\n6\n7\n";
        assert_eq!(
            unified(old, new, LABELS, 3),
            "--- golden\n+++ made\n@@ -1,7 +1,7 @@\n 1\n 2\n 3\n-4\n+four\n 5\n 6\n 7\n"
        );
        assert_eq!(
            unified(old, new, LABELS, 1),
            "--- golden\n+++ made\n@@ -3,3 +3,3 @@\n 3\n-4\n+four\n 5\n"
        );
        assert_eq!(
            unified(old, new, LABELS, 0),
            "--- golden\n+++ made\n@@ -4 +4 @@\n-4\n+four\n"
        );
    }

    /// Verifies: REQ-CI-798. Technique: boundary. Oracle: specification (GNU diffutils).
    #[test]
    fn an_empty_range_names_the_line_before_it() {
        // Boundary: a range of no line, at the start and after the first
        // line, and a whole text added or taken away.
        assert_eq!(
            unified("b\n", "a\nb\n", LABELS, 0),
            "--- golden\n+++ made\n@@ -0,0 +1 @@\n+a\n"
        );
        assert_eq!(
            unified("a\nc\n", "a\nb\nc\n", LABELS, 0),
            "--- golden\n+++ made\n@@ -1,0 +2 @@\n+b\n"
        );
        assert_eq!(
            unified("", "a\nb\n", LABELS, 3),
            "--- golden\n+++ made\n@@ -0,0 +1,2 @@\n+a\n+b\n"
        );
        assert_eq!(
            unified("a\nb\n", "", LABELS, 3),
            "--- golden\n+++ made\n@@ -1,2 +0,0 @@\n-a\n-b\n"
        );
    }

    /// Verifies: REQ-CI-798. Technique: boundary. Oracle: specification (GNU diffutils).
    #[test]
    fn a_last_line_without_its_line_feed_is_marked() {
        // GNU's incomplete line: it differs from the same line with its
        // line feed, and the mark follows it.
        assert_eq!(
            unified("a\n", "a", LABELS, 3),
            "--- golden\n+++ made\n@@ -1 +1 @@\n-a\n+a\n\\ No newline at end of file\n"
        );
        assert_eq!(
            unified("a\nb", "a\nc", LABELS, 3),
            "--- golden\n+++ made\n@@ -1,2 +1,2 @@\n a\n-b\n\\ No newline at end of file\n+c\n\\ No newline at end of file\n"
        );
    }

    /// Verifies: REQ-CI-798. Technique: boundary. Oracle: specification (GNU diffutils).
    #[test]
    fn changes_whose_contexts_touch_are_one_hunk_and_others_are_two() {
        // Boundary of the join: 2 * context kept lines between two changes
        // join them, one more parts them.
        let old = "a\n1\n2\nb\n";
        let new = "A\n1\n2\nB\n";
        assert_eq!(
            unified(old, new, LABELS, 1),
            "--- golden\n+++ made\n@@ -1,4 +1,4 @@\n-a\n+A\n 1\n 2\n-b\n+B\n"
        );
        let old = "a\n1\n2\n3\nb\n";
        let new = "A\n1\n2\n3\nB\n";
        assert_eq!(
            unified(old, new, LABELS, 1),
            "--- golden\n+++ made\n@@ -1,2 +1,2 @@\n-a\n+A\n 1\n@@ -4,2 +4,2 @@\n 3\n-b\n+B\n"
        );
    }
}
