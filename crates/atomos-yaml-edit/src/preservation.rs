// SPDX-License-Identifier: Apache-2.0

//! What an edit keeps of the file around it: every comment that is not the
//! operation's own, with its text, in its order, and where it stands -- a
//! comment beside a value beside the same value, a comment above an entry
//! above the same entry (the explicit-choices design §2.5, decision 0101).
//!
//! The bytes outside the replaced range are the same before and after by
//! construction; what a plan can get wrong is the range itself -- one that
//! takes a neighbour's comment with it, or new text put between a comment
//! and what it is about. So the comments are compared, the parser's own
//! before and after: each comment before the range at its place, each after
//! it moved by what the range changed in length, and those inside it either
//! written again in order or the operation's own -- a removed child's, by
//! the rule of what a child owns. Then each comment kept is held to what it
//! stands beside: a comment after a value to the same text before it on its
//! line -- but for the indentation and dashes before it, and a separator or
//! an empty collection standing in for what was removed -- and a comment above an entry, at its column, to the same
//! line below it. Only the lines of the node an operation is made on may
//! change beside a comment, and the comments that begin the document are
//! its header, which stands above whatever comes first.

use std::ops::Range;

use super::layout;

/// What an operation replaced, and what it may take or change.
pub(super) struct Bounds<'b> {
    /// The range of the text before that was replaced.
    pub(super) range: Range<usize>,
    /// How many bytes stand in its place.
    pub(super) written: usize,
    /// The text before whose comments go with the operation.
    pub(super) owned: &'b Range<usize>,
    /// The node the operation was made on, in the text before.
    pub(super) subject: Option<&'b Range<usize>>,
    /// Where a comment the operation wrote begins, in the text after.
    pub(super) comment: Option<usize>,
}

/// One side of an edit: a text and where its comments begin.
#[derive(Clone, Copy)]
pub(super) struct Side<'s> {
    /// The text.
    pub(super) text: &'s str,
    /// Where each comment begins, in order.
    pub(super) comments: &'s [usize],
}

impl Side<'_> {
    /// The comment that begins at `at`, without the white space after it.
    fn comment(&self, at: usize) -> &str {
        self.text[at..layout::line_end(self.text, at)].trim_end_matches(layout::BLANK)
    }
}

/// Whether `after`, `before` edited within `bounds`, keeps every comment of
/// `before` that is not the operation's own, in order and where it stands.
pub(super) fn kept(before: Side<'_>, after: Side<'_>, bounds: &Bounds<'_>) -> bool {
    let range = &bounds.range;
    let written_end = range.start + bounds.written;
    let moved = |at: usize| at - range.end + written_end;
    let written: Vec<usize> = after
        .comments
        .iter()
        .copied()
        .filter(|at| Some(*at) != bounds.comment)
        .collect();
    let (old_before, old_rest): (Vec<usize>, Vec<usize>) =
        before.comments.iter().partition(|at| **at < range.start);
    let (old_inside, old_after): (Vec<usize>, Vec<usize>) =
        old_rest.iter().partition(|at| **at < range.end);
    let (new_before, new_rest): (Vec<usize>, Vec<usize>) =
        written.iter().partition(|at| **at < range.start);
    let (new_inside, new_after): (Vec<usize>, Vec<usize>) =
        new_rest.iter().partition(|at| **at < written_end);
    if old_before != new_before
        || old_after.iter().map(|at| moved(*at)).collect::<Vec<_>>() != new_after
    {
        return false;
    }
    let Some(inside) = paired(before, after, (&old_inside, &new_inside), bounds.owned) else {
        return false;
    };
    let pairs = old_before
        .iter()
        .map(|at| (*at, *at))
        .chain(inside)
        .chain(old_after.iter().map(|at| (*at, moved(*at))));
    let changeable = changeable_lines(before.text, bounds);
    let header = header_end(before.text);
    pairs.into_iter().all(|(old, new)| {
        beside_the_same(
            before,
            after,
            (old, new),
            (range, bounds.written, &changeable, header),
        )
    })
}

/// Where the document's header ends in `text`: the first line that is
/// neither blank, nor a comment, nor `---`.
fn header_end(text: &str) -> usize {
    let mut start = 0;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_matches(layout::BLANK);
        if !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with("---") {
            break;
        }
        start += line.len();
    }
    start
}

/// The comments `old` of `before` inside the replaced range paired with
/// those `new` of `after` written in its place: each written again in order,
/// or one of the operation's own, inside `owned`, left out. None where one
/// is neither.
fn paired(
    before: Side<'_>,
    after: Side<'_>,
    (old, new): (&[usize], &[usize]),
    owned: &Range<usize>,
) -> Option<Vec<(usize, usize)>> {
    let mut pairs = Vec::new();
    let mut olds = old.iter();
    for written in new {
        loop {
            let old = olds.next()?;
            if before.comment(*old) == after.comment(*written) {
                pairs.push((*old, *written));
                break;
            }
            if !owned.contains(old) {
                return None;
            }
        }
    }
    olds.all(|old| owned.contains(old)).then_some(pairs)
}

/// The lines of the text before on which a comment may stand beside other
/// text after the edit: the first and last of the node the operation was
/// made on.
fn changeable_lines(text: &str, bounds: &Bounds<'_>) -> Vec<usize> {
    bounds.subject.map_or_else(Vec::new, |subject| {
        vec![
            layout::line_start(text, subject.start),
            layout::line_start(text, subject.end),
        ]
    })
}

/// Whether the comment `old` of `before`, `new` of `after`, stands beside
/// the same text: a comment after a value after the same text, but for a
/// separator or an empty collection, and one above an entry at its column
/// above the same line -- unless that text is on the lines `changeable` or
/// was itself replaced, inside `range` -- or the comment is of the header,
/// which ends at `header`. A comment after text taken away before it on its
/// line, `written` nothing, stands beside what it stood beside, where that
/// is more than white space and a separator.
fn beside_the_same(
    before: Side<'_>,
    after: Side<'_>,
    (old, new): (usize, usize),
    (range, written, changeable, header): (&Range<usize>, usize, &[usize], usize),
) -> bool {
    let old_line = layout::line_start(before.text, old);
    let new_line = layout::line_start(after.text, new);
    let old_prefix = &before.text[old_line..old];
    if !old_prefix.trim_matches(layout::BLANK).is_empty() {
        let taken_before = written == 0
            && !range.is_empty()
            && old_line <= range.start
            && range.end <= old
            && !before.text[range.end..old]
                .trim_matches(layout::BLANK)
                .trim_matches(',')
                .is_empty();
        return taken_before
            || changeable.contains(&old_line)
            || bare(old_prefix) == bare(&after.text[new_line..new]);
    }
    let Some((anchor, anchored)) = anchor(before.text, old) else {
        return true;
    };
    let anchor_end = anchor + anchored.len();
    // Replaced, or written onto at its end: a key's line that gains its
    // value, or an empty collection in place of one.
    let replaced = anchor < range.end && range.start <= anchor_end;
    let header = old_line < header;
    let column = old - old_line;
    let above = anchored.len() - anchored.trim_start_matches(layout::BLANK).len() == column;
    if !above || header || replaced || changeable.contains(&anchor) {
        return true;
    }
    anchor_text(after.text, new) == Some(anchored)
}

/// `prefix` without its layout -- the indentation and the dashes before
/// it -- and without what stands in for removed text at its end: white
/// space, a separator, an empty collection; of several children on its
/// line, or one after its collection's opening bracket, the last's text,
/// which the comment is beside.
fn bare(prefix: &str) -> &str {
    let mut rest = prefix.trim_matches(layout::BLANK);
    while let Some(shorter) = rest.strip_prefix("- ") {
        rest = shorter.trim_start_matches(layout::BLANK);
    }
    while let Some(shorter) = rest
        .strip_suffix(',')
        .or_else(|| rest.strip_suffix("{}"))
        .or_else(|| rest.strip_suffix("[]"))
    {
        rest = shorter.trim_end_matches(layout::BLANK);
    }
    rest.rsplit_once([',', '[', '{'])
        .map_or(rest, |(_, last)| last.trim_start_matches(layout::BLANK))
}

/// The line the whole-line comment at `at` of `text` stands above, and where
/// it begins: the first after it that is neither blank nor a comment; none
/// at the end of the text.
fn anchor(text: &str, at: usize) -> Option<(usize, &str)> {
    let mut start = layout::line_end(text, at) + 1;
    while start < text.len() {
        let end = layout::line_end(text, start);
        let line = &text[start..end];
        let trimmed = line.trim_start_matches(layout::BLANK);
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            return Some((start, line));
        }
        start = end + 1;
    }
    None
}

/// [`anchor`]'s line alone.
fn anchor_text(text: &str, at: usize) -> Option<&str> {
    anchor(text, at).map(|(_, line)| line)
}

#[cfg(test)]
mod tests {
    use super::{Bounds, Side, anchor, bare, header_end, kept};

    /// Where every `#` of `text` that begins a comment is: after white
    /// space or at a line's start.
    fn comments(text: &str) -> Vec<usize> {
        text.match_indices('#')
            .map(|(at, _)| at)
            .filter(|at| *at == 0 || text[..*at].ends_with([' ', '\n']))
            .collect()
    }

    #[test]
    fn what_stands_in_for_removed_text_is_passed_over() {
        assert_eq!(bare("  a: {} , "), "a:");
        assert_eq!(bare("  - -  a: [x], "), "x]");
        assert_eq!(bare("  a, b c, "), "b c");
        assert_eq!(bare("a: [b,c"), "c");
        assert_eq!(bare("a: {b: 1"), "b: 1");
        assert_eq!(anchor("# a\n\n# b\nx: 1\n", 0), Some((9, "x: 1")));
        assert_eq!(anchor("x: 1\n# end\n", 5), None);
        assert_eq!(header_end("# h\n\n---\nx: 1\n"), 9);
        assert_eq!(header_end("# only\n"), 7);
    }

    #[test]
    fn a_comment_taken_moved_or_put_beside_other_text_is_not_kept() {
        let owned = 0..0;
        let held = |before: &str, after: &str, range: std::ops::Range<usize>, written| {
            kept(
                Side {
                    text: before,
                    comments: &comments(before),
                },
                Side {
                    text: after,
                    comments: &comments(after),
                },
                &Bounds {
                    range,
                    written,
                    owned: &owned,
                    subject: None,
                    comment: None,
                },
            )
        };
        // Kept: a value changed, a line put after a comment's own.
        assert!(held("a: 1 # c\nb: 2\n", "a: 1 # c\nz: 0\nb: 2\n", 8..8, 5));
        // Taken with the range.
        assert!(!held("a: 1 # c\nb: 2\n", "b: 2\n", 0..9, 0));
        // A comment of another text written in its place.
        assert!(!held("a: 1 # c\n", "a: 1 # d\n", 5..8, 3));
        // One that was not there.
        assert!(!held("a: 1\n", "a: 1 # d\n", 4..4, 4));
        // Put beside another value.
        assert!(!held(
            "m: {\n  a: 1, # c\n}\n",
            "m: {\n  a: 1,\n  z: 3, # c\n}\n",
            12..12,
            8
        ));
        // Text put between a comment and the entry below it.
        assert!(!held(
            "x: 0\n# c\na: 1\n",
            "x: 0\n# c\nz: 0\na: 1\n",
            9..9,
            5
        ));
        // But for the header, which stands above whatever comes first.
        assert!(held("# c\na: 1\n", "# c\nz: 0\na: 1\n", 4..4, 5));
        // Text taken away before a comment on its line: beside what it was
        // beside still, the empty list -- but not where only a blank is
        // left between it and the text before what was taken.
        assert!(held(
            "[ i,   # a\nsai,[] # c\n]",
            "[ i,   # a\n[] # c\n]",
            11..15,
            0
        ));
        assert!(!held("[a, b # c\n]", "[a # c\n]", 2..5, 0));
        // A comment moved in the text after the range.
        assert!(!held("a: 1\nb: 2 # c\n", "a: 12\nb: 2\n# c\n", 3..4, 2));
        // One after the range gone, or one before it moved: a range that is
        // not where the text was replaced.
        assert!(!held("a: 1\nb: 2 # c\n", "a: 12\nb: 2\n", 3..4, 2));
        assert!(!held("a: 1 # c\nb: 2\n", "a: 1  # c\nb: 3\n", 12..13, 1));
        // Of two comments taken with the range, one written again: the
        // other was not the operation's own.
        assert!(!held("a: 1 # c\nb: 2 # d\n", "b: 2 # d\n", 0..18, 9));
        // Where it was -- the entry removed owns it -- it is passed over,
        // and the one written again is paired beyond it.
        let (before, after) = ("a: 1 # c\nb: 2 # d\n", "b: 2 # d\n");
        assert!(kept(
            Side {
                text: before,
                comments: &comments(before),
            },
            Side {
                text: after,
                comments: &comments(after),
            },
            &Bounds {
                range: 0..18,
                written: 9,
                owned: &(0..9),
                subject: None,
                comment: None,
            },
        ));
    }
}
