// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The arithmetic of two editing operations on whole lines, which the
//! program carries out on its buffer: duplicating the lines a selection
//! touches, and trimming the blanks a line ends in. Neither is GNOME Text
//! Editor's: upstream's `buffer.duplicate-line` copied the selected
//! text or the cursor's line, and upstream trims nothing; both are the
//! owner's (2026-12-20, roadmap M12.22).
//!
//! Places are counted from zero, a line as `GtkTextBuffer` numbers it and a
//! column in characters, as `gtk_text_iter_get_line_offset` counts them.
//!
//! # Duplicating lines
//!
//! The lines a selection touches are those from its start's line to its
//! end's -- but for a selection that ends at the first column of a later
//! line, which does not take that line, as GtkSourceView's own line moves
//! and other editors count a selection of whole lines ([`touched`]). Their
//! copy is inserted below them, after the last one's end: its line end and
//! then the lines, so that the last line of a text, which has no line end,
//! is copied as well as any other. The selection, or the cursor, moves onto
//! the copy, to the same place in it ([`duplicated`]).
//!
//! # Trimming trailing blanks
//!
//! A line's trailing blanks are the spaces and tabs it ends in
//! ([`trailing_blanks`]). `EditorConfig`'s `trim_trailing_whitespace` says
//! "whitespace characters preceding newline characters" without defining
//! them; the editors that honour it -- Visual Studio Code's
//! `files.trimTrailingWhitespace`, Vim's and Neovim's `EditorConfig` support
//! (`\s\+$`), the editors of `JetBrains` -- take spaces and tabs alone, and so
//! does this crate: another Unicode blank is a character a person typed on
//! purpose more often than not -- a no-break space ending a line of French
//! typography, an ideographic space -- and a form feed is a page break.
//!
//! A save by hand and the command trim every line, the cursor's too, as
//! every editor trims on save. A save the document makes by itself, while
//! a person may be typing, spares the lines the cursor and the selection
//! occupy ([`occupied`]), as Visual Studio Code spares them on its own
//! saves: a blank just typed is not taken from under the cursor (the
//! coordinator, 2026-12-22).

use std::ops::Range;

/// A place in a text: a line and a column on it, both counted from zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Place {
    /// The line.
    pub line: usize,
    /// The column, in characters.
    pub column: usize,
}

/// A run of whole lines, the first and the last both counted from zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Lines {
    /// The first line.
    pub first: usize,
    /// The last line, never before the first.
    pub last: usize,
}

impl Lines {
    /// How many lines the run holds.
    #[must_use]
    pub fn count(self) -> usize {
        self.last.saturating_sub(self.first).saturating_add(1)
    }

    /// Whether the run holds `line`.
    #[must_use]
    pub fn contains(self, line: usize) -> bool {
        (self.first..=self.last).contains(&line)
    }
}

/// The lines a selection from `insert` to `bound`, in either order, touches:
/// from the line of its start to the line of its end, but for an end at the
/// first column of a later line, which leaves that line out. An empty
/// selection, a cursor, touches its own line.
#[must_use]
pub fn touched(insert: Place, bound: Place) -> Lines {
    let (start, end) = if insert <= bound {
        (insert, bound)
    } else {
        (bound, insert)
    };
    let last = if end.line > start.line && end.column == 0 {
        end.line - 1
    } else {
        end.line
    };
    Lines {
        first: start.line,
        last,
    }
}

/// The lines a cursor at `insert`, the selection's other end at `bound`,
/// occupies: from the line of the selection's start to that of its end,
/// both held -- an end at a line's first column too, where a person may be
/// typing; the cursor's own line where nothing is selected.
#[must_use]
pub fn occupied(insert: Place, bound: Place) -> Lines {
    Lines {
        first: insert.line.min(bound.line),
        last: insert.line.max(bound.line),
    }
}

/// What duplicating a run of lines does to a text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Duplication {
    /// The text inserted at the end of the run's last line: a line end and
    /// the run's text.
    pub inserted: String,
    /// Where the cursor goes, on the copy.
    pub insert: Place,
    /// Where the other end of the selection goes, on the copy.
    pub bound: Place,
}

/// Duplicating `lines`, whose text from the first's start to the last's end
/// is `block`, with the cursor at `insert` and the selection's other end at
/// `bound`: the copy goes below the run, and both ends move down by the
/// run's length, onto the copy.
#[must_use]
pub fn duplicated(block: &str, lines: Lines, insert: Place, bound: Place) -> Duplication {
    let moved = |place: Place| Place {
        line: place.line.saturating_add(lines.count()),
        column: place.column,
    };
    Duplication {
        inserted: format!("\n{block}"),
        insert: moved(insert),
        bound: moved(bound),
    }
}

/// Whether `character` is a blank that trimming takes from a line's end: a
/// space or a tab.
#[must_use]
pub fn is_trailing_blank(character: char) -> bool {
    matches!(character, ' ' | '\t')
}

/// The trailing blanks of `line`, a line without its line end, as the
/// columns they take; none where the line ends in none.
#[must_use]
pub fn trailing_blanks(line: &str) -> Option<Range<usize>> {
    let length = line.chars().count();
    let blanks = line
        .chars()
        .rev()
        .take_while(|character| is_trailing_blank(*character))
        .count();
    let start = length - blanks;
    (blanks > 0).then_some(start..length)
}
