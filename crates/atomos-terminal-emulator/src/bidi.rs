// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/bidi.cc, src/bidi.hh, src/bidiarrays.hh), by Egmont
// Koblinger and Christian Hergert, under the LGPL-3.0-or-later, conveyed
// under the GPL-3.0-or-later as section 2 of the LGPL lets; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as
// docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/bidi.cc`, `src/bidi.hh`, `src/bidiarrays.hh`;
//! translated into Rust on atomos-text's one bidirectional algorithm and
//! its joining in place of fribidi, each cell given its joining form in
//! place of a presentation form.
//!
//! The bidirectional text of the rows a view shows, as the Terminal-wg's
//! bidi recommendation v0.2 has it
//! (<https://terminal-wg.pages.freedesktop.org/bidi/>): where each logical
//! cell of a row is shown, and the reverse, whether it is shown right to
//! left, and the form a character of a joining script takes in it.
//!
//! A paragraph is a row and the rows it wraps softly into, and its
//! bidirectional flags are those of its first row. In explicit mode (BDSM
//! reset) a row is shown as written, left to right or, in a right-to-left
//! paragraph, mirrored whole; in implicit mode (BDSM set, the default) the
//! paragraph is resolved by the Unicode Bidirectional Algorithm --
//! unicode-bidi on `atomos_text::bidirectional::Properties`, the one
//! algorithm on the one source the user interface runs it on (decision
//! 0397, REQ-TEXT-3) -- and each of its rows reordered as a line of it, a
//! wide character's cells kept together. The direction is the one SCP or
//! SPD set, or, with mode 2501, the paragraph's first strong character's,
//! that set one holding where it has none.
//!
//! VTE replaces an Arabic letter by the presentation form fribidi shapes it
//! to; here each visual cell is given the form its character takes --
//! isolated, initial, medial or final -- by `atomos_text::joining`, from
//! `Joining_Type` of the tree's version, for every joining script and not
//! Arabic's alone, and the view's shaper draws that form of it.

use std::ops::Range;

use atomos_text::bidirectional::{self, Direction, SingleParagraph};
use atomos_text::joining::{self, Form};

use crate::cell::Cell;
use crate::cluster::Clusters;
use crate::ringview::PARAGRAPH_LENGTH_MAX;
use crate::row::Row;
use crate::terminal::{BIDI_FLAG_AUTO, BIDI_FLAG_BOX_MIRROR, BIDI_FLAG_IMPLICIT, BIDI_FLAG_RTL};

/// The cell of a visual column: its logical column, whether it is shown
/// right to left, and its character's joining form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Shown {
    /// The logical column.
    logical: u16,
    /// Whether it is shown right to left.
    right_to_left: bool,
    /// The joining form of its character, where it has one.
    form: Option<Form>,
}

/// The bidirectional layout of one row a view shows (VTE's `BidiRow`):
/// where each logical column is shown and the reverse, and the direction
/// and joining form of each visual column. Characters move within a row,
/// never between rows. Its callers: the Console's view of the terminal,
/// once it is built (roadmap M22.593), and the crate's own `tests/bidi.rs`,
/// which tests its boundary.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BidiRow {
    /// Each visual column's cell; empty for the trivial mapping, every
    /// column shown where it stands, left to right, as itself.
    visual: Vec<Shown>,
    /// Each logical column's visual column, as long as `visual`.
    logical: Vec<u16>,
    /// Whether the paragraph's direction is right to left.
    base_rtl: bool,
    /// Whether the paragraph holds a character of the other direction or
    /// of another embedding level.
    has_foreign: bool,
    /// Whether box-drawing characters are mirrored in a right-to-left
    /// cell (mode 2500).
    box_mirror: bool,
}

impl BidiRow {
    /// The visual column of the logical column `col`; a column beyond the
    /// row, mirrored in a right-to-left row (-1 is the width, -2 the width
    /// and one).
    #[must_use]
    pub fn log2vis(&self, col: i64) -> i64 {
        self.lookup(col, &self.logical, |&visual| i64::from(visual))
    }

    /// The logical column of the visual column `col`; a column beyond the
    /// row, mirrored in a right-to-left row.
    #[must_use]
    pub fn vis2log(&self, col: i64) -> i64 {
        self.lookup(col, &self.visual, |shown| i64::from(shown.logical))
    }

    /// `col` in the table `table`, or mirrored beyond it.
    fn lookup<T>(&self, col: i64, table: &[T], read: impl Fn(&T) -> i64) -> i64 {
        match usize::try_from(col).ok().and_then(|at| table.get(at)) {
            Some(entry) => read(entry),
            None if self.base_rtl => (self.width() - 1).saturating_sub(col),
            None => col,
        }
    }

    /// The columns the mapping spans, as an `i64` (0 for the trivial one).
    fn width(&self) -> i64 {
        i64::try_from(self.visual.len()).unwrap_or(i64::MAX)
    }

    /// Whether the cell at the visual column `col` is shown right to left;
    /// the paragraph's direction beyond the row.
    #[must_use]
    pub fn vis_is_rtl(&self, col: i64) -> bool {
        usize::try_from(col)
            .ok()
            .and_then(|at| self.visual.get(at))
            .map_or(self.base_rtl, |shown| shown.right_to_left)
    }

    /// Whether the cell at the logical column `col` is shown right to
    /// left; the paragraph's direction beyond the row.
    #[must_use]
    pub fn log_is_rtl(&self, col: i64) -> bool {
        self.vis_is_rtl(self.log2vis(col))
    }

    /// The joining form of the character at the visual column `col`: none
    /// where it takes none and is shown as itself (VTE's
    /// `vis_get_shaped_char`).
    #[must_use]
    pub fn vis_form(&self, col: i64) -> Option<Form> {
        usize::try_from(col)
            .ok()
            .and_then(|at| self.visual.get(at))
            .and_then(|shown| shown.form)
    }

    /// The character shown for `character` at the visual column `col`:
    /// its mirror where the cell is shown right to left, a box-drawing
    /// character's too in a paragraph of mode 2500.
    #[must_use]
    pub fn vis_mirror(&self, col: i64, character: char) -> char {
        if self.vis_is_rtl(col) {
            mirror(character, self.box_mirror)
        } else {
            character
        }
    }

    /// Whether the paragraph's direction, set or detected, is right to
    /// left.
    #[must_use]
    pub const fn base_is_rtl(&self) -> bool {
        self.base_rtl
    }

    /// Whether the paragraph holds a character of the other direction, or
    /// of more than one embedding level: the cursor shows its direction
    /// then.
    #[must_use]
    pub const fn has_foreign(&self) -> bool {
        self.has_foreign
    }

    /// The trivial mapping, or every column mirrored where `rtl`, and the
    /// paragraph's attributes (VTE's `explicit_line` without its shaping).
    fn explicit(&mut self, width: u16, rtl: bool, box_mirror: bool) {
        self.base_rtl = rtl;
        self.has_foreign = false;
        self.box_mirror = box_mirror;
        self.visual.clear();
        self.logical.clear();
        if rtl {
            self.visual.extend((0..width).rev().map(|logical| Shown {
                logical,
                right_to_left: true,
                form: None,
            }));
            self.logical.extend((0..width).rev());
        }
    }

    /// The trivial mapping written out in full, so that a form can be kept
    /// (VTE's expansion of its shortcut notation).
    fn expand(&mut self, width: u16) {
        if self.visual.is_empty() {
            self.visual.extend((0..width).map(|logical| Shown {
                logical,
                right_to_left: false,
                form: None,
            }));
            self.logical.extend(0..width);
        }
    }

    /// The logical columns from the visual ones.
    fn invert(&mut self) {
        self.logical.clear();
        self.logical.resize(self.visual.len(), 0);
        for (visual, shown) in (0_u16..).zip(&self.visual) {
            // Every logical column is one of the row's: the visual ones
            // are a permutation of them.
            self.logical
                .get_mut(usize::from(shown.logical))
                .into_iter()
                .for_each(|slot| *slot = visual);
        }
    }
}

/// The mirrored character of `character`, as a right-to-left cell shows it:
/// its `Bidi_Mirroring_Glyph`, of the tree's version (VTE asks fribidi),
/// and, with `box_drawing`, a box-drawing character's (U+2500 to U+257F)
/// left and right swapped; itself where it has none (VTE's
/// `vte_bidi_get_mirror_char`).
#[must_use]
pub(crate) fn mirror(character: char, box_drawing: bool) -> char {
    /// Each box-drawing character's mirror, by its offset from U+2500.
    const MIRRORED_2500: [u8; 0x80] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x10, 0x11, 0x12,
        0x13, 0x0c, 0x0d, 0x0e, 0x0f, 0x18, 0x19, 0x1a, 0x1b, 0x14, 0x15, 0x16, 0x17, 0x24, 0x25,
        0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x2c,
        0x2e, 0x2d, 0x2f, 0x30, 0x32, 0x31, 0x33, 0x34, 0x36, 0x35, 0x37, 0x38, 0x3a, 0x39, 0x3b,
        0x3c, 0x3e, 0x3d, 0x3f, 0x40, 0x41, 0x42, 0x44, 0x43, 0x46, 0x45, 0x47, 0x48, 0x4a, 0x49,
        0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x55, 0x56, 0x57, 0x52, 0x53, 0x54, 0x5b, 0x5c,
        0x5d, 0x58, 0x59, 0x5a, 0x61, 0x62, 0x63, 0x5e, 0x5f, 0x60, 0x64, 0x65, 0x66, 0x67, 0x68,
        0x69, 0x6a, 0x6b, 0x6c, 0x6e, 0x6d, 0x70, 0x6f, 0x72, 0x71, 0x73, 0x76, 0x75, 0x74, 0x77,
        0x7a, 0x79, 0x78, 0x7b, 0x7e, 0x7d, 0x7c, 0x7f,
    ];
    match u32::from(character).checked_sub(0x2500) {
        Some(offset @ 0..0x80) => {
            if !box_drawing {
                return character;
            }
            usize::try_from(offset)
                .ok()
                .and_then(|at| MIRRORED_2500.get(at))
                .and_then(|&mirrored| char::from_u32(0x2500 + u32::from(mirrored)))
                .unwrap_or(character)
        }
        _ => bidirectional::mirror(character).unwrap_or(character),
    }
}

/// The cells of `row` a view of `width` columns shows: at most `width`,
/// and a wide character that the width cuts left out whole (VTE's
/// `RingView::update`).
pub(crate) fn shown_cells(row: &Row, width: u16) -> &[Cell] {
    let cells = row.cells();
    let mut end = cells.len().min(usize::from(width));
    while end > 0 && cells.get(end).is_some_and(|cell| cell.attr.fragment()) {
        end -= 1;
    }
    cells.get(..end).unwrap_or_default()
}

/// One paragraph and what laying it out needs: its rows from the first,
/// each `None` where the ring holds none, and the layouts of the rows the
/// view shows, the first of them the paragraph's row `shown_from`; the
/// rows before and after are context alone.
pub(crate) struct Paragraph<'a> {
    /// The rows, from the paragraph's first.
    pub(crate) rows: &'a [Option<&'a Row>],
    /// The paragraph's row the first layout is of.
    pub(crate) shown_from: usize,
    /// The layouts of the rows the view shows, in order.
    pub(crate) layouts: &'a mut [BidiRow],
    /// The clusters the cells' values name.
    pub(crate) clusters: &'a Clusters,
    /// The view's columns.
    pub(crate) width: u16,
}

impl Paragraph<'_> {
    /// Lays out the paragraph (VTE's `BidiRunner::paragraph`).
    pub(crate) fn run(&mut self) {
        let flags = self
            .rows
            .first()
            .copied()
            .flatten()
            .map_or(0, |row| row.bidi_flags);
        if flags & BIDI_FLAG_IMPLICIT != 0 && self.rows.len() <= PARAGRAPH_LENGTH_MAX {
            self.implicit(flags);
        } else {
            self.explicit(flags & BIDI_FLAG_RTL != 0, true);
        }
    }

    /// The layout of the paragraph's row `index`, if the view shows it.
    fn layout(&mut self, index: usize) -> Option<&mut BidiRow> {
        self.layouts.get_mut(index.checked_sub(self.shown_from)?)
    }

    /// Lays out every row explicitly, its letters joined as written where
    /// `join` (VTE's `explicit_paragraph`).
    fn explicit(&mut self, rtl: bool, join: bool) {
        let (rows, clusters, width) = (self.rows, self.clusters, self.width);
        for (index, row) in rows.iter().enumerate() {
            if let Some(layout) = self.layout(index) {
                layout.explicit(width, rtl, box_mirror(*row));
                if let Some(row) = row.filter(|_| join) {
                    join_explicit(layout, width, shown_cells(row, width), clusters);
                }
            }
        }
    }

    /// Resolves the paragraph by the bidirectional algorithm and lays out
    /// each of its rows as a line of it (VTE's `implicit_paragraph`).
    fn implicit(&mut self, flags: u8) {
        let set = if flags & BIDI_FLAG_RTL == 0 {
            Direction::LeftToRight
        } else {
            Direction::RightToLeft
        };
        let text = Text::of(self.rows, self.clusters, self.width);
        let direction = if flags & BIDI_FLAG_AUTO == 0 {
            set
        } else {
            bidirectional::first_strong(&text.characters).unwrap_or(set)
        };
        let resolved = SingleParagraph::new(&text.characters, Some(direction));
        let rtl = resolved.is_right_to_left();
        let uniform = resolved.is_uniform();
        let levels: Vec<(char, u8)> = text
            .characters
            .char_indices()
            .map(|(at, character)| (character, resolved.level_at(at).unwrap_or(0)))
            .collect();
        let forms = joining::forms(&levels);
        if !rtl && uniform && forms.iter().all(Option::is_none) {
            // Left to right with nothing else and no letter joined: the
            // trivial mapping, as VTE's shortcut has it.
            self.explicit(false, false);
            return;
        }
        let (rows, width) = (self.rows, self.width);
        for (index, row) in rows.iter().enumerate() {
            if let Some(layout) = self.layout(index) {
                layout.base_rtl = rtl;
                layout.has_foreign = !uniform;
                layout.box_mirror = box_mirror(*row);
                text.line(index, &resolved, &forms, width, layout);
            }
        }
    }
}

/// Whether `row` mirrors box drawing (mode 2500): each row's own flag, as
/// VTE reads it where it draws the row.
fn box_mirror(row: Option<&Row>) -> bool {
    row.is_some_and(|row| row.bidi_flags & BIDI_FLAG_BOX_MIRROR != 0)
}

/// A cell of a paragraph's text: where its first character stands in the
/// text, its logical column, and the columns it takes.
#[derive(Debug, Clone, Copy)]
struct Placed {
    /// The byte its first character begins at.
    at: usize,
    /// The index of its first character among the text's characters.
    index: usize,
    /// Its logical column.
    column: u16,
    /// The columns it takes: itself and the fragments after it.
    span: u16,
}

/// A paragraph's text as the algorithm reads it: each cell's characters,
/// an erased cell as a space, the fragments of wide characters left out
/// (VTE's `fribidi_chars`, `fribidi_map` and `fribidi_to_term`), and
/// where each row's cells lie in it.
struct Text {
    /// The characters.
    characters: String,
    /// Each cell, in logical order.
    cells: Vec<Placed>,
    /// Each row's cells, a range of `cells`, and the columns they take.
    rows: Vec<(Range<usize>, u16)>,
}

impl Text {
    /// The text of `rows`, each cut to `width`.
    fn of(rows: &[Option<&Row>], clusters: &Clusters, width: u16) -> Self {
        let mut text = String::new();
        let mut count = 0;
        let mut cells: Vec<Placed> = Vec::new();
        let mut spans = Vec::new();
        let mut characters = Vec::new();
        for row in rows {
            let first = cells.len();
            let shown = row.map_or(&[][..], |row| shown_cells(row, width));
            for (column, cell) in (0_u16..).zip(shown) {
                if cell.attr.fragment()
                    && let Some(last) = cells.get_mut(first..).and_then(<[Placed]>::last_mut)
                {
                    last.span += 1;
                    continue;
                }
                cells.push(Placed {
                    at: text.len(),
                    index: count,
                    column,
                    span: 1,
                });
                characters.clear();
                if cell.c == 0 || cell.attr.fragment() {
                    characters.push(' ');
                } else {
                    clusters.characters(cell.c, &mut characters);
                }
                count += characters.len();
                text.extend(characters.iter());
            }
            let length = u16::try_from(shown.len()).unwrap_or(u16::MAX);
            spans.push((first..cells.len(), length));
        }
        Self {
            characters: text,
            cells,
            rows: spans,
        }
    }

    /// Lays out the row `index` of the paragraph as a line of `resolved`
    /// in a view of `width` columns, each cell with the form of its first
    /// character among `forms` (VTE's reshuffling of one line).
    fn line(
        &self,
        index: usize,
        resolved: &SingleParagraph<'_>,
        forms: &[Option<Form>],
        width: u16,
        layout: &mut BidiRow,
    ) {
        let (range, length) = self.rows.get(index).cloned().unwrap_or_default();
        let cells = self.cells.get(range.clone()).unwrap_or_default();
        let start = cells.first().map_or(self.characters.len(), |cell| cell.at);
        let end = self
            .cells
            .get(range.end)
            .map_or(self.characters.len(), |cell| cell.at);
        let runs = resolved.line(start..end);
        layout.visual.clear();
        if !layout.base_rtl
            && runs.iter().all(|run| run.level == 0)
            && cells
                .iter()
                .all(|cell| forms.get(cell.index).copied().flatten().is_none())
        {
            // A line of the left-to-right paragraph with nothing else in
            // it and no letter joined: the trivial mapping.
            layout.logical.clear();
            return;
        }
        if layout.base_rtl {
            // The columns no cell takes, on the left.
            layout
                .visual
                .extend((length..width).rev().map(|logical| Shown {
                    logical,
                    right_to_left: true,
                    form: None,
                }));
        }
        for run in runs {
            let first = cells.partition_point(|cell| cell.at < run.range.start);
            let last = cells.partition_point(|cell| cell.at < run.range.end);
            let run_cells = cells.get(first..last).unwrap_or_default();
            let right_to_left = run.is_right_to_left();
            let mut place = |cell: &Placed| {
                let form = forms.get(cell.index).copied().flatten();
                let columns = cell.column..cell.column.saturating_add(cell.span);
                let shown = |logical| Shown {
                    logical,
                    right_to_left,
                    form,
                };
                if right_to_left {
                    layout.visual.extend(columns.rev().map(shown));
                } else {
                    layout.visual.extend(columns.map(shown));
                }
            };
            if right_to_left {
                run_cells.iter().rev().for_each(&mut place);
            } else {
                run_cells.iter().for_each(&mut place);
            }
        }
        if !layout.base_rtl {
            // The columns no cell takes, on the right.
            layout.visual.extend((length..width).map(|logical| Shown {
                logical,
                right_to_left: false,
                form: None,
            }));
        }
        layout.invert();
    }
}

/// The cell of an explicit row at the visual column `column` where it
/// holds a letter, with the direction of the letter's script.
fn letter<'c>(
    layout: &BidiRow,
    cells: &'c [Cell],
    clusters: &Clusters,
    column: u16,
) -> Option<(Direction, &'c Cell)> {
    let cell = usize::try_from(layout.vis2log(i64::from(column)))
        .ok()
        .and_then(|logical| cells.get(logical))
        .filter(|cell| !cell.attr.fragment())?;
    bidirectional::strong(clusters.base(cell.c)).map(|direction| (direction, cell))
}

/// Gives each word of an explicit row its letters' joining forms, a word
/// being the letters of one direction side by side, read as they are
/// written: from the right where the direction is right to left, since a
/// program that orders its own text writes such a word's letters right to
/// left (VTE's `explicit_line_shape`, which takes Arabic letters alone;
/// here the letters of every script, Mongolian's read from the left).
fn join_explicit(layout: &mut BidiRow, width: u16, cells: &[Cell], clusters: &Clusters) {
    let mut characters = Vec::new();
    let mut column = 0;
    while column < width {
        let Some((direction, _)) = letter(layout, cells, clusters, column) else {
            column += 1;
            continue;
        };
        let mut end = column + 1;
        while end < width
            && letter(layout, cells, clusters, end).is_some_and(|(next, _)| next == direction)
        {
            end += 1;
        }
        let level = u8::from(direction == Direction::RightToLeft);
        let mut word: Vec<u16> = (column..end).collect();
        if level == 1 {
            word.reverse();
        }
        let mut letters = Vec::new();
        let mut joined = Vec::new();
        for (at, cell) in word
            .iter()
            .filter_map(|&at| letter(layout, cells, clusters, at).map(|(_, cell)| (at, cell)))
        {
            letters.push((at, joined.len()));
            characters.clear();
            clusters.characters(cell.c, &mut characters);
            joined.extend(characters.iter().map(|&character| (character, level)));
        }
        let forms = joining::forms(&joined);
        if forms.iter().any(Option::is_some) {
            layout.expand(width);
            for &(at, index) in &letters {
                // The mapping, written out, holds every visual column.
                layout
                    .visual
                    .get_mut(usize::from(at))
                    .into_iter()
                    .for_each(|shown| shown.form = forms.get(index).copied().flatten());
            }
        }
        column = end;
    }
}

#[cfg(test)]
mod tests {
    use super::{BidiRow, Paragraph, mirror, shown_cells};
    use crate::cell::Cell;
    use crate::cluster::Clusters;
    use crate::row::Row;
    use crate::terminal::{BIDI_FLAG_IMPLICIT, BIDI_FLAG_RTL};

    /// A cell holding `character`, `columns` wide.
    fn cell(character: char, columns: u32) -> Cell {
        let mut cell = Cell {
            c: u32::from(character),
            ..Cell::BASIC
        };
        cell.attr.set_columns(columns);
        cell
    }

    /// The fragment a wide character's second column holds.
    fn fragment(character: char) -> Cell {
        let mut cell = cell(character, 1);
        cell.attr.set_fragment(true);
        cell
    }

    /// A row of `cells` with the flags `bidi_flags`.
    fn row(cells: &[Cell], bidi_flags: u8) -> Row {
        let mut row = Row::new();
        for &cell in cells {
            row.append(cell);
        }
        row.bidi_flags = bidi_flags;
        row
    }

    /// The layout of `row`, a paragraph of its own, `width` columns wide.
    fn laid_out(row: &Row, width: u16) -> BidiRow {
        let mut layouts = [BidiRow::default()];
        Paragraph {
            rows: &[Some(row)],
            shown_from: 0,
            layouts: &mut layouts,
            clusters: &Clusters::new(),
            width,
        }
        .run();
        let [layout] = layouts;
        layout
    }

    /// Verifies: REQ-TERMINAL-19. Technique: boundary (a row as wide as
    /// the view, wider, and a wide character the view's edge cuts).
    /// Oracle: VTE 0.80.1's ringview.cc (a row wider than the screen cut
    /// to it, a character left unfinished cut whole).
    #[test]
    fn a_row_wider_than_the_view_is_cut_to_whole_characters() {
        let wide = row(
            &[cell('a', 1), cell('\u{4e2d}', 2), fragment('\u{4e2d}')],
            0,
        );
        assert_eq!(shown_cells(&wide, 3).len(), 3);
        assert_eq!(shown_cells(&wide, 2).len(), 1);
        assert_eq!(shown_cells(&wide, 9).len(), 3);
        assert_eq!(shown_cells(&Row::new(), 4).len(), 0);
        // Cut, the wide character's column is shown as an unused one.
        let layout = laid_out(
            &row(
                &[
                    cell('\u{5d0}', 1),
                    cell('\u{4e2d}', 2),
                    fragment('\u{4e2d}'),
                ],
                BIDI_FLAG_IMPLICIT,
            ),
            2,
        );
        assert_eq!((layout.vis2log(0), layout.vis2log(1)), (0, 1));
    }

    /// Verifies: REQ-TERMINAL-19, REQ-TERMINAL-2. Technique: error guessing
    /// (a fragment with no character before it, which no function writes).
    /// Oracle: the logical row: every column is shown once.
    #[test]
    fn a_fragment_with_no_character_before_it_is_shown_as_a_cell_of_its_own() {
        let layout = laid_out(
            &row(
                &[fragment('x'), cell('\u{5d0}', 1), cell('\u{5d1}', 1)],
                BIDI_FLAG_IMPLICIT | BIDI_FLAG_RTL,
            ),
            4,
        );
        let shown: Vec<i64> = (0..4).map(|col| layout.vis2log(col)).collect();
        assert_eq!(shown, [3, 2, 1, 0]);
    }

    /// Verifies: REQ-TERMINAL-19. Technique: exhaustive (every box-drawing
    /// character, with mode 2500 and without). Oracle: VTE 0.80.1's
    /// bidi.cc (its table swaps left and right in pairs, so that mirroring
    /// twice gives the character back; without the mode a box-drawing
    /// character is itself).
    #[test]
    fn box_drawing_characters_mirror_in_pairs() {
        for code in 0x2500..0x2580 {
            let character = char::from_u32(code).unwrap_or_default();
            assert_eq!(mirror(mirror(character, true), true), character);
            assert_eq!(mirror(character, false), character);
        }
        assert_eq!(mirror('\u{2514}', true), '\u{2518}');
        assert_eq!(mirror('\u{2580}', true), '\u{2580}');
        assert_eq!(mirror('(', false), ')');
        assert_eq!(mirror('a', true), 'a');
    }
}
