// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/vte.cc, src/vteinternal.hh), by Red Hat, Inc. and
// Christian Persch, under the LGPL-3.0-or-later, conveyed under the
// GPL-3.0-or-later as section 2 of the LGPL lets; the notice is in this
// crate's ATTRIBUTION.md; changed for atomos as
// docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/vte.cc`, `src/vteinternal.hh`; translated into Rust.
//!
//! The screens and what the functions do to them: the methods of VTE's
//! `Terminal` that its handlers call -- rows made and wrapped, text
//! scrolled, the cursor moved with scrolling, characters inserted, the
//! cursor saved and restored, the size changed.
//!
//! Rows are numbered from the start of a screen's history, as VTE numbers
//! them; the screen's top row is its `insert_delta`. Rows and columns are
//! signed, as VTE's `long`, so that VTE's arithmetic reads the same.

use super::State;
use super::settings::{BIDI_FLAG_AUTO, BIDI_FLAG_BOX_MIRROR, BIDI_FLAG_IMPLICIT, BIDI_FLAG_RTL};
use crate::cell::{Cell, DEFAULT_BACKGROUND};
use crate::cluster::Clusters;
use crate::modes::{EcmaMode, PrivateMode};
use crate::ring::Ring;
use crate::row::Row;
use crate::shown::Place;

/// A position on a screen (VTE's `VteVisualPosition`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Position {
    /// The row, from the start of the history, or from the screen's top
    /// where said.
    pub row: i64,
    /// The column, from 0.
    pub col: i64,
}

/// The character set a slot, G0 or G1, maps to (VTE's
/// `VteCharacterReplacement`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Replacement {
    /// The characters as they are.
    #[default]
    None,
    /// DEC's Special Character and Line Drawing Set.
    LineDrawing,
}

/// What DECSC saves of a screen (VTE's `VteScreen::saved`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Saved {
    /// The cursor, from the screen's top.
    pub cursor: Position,
    /// Whether the cursor was last moved by a graphic character.
    pub cursor_advanced_by_graphic_character: bool,
    /// DECSCNM.
    pub reverse_mode: bool,
    /// DECOM.
    pub origin_mode: bool,
    /// The attributes new characters take, without a hyperlink: the
    /// hyperlink is no rendition, and an index saved could name another
    /// hyperlink by the time it is restored (departure 55 of the port's
    /// page).
    pub defaults: Cell,
    /// The attributes erased cells take.
    pub colour_defaults: Cell,
    /// The character sets of G0 and G1.
    pub character_replacements: [Replacement; 2],
    /// Which of G0 and G1 is shifted in.
    pub character_replacement: usize,
}

/// A screen: the normal one with its history, or the alternate one
/// (VTE's `VteScreen`).
#[derive(Debug, Clone)]
pub struct Screen {
    /// The rows.
    pub ring: Ring,
    /// The cursor, its row from the start of the history.
    pub cursor: Position,
    /// Whether the last relevant input was a graphic character rather
    /// than an explicit move of the cursor: it decides whether the next
    /// character wraps at a right margin that is not the screen's edge
    /// (vte issue 2677).
    pub cursor_advanced_by_graphic_character: bool,
    /// The number of the screen's top row.
    pub insert_delta: i64,
    /// What DECSC saved.
    pub saved: Saved,
}

impl Screen {
    /// A screen of at most `max_rows` rows.
    pub(crate) fn new(max_rows: u64) -> Self {
        Self {
            ring: Ring::new(max_rows),
            cursor: Position::default(),
            cursor_advanced_by_graphic_character: false,
            insert_delta: 0,
            saved: Saved {
                defaults: Cell::BASIC,
                colour_defaults: Cell::BASIC,
                ..Saved::default()
            },
        }
    }
}

/// The margins DECSTBM and DECSLRM set, inclusive and from 0, and whether
/// they are not the screen's edges (VTE's `scrolling_region`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrollingRegion {
    /// The screen's columns.
    width: i64,
    /// The screen's rows.
    height: i64,
    /// The top margin.
    top: i64,
    /// The bottom margin.
    bottom: i64,
    /// The left margin.
    left: i64,
    /// The right margin.
    right: i64,
    /// Whether any margin is not the screen's edge.
    restricted: bool,
}

impl ScrollingRegion {
    /// The margins of a screen of `width` columns and `height` rows, at its
    /// edges.
    #[must_use]
    pub const fn new(width: i64, height: i64) -> Self {
        Self {
            width,
            height,
            top: 0,
            bottom: height - 1,
            left: 0,
            right: width - 1,
            restricted: false,
        }
    }

    /// The top margin.
    #[must_use]
    pub const fn top(&self) -> i64 {
        self.top
    }

    /// The bottom margin.
    #[must_use]
    pub const fn bottom(&self) -> i64 {
        self.bottom
    }

    /// The left margin.
    #[must_use]
    pub const fn left(&self) -> i64 {
        self.left
    }

    /// The right margin.
    #[must_use]
    pub const fn right(&self) -> i64 {
        self.right
    }

    /// Whether any margin is not the screen's edge.
    #[must_use]
    pub const fn is_restricted(&self) -> bool {
        self.restricted
    }

    /// Whether the position lies inside the margins.
    #[must_use]
    pub const fn contains_row_col(&self, row: i64, col: i64) -> bool {
        row >= self.top && row <= self.bottom && col >= self.left && col <= self.right
    }

    /// Notes whether any margin is not the screen's edge.
    const fn update_restricted(&mut self) {
        self.restricted = self.top != 0
            || self.bottom != self.height - 1
            || self.left != 0
            || self.right != self.width - 1;
    }

    /// Sets the top and bottom margins.
    pub const fn set_vertical(&mut self, top: i64, bottom: i64) {
        self.top = top;
        self.bottom = bottom;
        self.update_restricted();
    }

    /// Sets the left and right margins.
    pub const fn set_horizontal(&mut self, left: i64, right: i64) {
        self.left = left;
        self.right = right;
        self.update_restricted();
    }

    /// The top and bottom margins back at the screen's edges.
    pub const fn reset_vertical(&mut self) {
        self.set_vertical(0, self.height - 1);
    }

    /// The left and right margins back at the screen's edges.
    pub const fn reset_horizontal(&mut self) {
        self.set_horizontal(0, self.width - 1);
    }
}

/// A row number as the ring's; a row before the first is the first.
pub(crate) fn ring_row(row: i64) -> u64 {
    u64::try_from(row).unwrap_or(0)
}

/// A count or column as an index; a negative one is 0.
pub(crate) fn index(value: i64) -> usize {
    usize::try_from(value).unwrap_or(0)
}

/// A ring's row number as a row; past `i64::MAX` it is `i64::MAX`.
pub(crate) fn row_number(row: u64) -> i64 {
    i64::try_from(row).unwrap_or(i64::MAX)
}

/// Mends what writing from `start` to `end` of `data` cuts in half, as
/// [`State::cleanup_fragments`] says; whether a character other than a
/// tab was cut, so that the row must be drawn again.
pub(crate) fn mend_fragments(data: &mut Row, start: usize, end: usize) -> bool {
    let cells = data.cells_mut();
    // Taken first: mending the right side may mend the cell at `start`.
    let start_is_fragment = cells.get(start).is_some_and(|cell| cell.attr.fragment());
    let mut invalidate = mend_right(cells, end).unwrap_or(false);
    if start_is_fragment {
        for cell in cells.iter_mut().take(start).rev() {
            let head = !cell.attr.fragment();
            if head && cell.c != u32::from('\t') {
                invalidate = true;
            }
            cell.c = u32::from(' ');
            cell.attr.set_fragment(false);
            cell.attr.set_columns(1);
            if head {
                break;
            }
        }
    }
    invalidate
}

/// Mends the wide character or tab whose part at `end` is cut from its
/// head: a wide character's part becomes a space, a tab's the rest of the
/// tab. `None` if the cell at `end` is no such part; else whether a
/// character other than a tab was cut.
fn mend_right(cells: &mut [Cell], end: usize) -> Option<bool> {
    cells.get(end).filter(|cell| cell.attr.fragment())?;
    let head = cells
        .get(..end)?
        .iter()
        .rposition(|cell| !cell.attr.fragment())?;
    let (character, columns) = cells.get(head).map(|cell| (cell.c, cell.attr.columns()))?;
    let cell = cells.get_mut(end)?;
    cell.attr.set_fragment(false);
    if character == u32::from('\t') {
        cell.c = u32::from('\t');
        let cut = u32::try_from(end - head).unwrap_or(u32::MAX);
        cell.attr.set_columns(columns.saturating_sub(cut));
        Some(false)
    } else {
        cell.c = u32::from(' ');
        cell.attr.set_columns(1);
        Some(true)
    }
}

impl State {
    /// The screen shown.
    pub(crate) fn screen(&self) -> &Screen {
        &self.screens[self.active]
    }

    /// The screen shown, to change.
    pub(crate) fn screen_mut(&mut self) -> &mut Screen {
        &mut self.screens[self.active]
    }

    /// The ring of the screen shown, to change, and the clusters its cells
    /// name, which freezing and thawing its rows read and make.
    pub(crate) fn ring_and_clusters(&mut self) -> (&mut Ring, &mut Clusters) {
        (&mut self.screens[self.active].ring, &mut self.clusters)
    }

    /// Where the screen shown stands, for its damage: its top, which
    /// screen it is, and its rows.
    pub(crate) fn place(&self) -> Place {
        Place {
            top: self.screen().insert_delta,
            screen: self.active,
            height: u16::try_from(self.row_count).unwrap_or(u16::MAX),
        }
    }

    /// Notes that the rows from `first` to `last` changed (VTE's
    /// `invalidate_rows`).
    pub(crate) fn invalidate_rows(&mut self, first: i64, last: i64) {
        let place = self.place();
        self.damage.add(place, first, last);
    }

    /// Notes that the rows from `first` to `last` changed, with the rows of
    /// their paragraphs around them (VTE's `invalidate_rows_and_context`).
    pub(crate) fn invalidate_rows_and_context(&mut self, first: i64, last: i64) {
        let row_count = self.row_count;
        let screen = &mut self.screens[self.active];
        let mut first = first;
        while first > screen.insert_delta && screen.ring.is_soft_wrapped(ring_row(first - 1)) {
            first -= 1;
        }
        let mut last = last;
        while last < screen.insert_delta + row_count - 1
            && screen.ring.is_soft_wrapped(ring_row(last))
        {
            last += 1;
        }
        let place = self.place();
        self.damage.add(place, first, last);
    }

    /// Notes that every row changed (VTE's `invalidate_all`).
    pub(crate) fn invalidate_all(&mut self) {
        let place = self.place();
        self.damage.add_all(place);
    }

    /// The row `row` of the screen shown, if writable (VTE's
    /// `find_row_data`, which thaws a frozen row; every row of the screen
    /// and the row above it are writable, as [`Ring::set_visible_rows`]
    /// keeps them, and [`State::read_row_data`] reads the history's).
    pub(crate) fn find_row_data(&self, row: i64) -> Option<&Row> {
        if row < 0 {
            return None;
        }
        self.screen().ring.writable_index(ring_row(row))
    }

    /// The row `row` of the screen shown, a frozen row thawed from the
    /// history to be read, if the ring holds it (VTE's `find_row_data`).
    pub(crate) fn read_row_data(&mut self, row: i64) -> Option<&Row> {
        if row < 0 {
            return None;
        }
        let (ring, clusters) = self.ring_and_clusters();
        ring.index(ring_row(row), clusters)
    }

    /// The row `row` of the screen shown to change, if the ring holds it
    /// (VTE's `find_row_data_writable`).
    pub(crate) fn find_row_data_writable(&mut self, row: i64) -> Option<&mut Row> {
        if row < 0 || !self.screen().ring.contains(ring_row(row)) {
            return None;
        }
        let (ring, clusters) = self.ring_and_clusters();
        ring.index_writable(ring_row(row), clusters)
    }

    /// The bidirectional flags new rows take, from BDSM, SCP's direction
    /// and VTE's private modes (VTE's `get_bidi_flags`). The emulator
    /// keeps them on the rows; drawing by them is the view's.
    pub(crate) const fn bidi_flags(&self) -> u8 {
        let mut flags = 0;
        if self.modes_ecma.get(EcmaMode::Bdsm) {
            flags |= BIDI_FLAG_IMPLICIT;
        }
        if self.bidi_rtl {
            flags |= BIDI_FLAG_RTL;
        }
        if self.modes_private.get(PrivateMode::VteBidiAuto) {
            flags |= BIDI_FLAG_AUTO;
        }
        if self.modes_private.get(PrivateMode::VteBidiBoxMirror) {
            flags |= BIDI_FLAG_BOX_MIRROR;
        }
        flags
    }

    /// Inserts a row at `position`; with `fill`, filled with the background
    /// colour if it is not the default (VTE's `ring_insert`). Every caller
    /// inserts at most at the ring's next row, so VTE's appending of rows
    /// up to `position` is never needed.
    pub(crate) fn ring_insert(&mut self, position: i64, fill: bool) {
        let filler = self.colour_defaults;
        let fill = fill && filler.attr.back() != DEFAULT_BACKGROUND;
        let columns = index(self.column_count);
        let bidi_flags = self.bidi_flags();
        let (ring, clusters) = self.ring_and_clusters();
        if let Some(row) = ring.insert(ring_row(position), bidi_flags, clusters)
            && fill
        {
            row.fill(filler, columns);
        }
    }

    /// Appends a row (VTE's `ring_append`).
    pub(crate) fn ring_append(&mut self, fill: bool) {
        let next = row_number(self.screen().ring.next());
        self.ring_insert(next, fill);
    }

    /// Removes the row `position` (VTE's `ring_remove`).
    pub(crate) fn ring_remove(&mut self, position: i64) {
        let (ring, clusters) = self.ring_and_clusters();
        ring.remove(ring_row(position), clusters);
    }

    /// Makes the cursor's row exist, appending rows up to it (VTE's
    /// `ensure_row`).
    pub(crate) fn ensure_row(&mut self) {
        let screen = self.screen();
        let delta = screen.cursor.row - row_number(screen.ring.next()) + 1;
        for _ in 0..delta.max(0) {
            self.ring_append(false);
        }
    }

    /// Makes the cursor's row exist and written up to the cursor (VTE's
    /// `ensure_cursor`).
    pub(crate) fn ensure_cursor(&mut self) {
        self.ensure_row();
        let cursor = self.screen().cursor;
        let (row, col) = (cursor.row, index(cursor.col));
        // The row exists: ensure_row made it.
        let (ring, clusters) = self.ring_and_clusters();
        let data = ring.index_writable(ring_row(row), clusters);
        let Some(data) = data else { return };
        data.fill(Cell::BASIC, col);
    }

    /// Moves the screen's top down so that the screen holds the newest
    /// row and the cursor (VTE's `update_insert_delta`).
    pub(crate) fn update_insert_delta(&mut self) {
        self.ensure_row();
        let row_count = self.row_count;
        let screen = self.screen_mut();
        let rows = row_number(screen.ring.next());
        let delta = screen
            .insert_delta
            .min(rows - row_count)
            .max(screen.cursor.row - (row_count - 1))
            .max(row_number(screen.ring.delta()));
        screen.insert_delta = delta;
    }

    /// Ends the row `row` with a line feed rather than a wrap (VTE's
    /// `set_hard_wrapped`).
    pub(crate) fn set_hard_wrapped(&mut self, row: i64) {
        let Some(data) = self.find_row_data_writable(row) else {
            return;
        };
        if !data.soft_wrapped {
            return;
        }
        data.soft_wrapped = false;
        self.invalidate_rows_and_context(row, row + 1);
    }

    /// Makes the row `row` wrap into the next, which takes its paragraph's
    /// bidirectional flags (VTE's `set_soft_wrapped`).
    pub(crate) fn set_soft_wrapped(&mut self, row: i64) {
        // The row exists: the wrap made it.
        let data = self.find_row_data_writable(row);
        let Some(data) = data else { return };
        if data.soft_wrapped {
            return;
        }
        data.soft_wrapped = true;
        let bidi_flags = data.bidi_flags;
        let mut next = row + 1;
        // Only the first row of the next paragraph is compared, as VTE
        // compares it: differing, the paragraph takes the flags whole.
        if self
            .find_row_data(next)
            .is_some_and(|data| data.bidi_flags == bidi_flags)
        {
            self.invalidate_rows_and_context(row, row + 1);
            return;
        }
        while let Some(data) = self.find_row_data_writable(next) {
            data.bidi_flags = bidi_flags;
            if !data.soft_wrapped {
                break;
            }
            next += 1;
        }
        self.invalidate_rows_and_context(row, row + 1);
    }

    /// Mends what writing from `start` to `end` of the cursor's row cuts
    /// in half (VTE's `cleanup_fragments` on the cursor's row).
    pub(crate) fn cleanup_cursor_fragments(&mut self, start: i64, end: i64) {
        self.ensure_row();
        let row = self.screen().cursor.row;
        self.cleanup_fragments(row, start, end);
    }

    /// Mends what writing from `start` to `end` of the row `row` cuts in
    /// half: a wide character's half becomes a space, a tab cut on its
    /// right a shorter tab, one cut on its left spaces (VTE's
    /// `cleanup_fragments`).
    pub(crate) fn cleanup_fragments(&mut self, row: i64, start: i64, end: i64) {
        let mended = self
            .find_row_data_writable(row)
            .is_some_and(|data| mend_fragments(data, index(start), index(end)));
        if mended {
            self.invalidate_rows_and_context(row, row);
        }
    }

    /// Writes `cell` over the columns from `left` to `right` of the row
    /// `row`, written up to `right` first.
    fn erase_span(&mut self, row: i64, left: i64, right: i64, cell: Cell) {
        // The row exists and is written up to `right`: the scroll's rows
        // are covered and prepared first.
        let (ring, clusters) = self.ring_and_clusters();
        let span = ring
            .index_writable(ring_row(row), clusters)
            .and_then(|data| data.cells_mut().get_mut(index(left)..=index(right)));
        let Some(span) = span else { return };
        span.fill(cell);
    }

    /// Copies the columns from `left` to `right` of the row `from` onto
    /// the row `to`; both written up to `right` (VTE's
    /// `_vte_row_data_copy_range` in the scrolls).
    fn copy_span(&mut self, from: i64, to: i64, left: i64, right: i64) {
        let (ring, clusters) = self.ring_and_clusters();
        let span = index(left)..=index(right);
        let cells: Vec<Cell> = ring
            .writable_index(ring_row(from))
            .and_then(|data| data.cells().get(span.clone()))
            .map_or_else(Vec::new, <[Cell]>::to_vec);
        // Both rows are prepared up to `right`, so the spans are as long.
        let target = ring
            .index_writable(ring_row(to), clusters)
            .and_then(|data| data.cells_mut().get_mut(span))
            .filter(|target| target.len() == cells.len());
        let Some(target) = target else { return };
        target.copy_from_slice(&cells);
    }

    /// Writes every row from `top` to `bottom` up to `right`, and mends
    /// what the margins `left` and `right` cut in half.
    fn prepare_partial_rows(&mut self, top: i64, bottom: i64, left: i64, right: i64) {
        for row in top..=bottom {
            self.fill_row_to(row, right);
        }
        for row in top..=bottom {
            self.cleanup_fragments(row, left, left);
            self.cleanup_fragments(row, right + 1, right + 1);
        }
    }

    /// Writes the row `row`, which the ring holds, up to the column
    /// `right`.
    fn fill_row_to(&mut self, row: i64, right: i64) {
        let (ring, clusters) = self.ring_and_clusters();
        let data = ring.index_writable(ring_row(row), clusters);
        let Some(data) = data else { return };
        data.fill(Cell::BASIC, index(right) + 1);
    }

    /// The cell a scroll writes over the cells it frees: with `fill`, the
    /// colours of erased cells, else the default cell.
    const fn erased_cell(&self, fill: bool) -> Cell {
        if fill {
            self.colour_defaults
        } else {
            Cell::BASIC
        }
    }

    /// Appends rows until the ring holds the row `bottom`.
    fn cover(&mut self, bottom: i64) {
        while row_number(self.screen().ring.next()) <= bottom {
            self.ring_append(false);
        }
    }

    /// Scrolls the text of `region` up by `amount` rows; rows that leave
    /// a region at the screen's top, left and right go to the history
    /// (VTE's `scroll_text_up`). The cursor stays where it is on the screen.
    ///
    /// Where the rows go to the history, the screen's top moves down and
    /// the damage follows it as a scroll, the rows that came in noted new
    /// (`crate::shown`); VTE draws everything again there.
    pub(crate) fn scroll_text_up(&mut self, region: ScrollingRegion, amount: i64, fill: bool) {
        let insert_delta = self.screen().insert_delta;
        let top = insert_delta + region.top();
        let bottom = insert_delta + region.bottom();
        let (left, right) = (region.left(), region.right());
        let amount = amount.clamp(1, bottom - top + 1);
        self.cover(bottom);
        if !region.is_restricted() {
            let screen = self.screen_mut();
            screen.insert_delta += amount;
            screen.cursor.row += amount;
            for _ in 0..amount {
                self.ring_append(fill);
            }
        } else if region.top() == 0 && left == 0 && right == self.column_count - 1 {
            self.set_hard_wrapped(bottom);
            let screen = self.screen_mut();
            screen.insert_delta += amount;
            screen.cursor.row += amount;
            for insert_at in bottom + 1..=bottom + amount {
                self.ring_insert(insert_at, fill);
            }
            // The rows below the margin stay where they were: drawn again.
            let last = self.screen().insert_delta + self.row_count - 1;
            self.invalidate_rows(bottom + 1, last);
        } else if left == 0 && right == self.column_count - 1 {
            self.set_hard_wrapped(top - 1);
            self.set_hard_wrapped(bottom);
            for _ in 0..amount {
                self.ring_remove(top);
                self.ring_insert(bottom, fill);
            }
            self.invalidate_rows(top, bottom);
        } else {
            self.prepare_partial_rows(top, bottom, left, right);
            for row in top..=bottom - amount {
                self.copy_span(row + amount, row, left, right);
            }
            let cell = self.erased_cell(fill);
            for row in (bottom - amount + 1).max(top)..=bottom {
                self.erase_span(row, left, right, cell);
            }
            self.invalidate_rows_and_context(top, bottom);
        }
    }

    /// Scrolls the text of `region` down by `amount` rows (VTE's
    /// `scroll_text_down`).
    pub(crate) fn scroll_text_down(&mut self, region: ScrollingRegion, amount: i64, fill: bool) {
        let insert_delta = self.screen().insert_delta;
        let top = insert_delta + region.top();
        let bottom = insert_delta + region.bottom();
        let (left, right) = (region.left(), region.right());
        let amount = amount.clamp(1, bottom - top + 1);
        self.cover(bottom);
        if left == 0 && right == self.column_count - 1 {
            for _ in 0..amount {
                self.ring_remove(bottom);
                self.ring_insert(top, fill);
            }
            self.set_hard_wrapped(top - 1);
            self.set_hard_wrapped(bottom);
            self.invalidate_rows(top, bottom);
        } else {
            self.prepare_partial_rows(top, bottom, left, right);
            let mut row = bottom;
            while row >= top + amount {
                self.copy_span(row - amount, row, left, right);
                row -= 1;
            }
            let cell = self.erased_cell(fill);
            while row >= top {
                self.erase_span(row, left, right, cell);
                row -= 1;
            }
            self.invalidate_rows_and_context(top, bottom);
        }
    }

    /// Scrolls the text of `region` left by `amount` columns, each row
    /// ending with a line feed after, as xterm's (VTE's
    /// `scroll_text_left`).
    pub(crate) fn scroll_text_left(&mut self, region: ScrollingRegion, amount: i64, fill: bool) {
        self.scroll_text_sideways(region, amount, fill, true);
    }

    /// Scrolls the text of `region` right by `amount` columns, the rows'
    /// endings kept, as xterm's (VTE's `scroll_text_right`).
    pub(crate) fn scroll_text_right(&mut self, region: ScrollingRegion, amount: i64, fill: bool) {
        self.scroll_text_sideways(region, amount, fill, false);
    }

    /// Scrolls the text of `region` left or right by `amount` columns.
    fn scroll_text_sideways(
        &mut self,
        region: ScrollingRegion,
        amount: i64,
        fill: bool,
        leftwards: bool,
    ) {
        let insert_delta = self.screen().insert_delta;
        let top = insert_delta + region.top();
        let bottom = insert_delta + region.bottom();
        let (left, right) = (region.left(), region.right());
        let amount = amount.clamp(1, right - left + 1);
        self.cover(bottom);
        let cell = self.erased_cell(fill);
        for row in top..=bottom {
            self.fill_row_to(row, right);
            if leftwards {
                self.cleanup_fragments(row, left, left + amount);
                self.cleanup_fragments(row, right + 1, right + 1);
            } else {
                self.cleanup_fragments(row, left, left);
                self.cleanup_fragments(row, right + 1 - amount, right + 1);
            }
            self.shift_span(row, left, right, amount, cell, leftwards);
            if leftwards {
                self.set_hard_wrapped(row);
            }
        }
        self.invalidate_rows_and_context(top, bottom);
    }

    /// Moves the columns from `left` to `right` of the row `row` left or
    /// right by `amount`, `cell` written over the columns freed.
    fn shift_span(
        &mut self,
        row: i64,
        left: i64,
        right: i64,
        amount: i64,
        cell: Cell,
        leftwards: bool,
    ) {
        // The row is covered and written up to `right`.
        let (ring, clusters) = self.ring_and_clusters();
        let span = ring
            .index_writable(ring_row(row), clusters)
            .and_then(|data| data.cells_mut().get_mut(index(left)..=index(right)));
        let Some(span) = span else { return };
        let width = index(amount).min(span.len());
        if leftwards {
            span.rotate_left(width);
            let kept = span.len() - width;
            span.iter_mut().skip(kept).for_each(|freed| *freed = cell);
        } else {
            span.rotate_right(width);
            span.iter_mut().take(width).for_each(|freed| *freed = cell);
        }
    }

    /// The cursor's row from the screen's top (VTE's
    /// `get_xterm_cursor_row`).
    pub(crate) fn xterm_cursor_row(&self) -> i64 {
        let screen = self.screen();
        screen.cursor.row - screen.insert_delta
    }

    /// The cursor's column as xterm reads it: one left of the right margin
    /// or edge where a graphic character left it beyond (VTE's
    /// `get_xterm_cursor_column`).
    pub(crate) fn xterm_cursor_column(&self) -> i64 {
        let screen = self.screen();
        if screen.cursor.col >= self.column_count {
            self.column_count - 1
        } else if screen.cursor.col == self.scrolling_region.right() + 1
            && screen.cursor_advanced_by_graphic_character
        {
            screen.cursor.col - 1
        } else {
            screen.cursor.col
        }
    }

    /// The cursor one row down, scrolling at the bottom margin; nothing at
    /// a margin outside the region, as DEC STD 070 says (VTE's
    /// `cursor_down_with_scrolling`).
    pub(crate) fn cursor_down_with_scrolling(&mut self, fill: bool) {
        let (row, col) = (self.xterm_cursor_row(), self.xterm_cursor_column());
        let region = self.scrolling_region;
        if row == region.bottom() {
            if col >= region.left() && col <= region.right() {
                self.scroll_text_up(region, 1, fill);
            }
        } else if row != self.row_count - 1 {
            self.screen_mut().cursor.row += 1;
        }
    }

    /// The cursor one row up, scrolling at the top margin (VTE's
    /// `cursor_up_with_scrolling`).
    pub(crate) fn cursor_up_with_scrolling(&mut self, fill: bool) {
        let (row, col) = (self.xterm_cursor_row(), self.xterm_cursor_column());
        let region = self.scrolling_region;
        if row == region.top() {
            if col >= region.left() && col <= region.right() {
                self.scroll_text_down(region, 1, fill);
            }
        } else if row != 0 {
            self.screen_mut().cursor.row -= 1;
        }
    }

    /// The cursor one column right, scrolling at the right margin (VTE's
    /// `cursor_right_with_scrolling`).
    pub(crate) fn cursor_right_with_scrolling(&mut self, fill: bool) {
        let (row, col) = (self.xterm_cursor_row(), self.xterm_cursor_column());
        let region = self.scrolling_region;
        if col == region.right() {
            if row >= region.top() && row <= region.bottom() {
                self.scroll_text_left(region, 1, fill);
            }
        } else if col != self.column_count - 1 {
            self.screen_mut().cursor.col += 1;
        }
    }

    /// The cursor one column left, scrolling at the left margin (VTE's
    /// `cursor_left_with_scrolling`).
    pub(crate) fn cursor_left_with_scrolling(&mut self, fill: bool) {
        let (row, col) = (self.xterm_cursor_row(), self.xterm_cursor_column());
        let region = self.scrolling_region;
        if col == region.left() {
            if row >= region.top() && row <= region.bottom() {
                self.scroll_text_right(region, 1, fill);
            }
        } else if col != 0 {
            self.screen_mut().cursor.col -= 1;
        }
    }

    /// Drops the normal screen's history (VTE's `drop_scrollback`).
    pub(crate) fn drop_scrollback(&mut self) {
        let normal = &mut self.screens[NORMAL];
        normal
            .ring
            .drop_scrollback(ring_row(normal.insert_delta), &mut self.clusters);
        if self.active == NORMAL {
            self.invalidate_all();
        }
    }

    /// Restores what DECSC saved of the screen `which`, the hyperlink being
    /// written kept (VTE's `restore_cursor`, which restores the index it
    /// saved; departure 55 of the port's page).
    pub(crate) fn restore_cursor(&mut self, which: usize) {
        let row_count = self.row_count;
        let screen = screen_at_mut(&mut self.screens, which);
        let saved = screen.saved;
        screen.cursor.col = saved.cursor.col;
        screen.cursor.row = screen.insert_delta + saved.cursor.row.clamp(0, row_count - 1);
        screen.cursor_advanced_by_graphic_character = saved.cursor_advanced_by_graphic_character;
        // atomos: the screen's reverse video restored is every row drawn
        // anew, as when DECSCNM sets it; VTE redraws nothing here.
        if self.modes_private.get(PrivateMode::DecReverseImage) != saved.reverse_mode {
            self.invalidate_all();
        }
        self.modes_private
            .set(PrivateMode::DecReverseImage, saved.reverse_mode);
        self.modes_private
            .set(PrivateMode::DecOrigin, saved.origin_mode);
        let hyperlink = self.defaults.attr.hyperlink;
        self.defaults = saved.defaults;
        self.defaults.attr.hyperlink = hyperlink;
        self.colour_defaults = saved.colour_defaults;
        self.character_replacements = saved.character_replacements;
        self.character_replacement = saved.character_replacement;
    }

    /// Saves the cursor and what goes with it on the screen `which`, the
    /// hyperlink being written not among it (VTE's `save_cursor`;
    /// departure 55 of the port's page).
    pub(crate) fn save_cursor(&mut self, which: usize) {
        let reverse_mode = self.modes_private.get(PrivateMode::DecReverseImage);
        let origin_mode = self.modes_private.get(PrivateMode::DecOrigin);
        let (mut defaults, colour_defaults) = (self.defaults, self.colour_defaults);
        defaults.attr.hyperlink = 0;
        let (character_replacements, character_replacement) =
            (self.character_replacements, self.character_replacement);
        let screen = screen_at_mut(&mut self.screens, which);
        screen.saved = Saved {
            cursor: Position {
                row: screen.cursor.row - screen.insert_delta,
                col: screen.cursor.col,
            },
            cursor_advanced_by_graphic_character: screen.cursor_advanced_by_graphic_character,
            reverse_mode,
            origin_mode,
            defaults,
            colour_defaults,
            character_replacements,
            character_replacement,
        };
    }

    /// The character `character` as the character set shifted in maps it:
    /// DEC's line drawing set maps 5/15 to 7/14 (VTE's
    /// `character_replacement`).
    pub(crate) fn character_replacement(&self, character: char) -> char {
        let replacement = self
            .character_replacements
            .get(self.character_replacement)
            .copied()
            .unwrap_or_default();
        if replacement == Replacement::LineDrawing
            && let Some(&mapped) = u32::from(character)
                .checked_sub(95)
                .and_then(|at| LINE_DRAWING.get(index(i64::from(at))))
        {
            return mapped;
        }
        character
    }
}

/// The normal screen's index.
pub const NORMAL: usize = 0;
/// The alternate screen's index.
pub const ALTERNATE: usize = 1;

/// The screen `which` of `screens`: the alternate one for [`ALTERNATE`],
/// else the normal one.
pub(crate) fn screen_at_mut(screens: &mut [Screen; 2], which: usize) -> &mut Screen {
    let [normal, alternate] = screens;
    if which == ALTERNATE {
        alternate
    } else {
        normal
    }
}

/// DEC's Special Character and Line Drawing Set, for 5/15 to 7/14 (VT525;
/// VTE's `line_drawing_map`).
const LINE_DRAWING: [char; 32] = [
    ' ', '\u{25c6}', '\u{2592}', '\u{2409}', '\u{240c}', '\u{240d}', '\u{240a}', '\u{b0}',
    '\u{b1}', '\u{2424}', '\u{240b}', '\u{2518}', '\u{2510}', '\u{250c}', '\u{2514}', '\u{253c}',
    '\u{23ba}', '\u{23bb}', '\u{2500}', '\u{23bc}', '\u{23bd}', '\u{251c}', '\u{2524}', '\u{2534}',
    '\u{252c}', '\u{2502}', '\u{2264}', '\u{2265}', '\u{3c0}', '\u{2260}', '\u{a3}', '\u{b7}',
];
