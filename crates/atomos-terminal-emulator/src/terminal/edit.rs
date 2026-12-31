// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/vteseq.cc), by Red Hat, Inc., David Herrmann and
// Christian Persch, under the LGPL-3.0-or-later, conveyed under the
// GPL-3.0-or-later as section 2 of the LGPL lets; the notice is in this
// crate's ATTRIBUTION.md; changed for atomos as
// docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/vteseq.cc`; translated into Rust, DECFRA's fill and
//! `copy_rect` departing as the port's page records.
//!
//! The functions that insert, delete, erase, scroll and repeat text,
//! and DEC's functions over rectangles (VTE's handlers in vteseq.cc).
//!
//! Erased cells take the colours of the attributes in force, not their
//! other attributes, as in VTE. The protected attribute is not kept, so
//! the selective functions (DECSED, DECSEL, DECSERA) erase every cell.

use super::State;
use super::cursor::{clamp, parameter_bound};
use super::screen::{index, row_number};
use super::settings::{Pen, collect_sgr};
use crate::cell::{
    ALL_SGR_MASK, Attributes, BLINK_MASK, BOLD_MASK, Cell, DEFAULT_BACKGROUND, DIM_MASK,
    INVISIBLE_MASK, ITALIC_MASK, OVERLINE_MASK, REVERSE_MASK, STRIKETHROUGH_MASK, UNDERLINE_MASK,
};
use crate::modes::PrivateMode;
use crate::parser::{Command, Sequence};
use crate::row::Row;

/// A rectangle of cells, its edges inclusive and from 0; empty where an
/// edge passes the other (VTE's `grid_rect`, `vte::rect_inclusive`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rect {
    /// The left column.
    left: i64,
    /// The top row.
    top: i64,
    /// The right column.
    right: i64,
    /// The bottom row.
    bottom: i64,
}

impl Rect {
    /// The empty rectangle VTE's operations give for no intersection.
    const EMPTY: Self = Self {
        left: 0,
        top: 0,
        right: -1,
        bottom: -1,
    };

    /// Whether the rectangle holds no cell.
    const fn is_empty(self) -> bool {
        self.left > self.right || self.top > self.bottom
    }

    /// The cells of both, or [`Self::EMPTY`].
    fn intersection(self, other: Self) -> Self {
        let rect = Self {
            left: self.left.max(other.left),
            top: self.top.max(other.top),
            right: self.right.min(other.right),
            bottom: self.bottom.min(other.bottom),
        };
        if rect.is_empty() { Self::EMPTY } else { rect }
    }

    /// The rectangle moved by `col` columns and `row` rows.
    const fn translated(self, col: i64, row: i64) -> Self {
        Self {
            left: self.left + col,
            top: self.top + row,
            right: self.right + col,
            bottom: self.bottom + row,
        }
    }

    /// The rectangle moved so that its top left corner stands at `left`
    /// and `top`.
    const fn moved_to(self, left: i64, top: i64) -> Self {
        self.translated(left - self.left, top - self.top)
    }

    /// The intersection with `other`; where there is none, the rectangle
    /// first stretched to `other`'s nearest edges (VTE's
    /// `intersect_or_extend`).
    fn intersect_or_extend(self, other: Self) -> Self {
        let intersection = self.intersection(other);
        if !intersection.is_empty() {
            return intersection;
        }
        Self {
            left: self.left.min(other.right),
            top: self.top.min(other.bottom),
            right: self.right.max(other.left),
            bottom: self.bottom.max(other.top),
        }
        .intersection(other)
    }

    /// The rectangle of `other`'s size at this one's top left corner
    /// (VTE's `size_to`). VTE gives [`Self::EMPTY`] for an empty `other`;
    /// DECCRA, the only caller, never has one, as its destination is kept
    /// to the screen or the margins from a corner inside them.
    const fn sized_to(self, other: Self) -> Self {
        Self {
            left: self.left,
            top: self.top,
            right: self.left + (other.right - other.left),
            bottom: self.top + (other.bottom - other.top),
        }
    }
}

/// The values of underline's three bits (VTE's
/// `VTE_ATTR_UNDERLINE_VALUE_MASK`).
const UNDERLINE_VALUE_MASK: u32 = 0b111;

/// Sets the colour triple of `attr`: foreground, background and
/// decoration, 25, 25 and 14 bits from the lowest.
fn set_colour_triple(attr: &mut Attributes, colours: u64) {
    /// The bits of the foreground and the background.
    const RGB_8: u64 = (1 << 25) - 1;
    attr.set_fore(u32::try_from(colours & RGB_8).unwrap_or(0));
    attr.set_back(u32::try_from((colours >> 25) & RGB_8).unwrap_or(0));
    attr.set_deco(u32::try_from(colours >> 50).unwrap_or(0));
}

/// The attributes DECRARA reverses, gathered from SGR's parameters: each
/// named attribute's bits flipped, the colours ignored (VTE's
/// `VteCellAttrReverseMask`).
#[derive(Debug, Clone, Copy, Default)]
struct ReverseMask {
    /// The bits to reverse.
    bits: u32,
}

impl ReverseMask {
    /// Flips the bits of `mask` if `value`.
    const fn flip(&mut self, mask: u32, value: bool) {
        if value {
            self.bits ^= mask;
        }
    }
}

impl Pen for ReverseMask {
    fn reset_sgr_attributes(&mut self) {
        self.bits ^= ALL_SGR_MASK;
    }

    fn unset(&mut self, _mask: u32) {}

    fn set_bold(&mut self, value: bool) {
        self.flip(BOLD_MASK, value);
    }

    fn set_dim(&mut self, value: bool) {
        self.flip(DIM_MASK, value);
    }

    fn set_italic(&mut self, value: bool) {
        self.flip(ITALIC_MASK, value);
    }

    fn set_underline(&mut self, underline: u32) {
        // Underline's lowest bit, as VTE's `VTE_ATTR_UNDERLINE(1)`.
        self.flip(1 << UNDERLINE_MASK.trailing_zeros(), underline != 0);
    }

    fn set_blink(&mut self, value: bool) {
        self.flip(BLINK_MASK, value);
    }

    fn set_reverse(&mut self, value: bool) {
        self.flip(REVERSE_MASK, value);
    }

    fn set_invisible(&mut self, value: bool) {
        self.flip(INVISIBLE_MASK, value);
    }

    fn set_strikethrough(&mut self, value: bool) {
        self.flip(STRIKETHROUGH_MASK, value);
    }

    fn set_overline(&mut self, value: bool) {
        self.flip(OVERLINE_MASK, value);
    }

    fn set_fore(&mut self, _colour: u32) {}

    fn set_back(&mut self, _colour: u32) {}

    fn set_deco(&mut self, _colour: u32) {}
}

impl State {
    /// Erases the screen: a screen's worth of rows appended, the screen's
    /// top moved to the first of them and the cursor with it, so that the
    /// old text goes to the history (VTE's `clear_screen`).
    pub(crate) fn clear_screen(&mut self) {
        self.maybe_retreat_cursor();
        let row = self.xterm_cursor_row();
        let initial = row_number(self.screen().ring.next());
        for _ in 0..self.row_count {
            self.ring_append(true);
        }
        let screen = self.screen_mut();
        screen.insert_delta = initial;
        screen.cursor.row = row + initial;
        screen.cursor_advanced_by_graphic_character = false;
        self.invalidate_all();
        self.changes.contents = true;
    }

    /// Erases the cursor's row, filled with the erased cells' colours
    /// (VTE's `clear_current_line`).
    pub(crate) fn clear_current_line(&mut self) {
        self.maybe_retreat_cursor();
        let row = self.screen().cursor.row;
        if self.erase_row(row) {
            self.invalidate_rows_and_context(row, row);
        }
        self.changes.contents = true;
    }

    /// Calls `change` on the row `row` if the ring holds it; whether it
    /// does. Where a function has made the row exist first, it always
    /// does, as VTE asserts.
    pub(super) fn change_row(&mut self, row: i64, change: impl FnOnce(&mut Row)) -> bool {
        let Some(data) = self.find_row_data_writable(row) else {
            return false;
        };
        change(data);
        true
    }

    /// Empties the row `row` and fills it with the erased cells' colours,
    /// ending it with a line feed and giving it the bidirectional flags in
    /// force; nothing where the ring does not hold it, a row below the
    /// last written; whether it does (the erasing of whole rows in VTE's
    /// `clear_current_line` and `clear_above_current`).
    fn erase_row(&mut self, row: i64) -> bool {
        let (filler, columns) = (self.colour_defaults, index(self.column_count));
        // VTE ends the row after changing its cells; ending it reads and
        // writes only the rows' wrapping, so the order does not matter.
        self.set_hard_wrapped(row);
        let bidi_flags = self.bidi_flags();
        self.change_row(row, |data| {
            data.shrink(0);
            data.fill(filler, columns);
            data.bidi_flags = bidi_flags;
        })
    }

    /// Erases the screen's rows above the cursor's (VTE's
    /// `clear_above_current`).
    pub(crate) fn clear_above_current(&mut self) {
        let screen = self.screen();
        let (insert_delta, cursor_row) = (screen.insert_delta, screen.cursor.row);
        // The row just above the screen ends with a line feed.
        if insert_delta > row_number(screen.ring.delta()) {
            self.set_hard_wrapped(insert_delta - 1);
        }
        for row in insert_delta..cursor_row {
            self.erase_row(row);
        }
        // set_hard_wrapped noted the rows of context where needed.
        self.invalidate_rows(insert_delta, cursor_row - 1);
        self.changes.contents = true;
    }

    /// Erases the cursor's row from its start up to the cursor, the
    /// cursor's cell too (VTE's `clear_to_bol`).
    pub(crate) fn clear_to_bol(&mut self) {
        self.maybe_retreat_cursor();
        self.ensure_row();
        let cursor = self.screen().cursor;
        self.cleanup_cursor_fragments(0, cursor.col + 1);
        let (filler, end) = (self.colour_defaults, index(cursor.col) + 1);
        self.change_row(cursor.row, |data| {
            for cell in data.cells_mut().iter_mut().take(end) {
                *cell = filler;
            }
            data.fill(filler, end);
        });
        self.invalidate_rows_and_context(cursor.row, cursor.row);
        self.changes.contents = true;
    }

    /// Erases from the cursor to the end of the screen, the cursor's cell
    /// too (VTE's `clear_below_current`).
    pub(crate) fn clear_below_current(&mut self) {
        self.maybe_retreat_cursor();
        let cursor = self.screen().cursor;
        if cursor.row < row_number(self.screen().ring.next()) {
            let length = self
                .find_row_data(cursor.row)
                .map_or(0, |data| i64::try_from(data.len()).unwrap_or(i64::MAX));
            if length > cursor.col {
                self.cleanup_cursor_fragments(cursor.col, length);
            }
            self.change_row(cursor.row, |data| data.shrink(index(cursor.col)));
        }
        let next = row_number(self.screen().ring.next());
        for row in cursor.row + 1..next {
            self.change_row(row, |data| data.shrink(0));
        }
        let filler = self.colour_defaults;
        let not_default_background = filler.attr.back() != DEFAULT_BACKGROUND;
        let columns = index(self.column_count);
        let end = self.screen().insert_delta + self.row_count;
        for row in cursor.row..end {
            // The row, appended if the ring does not hold it.
            let target = if self.screen().ring.contains(super::screen::ring_row(row)) {
                row
            } else {
                self.ring_append(false);
                row_number(self.screen().ring.next()) - 1
            };
            if not_default_background && let Some(data) = self.find_row_data_writable(target) {
                data.fill(filler, columns);
            }
            self.set_hard_wrapped(row);
            if row > cursor.row {
                let bidi_flags = self.bidi_flags();
                self.change_row(target, |data| data.bidi_flags = bidi_flags);
            }
        }
        self.invalidate_rows_and_context(cursor.row, end - 1);
        self.changes.contents = true;
    }

    /// Erases the cursor's row from the cursor to its end (VTE's
    /// `clear_to_eol`). The cursor is not moved back from beyond the last
    /// column first, as xterm would: as in Konsole, EL then leaves the
    /// flow of the text alone, and a new row is not painted with the
    /// background in force (GNOME bug 740789
    /// (<https://bugzilla.gnome.org/show_bug.cgi?id=740789>)).
    pub(crate) fn clear_to_eol(&mut self) {
        self.ensure_cursor();
        let cursor = self.screen().cursor;
        let length = self
            .find_row_data(cursor.row)
            .map_or(0, |data| i64::try_from(data.len()).unwrap_or(i64::MAX));
        if length > cursor.col {
            self.cleanup_cursor_fragments(cursor.col, length);
            self.change_row(cursor.row, |data| data.shrink(index(cursor.col)));
            self.changes.contents = true;
        }
        let filler = self.colour_defaults;
        if filler.attr.back() != DEFAULT_BACKGROUND {
            let columns = index(self.column_count);
            self.change_row(cursor.row, |data| data.fill(filler, columns));
        }
        self.set_hard_wrapped(cursor.row);
        self.invalidate_rows_and_context(cursor.row, cursor.row);
    }

    /// Erases `count` cells from the cursor, 1 at least and to the last
    /// column at most, without moving the cursor; the cells take the
    /// erased cells' colours (VTE's `erase_characters`, whose only caller,
    /// ECH, does not ask for cells of no colour). The row is made to exist
    /// first, so VTE's check that the ring holds it always holds.
    pub(crate) fn erase_characters(&mut self, count: i64) {
        self.maybe_retreat_cursor();
        let cursor = self.screen().cursor;
        let count = clamp(count, 1, self.column_count - cursor.col);
        self.ensure_row();
        self.cleanup_cursor_fragments(cursor.col, cursor.col + count);
        let filler = self.colour_defaults;
        let (start, end) = (index(cursor.col), index(cursor.col + count));
        self.change_row(cursor.row, |data| {
            data.fill(Cell::BASIC, start);
            for cell in data.cells_mut().iter_mut().take(end).skip(start) {
                *cell = filler;
            }
            data.fill(filler, end);
        });
        self.invalidate_rows_and_context(cursor.row, cursor.row);
        self.changes.contents = true;
    }

    /// Appends rows until the ring holds the screen's row `bottom`, from
    /// the screen's top (the start of VTE's `copy_rect`, `fill_rect` and
    /// `rewrite_rect`).
    fn ensure_screen_rows(&mut self, bottom: i64) {
        let screen = self.screen();
        let missing = screen.insert_delta + bottom - row_number(screen.ring.next()) + 1;
        for _ in 0..missing.max(0) {
            self.ring_append(false);
        }
    }

    /// Copies the cells of `source` to the rectangle of its size at `left`
    /// and `top`. A wide character cut by the source's edges is not
    /// copied, its cells erased (VTE's `copy_rect`). VTE returns for an
    /// empty destination or a rectangle not inside the screen; DECCRA, the
    /// only caller, never gives one: its source is kept to the screen, its
    /// destination to the screen or the margins, and the source is cut to
    /// the destination's size, so both lie inside and neither is empty.
    fn copy_rect(&mut self, source: Rect, left: i64, top: i64) {
        let destination = source.moved_to(left, top);
        self.ensure_screen_rows(source.bottom.max(destination.bottom));
        // A buffer, so that a source and destination that overlap copy as
        // they should.
        let mut buffer = Vec::with_capacity(index(destination.right - destination.left + 1));
        let insert_delta = self.screen().insert_delta;
        let height = source.bottom - source.top;
        let downwards = destination.top < source.top
            || (destination.top == source.top && destination.left < source.left);
        for step in 0..=height {
            // Top to bottom where the destination lies above, else bottom
            // to top.
            let offset = if downwards { step } else { height - step };
            self.copy_row(
                source,
                destination,
                insert_delta + source.top + offset,
                insert_delta + destination.top + offset,
                &mut buffer,
            );
        }
        self.changes.contents = true;
        self.invalidate_all();
    }

    /// Copies the columns of `source` of the row `from` to the columns of
    /// `destination` of the row `to`, through `buffer` (`copy_row` in
    /// VTE's `copy_rect`). The rows' room VTE checks is always there: the
    /// rectangles lie inside the screen.
    fn copy_row(
        &mut self,
        source: Rect,
        destination: Rect,
        from: i64,
        to: i64,
        buffer: &mut Vec<Cell>,
    ) {
        buffer.clear();
        let defaults = self.defaults;
        // The ring holds the row (copy_rect made it exist); one it did
        // not would read as holding no cells.
        let cells = self.find_row_data(from).map_or(&[][..], Row::cells);
        let right = index(source.right);
        let mut col = index(source.left);
        if col < cells.len() {
            // A fragment at the start: its wide character is cut, so
            // empty cells in its place.
            while col <= right && cells.get(col).is_some_and(|cell| cell.attr.fragment()) {
                buffer.push(Cell::BASIC);
                col += 1;
            }
            // Whole characters.
            while let Some(cell) = cells.get(col) {
                // A width of 0 is taken as 1, so that the copy ends.
                let columns = index(i64::from(cell.attr.columns())).max(1);
                if col + columns > right + 1 {
                    break;
                }
                for offset in 0..columns {
                    buffer.push(cells.get(col + offset).copied().unwrap_or(Cell::BASIC));
                }
                col += columns;
            }
            // A wide character cut at the end: its attributes, no text.
            while col <= right {
                let Some(cell) = cells.get(col) else {
                    break;
                };
                let mut erased = Cell {
                    c: 0,
                    attr: cell.attr,
                };
                erased.attr.set_fragment(false);
                buffer.push(erased);
                col += 1;
            }
        }
        // The cells the row does not hold.
        while col <= right {
            buffer.push(defaults);
            col += 1;
        }
        self.cleanup_fragments(to, destination.left, destination.right + 1);
        self.change_row(to, |data| {
            data.fill_cells(index(destination.left), Cell::BASIC, buffer);
        });
    }

    /// Fills `rect` with `character` of the attributes `attr`, as many
    /// times as it fits, the columns left over erased with `attr`; nothing
    /// for a character of no width (VTE's `fill_rect`).
    fn fill_rect(&mut self, rect: Rect, character: char, attr: Attributes) {
        let width = Self::character_width(character);
        if width == 0 {
            return;
        }
        let rect_width = rect.right - rect.left + 1;
        let mut cells = Vec::with_capacity(index(rect_width));
        let mut cell = Cell {
            c: u32::from(character),
            attr,
        };
        cell.attr.set_columns(u32::try_from(width).unwrap_or(1));
        let mut fragment = cell;
        fragment.attr.set_fragment(true);
        let mut col = 0;
        while col + width <= rect_width {
            cells.push(cell);
            for _ in 1..width {
                cells.push(fragment);
            }
            col += width;
        }
        cell.c = 0;
        cell.attr.set_columns(1);
        cell.attr.set_fragment(false);
        while col < rect_width {
            cells.push(cell);
            col += 1;
        }
        self.ensure_screen_rows(rect.bottom);
        let insert_delta = self.screen().insert_delta;
        for row in insert_delta + rect.top..=insert_delta + rect.bottom {
            self.cleanup_fragments(row, rect.left, rect.right + 1);
            self.change_row(row, |data| {
                data.fill_cells(index(rect.left), Cell::BASIC, &cells);
            });
        }
        self.changes.contents = true;
        self.invalidate_all();
    }

    /// Calls `pen` on each cell of `rect`, as a rectangle or as the stream
    /// of cells from its top left to its bottom right corner (DECSACE).
    /// With `only_attrs` the pen changes attributes only: no fragments are
    /// mended, and a wide character the rectangle cuts is left whole
    /// (VTE's `rewrite_rect`).
    fn rewrite_rect<P: FnMut(&mut Cell)>(
        &mut self,
        rect: Rect,
        as_rectangle: bool,
        only_attrs: bool,
        pen: &mut P,
    ) {
        self.ensure_screen_rows(rect.bottom);
        let insert_delta = self.screen().insert_delta;
        if as_rectangle || rect.top == rect.bottom {
            for row in insert_delta + rect.top..=insert_delta + rect.bottom {
                self.rewrite_row(
                    row,
                    rect.left,
                    rect.right + 1,
                    as_rectangle,
                    only_attrs,
                    pen,
                );
            }
        } else {
            let column_count = self.column_count;
            let mut row = insert_delta + rect.top;
            self.rewrite_row(row, rect.left, column_count, as_rectangle, only_attrs, pen);
            row += 1;
            while row < insert_delta + rect.bottom {
                self.rewrite_row(row, 0, column_count, as_rectangle, only_attrs, pen);
                row += 1;
            }
            self.rewrite_row(row, 0, rect.right + 1, as_rectangle, only_attrs, pen);
        }
        self.changes.contents = true;
        self.invalidate_all();
    }

    /// Calls `pen` on the cells of the row `row` from `left` up to `right`,
    /// exclusive (`visit_row` in VTE's `rewrite_rect`). As a rectangle,
    /// every cell, the row written up to `right` with spaces of the
    /// attributes in force; as a stream, only the cells not erased
    /// (vte issue 2783).
    fn rewrite_row<P: FnMut(&mut Cell)>(
        &mut self,
        row: i64,
        left: i64,
        right: i64,
        as_rectangle: bool,
        only_attrs: bool,
        pen: &mut P,
    ) {
        let mut space = Cell {
            c: u32::from(' '),
            attr: self.defaults.attr,
        };
        space.attr.set_columns(1);
        space.attr.set_fragment(false);
        // The cells to visit end at `right`: as a rectangle the row is
        // written up to it; as a stream they end with the row, and a row
        // that ends before `left` has none. The ring holds the row
        // (rewrite_rect made it exist); one it did not would have none.
        let right = self.find_row_data_writable(row).and_then(|data| {
            if as_rectangle {
                data.fill(Cell::BASIC, index(left));
                data.fill(space, index(right));
                return Some(right);
            }
            let length = i64::try_from(data.len()).unwrap_or(i64::MAX);
            (length > left).then_some(right.min(length))
        });
        let Some(right) = right else {
            return;
        };
        if !only_attrs {
            self.cleanup_fragments(row, left, right);
        }
        self.change_row(row, |data| {
            let cells = data
                .cells_mut()
                .iter_mut()
                .take(index(right))
                .skip(index(left));
            for (col, cell) in (left..).zip(cells) {
                if !as_rectangle && cell.c == 0 {
                    // An erased cell of the stream: left alone.
                    continue;
                }
                if only_attrs
                    && !cell.attr.fragment()
                    && col + i64::from(cell.attr.columns()) > right
                {
                    break;
                }
                if as_rectangle && only_attrs && cell.c == 0 {
                    // An erased cell becomes a space, to hold the
                    // attributes.
                    cell.c = u32::from(' ');
                    cell.attr.set_fragment(false);
                }
                pen(cell);
            }
        });
    }

    /// The rectangle of four parameters from `at`: top, left, bottom and
    /// right, from 1 and kept to the screen, by default the whole screen;
    /// in DECOM from the margins' corner and kept inside them, `at`
    /// moved past them (VTE's `collect_rect`; DEC STD 070 page 5-168).
    fn collect_rect(&self, sequence: &Sequence, at: &mut usize) -> Rect {
        let (rows, columns) = (
            parameter_bound(self.row_count),
            parameter_bound(self.column_count),
        );
        let top = i64::from(sequence.collect1_clamped(*at, 1, 1, rows)) - 1;
        *at = sequence.next(*at);
        let left = i64::from(sequence.collect1_clamped(*at, 1, 1, columns)) - 1;
        *at = sequence.next(*at);
        let bottom = i64::from(sequence.collect1_clamped(*at, rows, 1, rows)) - 1;
        *at = sequence.next(*at);
        let right = i64::from(sequence.collect1_clamped(*at, columns, 1, columns)) - 1;
        *at = sequence.next(*at);
        let rect = Rect {
            left,
            top,
            right,
            bottom,
        };
        if self.modes_private.get(PrivateMode::DecOrigin) {
            rect.translated(self.scrolling_region.left(), self.scrolling_region.top())
                .intersect_or_extend(self.margins_rect())
        } else {
            rect
        }
    }

    /// The margins as a rectangle (VTE's `scrolling_region::as_rect`).
    const fn margins_rect(&self) -> Rect {
        let region = self.scrolling_region;
        Rect {
            left: region.left(),
            top: region.top(),
            right: region.right(),
            bottom: region.bottom(),
        }
    }

    /// ED and DECSED by their first parameter: from the cursor to the end
    /// of the screen, 0 and by default; from the start to the cursor, 1;
    /// the whole screen, 2; the history, 3, ED's only (VTE's
    /// `erase_in_display`).
    fn erase_in_display(&mut self, sequence: &Sequence) {
        let selective = sequence.command() == Command::Decsed;
        match sequence.collect1(0, -1) {
            -1 | 0 => self.clear_below_current(),
            1 => {
                self.clear_above_current();
                self.clear_to_bol();
            }
            2 => self.clear_screen(),
            3 if !selective => self.drop_scrollback(),
            _ => {}
        }
        self.changes.contents = true;
    }

    /// EL and DECSEL by their first parameter: from the cursor to the end
    /// of the row, 0 and by default; from the start to the cursor, 1; the
    /// whole row, 2 (VTE's `erase_in_line`).
    fn erase_in_line(&mut self, sequence: &Sequence) {
        match sequence.collect1(0, -1) {
            -1 | 0 => self.clear_to_eol(),
            1 => self.clear_to_bol(),
            2 => self.clear_current_line(),
            _ => {}
        }
        self.changes.contents = true;
    }

    /// DCH - delete character: deletes the first parameter's cells, 1 by
    /// default, from the cursor, the cells right of them up to the right
    /// margin moving left; nothing with the cursor left or right of the
    /// margins (ECMA-48 8.3.26).
    pub(super) fn dch(&mut self, sequence: &Sequence) {
        let (row, col) = (self.xterm_cursor_row(), self.xterm_cursor_column());
        if col < self.scrolling_region.left() || col > self.scrolling_region.right() {
            return;
        }
        self.maybe_retreat_cursor();
        let count = i64::from(sequence.collect1(0, 1));
        let mut region = self.scrolling_region;
        region.set_vertical(row, row);
        region.set_horizontal(col, region.right());
        self.scroll_text_left(region, count, true);
    }

    /// DECALN - screen alignment pattern: the attributes and the margins
    /// reset, DECOM off, the cursor home, and the screen filled with 'E'
    /// (VT525, DEC STD 070).
    pub(super) fn decaln(&mut self, sequence: &Sequence) {
        let _ = sequence;
        self.defaults = Cell::BASIC;
        self.colour_defaults = Cell::BASIC;
        self.scrolling_region.reset_vertical();
        self.scrolling_region.reset_horizontal();
        self.modes_private.set(PrivateMode::DecOrigin, false);
        self.home_cursor();
        let screen = Rect {
            left: 0,
            top: 0,
            right: self.column_count - 1,
            bottom: self.row_count - 1,
        };
        self.fill_rect(screen, 'E', self.defaults.attr);
    }

    /// DECCARA - change attributes in rectangular area: sets SGR's
    /// attributes and colours of the parameters after the first four on
    /// the rectangle of those, as a rectangle or a stream (DECSACE), the
    /// characters and the other attributes kept; with none, SGR 0's (DEC
    /// STD 070 page 5-173, VT525).
    pub(super) fn deccara(&mut self, sequence: &Sequence) {
        let mut at = 0;
        let rect = self.collect_rect(sequence, &mut at);
        if rect.is_empty() {
            return;
        }
        // SGR's parameters carried out on attributes all clear and on
        // attributes all set: together a mask and a value that set the
        // attributes named and keep the others.
        let mut empty = Attributes::DEFAULT;
        empty.unset(u32::MAX);
        set_colour_triple(&mut empty, 0);
        let mut full = empty;
        full.toggle(u32::MAX);
        set_colour_triple(&mut full, u64::MAX);
        collect_sgr(sequence, at, &mut empty);
        collect_sgr(sequence, at, &mut full);
        // The attributes that are not SGR's are never changed.
        let attr_mask = (full.bits() & !empty.bits() & ALL_SGR_MASK) | !ALL_SGR_MASK;
        let attr = empty.bits();
        let colours_mask = full.colours() & !empty.colours();
        let colours = empty.colours();
        self.rewrite_rect(
            rect,
            self.decsace_is_rectangle,
            true,
            &mut |cell: &mut Cell| {
                cell.attr.unset(!attr_mask);
                cell.attr.toggle(attr);
                let changed = (cell.attr.colours() & colours_mask) ^ colours;
                set_colour_triple(&mut cell.attr, changed);
            },
        );
    }

    /// DECCRA - copy rectangular area: copies the rectangle of the first
    /// four parameters to the top and left of the sixth and seventh, the
    /// pages ignored; in DECOM from the margins and kept inside them,
    /// else kept inside the screen (DEC STD 070 page 5-169, VT525).
    pub(super) fn deccra(&mut self, sequence: &Sequence) {
        let mut at = 0;
        let source = self.collect_rect(sequence, &mut at);
        if source.is_empty() {
            return;
        }
        // The source's page.
        at = sequence.next(at);
        let top =
            i64::from(sequence.collect1_clamped(at, 1, 1, parameter_bound(self.row_count))) - 1;
        at = sequence.next(at);
        let left =
            i64::from(sequence.collect1_clamped(at, 1, 1, parameter_bound(self.column_count))) - 1;
        // The destination's page follows.
        let origin = self.modes_private.get(PrivateMode::DecOrigin);
        let (left, top) = if origin {
            (
                left + self.scrolling_region.left(),
                top + self.scrolling_region.top(),
            )
        } else {
            (left, top)
        };
        // The destination: the source moved there, then kept inside the
        // margins in DECOM, else inside the screen.
        let destination = source.moved_to(left, top);
        let destination = if origin {
            destination.intersect_or_extend(self.margins_rect())
        } else {
            destination.intersection(Rect {
                left: 0,
                top: 0,
                right: self.column_count - 1,
                bottom: self.row_count - 1,
            })
        };
        self.copy_rect(
            source.sized_to(destination),
            destination.left,
            destination.top,
        );
    }

    /// DECDC - delete column: deletes the first parameter's columns, 1 by
    /// default, from the cursor's, inside the margins; nothing with the
    /// cursor outside them. As xterm, a cursor about to wrap stays so
    /// (VT525).
    pub(super) fn decdc(&mut self, sequence: &Sequence) {
        let (row, col) = (self.xterm_cursor_row(), self.xterm_cursor_column());
        if !self.scrolling_region.contains_row_col(row, col) {
            return;
        }
        let count = i64::from(sequence.collect1(0, 1));
        let mut region = self.scrolling_region;
        region.set_horizontal(col, region.right());
        self.scroll_text_left(region, count, true);
    }

    /// DECERA - erase rectangular area: erases the rectangle of the first
    /// four parameters, its cells taking the colours of the attributes in
    /// force (DEC STD 070 page 5-171, VT525).
    pub(super) fn decera(&mut self, sequence: &Sequence) {
        let mut at = 0;
        let rect = self.collect_rect(sequence, &mut at);
        if rect.is_empty() {
            return;
        }
        let erased = self.colour_defaults;
        self.rewrite_rect(rect, true, false, &mut |cell: &mut Cell| *cell = erased);
    }

    /// DECFRA - fill rectangular area: fills the rectangle of the second
    /// to fifth parameters with the character of the first, SPACE by
    /// default, of the attributes in force, the character set shifted in
    /// mapping it. As VTE's extension, any character of a width that is
    /// no mark, written as a scalar value or as two subparameters (a
    /// surrogate pair, or 16-bit halves) (DEC STD 070 page 5-170, VT525).
    pub(super) fn decfra(&mut self, sequence: &Sequence) {
        let Some(character) = sequence.collect_char(0, u32::from(' '), None) else {
            return;
        };
        let mut at = sequence.next(0);
        let rect = self.collect_rect(sequence, &mut at);
        if rect.is_empty() {
            return;
        }
        // VTE refuses a mark (g_unichar_ismark); fill_rect refuses the
        // marks of no width.
        let character = self.character_replacement(character);
        self.fill_rect(rect, character, self.defaults.attr);
    }

    /// DECIC - insert column: inserts the first parameter's blank columns,
    /// 1 by default, at the cursor's, inside the margins; nothing with the
    /// cursor outside them. As xterm, a cursor about to wrap stays so
    /// (VT525).
    pub(super) fn decic(&mut self, sequence: &Sequence) {
        let (row, col) = (self.xterm_cursor_row(), self.xterm_cursor_column());
        if !self.scrolling_region.contains_row_col(row, col) {
            return;
        }
        let count = i64::from(sequence.collect1(0, 1));
        let mut region = self.scrolling_region;
        region.set_horizontal(col, region.right());
        self.scroll_text_right(region, count, true);
    }

    /// DECRARA - reverse attributes in rectangular area: reverses SGR's
    /// attributes of the parameters after the first four on the rectangle
    /// of those, as a rectangle or a stream (DECSACE); SGR 0 reverses
    /// them all but invisible, none does nothing. DEC STD 070 allows bold,
    /// underline, blink and reverse; as VTE's extension, any attribute
    /// but the colours (DEC STD 070 page 5-175, VT525).
    pub(super) fn decrara(&mut self, sequence: &Sequence) {
        let mut at = 0;
        let rect = self.collect_rect(sequence, &mut at);
        if rect.is_empty() {
            return;
        }
        // Without SGR's parameters, nothing (rather than every attribute).
        if at >= sequence.size() {
            return;
        }
        // A parameter that resets an attribute reverses it as one that sets
        // it: DECRARA 3;23 is DECRARA 3.
        let mut mask = ReverseMask::default();
        collect_sgr(sequence, at, &mut mask);
        if mask.bits == 0 {
            return;
        }
        // Visual attributes only, and never invisible, so that DECRARA 0
        // does not hide the text.
        let mask = mask.bits & ALL_SGR_MASK & !INVISIBLE_MASK;
        self.rewrite_rect(
            rect,
            self.decsace_is_rectangle,
            true,
            &mut |cell: &mut Cell| {
                // Underline's styles take three bits: any style is made all
                // ones first, so that reversing clears it. (VTE's reverse mask
                // holds only underline's lowest bit, so DECRARA 4 leaves a
                // style of 6; kept as VTE has it.)
                if cell.attr.underline() != 0 && mask & UNDERLINE_MASK != 0 {
                    cell.attr.set_underline(UNDERLINE_VALUE_MASK);
                }
                cell.attr.toggle(mask);
            },
        );
    }

    /// DECSED - selective erase in display: as ED, the history kept
    /// (DEC STD 070 page 5-162, VT525).
    pub(super) fn decsed(&mut self, sequence: &Sequence) {
        self.erase_in_display(sequence);
    }

    /// DECSEL - selective erase in line: as EL (DEC STD 070 page 5-159,
    /// VT525).
    pub(super) fn decsel(&mut self, sequence: &Sequence) {
        self.erase_in_line(sequence);
    }

    /// DECSERA - selective erase rectangular area: the characters of the
    /// rectangle of the first four parameters become spaces, their
    /// attributes kept, unlike DECERA (DEC STD 070 page 5-172, VT525).
    pub(super) fn decsera(&mut self, sequence: &Sequence) {
        let mut at = 0;
        let rect = self.collect_rect(sequence, &mut at);
        if rect.is_empty() {
            return;
        }
        self.rewrite_rect(rect, true, false, &mut |cell: &mut Cell| {
            cell.c = u32::from(' ');
            cell.attr.set_columns(1);
            cell.attr.set_fragment(false);
        });
    }

    /// DL - delete line: deletes the first parameter's rows, 1 by default,
    /// from the cursor's, the rows below up to the bottom margin moving
    /// up, and the cursor to the left margin; nothing with the cursor
    /// outside the margins (ECMA-48 8.3.32, DEC STD 070 page 5-148).
    pub(super) fn dl(&mut self, sequence: &Sequence) {
        let (row, col) = (self.xterm_cursor_row(), self.xterm_cursor_column());
        if !self.scrolling_region.contains_row_col(row, col) {
            return;
        }
        self.carriage_return();
        let count = i64::from(sequence.collect1(0, 1));
        let mut region = self.scrolling_region;
        region.set_vertical(row, region.bottom());
        self.scroll_text_up(region, count, true);
    }

    /// ECH - erase character: erases the first parameter's cells, 1 by
    /// default, from the cursor, which stays (ECMA-48 8.3.38).
    pub(super) fn ech(&mut self, sequence: &Sequence) {
        let count = i64::from(sequence.collect1(0, 1));
        self.erase_characters(count);
    }

    /// ED - erase in display: by the first parameter, from the cursor to
    /// the end, from the start to the cursor, the whole screen, or the
    /// history (xterm's 3); the margins do not bound it (ECMA-48 8.3.39,
    /// VT525).
    pub(super) fn ed(&mut self, sequence: &Sequence) {
        self.erase_in_display(sequence);
    }

    /// EL - erase in line: by the first parameter, from the cursor to the
    /// end of the row, from its start to the cursor, or the whole row; the
    /// margins do not bound it (ECMA-48 8.3.41, VT525).
    pub(super) fn el(&mut self, sequence: &Sequence) {
        self.erase_in_line(sequence);
    }

    /// ICH - insert character: inserts the first parameter's blank cells,
    /// 1 by default, at the cursor, the cells up to the right margin
    /// moving right; nothing with the cursor left or right of the margins
    /// (ECMA-48 8.3.64, VT525).
    pub(super) fn ich(&mut self, sequence: &Sequence) {
        let (row, col) = (self.xterm_cursor_row(), self.xterm_cursor_column());
        if col < self.scrolling_region.left() || col > self.scrolling_region.right() {
            return;
        }
        self.maybe_retreat_cursor();
        let count = i64::from(sequence.collect1(0, 1));
        let mut region = self.scrolling_region;
        region.set_vertical(row, row);
        region.set_horizontal(col, region.right());
        self.scroll_text_right(region, count, true);
    }

    /// IL - insert line: inserts the first parameter's blank rows, 1 by
    /// default, at the cursor's, the rows down to the bottom margin moving
    /// down, and the cursor to the left margin; nothing with the cursor
    /// outside the margins (ECMA-48 8.3.67, DEC STD 070 page 5-146).
    pub(super) fn il(&mut self, sequence: &Sequence) {
        let (row, col) = (self.xterm_cursor_row(), self.xterm_cursor_column());
        if !self.scrolling_region.contains_row_col(row, col) {
            return;
        }
        self.carriage_return();
        let count = i64::from(sequence.collect1(0, 1));
        let mut region = self.scrolling_region;
        region.set_vertical(row, region.bottom());
        self.scroll_text_down(region, count, true);
    }

    /// REP - repeat: writes the last graphic character again, the first
    /// parameter's times, 1 by default and up to the columns right of the
    /// cursor; nothing unless a graphic character came right before
    /// (ECMA-48 8.3.103).
    pub(super) fn rep(&mut self, sequence: &Sequence) {
        let Some(character) = self.last_graphic_character else {
            return;
        };
        let room = parameter_bound(self.column_count - self.screen().cursor.col);
        let count = sequence.collect1_clamped(0, 1, 1, room);
        for _ in 0..count {
            self.insert_char(character, true);
        }
    }

    /// SD - scroll down: the text inside the margins down by the first
    /// parameter's rows, 1 by default, the cursor staying (ECMA-48
    /// 8.3.113, VT525).
    pub(super) fn sd(&mut self, sequence: &Sequence) {
        let value = sequence.collect1(0, 1).max(1);
        self.scroll_text_down(self.scrolling_region, i64::from(value), true);
    }

    /// SD, or xterm's IHMT, which VTE does not carry out: SD takes at most
    /// one parameter, IHMT five.
    pub(super) fn sd_or_xterm_ihmt(&mut self, sequence: &Sequence) {
        if sequence.size_final() <= 1 {
            self.sd(sequence);
        }
    }

    /// SL - scroll left: the text inside the margins left by the first
    /// parameter's columns, 1 by default, the cursor staying, and as
    /// xterm about to wrap if it was; nothing with the cursor outside the
    /// margins (ECMA-48 8.3.121).
    pub(super) fn sl(&mut self, sequence: &Sequence) {
        let (row, col) = (self.xterm_cursor_row(), self.xterm_cursor_column());
        if !self.scrolling_region.contains_row_col(row, col) {
            return;
        }
        let value = sequence.collect1(0, 1).max(1);
        self.scroll_text_left(self.scrolling_region, i64::from(value), true);
    }

    /// SR - scroll right: the text inside the margins right by the first
    /// parameter's columns, 1 by default, the cursor staying, and as
    /// xterm about to wrap if it was; nothing with the cursor outside the
    /// margins (ECMA-48 8.3.135).
    pub(super) fn sr(&mut self, sequence: &Sequence) {
        let (row, col) = (self.xterm_cursor_row(), self.xterm_cursor_column());
        if !self.scrolling_region.contains_row_col(row, col) {
            return;
        }
        let value = sequence.collect1(0, 1).max(1);
        self.scroll_text_right(self.scrolling_region, i64::from(value), true);
    }

    /// SU - scroll up: the text inside the margins up by the first
    /// parameter's rows, 1 by default, the cursor staying (ECMA-48
    /// 8.3.147, VT525).
    pub(super) fn su(&mut self, sequence: &Sequence) {
        let value = sequence.collect1(0, 1).max(1);
        self.scroll_text_up(self.scrolling_region, i64::from(value), true);
    }
}
