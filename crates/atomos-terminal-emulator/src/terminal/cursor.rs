// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/vteseq.cc), by Red Hat, Inc., David Herrmann and
// Christian Persch, under the LGPL-3.0-or-later, conveyed under the
// GPL-3.0-or-later as section 2 of the LGPL lets; the notice is in this
// crate's ATTRIBUTION.md; changed for atomos as
// docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/vteseq.cc`; translated into Rust, the bell queued as
//! one event.
//!
//! The functions that move the cursor and set tab stops, and the C0
//! controls that do (VTE's handlers in vteseq.cc).
//!
//! In xterm, a character written into the last column leaves the cursor
//! there, and only the next character wraps. VTE moves the cursor into an
//! invisible column beyond instead, and moves it back to the last visible
//! column where xterm would leave that state: before the functions that
//! move the cursor or change what is shown at once (VTE's
//! `maybe_retreat_cursor`). Likewise for a right margin the cursor passed
//! by a graphic character, not by a function (vte issue 2108 and vte issue 2677).
//!
//! The moves stop at the margins when the cursor starts inside them, and
//! at the screen's edges when it starts outside, as DEC STD 070 says and
//! xterm does (vte issue 2526).

use super::screen::index;
use super::settings::BIDI_FLAG_ALL;
use super::{Event, State};
use crate::cell::{Cell, TAB_WIDTH_MAX};
use crate::modes::PrivateMode;
use crate::parser::Sequence;

/// The character SUB writes: U+2426 SYMBOL FOR SUBSTITUTE FORM TWO, made
/// for that use (vte issue 2843; earlier VTE wrote U+FFFD).
const SUBSTITUTE: char = '\u{2426}';

/// `value` kept to `low` to `high` as GLib's `CLAMP` keeps it: above
/// `high` is `high`, else below `low` is `low`; never a panic where `low`
/// is above `high`.
pub(super) const fn clamp(value: i64, low: i64, high: i64) -> i64 {
    if value > high {
        high
    } else if value < low {
        low
    } else {
        value
    }
}

/// A parameter's bound from a column or row count, as VTE's `int`.
pub(super) fn parameter_bound(value: i64) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

/// A column as a tab stop's position; a column before the first is
/// beyond any.
fn tab_position(col: i64) -> u32 {
    u32::try_from(col).unwrap_or(u32::MAX)
}

/// A count of tab stops; none below 1.
fn tab_count(count: i64) -> u32 {
    u32::try_from(count.max(0)).unwrap_or(u32::MAX)
}

impl State {
    /// Rings the bell: [`Event::Bell`] queued, once for a run of bells
    /// not taken in between (VTE's `emit_bell`; VTE notes a bell as
    /// pending and rings it once at the end of the chunk).
    pub(crate) fn emit_bell(&mut self) {
        if self.events.last() != Some(&Event::Bell) {
            self.events.push(Event::Bell);
        }
    }

    /// Moves the cursor back from beyond the last column or the right
    /// margin, where a graphic character left it, and forgets that a
    /// graphic character moved it (VTE's `maybe_retreat_cursor`).
    pub(crate) fn maybe_retreat_cursor(&mut self) {
        let col = self.xterm_cursor_column();
        let screen = self.screen_mut();
        screen.cursor.col = col;
        screen.cursor_advanced_by_graphic_character = false;
    }

    /// Moves the cursor to the home position: the top left corner, of the
    /// margins in DECOM (VTE's `home_cursor`).
    pub(crate) fn home_cursor(&mut self) {
        self.set_cursor_coords(0, 0);
    }

    /// Moves the cursor to the column `col`, from 0; from the left margin
    /// and kept inside the margins in DECOM, else kept inside the screen
    /// (VTE's `set_cursor_column`).
    pub(crate) fn set_cursor_column(&mut self, col: i64) {
        let (left, right) = if self.modes_private.get(PrivateMode::DecOrigin) {
            (self.scrolling_region.left(), self.scrolling_region.right())
        } else {
            (0, self.column_count - 1)
        };
        let col = clamp(col.saturating_add(left), left, right);
        let screen = self.screen_mut();
        screen.cursor.col = col;
        screen.cursor_advanced_by_graphic_character = false;
    }

    /// Moves the cursor to the row `row`, from 0; from the top margin and
    /// kept inside the margins in DECOM, else kept inside the screen
    /// (VTE's `set_cursor_row`).
    pub(crate) fn set_cursor_row(&mut self, row: i64) {
        let (top, bottom) = if self.modes_private.get(PrivateMode::DecOrigin) {
            (self.scrolling_region.top(), self.scrolling_region.bottom())
        } else {
            (0, self.row_count - 1)
        };
        let row = clamp(row.saturating_add(top), top, bottom);
        let screen = self.screen_mut();
        screen.cursor.row = row + screen.insert_delta;
        screen.cursor_advanced_by_graphic_character = false;
    }

    /// Moves the cursor to the row `row` and the column `col`, from 0, as
    /// [`Self::set_cursor_column`] and [`Self::set_cursor_row`] do (VTE's
    /// `set_cursor_coords`).
    pub(crate) fn set_cursor_coords(&mut self, row: i64, col: i64) {
        self.set_cursor_column(col);
        self.set_cursor_row(row);
    }

    /// Moves the cursor up by `rows`, 1 at least and a screen's at most;
    /// stopping at the top margin if it starts below it, else at the
    /// screen's top (VTE's `move_cursor_up`).
    pub(crate) fn move_cursor_up(&mut self, rows: i64) {
        let rows = clamp(rows, 1, self.row_count);
        self.maybe_retreat_cursor();
        let margin = self.scrolling_region.top();
        let screen = self.screen_mut();
        let top = if screen.cursor.row >= screen.insert_delta + margin {
            screen.insert_delta + margin
        } else {
            screen.insert_delta
        };
        screen.cursor.row = (screen.cursor.row - rows).max(top);
        screen.cursor_advanced_by_graphic_character = false;
    }

    /// Moves the cursor down by `rows`, 1 at least and a screen's at
    /// most; stopping at the bottom margin if it starts above it, else at
    /// the screen's bottom (VTE's `move_cursor_down`).
    pub(crate) fn move_cursor_down(&mut self, rows: i64) {
        let rows = clamp(rows, 1, self.row_count);
        self.maybe_retreat_cursor();
        let margin = self.scrolling_region.bottom();
        let row_count = self.row_count;
        let screen = self.screen_mut();
        let bottom = if screen.cursor.row <= screen.insert_delta + margin {
            screen.insert_delta + margin
        } else {
            screen.insert_delta + row_count - 1
        };
        screen.cursor.row = (screen.cursor.row + rows).min(bottom);
        screen.cursor_advanced_by_graphic_character = false;
    }

    /// Moves the cursor left by `columns`, 1 at least and a screen's at
    /// most; stopping at the left margin if it starts right of it, else at
    /// the first column (VTE's `move_cursor_backward`).
    pub(crate) fn move_cursor_backward(&mut self, columns: i64) {
        let columns = clamp(columns, 1, self.column_count);
        self.maybe_retreat_cursor();
        let margin = self.scrolling_region.left();
        let screen = self.screen_mut();
        let left = if screen.cursor.col >= margin {
            margin
        } else {
            0
        };
        screen.cursor.col = (screen.cursor.col - columns).max(left);
        screen.cursor_advanced_by_graphic_character = false;
    }

    /// Moves the cursor right by `columns`, 1 at least and a screen's at
    /// most; stopping at the right margin if it starts left of it, else at
    /// the last column (VTE's `move_cursor_forward`).
    pub(crate) fn move_cursor_forward(&mut self, columns: i64) {
        let columns = clamp(columns, 1, self.column_count);
        self.maybe_retreat_cursor();
        let margin = self.scrolling_region.right();
        let column_count = self.column_count;
        let screen = self.screen_mut();
        let right = if screen.cursor.col <= margin {
            margin
        } else {
            column_count - 1
        };
        screen.cursor.col = (screen.cursor.col + columns).min(right);
        screen.cursor_advanced_by_graphic_character = false;
    }

    /// Moves the cursor back to the `count`th tab stop, not crossing the
    /// left margin if it starts right of it; nothing for 0 (VTE's
    /// `move_cursor_tab_backward`). How far it should go is debated
    /// (vte issue 2526).
    pub(crate) fn move_cursor_tab_backward(&mut self, count: i64) {
        if count == 0 {
            return;
        }
        let col = self.xterm_cursor_column();
        let stop = if col >= self.scrolling_region.left() {
            self.scrolling_region.left()
        } else {
            0
        };
        let new_col = self
            .tabstops
            .previous(
                tab_position(col),
                tab_count(count),
                Some(tab_position(stop)),
            )
            .map_or(stop, i64::from);
        let screen = self.screen_mut();
        screen.cursor.col = new_col;
        screen.cursor_advanced_by_graphic_character = false;
    }

    /// Moves the cursor on to the `count`th tab stop, not crossing the
    /// right margin if it starts left of it; nothing for 0 (VTE's
    /// `move_cursor_tab_forward`). Where nothing follows on the row, the
    /// cells passed become one tab, so that copying the text copies a tab
    /// (VTE's smart tabs: GNOME bug 353610
    /// (<https://bugzilla.gnome.org/show_bug.cgi?id=353610>), and VTE's notable
    /// bug 545924 (<https://bugzilla.gnome.org/show_bug.cgi?id=545924>), bug
    /// 597242 (<https://bugzilla.gnome.org/show_bug.cgi?id=597242>) and bug
    /// 764330 (<https://bugzilla.gnome.org/show_bug.cgi?id=764330>)).
    pub(crate) fn move_cursor_tab_forward(&mut self, count: i64) {
        if count == 0 {
            return;
        }
        let col = self.xterm_cursor_column();
        // Where a graphic character would wrap, a tab does nothing, and
        // above all does not move the cursor back (GNOME Terminal issue 3461
        // (<https://gitlab.gnome.org/GNOME/gnome-terminal/-/issues/3461>)).
        if col < self.screen().cursor.col {
            return;
        }
        let stop = if col <= self.scrolling_region.right() {
            self.scrolling_region.right()
        } else {
            self.column_count - 1
        };
        let new_col = self
            .tabstops
            .next(
                tab_position(col),
                tab_count(count),
                Some(tab_position(stop)),
            )
            .map_or(stop, i64::from);
        if new_col <= col {
            return;
        }
        self.ensure_row();
        let row = self.screen().cursor.row;
        self.change_row(row, |data| {
            let old_length = i64::try_from(data.len()).unwrap_or(i64::MAX);
            data.fill(Cell::BASIC, index(new_col));
            if col >= old_length && new_col - col <= i64::from(TAB_WIDTH_MAX) {
                let width = u32::try_from(new_col - col).unwrap_or(TAB_WIDTH_MAX);
                let span = index(new_col - col);
                for (offset, cell) in data
                    .cells_mut()
                    .iter_mut()
                    .skip(index(col))
                    .take(span)
                    .enumerate()
                {
                    cell.c = u32::from('\t');
                    if offset == 0 {
                        cell.attr.set_columns(width);
                    } else {
                        cell.attr.set_columns(1);
                        cell.attr.set_fragment(true);
                    }
                }
            }
        });
        self.invalidate_rows(row, row);
        let screen = self.screen_mut();
        screen.cursor.col = new_col;
        screen.cursor_advanced_by_graphic_character = false;
    }

    /// Moves the cursor to the left margin, or to the first column if it
    /// stands left of the margin (VTE's `carriage_return`). Xterm and DEC
    /// STD 070 differ on a cursor right of the left margin but above or
    /// below the others; VTE follows xterm (vte issue 2526).
    pub(crate) fn carriage_return(&mut self) {
        let left = self.scrolling_region.left();
        let screen = self.screen_mut();
        screen.cursor.col = if screen.cursor.col >= left { left } else { 0 };
        screen.cursor_advanced_by_graphic_character = false;
    }

    /// Moves the cursor a row down, scrolling at the bottom margin, the
    /// new row taking the bidirectional flags if it begins a paragraph
    /// (VTE's `line_feed`).
    pub(crate) fn line_feed(&mut self) {
        self.maybe_retreat_cursor();
        self.cursor_down_with_scrolling(true);
        self.maybe_apply_bidi_attributes(BIDI_FLAG_ALL);
    }

    /// BEL - bell: rings the bell (ECMA-48 8.3.3).
    pub(super) fn bel(&mut self, sequence: &Sequence) {
        let _ = sequence;
        self.emit_bell();
    }

    /// BS - backspace: the cursor a column left; nothing at the left
    /// margin (ECMA-48 8.3.5).
    pub(super) fn bs(&mut self, sequence: &Sequence) {
        let _ = sequence;
        self.move_cursor_backward(1);
    }

    /// CBT - cursor backward tabulation: the cursor back by the first
    /// parameter's tab stops, 1 by default, stopping at the left margin
    /// (ECMA-48 8.3.7).
    pub(super) fn cbt(&mut self, sequence: &Sequence) {
        self.move_cursor_tab_backward(i64::from(sequence.collect1(0, 1)));
    }

    /// CHA - cursor character absolute: the cursor to the column of the
    /// first parameter, 1 by default, in its row (ECMA-48 8.3.9).
    pub(super) fn cha(&mut self, sequence: &Sequence) {
        let value = sequence.collect1_clamped(0, 1, 1, parameter_bound(self.column_count));
        self.set_cursor_column(i64::from(value) - 1);
    }

    /// CHT - cursor forward tabulation: the cursor on by the first
    /// parameter's tab stops, 1 by default, stopping at the right margin
    /// (ECMA-48 8.3.10).
    pub(super) fn cht(&mut self, sequence: &Sequence) {
        self.move_cursor_tab_forward(i64::from(sequence.collect1(0, 1)));
    }

    /// CNL - cursor next line: the cursor to the left margin and down by
    /// the first parameter's rows, 1 by default, without scrolling,
    /// stopping at the bottom margin (ECMA-48 8.3.12).
    pub(super) fn cnl(&mut self, sequence: &Sequence) {
        self.carriage_return();
        let value = sequence.collect1(0, 1);
        self.move_cursor_down(i64::from(value));
    }

    /// CPL - cursor preceding line: the cursor to the left margin and up
    /// by the first parameter's rows, 1 by default, without scrolling,
    /// stopping at the top margin (ECMA-48 8.3.13).
    pub(super) fn cpl(&mut self, sequence: &Sequence) {
        self.carriage_return();
        let value = sequence.collect1(0, 1);
        self.move_cursor_up(i64::from(value));
    }

    /// CR - carriage return: the cursor to the left margin, or to the
    /// first column (ECMA-48 8.3.15).
    pub(super) fn cr(&mut self, sequence: &Sequence) {
        let _ = sequence;
        self.carriage_return();
    }

    /// CTC - cursor tabulation control: sets or clears tab stops by the
    /// first parameter; the line tab stops are not kept (ECMA-48 8.3.17).
    pub(super) fn ctc(&mut self, sequence: &Sequence) {
        match sequence.collect1(0, -1) {
            // A tab stop at the cursor.
            -1 | 0 => self.tabstops.set(tab_position(self.xterm_cursor_column())),
            // The tab stop at the cursor cleared.
            2 => self
                .tabstops
                .unset(tab_position(self.xterm_cursor_column())),
            // Every tab stop of the row, and every tab stop, cleared.
            4 | 5 => self.tabstops.clear(),
            // 1 and 3 set and clear a line tab stop, 6 clears them all.
            _ => {}
        }
    }

    /// CUB - cursor left: the cursor left by the first parameter's
    /// columns, 1 by default (ECMA-48 8.3.18).
    pub(super) fn cub(&mut self, sequence: &Sequence) {
        let value = sequence.collect1(0, 1);
        self.move_cursor_backward(i64::from(value));
    }

    /// CUD - cursor down: the cursor down by the first parameter's rows, 1
    /// by default, stopping at the bottom margin, or at the bottom row if
    /// already below it (ECMA-48 8.3.19, DEC STD 070 page 5-43).
    pub(super) fn cud(&mut self, sequence: &Sequence) {
        let value = sequence.collect1(0, 1);
        self.move_cursor_down(i64::from(value));
    }

    /// CUF - cursor right: the cursor right by the first parameter's
    /// columns, 1 by default (ECMA-48 8.3.20).
    pub(super) fn cuf(&mut self, sequence: &Sequence) {
        let value = sequence.collect1(0, 1);
        self.move_cursor_forward(i64::from(value));
    }

    /// CUP - cursor position: the cursor to the row of the first
    /// parameter and the column of the second, 1 each by default, 0 read
    /// as 1; from the margins in DECOM (ECMA-48 8.3.21).
    pub(super) fn cup(&mut self, sequence: &Sequence) {
        let row = sequence.collect1_clamped(0, 1, 1, parameter_bound(self.row_count));
        let col =
            sequence.collect1_clamped(sequence.next(0), 1, 1, parameter_bound(self.column_count));
        self.set_cursor_coords(i64::from(row) - 1, i64::from(col) - 1);
    }

    /// CUU - cursor up: the cursor up by the first parameter's rows, 1 by
    /// default, stopping at the top margin, or at the top row if already
    /// above it (ECMA-48 8.3.22, DEC STD 070 page 5-41).
    pub(super) fn cuu(&mut self, sequence: &Sequence) {
        let value = sequence.collect1(0, 1);
        self.move_cursor_up(i64::from(value));
    }

    /// DECBI - back index: the cursor a column left; at the left margin
    /// the text inside the margins moves a column right instead, a blank
    /// column coming in; nothing left of the margin at the screen's edge
    /// (VT525).
    pub(super) fn decbi(&mut self, sequence: &Sequence) {
        let _ = sequence;
        self.maybe_retreat_cursor();
        self.cursor_left_with_scrolling(true);
    }

    /// DECFI - forward index: the cursor a column right; at the right
    /// margin the text inside the margins moves a column left instead, a
    /// blank column coming in; nothing right of the margin at the screen's
    /// edge (VT525).
    pub(super) fn decfi(&mut self, sequence: &Sequence) {
        let _ = sequence;
        // Unlike DECBI, IND and RI, xterm keeps the state of a cursor about
        // to wrap, but for a cursor at the screen's edge beyond the right
        // margin.
        if self.screen().cursor.col == self.column_count
            && self.scrolling_region.right() < self.column_count - 1
        {
            self.maybe_retreat_cursor();
        }
        self.cursor_right_with_scrolling(true);
    }

    /// DECST8C - set tab at every 8 columns: with the parameter 5, every
    /// tab stop cleared and one set every eight columns from the ninth
    /// (VT525).
    pub(super) fn decst8c(&mut self, sequence: &Sequence) {
        if sequence.collect1(0, -1) != 5 {
            return;
        }
        self.tabstops.reset(8);
        self.tabstops.unset(0);
    }

    /// FF - form feed: as LF (ECMA-48 8.3.51).
    pub(super) fn ff(&mut self, sequence: &Sequence) {
        self.lf(sequence);
    }

    /// HPA - character position absolute: the cursor to the column of
    /// the first parameter, 1 by default (ECMA-48 8.3.57, VT525).
    pub(super) fn hpa(&mut self, sequence: &Sequence) {
        let value = sequence.collect1_clamped(0, 1, 1, parameter_bound(self.column_count));
        self.set_cursor_column(i64::from(value) - 1);
    }

    /// HPR - character position forward (ECMA-48 8.3.59, VT525): nothing,
    /// as VTE 0.80.1 does nothing.
    pub(super) fn hpr(&mut self, sequence: &Sequence) {
        let _ = (&self, sequence);
    }

    /// HT - character tabulation: the cursor on to the next tab stop, or
    /// to the right margin if none follows; never wraps (ECMA-48 8.3.60,
    /// VT525).
    pub(super) fn ht(&mut self, sequence: &Sequence) {
        let _ = sequence;
        self.move_cursor_tab_forward(1);
    }

    /// HTJ - character tabulation with justification: as HT (ECMA-48
    /// 8.3.61, VT525).
    pub(super) fn htj(&mut self, sequence: &Sequence) {
        let _ = sequence;
        self.move_cursor_tab_forward(1);
    }

    /// HTS - character tabulation set: a tab stop at the cursor (ECMA-48
    /// 8.3.62, VT525).
    pub(super) fn hts(&mut self, sequence: &Sequence) {
        let _ = sequence;
        self.tabstops.set(tab_position(self.xterm_cursor_column()));
    }

    /// HVP - character and line position: as CUP (ECMA-48 8.3.63, VT525).
    pub(super) fn hvp(&mut self, sequence: &Sequence) {
        self.cup(sequence);
    }

    /// IND - index, deprecated: as LF (ECMA-48 F.8.2).
    pub(super) fn ind(&mut self, sequence: &Sequence) {
        self.lf(sequence);
    }

    /// LF - line feed: the cursor a row down, scrolling at the bottom
    /// margin (ECMA-48 8.3.74).
    pub(super) fn lf(&mut self, sequence: &Sequence) {
        let _ = sequence;
        self.line_feed();
    }

    /// NEL - next line: the cursor a row down, scrolling at the bottom
    /// margin, then to the left margin (ECMA-48 8.3.86).
    pub(super) fn nel(&mut self, sequence: &Sequence) {
        let _ = sequence;
        // At the bottom margin right of the right margin, xterm does not
        // scroll, and esctest checks it: so down first, then the carriage
        // return. DEC STD 070 page 5-64 returns the carriage first
        // (vte issue 2526).
        self.cursor_down_with_scrolling(true);
        self.carriage_return();
    }

    /// RI - reverse line feed: the cursor a row up, scrolling down at the
    /// top margin (ECMA-48 8.3.104).
    pub(super) fn ri(&mut self, sequence: &Sequence) {
        let _ = sequence;
        self.maybe_retreat_cursor();
        self.cursor_up_with_scrolling(true);
    }

    /// SUB - substitute: the parser has cancelled the sequence; writes
    /// U+2426 SYMBOL FOR SUBSTITUTE FORM TWO (ECMA-48 8.3.148, DEC STD 070
    /// page 5-132).
    pub(super) fn sub(&mut self, sequence: &Sequence) {
        let _ = sequence;
        self.insert_char(SUBSTITUTE, true);
    }

    /// TBC - tabulation clear: clears the tab stop at the cursor, or by
    /// the first parameter every tab stop; the line tab stops are not
    /// kept (ECMA-48 8.3.154).
    pub(super) fn tbc(&mut self, sequence: &Sequence) {
        match sequence.collect1(0, -1) {
            // The tab stop at the cursor.
            -1 | 0 => self
                .tabstops
                .unset(tab_position(self.xterm_cursor_column())),
            // Every tab stop of the row (vttest sends it, calling it a
            // no-op), every tab stop, and every tab stop of both kinds.
            2 | 3 | 5 => self.tabstops.clear(),
            // 1 clears the line tab stop of the row, 4 every one.
            _ => {}
        }
    }

    /// TCC - tabulation centred on character (ECMA-48 8.3.155): nothing,
    /// as VTE 0.80.1 does nothing.
    pub(super) fn tcc(&mut self, sequence: &Sequence) {
        let _ = (&self, sequence);
    }

    /// TSR - tabulation stop remove: clears the tab stop at the column of
    /// the first parameter, which has no default (ECMA-48 8.3.156).
    pub(super) fn tsr(&mut self, sequence: &Sequence) {
        let position = i64::from(sequence.collect1(0, -1));
        if position < 1 || position > self.column_count {
            return;
        }
        self.tabstops.unset(tab_position(position - 1));
    }

    /// VPA - line position absolute: the cursor to the row of the first
    /// parameter, 1 by default, in its column (ECMA-48 8.3.158, VT525).
    pub(super) fn vpa(&mut self, sequence: &Sequence) {
        self.maybe_retreat_cursor();
        let value = sequence.collect1_clamped(0, 1, 1, parameter_bound(self.row_count));
        self.set_cursor_row(i64::from(value) - 1);
    }

    /// VPR - line position forward (ECMA-48 8.3.160, VT525): nothing, as
    /// VTE 0.80.1 does nothing.
    pub(super) fn vpr(&mut self, sequence: &Sequence) {
        let _ = (&self, sequence);
    }

    /// VT - line tabulation: as LF (ECMA-48 8.3.161).
    pub(super) fn vt(&mut self, sequence: &Sequence) {
        self.lf(sequence);
    }
}
