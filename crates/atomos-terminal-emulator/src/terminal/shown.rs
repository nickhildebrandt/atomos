// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/vte.cc), by Red Hat, Inc. and Christian Persch,
// under the LGPL-3.0-or-later, conveyed under the GPL-3.0-or-later as
// section 2 of the LGPL lets; the notice is in this crate's ATTRIBUTION.md;
// changed for atomos as docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/vte.cc`; `determine_colors` and `rgb_from_index`
//! alone, translated into Rust, the colours resolved where a row is shown
//! rather than where it is drawn.
//!
//! The screen shown as a view draws it ([`crate::shown`]): a row's cells
//! with their characters written out, their colours resolved as VTE
//! resolves them for drawing, and their hyperlinks by ids that mean the
//! same outside the terminal.

use super::osc::default_colour;
use super::reports::{DIM_COLOUR, colour_component};
use super::screen::index;
use super::{State, Terminal};
use crate::cell::{
    Attributes, BOLD_FOREGROUND, COLOUR_BRIGHT_OFFSET, CURSOR_BACKGROUND, CURSOR_FOREGROUND, Cell,
    DEFAULT_BACKGROUND, DEFAULT_FOREGROUND, LEGACY_COLOURS_OFFSET, PALETTE_SIZE, TAB_WIDTH_MAX,
};
use crate::colour::Rgb;
use crate::modes::PrivateMode;
use crate::row::Row;
use crate::shown::{Emphasis, Hyperlink, HyperlinkId, ShownCursor, ShownRow, Style, Underline};

/// The bits of red, green and blue of a foreground's or background's
/// direct colour.
const COLOUR_BITS: (u32, u32, u32) = (8, 8, 8);

/// The bits of red, green and blue of a decoration's direct colour.
const DECORATION_BITS: (u32, u32, u32) = (4, 5, 4);

/// How many legacy colours there are: the eight and their bright twins
/// (VTE's `VTE_LEGACY_FULL_COLOR_SET_SIZE`).
const LEGACY_COLOURS: u32 = 2 * COLOUR_BRIGHT_OFFSET;

/// The flag of a direct colour of `bits` (VTE's `VTE_RGB_COLOR_MASK`).
const fn direct_flag(bits: (u32, u32, u32)) -> u32 {
    1 << (bits.0 + bits.1 + bits.2)
}

impl Terminal {
    /// The row `row` of the screen shown, from its top -- a row of the
    /// history above it where `row` is negative, thawed to be shown -- as a
    /// view draws it: a cell a column, each with its characters, its
    /// columns, its colours as drawn, its other attributes and its
    /// hyperlink's id, a hyperlink of the history given an index of the
    /// pool and its serial number as a screen's is; the columns a program
    /// has not written to as empty cells of the default colours. `None`
    /// past the screen's rows and above the history.
    ///
    /// A cell of more than one column is followed by as many continuations,
    /// each of its head's style and hyperlink, and none runs past the row.
    /// The cells need not be so -- a resize cuts a wide character at the
    /// row's end, DECCRA copies half of one -- and a view draws as VTE
    /// draws: a head takes the columns its continuations give it, and a
    /// continuation of nothing is an empty cell of its own.
    #[must_use]
    pub fn shown_row(&mut self, row: i64) -> Option<ShownRow> {
        if row >= self.state.row_count {
            return None;
        }
        let history = if row < 0 {
            let position = self.state.screen().insert_delta.checked_add(row)?;
            let position = u64::try_from(position).ok()?;
            let (ring, clusters) = self.state.ring_and_clusters();
            Some(ring.shown(position, clusters)?)
        } else {
            None
        };
        let columns = index(self.state.column_count);
        let data = history.as_ref().or_else(|| self.row(row));
        let cells = data.map_or(&[][..], Row::cells);
        let cell_at = |column: usize| cells.get(column).unwrap_or(&Cell::BASIC);
        let mut shown = ShownRow::with_capacity(columns);
        shown.set_soft_wrapped(data.is_some_and(|data| data.soft_wrapped));
        let mut text = String::new();
        // Neighbours share their attributes most of the time: resolved once.
        let mut resolved: Option<(Attributes, Style, Option<HyperlinkId>)> = None;
        // The continuations the last head is owed, and its look.
        let mut owed = 0_usize;
        let mut head: Option<(Style, Option<HyperlinkId>)> = None;
        for column in 0..columns {
            let cell = cell_at(column);
            if cell.attr.fragment()
                && owed > 0
                && let Some((style, hyperlink)) = head
            {
                owed -= 1;
                shown.push("", 0, style, hyperlink);
                continue;
            }
            let (style, hyperlink) = match resolved {
                Some((attributes, style, hyperlink)) if attributes == cell.attr => {
                    (style, hyperlink)
                }
                _ => {
                    let style = self.state.shown_style(&cell.attr);
                    let hyperlink = self
                        .state
                        .allow_hyperlink
                        .then(|| self.state.hyperlink_id(cell.attr.hyperlink))
                        .flatten();
                    resolved = Some((cell.attr, style, hyperlink));
                    (style, hyperlink)
                }
            };
            text.clear();
            owed = 0;
            if !cell.attr.fragment() {
                self.state.push_cell_text(cell.c, &mut text);
                // At most a tab's fifteen columns, at least one.
                let wanted = cell.attr.columns().clamp(1, TAB_WIDTH_MAX);
                owed = (1..usize::try_from(wanted).unwrap_or(1))
                    .take_while(|step| {
                        column + step < columns && cell_at(column + step).attr.fragment()
                    })
                    .count();
                head = Some((style, hyperlink));
            }
            // A head of fifteen columns at the most.
            let width = u8::try_from(owed + 1).unwrap_or(1);
            shown.push(&text, width, style, hyperlink);
        }
        Some(shown)
    }

    /// The cursor as a view draws it: where it stands on the screen shown,
    /// whether it is shown (DECTCEM), its style and the colours OSC 12 or
    /// the view set for it (VTE's `paint_cursor` and the cursor's part of
    /// `determine_colors`). It changed when [`crate::terminal::Changes`]
    /// says `cursor`.
    #[must_use]
    pub fn shown_cursor(&self) -> ShownCursor {
        let position = self.cursor();
        let state = &self.state;
        // The cursor stands on the screen: its row below the rows, its
        // column at most the columns, each at most SIZE_MAX.
        let row = u16::try_from(position.row).unwrap_or(0);
        let column = u16::try_from(position.col).unwrap_or(0);
        let shown = state.modes_private.get(PrivateMode::DecTextCursor);
        ShownCursor::at(row, column, shown, state.cursor_style).with_colours(
            state.palette.colour(CURSOR_BACKGROUND),
            state.palette.colour(CURSOR_FOREGROUND),
        )
    }

    /// The hyperlink a shown cell names by `id`: its URI, as OSC 8 gave it;
    /// `None` once no cell names it any more and it was collected.
    #[must_use]
    pub fn hyperlink(&self, id: HyperlinkId) -> Option<Hyperlink> {
        let (serial, screen, index) = id.parts();
        let ring = &self.state.screens.get(screen)?.ring;
        if ring.hyperlink_serial(index)? != serial {
            return None;
        }
        // The pool keeps `id;uri`; the id holds no `;`.
        let (_, uri) = ring.hyperlink(index).split_once(';')?;
        Hyperlink::new(id, uri)
    }
}

impl State {
    /// The id of the hyperlink of index `index` of the screen shown; `None`
    /// for none.
    fn hyperlink_id(&self, index: u32) -> Option<HyperlinkId> {
        let serial = self.screen().ring.hyperlink_serial(index)?;
        HyperlinkId::new(serial, self.active, index)
    }

    /// How a cell of `attributes` is drawn, its colours as VTE's
    /// `determine_colors` and `rgb_from_index` resolve them
    /// (`vte.cc:8658`, `:6535`): the screen's reverse video swaps the
    /// default colours; bold text in the default foreground takes the bold
    /// colour where one is set, and a legacy colour stays as it is
    /// (`bold-is-bright`, off in VTE unless set, and atomos sets it
    /// nowhere); faint text's foreground of the palette is dimmed to two
    /// thirds, a direct one left; the cell's reverse video swaps the two;
    /// the decoration colour not set is the foreground as drawn.
    fn shown_style(&self, attributes: &Attributes) -> Style {
        let (mut foreground, mut background) = (attributes.fore(), attributes.back());
        if self.modes_private.get(PrivateMode::DecReverseImage) {
            if foreground == DEFAULT_FOREGROUND {
                foreground = DEFAULT_BACKGROUND;
            }
            if background == DEFAULT_BACKGROUND {
                background = DEFAULT_FOREGROUND;
            }
        }
        if attributes.bold()
            && foreground == DEFAULT_FOREGROUND
            && self.palette.colour(BOLD_FOREGROUND).is_some()
        {
            foreground = BOLD_FOREGROUND;
        }
        if attributes.dim() && foreground & direct_flag(COLOUR_BITS) == 0 {
            foreground |= DIM_COLOUR;
        }
        if attributes.reverse() {
            (foreground, background) = (background, foreground);
        }
        let foreground = self.drawn_colour(foreground, COLOUR_BITS, DEFAULT_FOREGROUND);
        let background = self.drawn_colour(background, COLOUR_BITS, DEFAULT_BACKGROUND);
        let decoration = match attributes.deco() {
            DEFAULT_FOREGROUND => foreground,
            value => self.drawn_colour(value, DECORATION_BITS, DEFAULT_FOREGROUND),
        };
        let mut style = Style::new(foreground, background, decoration)
            .with_underline(Underline::of(attributes.underline()))
            .with_shell_integration(attributes.shell_integration());
        for (emphasis, set) in [
            (Emphasis::Bold, attributes.bold()),
            (Emphasis::Italic, attributes.italic()),
            (Emphasis::Strikethrough, attributes.strikethrough()),
            (Emphasis::Overline, attributes.overline()),
            (Emphasis::Blink, attributes.blink()),
            (Emphasis::Invisible, attributes.invisible()),
        ] {
            style = style.with(emphasis, set);
        }
        style
    }

    /// The colour of the cell's encoded `value` as VTE's `rgb_from_index`
    /// gives it: dimmed where [`DIM_COLOUR`] marks it; a legacy colour as
    /// its colour of the palette; a colour of the palette; a direct colour
    /// of `bits` of red, green and blue, each component widened as
    /// `VTE_RGB_COLOR_GET_COMPONENT` widens it. Where the palette holds
    /// none -- the view unset it -- `fallback`'s, and VTE's default of
    /// `fallback` where the view unset that too (VTE reads no colour there).
    fn drawn_colour(&self, value: u32, bits: (u32, u32, u32), fallback: u32) -> Rgb {
        let direct = value & direct_flag(bits) != 0;
        let dim = !direct && value & DIM_COLOUR != 0;
        let mut index = value & !DIM_COLOUR;
        if (LEGACY_COLOURS_OFFSET..LEGACY_COLOURS_OFFSET + LEGACY_COLOURS).contains(&index) {
            index -= LEGACY_COLOURS_OFFSET;
        }
        if direct || usize::try_from(index).is_ok_and(|index| index >= PALETTE_SIZE) {
            let (red_bits, green_bits, blue_bits) = bits;
            let component = |shift: u32, width: u32| {
                u16::try_from(colour_component(value, shift, width)).unwrap_or(0) * 0x101
            };
            return Rgb {
                red: component(green_bits + blue_bits, red_bits),
                green: component(blue_bits, green_bits),
                blue: component(0, blue_bits),
            };
        }
        let colour = self
            .palette
            .colour(index)
            .or_else(|| self.palette.colour(fallback))
            .or_else(|| default_colour(fallback, None, None))
            .unwrap_or_default();
        if dim {
            // xterm's formula, as VTE takes it.
            let third =
                |component: u16| u16::try_from(u32::from(component) * 2 / 3).unwrap_or(component);
            Rgb {
                red: third(colour.red),
                green: third(colour.green),
                blue: third(colour.blue),
            }
        } else {
            colour
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::shown::{self, Shown, ShownCell};
    use crate::terminal::{Size, Terminal};

    /// Verifies: REQ-TERMINAL-14, REQ-TERMINAL-16. Technique: boundary.
    /// Oracle: VTE's drawing, which skips a fragment with no head before
    /// it, and the encoding's definition: cells that continue nothing --
    /// the head of a wide character made a fragment in the row itself --
    /// are each an empty cell of one column, and the row reads back as it
    /// was written.
    #[test]
    fn a_continuation_of_nothing_is_an_empty_cell() {
        let mut terminal = Terminal::new(Size::new(4, 1).unwrap(), 0);
        terminal.feed("\u{4e2d}a".as_bytes());
        let row = terminal.state.find_row_data_writable(0);
        let Some(head) = row.and_then(|row| row.cells_mut().first_mut()) else {
            unreachable!("a row written to holds its first cell");
        };
        head.attr.set_fragment(true);
        let row = terminal.shown_row(0).unwrap_or_default();
        let widths: Vec<u8> = row.cells().iter().map(ShownCell::width).collect();
        assert_eq!(widths, [1, 1, 1, 1]);
        assert_eq!(row.text(), "a");
        let mut bytes = Vec::new();
        let item = Shown::Row(row);
        shown::write(&item, &mut bytes);
        assert_eq!(shown::read(&bytes), Ok((item, bytes.len())));
    }
}
