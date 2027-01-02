// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/vteseq.cc; src/sgr.hh, its reading of SGR's colours),
// by Red Hat, Inc., David Herrmann, Christian Persch and Egmont Koblinger,
// under the LGPL-3.0-or-later, conveyed under the GPL-3.0-or-later as section
// 2 of the LGPL lets; the notice is in this crate's ATTRIBUTION.md; changed
// for atomos as docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/sgr.hh`, `src/vteseq.cc`; translated into Rust, the
//! focus left to the view and margins on too few rows ignored.
//!
//! The functions that set modes, margins, character sets and graphic
//! rendition, save and restore the cursor, and reset (VTE's handlers in
//! vteseq.cc), with SGR's parameters read as VTE's sgr.hh reads them.

use super::screen::row_number;
use super::{ALTERNATE, NORMAL, Replacement, State};
use crate::cell::{
    Attributes, BOLD_MASK, COLOUR_BRIGHT_OFFSET, DEFAULT_BACKGROUND, DEFAULT_FOREGROUND, DIM_MASK,
    LEGACY_COLOURS_OFFSET, rgb_colour,
};
use crate::modes::{self, EcmaMode, Lookup, PrivateMode};
use crate::parser::{Charset, Sequence, sgr};

/// The cursor's style DECSCUSR sets (VTE's `CursorStyle`), numbered as
/// DECSCUSR numbers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CursorStyle {
    /// What the view chooses: 0.
    #[default]
    TerminalDefault,
    /// A blinking block: 1.
    BlinkBlock,
    /// A steady block: 2.
    SteadyBlock,
    /// A blinking underline: 3.
    BlinkUnderline,
    /// A steady underline: 4.
    SteadyUnderline,
    /// A blinking bar: 5.
    BlinkIbeam,
    /// A steady bar: 6.
    SteadyIbeam,
}

impl CursorStyle {
    /// The style DECSCUSR's parameter `number` asks for, if any.
    #[must_use]
    pub const fn from_number(number: i32) -> Option<Self> {
        Some(match number {
            0 => Self::TerminalDefault,
            1 => Self::BlinkBlock,
            2 => Self::SteadyBlock,
            3 => Self::BlinkUnderline,
            4 => Self::SteadyUnderline,
            5 => Self::BlinkIbeam,
            6 => Self::SteadyIbeam,
            _ => return None,
        })
    }

    /// DECSCUSR's number for the style.
    #[must_use]
    pub const fn number(self) -> i32 {
        match self {
            Self::TerminalDefault => 0,
            Self::BlinkBlock => 1,
            Self::SteadyBlock => 2,
            Self::BlinkUnderline => 3,
            Self::SteadyUnderline => 4,
            Self::BlinkIbeam => 5,
            Self::SteadyIbeam => 6,
        }
    }
}

/// A row's bidirectional flag: BDSM's implicit mode (VTE's
/// `VTE_BIDI_FLAG_IMPLICIT`).
pub(crate) const BIDI_FLAG_IMPLICIT: u8 = 1 << 0;
/// A row's bidirectional flag: right to left (VTE's `VTE_BIDI_FLAG_RTL`).
pub(crate) const BIDI_FLAG_RTL: u8 = 1 << 1;
/// A row's bidirectional flag: the direction detected (VTE's
/// `VTE_BIDI_FLAG_AUTO`).
pub(crate) const BIDI_FLAG_AUTO: u8 = 1 << 2;
/// A row's bidirectional flag: box drawing mirrored (VTE's
/// `VTE_BIDI_FLAG_BOX_MIRROR`).
pub(crate) const BIDI_FLAG_BOX_MIRROR: u8 = 1 << 3;
/// Every bidirectional flag of a row (VTE's `VTE_BIDI_FLAG_ALL`).
pub(crate) const BIDI_FLAG_ALL: u8 =
    BIDI_FLAG_IMPLICIT | BIDI_FLAG_RTL | BIDI_FLAG_AUTO | BIDI_FLAG_BOX_MIRROR;

/// SGR 38, 48 and 58's colour space of a direct colour (VTE's
/// `VTE_SGR_COLOR_SPEC_RGB`).
const COLOUR_SPEC_RGB: i32 = 2;
/// SGR 38, 48 and 58's colour space of an indexed colour (VTE's
/// `VTE_SGR_COLOR_SPEC_LEGACY`).
const COLOUR_SPEC_LEGACY: i32 = 5;

/// What SGR's parameters are carried out on (the pen of VTE's
/// `collect_sgr`): the attributes of new characters, or the masks DECCARA
/// and DECRARA build.
pub(crate) trait Pen {
    /// SGR 0: every attribute and colour back to the default.
    fn reset_sgr_attributes(&mut self);
    /// Clears the attributes of `mask`.
    fn unset(&mut self, mask: u32);
    /// Bold (SGR 1).
    fn set_bold(&mut self, value: bool);
    /// Faint (SGR 2).
    fn set_dim(&mut self, value: bool);
    /// Italic (SGR 3).
    fn set_italic(&mut self, value: bool);
    /// The underline, 0 to 5 (SGR 4, 21, 24).
    fn set_underline(&mut self, underline: u32);
    /// Blinking (SGR 5, 6).
    fn set_blink(&mut self, value: bool);
    /// Reverse video (SGR 7).
    fn set_reverse(&mut self, value: bool);
    /// Invisible (SGR 8).
    fn set_invisible(&mut self, value: bool);
    /// Struck through (SGR 9).
    fn set_strikethrough(&mut self, value: bool);
    /// Overlined (SGR 53).
    fn set_overline(&mut self, value: bool);
    /// The foreground colour.
    fn set_fore(&mut self, colour: u32);
    /// The background colour.
    fn set_back(&mut self, colour: u32);
    /// The decoration colour.
    fn set_deco(&mut self, colour: u32);
}

impl Pen for Attributes {
    fn reset_sgr_attributes(&mut self) {
        Self::reset_sgr_attributes(self);
    }

    fn unset(&mut self, mask: u32) {
        Self::unset(self, mask);
    }

    fn set_bold(&mut self, value: bool) {
        Self::set_bold(self, value);
    }

    fn set_dim(&mut self, value: bool) {
        Self::set_dim(self, value);
    }

    fn set_italic(&mut self, value: bool) {
        Self::set_italic(self, value);
    }

    fn set_underline(&mut self, underline: u32) {
        Self::set_underline(self, underline);
    }

    fn set_blink(&mut self, value: bool) {
        Self::set_blink(self, value);
    }

    fn set_reverse(&mut self, value: bool) {
        Self::set_reverse(self, value);
    }

    fn set_invisible(&mut self, value: bool) {
        Self::set_invisible(self, value);
    }

    fn set_strikethrough(&mut self, value: bool) {
        Self::set_strikethrough(self, value);
    }

    fn set_overline(&mut self, value: bool) {
        Self::set_overline(self, value);
    }

    fn set_fore(&mut self, colour: u32) {
        Self::set_fore(self, colour);
    }

    fn set_back(&mut self, colour: u32) {
        Self::set_back(self, colour);
    }

    fn set_deco(&mut self, colour: u32) {
        Self::set_deco(self, colour);
    }
}

/// The offset of `param` from `start`, both of one range of SGR's.
fn sgr_offset(param: i32, start: i32) -> u32 {
    u32::try_from(param - start).unwrap_or(0)
}

/// A direct colour of `bits` from the parameters `red`, `green` and
/// `blue`, each of which must lie in 0 to 255.
fn sgr_rgb(bits: (u32, u32, u32), red: i32, green: i32, blue: i32) -> Option<u32> {
    let red = u8::try_from(red).ok()?;
    let green = u8::try_from(green).ok()?;
    let blue = u8::try_from(blue).ok()?;
    Some(rgb_colour(bits.0, bits.1, bits.2, red, green, blue))
}

/// The colour of SGR 38, 48 or 58 whose parameter stands at `index`, if
/// the parameters after it name one; `index` is left at the last parameter
/// taken (VTE's `collect_sgr_color`). The forms read:
/// - 256 indexed colours: `38:5:INDEX` (ITU-T T.416; further
///   subparameters allowed and ignored), and `38;5;INDEX` (the de facto
///   standard);
/// - direct colours: `38:2:[id]:RED:GREEN:BLUE[:...]` (ITU-T T.416),
///   `38:2:RED:GREEN:BLUE` (a common misreading of it), and
///   `38;2;RED;GREEN;BLUE` (the de facto standard).
///
/// See vte issue 1972 and vte issue 2460.
fn collect_sgr_colour(
    sequence: &Sequence,
    index: &mut usize,
    bits: (u32, u32, u32),
) -> Option<u32> {
    // Reading past the last parameter is safe: it reads as default.
    if sequence.param_nonfinal(*index) {
        // The colon form.
        *index += 1;
        match sequence.param(*index, -1) {
            COLOUR_SPEC_RGB => {
                let count = sequence.next(*index) - *index;
                if count < 4 {
                    return None;
                }
                if count > 4 {
                    // A colour space parameter, which must be left empty.
                    *index += 1;
                    if !sequence.param_default(*index) {
                        return None;
                    }
                }
                *index += 1;
                let red = sequence.param(*index, -1);
                *index += 1;
                let green = sequence.param(*index, -1);
                *index += 1;
                let blue = sequence.param(*index, -1);
                sgr_rgb(bits, red, green, blue)
            }
            COLOUR_SPEC_LEGACY => {
                let count = sequence.next(*index) - *index;
                if count < 2 {
                    return None;
                }
                *index += 1;
                u8::try_from(sequence.param(*index, -1)).ok().map(u32::from)
            }
            _ => None,
        }
    } else {
        // The semicolon form.
        *index = sequence.next(*index);
        match sequence.param(*index, -1) {
            COLOUR_SPEC_RGB => {
                *index = sequence.next(*index);
                let red = sequence.param(*index, -1);
                *index = sequence.next(*index);
                let green = sequence.param(*index, -1);
                *index = sequence.next(*index);
                let blue = sequence.param(*index, -1);
                sgr_rgb(bits, red, green, blue)
            }
            COLOUR_SPEC_LEGACY => {
                *index = sequence.next(*index);
                u8::try_from(sequence.param(*index, -1)).ok().map(u32::from)
            }
            _ => None,
        }
    }
}

/// Carries out SGR's parameters from `start` on `pen`; none resets every
/// attribute (VTE's `collect_sgr`).
pub(crate) fn collect_sgr<P: Pen>(sequence: &Sequence, start: usize, pen: &mut P) {
    let count = sequence.size();
    if start >= count {
        pen.reset_sgr_attributes();
        return;
    }
    let mut index = start;
    while index < count {
        let param = sequence.param(index, -1);
        match param {
            -1 | sgr::RESET_ALL => pen.reset_sgr_attributes(),
            sgr::SET_BOLD => pen.set_bold(true),
            sgr::SET_DIM => pen.set_dim(true),
            sgr::SET_ITALIC => pen.set_italic(true),
            sgr::SET_UNDERLINE => {
                let mut value = 1;
                if sequence.param_nonfinal(index) {
                    value = sequence.param_range(index + 1, 1, 0, 5, -2);
                }
                // A style out of range skips the run (vte issue 2640).
                if let Ok(value) = u32::try_from(value) {
                    pen.set_underline(value);
                }
            }
            sgr::SET_BLINK | sgr::SET_BLINK_RAPID => pen.set_blink(true),
            sgr::SET_REVERSE => pen.set_reverse(true),
            sgr::SET_INVISIBLE => pen.set_invisible(true),
            sgr::SET_STRIKETHROUGH => pen.set_strikethrough(true),
            sgr::SET_UNDERLINE_DOUBLE => pen.set_underline(2),
            sgr::RESET_BOLD_AND_DIM => pen.unset(BOLD_MASK | DIM_MASK),
            sgr::RESET_ITALIC => pen.set_italic(false),
            sgr::RESET_UNDERLINE => pen.set_underline(0),
            sgr::RESET_BLINK => pen.set_blink(false),
            sgr::RESET_REVERSE => pen.set_reverse(false),
            sgr::RESET_INVISIBLE => pen.set_invisible(false),
            sgr::RESET_STRIKETHROUGH => pen.set_strikethrough(false),
            sgr::SET_FORE_LEGACY_START..=sgr::SET_FORE_LEGACY_END => {
                pen.set_fore(LEGACY_COLOURS_OFFSET + sgr_offset(param, sgr::SET_FORE_LEGACY_START));
            }
            sgr::SET_FORE_SPEC => {
                if let Some(colour) = collect_sgr_colour(sequence, &mut index, (8, 8, 8)) {
                    pen.set_fore(colour);
                }
            }
            sgr::RESET_FORE => pen.set_fore(DEFAULT_FOREGROUND),
            sgr::SET_BACK_LEGACY_START..=sgr::SET_BACK_LEGACY_END => {
                pen.set_back(LEGACY_COLOURS_OFFSET + sgr_offset(param, sgr::SET_BACK_LEGACY_START));
            }
            sgr::SET_BACK_SPEC => {
                if let Some(colour) = collect_sgr_colour(sequence, &mut index, (8, 8, 8)) {
                    pen.set_back(colour);
                }
            }
            sgr::RESET_BACK => pen.set_back(DEFAULT_BACKGROUND),
            sgr::SET_OVERLINE => pen.set_overline(true),
            sgr::RESET_OVERLINE => pen.set_overline(false),
            sgr::SET_DECO_SPEC => {
                if let Some(colour) = collect_sgr_colour(sequence, &mut index, (4, 5, 4)) {
                    pen.set_deco(colour);
                }
            }
            // The default decoration colour is the cell's foreground.
            sgr::RESET_DECO => pen.set_deco(DEFAULT_FOREGROUND),
            sgr::SET_FORE_LEGACY_BRIGHT_START..=sgr::SET_FORE_LEGACY_BRIGHT_END => {
                pen.set_fore(
                    LEGACY_COLOURS_OFFSET
                        + sgr_offset(param, sgr::SET_FORE_LEGACY_BRIGHT_START)
                        + COLOUR_BRIGHT_OFFSET,
                );
            }
            sgr::SET_BACK_LEGACY_BRIGHT_START..=sgr::SET_BACK_LEGACY_BRIGHT_END => {
                pen.set_back(
                    LEGACY_COLOURS_OFFSET
                        + sgr_offset(param, sgr::SET_BACK_LEGACY_BRIGHT_START)
                        + COLOUR_BRIGHT_OFFSET,
                );
            }
            _ => {}
        }
        index = sequence.next(index);
    }
}

/// Carries out DECSGR's parameters from `start` on `pen`; none resets
/// every attribute (VTE's `collect_decsgr`).
fn collect_decsgr<P: Pen>(sequence: &Sequence, start: usize, pen: &mut P) {
    let count = sequence.size();
    if start >= count {
        pen.reset_sgr_attributes();
        return;
    }
    let mut index = start;
    while index < count {
        match sequence.param(index, -1) {
            -1 | sgr::DEC_RESET_ALL => pen.reset_sgr_attributes(),
            sgr::DEC_SET_OVERLINE => pen.set_overline(true),
            sgr::DEC_RESET_OVERLINE => pen.set_overline(false),
            // Not carried out.
            _ => {}
        }
        index = sequence.next(index);
    }
}

/// A count of columns or rows as a parameter's bound.
fn parameter_bound(value: i64) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

impl State {
    /// Saves the cursor of the screen shown (VTE's `save_cursor()`).
    pub(crate) fn save_cursor_active(&mut self) {
        self.save_cursor(self.active);
    }

    /// Restores the cursor of the screen shown (VTE's `restore_cursor()`).
    pub(crate) fn restore_cursor_active(&mut self) {
        self.restore_cursor(self.active);
    }

    /// Shows the normal screen (VTE's `switch_normal_screen`).
    pub(crate) fn switch_normal_screen(&mut self) {
        self.switch_screen(NORMAL);
    }

    /// Shows the screen `which`, the cursor kept where it is on the screen
    /// (VTE's `switch_screen`): [`ALTERNATE`] the alternate screen, any
    /// other the normal one (the callers name only those two).
    pub(crate) fn switch_screen(&mut self, which: usize) {
        let which = if which == ALTERNATE {
            ALTERNATE
        } else {
            NORMAL
        };
        // The screens have their own hyperlinks, so the hovered one is
        // dropped and the current one released before the switch.
        let ring = &mut self.screen_mut().ring;
        ring.set_hyperlink_hover(0);
        let current = ring.hyperlink_index("");
        self.defaults.attr.hyperlink = current;
        // The cursor's row counts from the screen's top.
        let screen = self.screen();
        let row = screen.cursor.row - screen.insert_delta;
        let col = screen.cursor.col;
        let advanced = screen.cursor_advanced_by_graphic_character;
        self.active = which;
        let screen = self.screen_mut();
        screen.cursor.row = row + screen.insert_delta;
        screen.cursor.col = col;
        screen.cursor_advanced_by_graphic_character = advanced;
        // The ring must hold the cursor's row.
        self.ensure_row();
    }

    /// Shows the alternate screen (VTE's `switch_alternate_screen`).
    pub(crate) fn switch_alternate_screen(&mut self) {
        self.switch_screen(ALTERNATE);
    }

    /// Sets the paragraph of the cursor's row to the bidirectional flags
    /// of `mask` the terminal now has, if the cursor stands at the
    /// paragraph's start: in the first column, after a hard wrap (VTE's
    /// `maybe_apply_bidi_attributes`).
    pub(crate) fn maybe_apply_bidi_attributes(&mut self, mask: u8) {
        let screen = self.screen();
        if screen.cursor.col != 0 {
            return;
        }
        let row = screen.cursor.row;
        if row > row_number(screen.ring.delta())
            && self
                .find_row_data(row - 1)
                .is_some_and(|data| data.soft_wrapped)
        {
            return;
        }
        let bidi_flags = self.bidi_flags();
        self.apply_bidi_attributes_masked(row, bidi_flags, mask);
    }

    /// Sets the flags of `mask` of the paragraph from `start` to those of
    /// `bidi_flags` (VTE's `apply_bidi_attributes` with a mask).
    pub(crate) fn apply_bidi_attributes_masked(&mut self, start: i64, bidi_flags: u8, mask: u8) {
        let bidi_flags = bidi_flags & mask;
        if self
            .find_row_data_writable(start)
            .is_none_or(|data| data.bidi_flags & mask == bidi_flags)
        {
            return;
        }
        let mut row = start;
        while let Some(data) = self.find_row_data_writable(row) {
            data.bidi_flags = (data.bidi_flags & !mask) | bidi_flags;
            if !data.soft_wrapped || self.find_row_data_writable(row + 1).is_none() {
                break;
            }
            row += 1;
        }
        self.invalidate_rows(start, row);
    }

    /// Sets or resets the ECMA-48 modes SM or RM lists (VTE's
    /// `set_mode_ecma`).
    fn set_mode_ecma(&mut self, sequence: &Sequence, set: bool) {
        let count = sequence.size();
        let mut index = 0;
        while index < count {
            let param = sequence.collect1(index, -1);
            if let Lookup::Kept(mode) = modes::ecma(param) {
                self.modes_ecma.set(mode, set);
                if mode == EcmaMode::Bdsm {
                    self.maybe_apply_bidi_attributes(BIDI_FLAG_IMPLICIT);
                }
            }
            index = sequence.next(index);
        }
    }

    /// Sets or resets the private mode numbered `mode`, and carries out
    /// what changing it does; a mode not kept is left alone (VTE's
    /// `set_mode_private(int, bool)`).
    pub(crate) fn set_mode_private_number(&mut self, mode: i32, set: bool) {
        let Lookup::Kept(mode) = modes::private(mode) else {
            return;
        };
        self.modes_private.set(mode, set);
        match mode {
            PrivateMode::Dec132Column => {
                // DECCOLM: 132 or 80 columns, the screen cleared and the
                // cursor homed. DEC's DECCOLM also resets DECLRMM and keeps
                // the screen under DECNCSM; VTE does neither.
                if self.modes_private.get(PrivateMode::XtermDeccolm) {
                    self.emit_resize_window(if set { 132 } else { 80 }, self.row_count);
                    self.scrolling_region.reset_vertical();
                    self.scrolling_region.reset_horizontal();
                    self.clear_screen();
                    self.home_cursor();
                }
            }
            PrivateMode::DecReverseImage => self.invalidate_all(),
            // The cursor to its new home.
            PrivateMode::DecOrigin => self.home_cursor(),
            PrivateMode::Declrmm => {
                if !set {
                    self.scrolling_region.reset_horizontal();
                }
            }
            PrivateMode::XtermAltbuf
            | PrivateMode::XtermOptAltbuf
            | PrivateMode::XtermOptAltbufSaveCursor => {
                self.switch_alternate_buffer(mode, set);
            }
            PrivateMode::XtermSaveCursor => {
                if set {
                    self.save_cursor_active();
                } else {
                    self.restore_cursor_active();
                }
            }
            PrivateMode::VteBidiBoxMirror => self.maybe_apply_bidi_attributes(BIDI_FLAG_BOX_MIRROR),
            PrivateMode::VteBidiAuto => self.maybe_apply_bidi_attributes(BIDI_FLAG_AUTO),
            // The mouse modes: VTE derives its tracking mode from them
            // here (`update_mouse_protocol`); the view, which tracks the
            // mouse, reads the modes. XTERM_FOCUS: VTE reports the focus
            // at once when it is set (`feed_focus_event_initial`); the
            // view, which knows the focus, does. DEC_TEXT_CURSOR: the
            // cursor is noted as changed after the function.
            // SYNCHRONISED_OUTPUT and GRAPHEME_CLUSTERING are kept only:
            // the view and the writing of characters read them.
            _ => {}
        }
    }

    /// The switch between the screens of modes 47, 1047 and 1049, the
    /// cursor saved and restored by 1049, the alternate screen cleared on
    /// entering it by 1049 and on leaving it by 1047 (part of VTE's
    /// `set_mode_private(int, bool)`).
    fn switch_alternate_buffer(&mut self, mode: PrivateMode, set: bool) {
        if set {
            if mode == PrivateMode::XtermOptAltbufSaveCursor {
                self.save_cursor_active();
            }
            self.switch_alternate_screen();
            if mode == PrivateMode::XtermOptAltbufSaveCursor {
                self.clear_screen();
            }
        } else {
            if mode == PrivateMode::XtermOptAltbuf && self.active == ALTERNATE {
                self.clear_screen();
            }
            self.switch_normal_screen();
            if mode == PrivateMode::XtermOptAltbufSaveCursor {
                self.restore_cursor_active();
            }
        }
        // The history and everything shown anew.
        self.set_scrollback_lines(self.scrollback_lines);
        self.changes.contents = true;
        self.invalidate_all();
    }

    /// Sets or resets the private modes DECSET or DECRST lists (VTE's
    /// `set_mode_private(Sequence, bool)`).
    fn set_mode_private(&mut self, sequence: &Sequence, set: bool) {
        let count = sequence.size();
        let mut index = 0;
        while index < count {
            self.set_mode_private_number(sequence.collect1(index, -1), set);
            index = sequence.next(index);
        }
    }

    /// Saves the private modes XTSAVE lists, or restores those XTRESTORE
    /// lists with what restoring them does (VTE's `save_mode_private`).
    fn save_mode_private(&mut self, sequence: &Sequence, save: bool) {
        let count = sequence.size();
        let mut index = 0;
        while index < count {
            let param = sequence.collect1(index, -1);
            if let Lookup::Kept(mode) = modes::private(param) {
                if save {
                    self.modes_private.push_saved(mode);
                } else {
                    let set = self.modes_private.pop_saved(mode);
                    self.set_mode_private_number(param, set);
                }
            }
            index = sequence.next(index);
        }
    }

    /// Shifts in the character set of G0 or G1 (VTE's
    /// `set_character_replacement`): `slot` 0 is G0, any other G1. The
    /// callers, SI and SO, name only those two, as VTE asserts.
    pub(crate) const fn set_character_replacement(&mut self, slot: usize) {
        self.character_replacement = if slot == 0 { 0 } else { 1 };
    }

    /// Appends rows until the ring holds the whole screen, once margins
    /// restrict it (vte issue 2036).
    fn extend_ring_to_screen(&mut self) {
        let end = self.screen().insert_delta + self.row_count;
        let bidi_flags = self.bidi_flags();
        let (ring, clusters) = self.ring_and_clusters();
        // A row for each one missing: a bounded count, so that a ring
        // that did not grow could not hold the loop.
        for _ in row_number(ring.next())..end {
            ring.insert(ring.next(), bidi_flags, clusters);
        }
    }

    /// ACS, announce code structure (ECMA-35 section 15.2): VTE carries out
    /// none of its forms, ECMA-35 being mostly left aside.
    pub(super) fn acs(&mut self, sequence: &Sequence) {
        let _ = (&self, sequence);
    }

    /// DECKPAM, keypad application mode (VT525): the keypad sends its own
    /// sequences.
    pub(super) fn deckpam(&mut self, _sequence: &Sequence) {
        self.set_mode_private_number(i32::from(PrivateMode::DecApplicationKeypad.number()), true);
    }

    /// DECKPNM, keypad numeric mode (VT525): the keypad sends what the main
    /// keyboard's keys send.
    pub(super) fn deckpnm(&mut self, _sequence: &Sequence) {
        self.set_mode_private_number(i32::from(PrivateMode::DecApplicationKeypad.number()), false);
    }

    /// DECRC, restore cursor (VT525): what DECSC saved, restored.
    pub(super) fn decrc(&mut self, _sequence: &Sequence) {
        self.restore_cursor_active();
    }

    /// DECSACE, select attribute change extent (DEC STD 070 5-177): 0 and
    /// 1 make DECCARA and DECRARA act on the stream of positions, 2 on the
    /// rectangle.
    pub(super) fn decsace(&mut self, sequence: &Sequence) {
        match sequence.collect1(0, -1) {
            -1..=1 => self.decsace_is_rectangle = false,
            2 => self.decsace_is_rectangle = true,
            _ => {}
        }
    }

    /// DECSC, save cursor (VT525): the cursor's position, the attributes,
    /// the character sets, the wrap flag and DECOM saved.
    pub(super) fn decsc(&mut self, _sequence: &Sequence) {
        self.save_cursor_active();
    }

    /// DECSCL, select conformance level (VT525): VTE leaves it undone.
    pub(super) fn decscl(&mut self, sequence: &Sequence) {
        let _ = (&self, sequence);
    }

    /// DECSCUSR, set cursor style (VT525 5-126, xterm): 0 to 6; another
    /// value is ignored. The cursor's visibility is DECTCEM's.
    pub(super) fn decscusr(&mut self, sequence: &Sequence) {
        if let Some(style) = CursorStyle::from_number(sequence.collect1(0, 0)) {
            self.set_cursor_style(style);
        }
    }

    /// Sets the cursor's style, noting the cursor as changed if it is new
    /// (VTE's `set_cursor_style`, the view blinking and drawing it).
    fn set_cursor_style(&mut self, style: CursorStyle) {
        if self.cursor_style == style {
            return;
        }
        self.cursor_style = style;
        self.changes.cursor = true;
    }

    /// DECSGR, DEC select graphic rendition (DEC PPLV2): 0 resets every
    /// attribute, 6 overlines, 26 resets the overline; superscript,
    /// subscript and transparency are not carried out. No colour changes,
    /// so the colours of erased cells stay.
    pub(super) fn decsgr(&mut self, sequence: &Sequence) {
        collect_decsgr(sequence, 0, &mut self.defaults.attr);
    }

    /// DECSLRM, set left and right margins (VT525): fewer than two columns
    /// after clamping is ignored; the cursor is homed.
    pub(super) fn decslrm(&mut self, sequence: &Sequence) {
        let columns = parameter_bound(self.column_count);
        let left = sequence.collect1_clamped(0, 1, 1, columns);
        let right = sequence.collect1_clamped(sequence.next(0), columns, 1, columns);
        // At least two columns.
        if right <= left {
            return;
        }
        self.scrolling_region
            .set_horizontal(i64::from(left) - 1, i64::from(right) - 1);
        if self.scrolling_region.is_restricted() {
            self.extend_ring_to_screen();
        }
        self.home_cursor();
    }

    /// DECSLRM or SCOSC: both are CSI s. VTE tells them apart by DECLRMM:
    /// set, DECSLRM; reset, SCOSC (vte issue 48).
    pub(super) fn decslrm_or_scosc(&mut self, sequence: &Sequence) {
        if self.modes_private.get(PrivateMode::Declrmm) {
            self.decslrm(sequence);
        } else {
            self.scosc(sequence);
        }
    }

    /// DECSTBM, set top and bottom margins (VT525 5-149): fewer than two
    /// rows after clamping is ignored; the cursor is homed.
    pub(super) fn decstbm(&mut self, sequence: &Sequence) {
        let rows = parameter_bound(self.row_count);
        let top = sequence.collect1_clamped(0, 1, 1, rows);
        let bottom = sequence.collect1_clamped(sequence.next(0), rows, 1, rows);
        // At least two rows.
        if bottom <= top {
            return;
        }
        self.scrolling_region
            .set_vertical(i64::from(top) - 1, i64::from(bottom) - 1);
        if self.scrolling_region.is_restricted() {
            self.extend_ring_to_screen();
        }
        self.home_cursor();
    }

    /// DECSTR, soft terminal reset (VT525).
    pub(super) fn decstr(&mut self, _sequence: &Sequence) {
        self.reset(false, false);
    }

    /// `GnDm`, designate a character set of 94 or 96 into G0 to G3 (ECMA-35
    /// section 14.3): VTE keeps only DEC's Special Graphics, still used by
    /// ncurses, apart from the others, and only G0 and G1.
    pub(super) fn gndm(&mut self, sequence: &Sequence) {
        let replacement = match sequence.charset() {
            Charset::DecSpecialGraphic => Replacement::LineDrawing,
            _ => Replacement::None,
        };
        if let Some(target) = self
            .character_replacements
            .get_mut(usize::from(sequence.slot()))
        {
            *target = replacement;
        }
    }

    /// LS0, locking shift 0, SI (ECMA-35 section 9.3.1): G0 into GL.
    pub(super) fn ls0(&mut self, _sequence: &Sequence) {
        self.set_character_replacement(0);
    }

    /// LS1, locking shift 1, SO (ECMA-35 section 9.3.1): G1 into GL.
    pub(super) fn ls1(&mut self, _sequence: &Sequence) {
        self.set_character_replacement(1);
    }

    /// LS1R, locking shift 1 right (ECMA-35 section 9.3.2): VTE leaves it
    /// undone.
    pub(super) fn ls1r(&mut self, sequence: &Sequence) {
        let _ = (&self, sequence);
    }

    /// LS2, locking shift 2 (ECMA-35 section 9.3.1): VTE leaves it undone.
    pub(super) fn ls2(&mut self, sequence: &Sequence) {
        let _ = (&self, sequence);
    }

    /// LS2R, locking shift 2 right (ECMA-35 section 9.3.2): VTE leaves it
    /// undone.
    pub(super) fn ls2r(&mut self, sequence: &Sequence) {
        let _ = (&self, sequence);
    }

    /// LS3, locking shift 3 (ECMA-35 section 9.3.1): VTE leaves it undone.
    pub(super) fn ls3(&mut self, sequence: &Sequence) {
        let _ = (&self, sequence);
    }

    /// LS3R, locking shift 3 right (ECMA-35 section 9.3.2): VTE leaves it
    /// undone.
    pub(super) fn ls3r(&mut self, sequence: &Sequence) {
        let _ = (&self, sequence);
    }

    /// RIS, reset to initial state (ECMA-48 section 8.3.105).
    pub(super) fn ris(&mut self, _sequence: &Sequence) {
        self.reset(true, true);
    }

    /// RM, reset mode, of DEC's private modes (VT525).
    pub(super) fn rm_dec(&mut self, sequence: &Sequence) {
        self.set_mode_private(sequence, false);
    }

    /// RM, reset mode (ECMA-48 section 8.3.106).
    pub(super) fn rm_ecma(&mut self, sequence: &Sequence) {
        self.set_mode_ecma(sequence, false);
    }

    /// SCORC, SCO restore cursor (VT525): as DECRC. Obsolete, but some
    /// programs still use it (vte issue 48).
    pub(super) fn scorc(&mut self, _sequence: &Sequence) {
        self.restore_cursor_active();
    }

    /// SCOSC, SCO save cursor (VT525): as DECSC. Obsolete, but some
    /// programs still use it (vte issue 48).
    pub(super) fn scosc(&mut self, _sequence: &Sequence) {
        self.save_cursor_active();
    }

    /// SCP, select character path (ECMA-48 section 8.3.111,
    /// Terminal-wg/bidi): 0 the default, 1 left to right, 2 right to left;
    /// another value is ignored.
    pub(super) fn scp(&mut self, sequence: &Sequence) {
        match sequence.collect1(0, -1) {
            // The default would be the emulator's, once there is one.
            -1..=1 => self.bidi_rtl = false,
            2 => self.bidi_rtl = true,
            _ => return,
        }
        self.maybe_apply_bidi_attributes(BIDI_FLAG_RTL);
    }

    /// SGR, select graphic rendition (ECMA-48 section 8.3.117, VT525): the
    /// attributes of new characters, and the colours of erased cells.
    pub(super) fn sgr(&mut self, sequence: &Sequence) {
        collect_sgr(sequence, 0, &mut self.defaults.attr);
        let defaults = self.defaults.attr;
        self.colour_defaults.attr.copy_colours(&defaults);
    }

    /// SM, set mode, of DEC's private modes (VT525).
    pub(super) fn sm_dec(&mut self, sequence: &Sequence) {
        self.set_mode_private(sequence, true);
    }

    /// SM, set mode (ECMA-48 section 8.3.125).
    pub(super) fn sm_ecma(&mut self, sequence: &Sequence) {
        self.set_mode_ecma(sequence, true);
    }

    /// SPD, select presentation directions (ECMA-48 section 8.3.130,
    /// Terminal-wg/bidi): 0 left to right, 3 right to left; another value
    /// is ignored.
    pub(super) fn spd(&mut self, sequence: &Sequence) {
        match sequence.collect1(0, -1) {
            -1 | 0 => self.bidi_rtl = false,
            3 => self.bidi_rtl = true,
            _ => return,
        }
        self.maybe_apply_bidi_attributes(BIDI_FLAG_RTL);
    }

    /// SS2, single shift 2 (ECMA-35 section 8.4): VTE leaves it undone.
    pub(super) fn ss2(&mut self, sequence: &Sequence) {
        let _ = (&self, sequence);
    }

    /// SS3, single shift 3 (ECMA-35 section 8.4): VTE leaves it undone.
    pub(super) fn ss3(&mut self, sequence: &Sequence) {
        let _ = (&self, sequence);
    }

    /// XTSHIFTESCAPE, whether Shift overrides the mouse protocol (xterm
    /// 362): VTE leaves it undone.
    pub(super) fn xterm_shiftescape(&mut self, sequence: &Sequence) {
        let _ = (&self, sequence);
    }

    /// XTRESTORE, restore DEC private modes (xterm).
    pub(super) fn xterm_rpm(&mut self, sequence: &Sequence) {
        self.save_mode_private(sequence, false);
    }

    /// XTSAVE, save DEC private modes (xterm).
    pub(super) fn xterm_spm(&mut self, sequence: &Sequence) {
        self.save_mode_private(sequence, true);
    }

    /// DECPCTERM or XTRESTORE: both are CSI ? r. XTRESTORE takes one
    /// parameter, DECPCTERM two; as both have defaults that may be left
    /// out, telling them apart by the count is an approximation. DECPCTERM
    /// is not carried out.
    pub(super) fn decpcterm_or_xterm_rpm(&mut self, sequence: &Sequence) {
        if sequence.size_final() <= 1 {
            self.xterm_rpm(sequence);
        }
    }
}
