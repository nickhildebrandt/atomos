// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/vteseq.cc), by Red Hat, Inc., David Herrmann and
// Christian Persch, under the LGPL-3.0-or-later, conveyed under the
// GPL-3.0-or-later as section 2 of the LGPL lets; the notice is in this
// crate's ATTRIBUTION.md; changed for atomos as
// docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/vtedefines.hh`, `src/vteseq.cc`; translated into
//! Rust, XTWINOPS 4 mended and the kitty keyboard protocol's flags added.
//!
//! The functions about the window, its title stack, and the kitty
//! keyboard protocol's flags (VTE's handlers in vteseq.cc; the protocol
//! an addition past VTE 0.80.1).
//!
//! The kitty keyboard protocol
//! (<https://sw.kovidgoyal.net/kitty/keyboard-protocol/>) lets a program
//! ask for keys to be reported unambiguously. Its flags, which the view
//! reads to encode keys, are a stack each screen, so that a program on the
//! alternate screen changes them there alone: CSI > flags u pushes,
//! CSI < n u pops, CSI = flags ; mode u sets the flags in force, and
//! CSI ? u asks for them.

use super::State;
use super::reports::parameter;
use crate::parser::{Kind, Reply, Sequence, SequenceBuilder};

/// The most titles XTWINOPS pushes (VTE's
/// `VTE_WINDOW_TITLE_STACK_MAX_DEPTH`).
pub(crate) const TITLE_STACK_MAX_DEPTH: usize = 8;

/// The fewest columns a window is resized to: room for one wide character
/// (VTE's `VTE_MIN_GRID_WIDTH`).
const RESIZE_COLUMNS_MIN: u16 = 2;

/// The fewest rows a window is resized to (VTE's `VTE_MIN_GRID_HEIGHT`).
const RESIZE_ROWS_MIN: u16 = 1;

/// The most columns and rows a window is resized to: VTE ignores a resize
/// past them (vte issue 2786).
const RESIZE_MAX: u16 = 511;

/// The most entries a screen's stack of keyboard flags holds. The
/// protocol asks for a bound against exhaustion and names none; a push
/// onto a full stack drops the oldest entry, as the protocol says.
pub(crate) const KEYBOARD_STACK_MAX_DEPTH: usize = 8;

/// The flags the protocol defines: disambiguate escape codes (1), report
/// event types (2), report alternate keys (4), report all keys as escape
/// codes (8), report associated text (16). Others are dropped, so a query
/// reports only those carried out.
pub(crate) const KEYBOARD_FLAGS_MASK: u32 = 0b1_1111;

/// XTWINOPS: de-iconify the window.
const XTERM_WM_RESTORE_WINDOW: i32 = 1;
/// XTWINOPS: iconify the window.
const XTERM_WM_MINIMIZE_WINDOW: i32 = 2;
/// XTWINOPS: resize the window in pixels.
const XTERM_WM_SET_WINDOW_SIZE_PIXELS: i32 = 4;
/// XTWINOPS: resize the window in cells.
const XTERM_WM_SET_WINDOW_SIZE_CELLS: i32 = 8;
/// XTWINOPS: report whether the window is iconified.
const XTERM_WM_GET_WINDOW_STATE: i32 = 11;
/// XTWINOPS: report the window's position.
const XTERM_WM_GET_WINDOW_POSITION: i32 = 13;
/// XTWINOPS: report the text area's size in pixels.
const XTERM_WM_GET_WINDOW_SIZE_PIXELS: i32 = 14;
/// XTWINOPS: report the text area's size in cells.
const XTERM_WM_GET_WINDOW_SIZE_CELLS: i32 = 18;
/// XTWINOPS: report the screen's size in cells.
const XTERM_WM_GET_SCREEN_SIZE_CELLS: i32 = 19;
/// XTWINOPS: report the icon's title.
const XTERM_WM_GET_ICON_TITLE: i32 = 20;
/// XTWINOPS: report the window's title.
const XTERM_WM_GET_WINDOW_TITLE: i32 = 21;
/// XTWINOPS: push the title.
const XTERM_WM_TITLE_STACK_PUSH: i32 = 22;
/// XTWINOPS: pop the title.
const XTERM_WM_TITLE_STACK_POP: i32 = 23;

/// OSC 0: the window's and the icon's title.
const OSC_SET_WINDOW_AND_ICON_TITLE: i32 = 0;
/// OSC 2: the window's title.
const OSC_SET_WINDOW_TITLE: i32 = 2;

/// What the view or the daemon must act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// BEL: the bell.
    Bell,
    /// The program asks for a window of `columns` and `rows` (VTE's
    /// `resize-window` signal, which DECSLPP, DECCOLM and XTWINOPS 4 and 8
    /// raise). Only sizes of 2 to 511 columns and 1 to 511 rows are asked
    /// for; the view may refuse any.
    ResizeWindow {
        /// The columns asked for.
        columns: u16,
        /// The rows asked for.
        rows: u16,
    },
}

/// One screen's stack of keyboard flags.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct KeyboardStack {
    /// The flags in force while none are pushed.
    base: u32,
    /// The flags pushed, the newest last, at most
    /// [`KEYBOARD_STACK_MAX_DEPTH`].
    pushed: Vec<u32>,
}

impl KeyboardStack {
    /// The flags in force: the newest pushed, else the base.
    fn current(&self) -> u32 {
        self.pushed.last().copied().unwrap_or(self.base)
    }

    /// The flags in force, to change.
    fn current_mut(&mut self) -> &mut u32 {
        match self.pushed.last_mut() {
            Some(flags) => flags,
            None => &mut self.base,
        }
    }

    /// Pushes `flags`, dropping the oldest entry of a full stack.
    fn push(&mut self, flags: u32) {
        if self.pushed.len() >= KEYBOARD_STACK_MAX_DEPTH {
            self.pushed.remove(0);
        }
        self.pushed.push(flags & KEYBOARD_FLAGS_MASK);
    }

    /// Pops `count` entries; a pop that leaves the stack empty resets the
    /// flags, as the protocol says.
    fn pop(&mut self, count: usize) {
        let kept = self.pushed.len().saturating_sub(count);
        self.pushed.truncate(kept);
        if self.pushed.is_empty() {
            self.base = 0;
        }
    }
}

/// The kitty keyboard protocol's flags, a stack each screen: the normal
/// screen's and the alternate's, independent, so that a program on the
/// alternate screen changes the flags there alone. RIS resets both.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyboardFlags {
    /// The stacks of the normal and the alternate screen.
    screens: [KeyboardStack; 2],
}

impl KeyboardFlags {
    /// The flags in force on the screen `screen`
    /// ([`NORMAL`](super::NORMAL) or [`ALTERNATE`](super::ALTERNATE)); 0
    /// for another, as at the start. Only the five flags the protocol
    /// defines, 1 to 16, are kept.
    #[must_use]
    pub fn flags(&self, screen: usize) -> u32 {
        self.screens.get(screen).map_or(0, KeyboardStack::current)
    }

    /// How many entries the screen `screen`'s stack holds pushed, at most
    /// 8.
    #[must_use]
    pub fn depth(&self, screen: usize) -> usize {
        self.screens
            .get(screen)
            .map_or(0, |stack| stack.pushed.len())
    }

    /// The bytes the stacks' entries take, at most eight a screen.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        self.screens
            .iter()
            .map(|stack| stack.pushed.capacity().saturating_mul(size_of::<u32>()))
            .fold(0, usize::saturating_add)
    }

    /// The stack of the screen `screen`: the alternate screen's for
    /// [`ALTERNATE`](super::ALTERNATE), else the normal screen's (the screen
    /// shown is always one of the two).
    const fn stack_mut(&mut self, screen: usize) -> &mut KeyboardStack {
        let [normal, alternate] = &mut self.screens;
        if screen == super::ALTERNATE {
            alternate
        } else {
            normal
        }
    }
}

/// A parameter of the protocol as flags or a count: one left empty, or
/// none, as `default`.
fn unsigned_parameter(sequence: &Sequence, index: usize, default: i32) -> u32 {
    u32::try_from(sequence.collect1(index, default)).unwrap_or(0)
}

impl State {
    /// Asks the view for a window of `columns` and `rows`; a size of fewer
    /// than 2 columns or 1 row, or of more than 511 of either, is ignored
    /// (VTE's `emit_resize_window`; vte issue 2786).
    pub(crate) fn emit_resize_window(&mut self, columns: i64, rows: i64) {
        // A size past the bounds is also past u16's, so one conversion
        // refuses both.
        let size = u16::try_from(columns).ok().zip(u16::try_from(rows).ok());
        let Some((columns, rows)) = size.filter(|&(columns, rows)| {
            (RESIZE_COLUMNS_MIN..=RESIZE_MAX).contains(&columns)
                && (RESIZE_ROWS_MIN..=RESIZE_MAX).contains(&rows)
        }) else {
            return;
        };
        self.events.push(Event::ResizeWindow { columns, rows });
    }

    /// The keyboard flags' stack of the screen shown.
    const fn keyboard_stack_mut(&mut self) -> &mut KeyboardStack {
        self.keyboard_flags.stack_mut(self.active)
    }

    /// Replies CSI ? flags u, the keyboard flags in force on the screen
    /// shown.
    fn reply_keyboard_flags(&mut self, sequence: &Sequence) {
        let mut builder = SequenceBuilder::new(Kind::Csi, 'u');
        builder.set_parameter_character('?');
        builder.append_param(i32::try_from(self.keyboard_flags.flags(self.active)).unwrap_or(0));
        self.send(sequence, &builder);
    }

    /// DECRQUPSS, request user-preferred supplemental set, and the kitty
    /// keyboard protocol's query share CSI ? u, parameters or none. VTE
    /// does nothing for DECRQUPSS; the query is answered.
    pub(super) fn decrqupss_or_kitty_keyboard_query(&mut self, sequence: &Sequence) {
        self.kitty_keyboard_query(sequence);
    }

    /// DECSLPP, set lines per page (CSI Pn t): asks for a window of the
    /// columns and `Pn` rows; 0 means 24, fewer than 24 is ignored. VT525
    /// allows a few sizes only; VTE any from 24. The margins stay, unless
    /// the page no longer holds them (VT525).
    pub(super) fn decslpp(&mut self, sequence: &Sequence) {
        let mut param = sequence.collect1(0, -1);
        if param == 0 {
            param = 24;
        } else if param < 24 {
            return;
        }
        self.emit_resize_window(self.column_count, i64::from(param));
    }

    /// DECSLPP and XTWINOPS share CSI Ps t; a first parameter from 1 to 23
    /// is XTWINOPS', any other DECSLPP's.
    pub(super) fn decslpp_or_xterm_wm(&mut self, sequence: &Sequence) {
        let param = sequence.collect1(0, -1);
        if param > 0 && param < 24 {
            self.xterm_wm(sequence);
        } else {
            self.decslpp(sequence);
        }
    }

    /// `KITTY_KEYBOARD_POP` (CSI < n u): pops `n` entries, 1 if none or 0,
    /// off the screen shown's stack; a pop that empties it resets the
    /// flags (an addition past VTE 0.80.1, kitty's keyboard protocol).
    pub(super) fn kitty_keyboard_pop(&mut self, sequence: &Sequence) {
        let count = unsigned_parameter(sequence, 0, 1).max(1);
        self.keyboard_stack_mut()
            .pop(usize::try_from(count).unwrap_or(usize::MAX));
    }

    /// `KITTY_KEYBOARD_PUSH` (CSI > flags u): pushes `flags`, 0 if none, onto
    /// the screen shown's stack, the oldest entry dropped from a full one
    /// (an addition past VTE 0.80.1, kitty's keyboard protocol).
    pub(super) fn kitty_keyboard_push(&mut self, sequence: &Sequence) {
        let flags = unsigned_parameter(sequence, 0, 0);
        self.keyboard_stack_mut().push(flags);
    }

    /// `KITTY_KEYBOARD_QUERY` (CSI ? u): replies CSI ? flags u with the flags
    /// in force on the screen shown (an addition past VTE 0.80.1, kitty's
    /// keyboard protocol).
    pub(super) fn kitty_keyboard_query(&mut self, sequence: &Sequence) {
        self.reply_keyboard_flags(sequence);
    }

    /// `KITTY_KEYBOARD_SET` (CSI = flags ; mode u): changes the flags in force
    /// on the screen shown: mode 1 or none sets them to `flags`, 2 sets
    /// those of `flags`, 3 resets those of `flags`; another mode is ignored
    /// (an addition past VTE 0.80.1, kitty's keyboard protocol).
    pub(super) fn kitty_keyboard_set(&mut self, sequence: &Sequence) {
        let flags = unsigned_parameter(sequence, 0, 0) & KEYBOARD_FLAGS_MASK;
        let mode = sequence.collect1(1, 1);
        let current = self.keyboard_stack_mut().current_mut();
        match mode {
            1 => *current = flags,
            2 => *current |= flags,
            3 => *current &= !flags,
            _ => {}
        }
    }

    /// XTWINOPS 22: pushes the window's title, for OSC 0 or 2 or none; a
    /// full stack drops its bottom title. The icon's title (OSC 1) is not
    /// kept.
    fn xterm_wm_title_stack_push(&mut self, sequence: &Sequence) {
        let which = sequence.collect1(1, -1);
        if which != -1 && which != OSC_SET_WINDOW_AND_ICON_TITLE && which != OSC_SET_WINDOW_TITLE {
            return;
        }
        if self.window_title_stack.len() >= TITLE_STACK_MAX_DEPTH {
            self.window_title_stack.remove(0);
        }
        self.window_title_stack.push(self.window_title.clone());
    }

    /// XTWINOPS 23: pops the window's title, for OSC 0 or 2 or none, if
    /// any was pushed, and tells the change.
    fn xterm_wm_title_stack_pop(&mut self, sequence: &Sequence) {
        let which = sequence.collect1(1, -1);
        if which != -1 && which != OSC_SET_WINDOW_AND_ICON_TITLE && which != OSC_SET_WINDOW_TITLE {
            return;
        }
        if let Some(title) = self.window_title_stack.pop() {
            self.set_window_title(title);
        }
    }

    /// XTWINOPS, xterm's window operations (CSI Ps ; Ps ; Ps t), one a
    /// sequence (GNOME bug 741402
    /// (<https://bugzilla.gnome.org/show_bug.cgi?id=741402>)): the window's
    /// state kept for the report (1, 2); resizes asked for in pixels (4)
    /// and cells (8); reports of the state (11), a fixed position (13), the
    /// size in pixels (14) and cells (18, 19); empty titles (20, 21), since
    /// reporting the real ones is a hole (CVE-2003-0070); the title stack
    /// (22, 23). Moving, raising, lowering, refreshing, maximising and full
    /// screen (3, 5, 6, 7, 9, 10) do nothing, as in VTE; 24 and above are
    /// DECSLPP's (xterm; VT525).
    pub(super) fn xterm_wm(&mut self, sequence: &Sequence) {
        match sequence.collect1(0, -1) {
            XTERM_WM_RESTORE_WINDOW => self.xterm_wm_iconified = false,
            XTERM_WM_MINIMIZE_WINDOW => self.xterm_wm_iconified = true,
            XTERM_WM_SET_WINDOW_SIZE_PIXELS => {
                let ([height, width], _) = sequence.collect::<2>(1, -1);
                if width != -1 && height != -1 {
                    // VTE divides the width by the cell's height and the
                    // height by its width; each by its own here.
                    let (cell_width, cell_height) = self.cell_size;
                    let columns = i64::from(width) / cell_width.max(1);
                    let rows = i64::from(height) / cell_height.max(1);
                    self.emit_resize_window(columns, rows);
                }
            }
            XTERM_WM_SET_WINDOW_SIZE_CELLS => {
                let ([height, width], _) = sequence.collect::<2>(1, -1);
                if width != -1 && height != -1 {
                    self.emit_resize_window(i64::from(width), i64::from(height));
                }
            }
            XTERM_WM_GET_WINDOW_STATE => {
                let state = if self.xterm_wm_iconified { 2 } else { 1 };
                self.reply(sequence, Reply::XtermWm, &[state]);
            }
            XTERM_WM_GET_WINDOW_POSITION => {
                // A fixed origin.
                self.reply(sequence, Reply::XtermWm, &[3, 0, 0]);
            }
            XTERM_WM_GET_WINDOW_SIZE_PIXELS => {
                let (cell_width, cell_height) = self.cell_size;
                let height = parameter(self.row_count.saturating_mul(cell_height));
                let width = parameter(self.column_count.saturating_mul(cell_width));
                self.reply(sequence, Reply::XtermWm, &[4, height, width]);
            }
            XTERM_WM_GET_WINDOW_SIZE_CELLS => {
                let (rows, columns) = (parameter(self.row_count), parameter(self.column_count));
                self.reply(sequence, Reply::XtermWm, &[8, rows, columns]);
            }
            XTERM_WM_GET_SCREEN_SIZE_CELLS => {
                // As VTE's GTK 4 build: the text area's size, not the
                // monitor's.
                let (rows, columns) = (parameter(self.row_count), parameter(self.column_count));
                self.reply(sequence, Reply::XtermWm, &[9, rows, columns]);
            }
            XTERM_WM_GET_ICON_TITLE => {
                self.send(sequence, &SequenceBuilder::with_string(Kind::Osc, "L"));
            }
            XTERM_WM_GET_WINDOW_TITLE => {
                self.send(sequence, &SequenceBuilder::with_string(Kind::Osc, "l"));
            }
            XTERM_WM_TITLE_STACK_PUSH => self.xterm_wm_title_stack_push(sequence),
            XTERM_WM_TITLE_STACK_POP => self.xterm_wm_title_stack_pop(sequence),
            // None, 0, the operations VTE leaves undone (move 3, raise 5,
            // lower 6, refresh 7, maximise 9 whichever way, full screen 10),
            // and DECSLPP's.
            _ => {}
        }
    }
}
