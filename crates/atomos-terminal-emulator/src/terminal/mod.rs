// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/vte.cc, src/vteinternal.hh), by Red Hat, Inc. and
// Christian Persch, under the LGPL-3.0-or-later, conveyed under the
// GPL-3.0-or-later as section 2 of the LGPL lets; the notice is in this
// crate's ATTRIBUTION.md; changed for atomos as
// docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/vte.cc`, `src/vtedefines.hh`, `src/vteinternal.hh`;
//! translated into Rust without the widget, the PTY, the drawing and GLib,
//! each byte processed in bounded time.
//!
//! The terminal: bytes in, the screens changed, replies and events out
//! (VTE's `vte::terminal::Terminal` without its widget, its PTY and its
//! drawing).
//!
//! [`Terminal::feed`] takes what the program wrote. It decodes UTF-8,
//! parses, and carries out each function as VTE's handlers do; graphic
//! characters take VTE's fast paths, a run of single-width ones written
//! row by row. What the terminal answers is queued for
//! [`Terminal::take_replies`], what the view or the daemon must act on for
//! [`Terminal::take_events`], and what changed on the screen shown for
//! [`Terminal::take_damage`], its rows read as a view draws them by
//! [`Terminal::shown_row`].

mod cursor;
mod dispatch;
mod edit;
mod osc;
mod reports;
mod screen;
mod settings;
mod shown;
mod window;

use std::mem;

use crate::cell::{Attributes, CURSOR_BACKGROUND, CURSOR_FOREGROUND, Cell};
use crate::cluster::{CLUSTER_LENGTH_MAX, CLUSTER_START, Clusters};
use crate::colour::Rgb;
use crate::modes::{EcmaMode, EcmaModes, PrivateMode, PrivateModes};
use crate::parser::{Kind, Parser, Sequence};
use crate::row::Row;
use crate::shown::{Damage, DamageTracker, Place};
use crate::tabstops::{TAB_WIDTH, Tabstops};
use crate::termprops::Change;
use crate::utf8::{Decoded, Decoder};
use screen::{index, row_number};
use settings::BIDI_FLAG_ALL;

pub use osc::{Palette, Properties};
pub use screen::{ALTERNATE, NORMAL, Position, Replacement, Saved, Screen, ScrollingRegion};
pub use settings::CursorStyle;
pub use window::{Event, KeyboardFlags};

/// The columns and rows a terminal has unless told otherwise (VTE's
/// `VTE_COLUMNS` and `VTE_ROWS`).
pub const DEFAULT_SIZE: (u16, u16) = (80, 24);

/// The rows of history a terminal keeps unless told otherwise (VTE's
/// `VTE_SCROLLBACK_INIT`).
pub const DEFAULT_SCROLLBACK_LINES: u64 = 512;

/// The fewest columns a terminal has: one wide character's (VTE's
/// `VTE_MIN_GRID_WIDTH`).
pub const COLUMNS_MIN: u16 = 2;

/// The most columns and rows a terminal has: a row holds at most
/// [`crate::row::ROW_LENGTH_MAX`] cells, VTE's 16-bit bound.
pub const SIZE_MAX: u16 = 0xfffe;

/// The most characters written as one run of single-width characters:
/// bounds the run's buffer, as VTE's 8 KiB chunks bound its own.
const RUN_MAX: usize = 4096;

/// How far the cursor may move from the rows changed by graphic
/// characters before they are noted as damage and a new range begins
/// (VTE's `VTE_CELL_BBOX_SLACK`).
const BBOX_SLACK: i64 = 1;

/// The changes that wait to be told (VTE's `m_pending_changes` and the
/// flags of text inserted, deleted and modified).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one flag a change, as VTE keeps them"
)]
pub struct Changes {
    /// The window's title.
    pub title: bool,
    /// A terminal property (VTE's termprops, the working directory and
    /// file among them).
    pub properties: bool,
    /// The text shown: inserted, deleted or modified.
    pub contents: bool,
    /// The cursor's position or look.
    pub cursor: bool,
}

/// What the handlers act on: everything of VTE's `Terminal` but its
/// parser and decoder, which [`Terminal`] holds beside it so that a
/// handler borrows the sequence and the state at once.
#[derive(Debug, Clone)]
#[expect(clippy::struct_excessive_bools, reason = "VTE's flags, one a setting")]
pub(crate) struct State {
    /// The normal screen and the alternate one.
    pub(crate) screens: [Screen; 2],
    /// Which screen is shown: [`NORMAL`] or [`ALTERNATE`].
    pub(crate) active: usize,
    /// The columns.
    pub(crate) column_count: i64,
    /// The rows.
    pub(crate) row_count: i64,
    /// The rows of history the normal screen keeps.
    pub(crate) scrollback_lines: u64,
    /// The margins.
    pub(crate) scrolling_region: ScrollingRegion,
    /// The ECMA-48 modes.
    pub(crate) modes_ecma: EcmaModes,
    /// The private modes, DEC's and others'.
    pub(crate) modes_private: PrivateModes,
    /// The tab stops.
    pub(crate) tabstops: Tabstops,
    /// The attributes new characters take.
    pub(crate) defaults: Cell,
    /// The attributes erased cells take: the colours of `defaults`.
    pub(crate) colour_defaults: Cell,
    /// The character sets of G0 and G1.
    pub(crate) character_replacements: [Replacement; 2],
    /// Which of G0 and G1 is shifted in.
    pub(crate) character_replacement: usize,
    /// The last graphic character, for REP; none after any other function.
    pub(crate) last_graphic_character: Option<char>,
    /// In mode 2027, the cluster the last graphic character began or
    /// joined: where its first cell stands and its characters, as many as
    /// a cell holds, which say whether the next character continues it;
    /// none after any other function.
    pub(crate) grapheme: Option<(String, Position)>,
    /// The clusters of more than one character the cells hold.
    pub(crate) clusters: Clusters,
    /// Whether DECSACE chose rectangles over streams.
    pub(crate) decsace_is_rectangle: bool,
    /// Whether the text's base direction is right to left (SCP).
    pub(crate) bidi_rtl: bool,
    /// The cursor's style (DECSCUSR).
    pub(crate) cursor_style: CursorStyle,
    /// Whether the window is told iconified, for XTWINOPS' report.
    pub(crate) xterm_wm_iconified: bool,
    /// The window's title.
    pub(crate) window_title: String,
    /// The titles XTWINOPS pushed, at most
    /// [`window::TITLE_STACK_MAX_DEPTH`].
    pub(crate) window_title_stack: Vec<String>,
    /// The flags of the kitty keyboard protocol, a stack each screen.
    pub(crate) keyboard_flags: KeyboardFlags,
    /// The colours OSC set and the view's.
    pub(crate) palette: Palette,
    /// The terminal properties.
    pub(crate) properties: Properties,
    /// Whether OSC 8's hyperlinks are kept (VTE's `allow-hyperlink`,
    /// off unless the view turns it on).
    pub(crate) allow_hyperlink: bool,
    /// The number the next hyperlink without an id takes.
    pub(crate) hyperlink_auto_id: u64,
    /// Whether urxvt's OSC 777 notifications are taken (VTE's
    /// `enable-legacy-osc777`, off unless the view turns it on).
    pub(crate) enable_legacy_osc777: bool,
    /// The size of a cell in pixels, as the view tells it, for the
    /// reports of the window's size.
    pub(crate) cell_size: (i64, i64),
    /// The replies queued for the program.
    pub(crate) replies: Vec<u8>,
    /// The events queued for the view and the daemon.
    pub(crate) events: Vec<Event>,
    /// The changes not yet told.
    pub(crate) changes: Changes,
    /// The rows changed, kept from the screen's top they were noted at.
    pub(crate) damage: DamageTracker,
    /// Whether RIS asked for the parser and the decoder to start over.
    pub(crate) reset_requested: bool,
}

/// A terminal: what a program writes, parsed and carried out on a screen.
///
/// # Examples
///
/// ```
/// use atomos_terminal_emulator::terminal::Terminal;
///
/// let mut terminal = Terminal::new(80, 24, 100);
/// terminal.feed(b"hello\x1b[2;3Hworld\x1b[6n");
/// assert_eq!(terminal.text(0), "hello");
/// assert_eq!(terminal.text(1), "  world");
/// assert_eq!(terminal.take_replies(), b"\x1b[2;8R");
/// ```
#[derive(Debug, Clone)]
pub struct Terminal {
    /// The parser of control functions.
    parser: Parser,
    /// The UTF-8 decoder.
    decoder: Decoder,
    /// The run of single-width characters being written.
    run: Vec<char>,
    /// Everything else.
    state: State,
}

impl Terminal {
    /// A terminal of `columns`, from [`COLUMNS_MIN`] to [`SIZE_MAX`], and
    /// `rows`, from 1 to [`SIZE_MAX`],
    /// keeping `scrollback_lines` rows of history (VTE's constructor).
    #[must_use]
    pub fn new(columns: u16, rows: u16, scrollback_lines: u64) -> Self {
        let columns = i64::from(columns.clamp(COLUMNS_MIN, SIZE_MAX));
        let rows = i64::from(rows.clamp(1, SIZE_MAX));
        let mut state = State {
            screens: [
                Screen::new(DEFAULT_SCROLLBACK_LINES),
                Screen::new(u64::from(DEFAULT_SIZE.1)),
            ],
            active: NORMAL,
            column_count: columns,
            row_count: rows,
            scrollback_lines: 0,
            scrolling_region: ScrollingRegion::new(columns, rows),
            modes_ecma: EcmaModes::new(),
            modes_private: PrivateModes::new(),
            tabstops: Tabstops::new(tab_index(columns), true, TAB_WIDTH),
            defaults: Cell::BASIC,
            colour_defaults: Cell::BASIC,
            character_replacements: [Replacement::None; 2],
            character_replacement: 0,
            last_graphic_character: None,
            grapheme: None,
            clusters: Clusters::new(),
            decsace_is_rectangle: false,
            bidi_rtl: false,
            cursor_style: CursorStyle::default(),
            xterm_wm_iconified: false,
            window_title: String::new(),
            window_title_stack: Vec::new(),
            keyboard_flags: KeyboardFlags::default(),
            palette: Palette::default(),
            properties: Properties::default(),
            allow_hyperlink: false,
            hyperlink_auto_id: 0,
            enable_legacy_osc777: false,
            cell_size: (1, 1),
            replies: Vec::new(),
            events: Vec::new(),
            changes: Changes::default(),
            damage: DamageTracker::new(Place {
                top: 0,
                screen: NORMAL,
                height: u16::try_from(rows).unwrap_or(u16::MAX),
            }),
            reset_requested: false,
        };
        for screen in &mut state.screens {
            screen
                .ring
                .set_visible_rows(rows.unsigned_abs(), &mut state.clusters);
        }
        state.set_scrollback_lines(scrollback_lines);
        state.save_cursor(NORMAL);
        state.save_cursor(ALTERNATE);
        Self {
            parser: Parser::new(),
            decoder: Decoder::new(),
            run: Vec::new(),
            state,
        }
    }

    /// Feeds what the program wrote: decodes, parses and carries it out
    /// (VTE's `process_incoming` and `process_incoming_utf8`).
    pub fn feed(&mut self, data: &[u8]) {
        let mut context = Context::new(&self.state);
        let mut at = 0;
        while let Some(&byte) = data.get(at) {
            at += 1;
            let character = match self.decoder.decode(byte) {
                Decoded::Pending => continue,
                Decoded::Character(character) => character,
                Decoded::Rejected => char::REPLACEMENT_CHARACTER,
                Decoded::RejectedRewind => {
                    at -= 1;
                    char::REPLACEMENT_CHARACTER
                }
            };
            match self.parser.feed(character) {
                Kind::Graphic => {
                    context.pre_graphic(&self.state);
                    let character = self.parser.sequence().terminator();
                    if is_single_width(character) {
                        // As GRAPHIC would write it, but begun as a run.
                        self.push_single(character);
                    } else {
                        self.state.graphic(self.parser.sequence());
                    }
                    at = self.graphic_run(data, at);
                    context.post_graphic(&self.state);
                }
                Kind::None | Kind::Ignore => {}
                _ => {
                    self.state.dispatch(self.parser.sequence());
                    self.state.last_graphic_character = None;
                    self.state.grapheme = None;
                    if mem::take(&mut self.state.reset_requested) {
                        self.parser.reset();
                        self.decoder.reset();
                    }
                    context.post_command(&mut self.state);
                }
            }
        }
        self.finish(&context, data.len());
    }

    /// Ends the input: a character begun and not ended is shown as U+FFFD
    /// (VTE's end of stream).
    pub fn feed_end(&mut self) {
        if let Some(character) = self.decoder.flush() {
            let context = Context::new(&self.state);
            self.state.insert_char(character, true);
            self.finish(&context, 0);
        }
    }

    /// Writes the characters after a graphic one that need neither the
    /// parser nor a handler: printable ASCII, and from the first byte past
    /// it any graphic character, single-width ones gathered into runs
    /// (VTE's fast path in `process_incoming_utf8`). Returns where the
    /// bytes taken end.
    fn graphic_run(&mut self, data: &[u8], start: usize) -> usize {
        let mut at = start;
        while let Some(&byte) = data.get(at) {
            if !(0x20..0x7f).contains(&byte) {
                break;
            }
            self.push_single(char::from(byte));
            at += 1;
        }
        if data.get(at).is_some_and(|&byte| byte >= 0x80) {
            let mut decoder = Decoder::new();
            let mut lookahead = at;
            while let Some(&byte) = data.get(lookahead) {
                lookahead += 1;
                match decoder.decode(byte) {
                    Decoded::Pending => {}
                    Decoded::Character(character) => {
                        if is_single_width(character) {
                            self.push_single(character);
                        } else if u32::from(character) >= 0xa0 {
                            self.flush_run();
                            self.state.insert_char(character, false);
                        } else {
                            break;
                        }
                        at = lookahead;
                    }
                    Decoded::Rejected | Decoded::RejectedRewind => break,
                }
            }
        }
        self.flush_run();
        at
    }

    /// Adds a single-width character to the run, written once it is full.
    fn push_single(&mut self, character: char) {
        self.run.push(character);
        if self.run.len() >= RUN_MAX {
            self.flush_run();
        }
    }

    /// Writes the run of single-width characters.
    fn flush_run(&mut self) {
        if !self.run.is_empty() {
            self.state.insert_single_width_chars(&self.run);
            self.run.clear();
        }
    }

    /// What VTE does after a chunk: the screen's top moved to the cursor,
    /// the rows written noted as damage, the cursor's move told, and the
    /// hyperlinks collected now and then (end of VTE's
    /// `process_incoming`). The cursor is no part of a shown row
    /// ([`crate::shown`]): its move is told by [`Changes::cursor`] alone,
    /// where VTE draws its old and new rows again.
    fn finish(&mut self, context: &Context, bytes: usize) {
        let state = &mut self.state;
        if context.modified {
            state.update_insert_delta();
            state.changes.contents = true;
        }
        if context.invalidated_text {
            state.invalidate_rows_and_context(context.bbox_top, context.bbox_bottom);
        }
        // VTE's end of a chunk compares the cursor's look as well
        // (vte.cc:4038); its style notes itself where it is set.
        if context.saved_cursor != CursorLook::of(state) {
            state.changes.cursor = true;
        }
        let increment = u64::try_from(bytes).unwrap_or(u64::MAX).saturating_mul(8);
        state.screen_mut().ring.hyperlink_maybe_gc(increment);
    }

    /// Changes the size to `columns`, from [`COLUMNS_MIN`] to
    /// [`SIZE_MAX`], and `rows`, from 1 to [`SIZE_MAX`]; the text is not rewrapped (VTE's `set_size`; rewrapping
    /// comes with the history in the second part).
    pub fn resize(&mut self, columns: u16, rows: u16) {
        self.state.set_size(
            i64::from(columns.clamp(COLUMNS_MIN, SIZE_MAX)),
            i64::from(rows.clamp(1, SIZE_MAX)),
        );
    }

    /// Sets how many rows of history the normal screen keeps (VTE's
    /// `set_scrollback_lines`).
    pub fn set_scrollback_lines(&mut self, lines: u64) {
        self.state.set_scrollback_lines(lines);
    }

    /// Tells the size of a cell in pixels, for the reports of the
    /// window's size.
    pub fn set_cell_size(&mut self, width: u16, height: u16) {
        self.state.cell_size = (i64::from(width.max(1)), i64::from(height.max(1)));
    }

    /// Whether OSC 8's hyperlinks are kept (VTE's `allow-hyperlink`);
    /// turned off, the hyperlink being written ends.
    pub fn set_allow_hyperlink(&mut self, allow: bool) {
        let state = &mut self.state;
        if allow == state.allow_hyperlink {
            return;
        }
        state.allow_hyperlink = allow;
        if !allow {
            let ring = &mut state.screens[state.active].ring;
            state.defaults.attr.hyperlink = ring.hyperlink_index("");
            ring.set_hyperlink_hover(0);
        }
        // Every cell's hyperlink is shown or hidden anew.
        state.invalidate_all();
    }

    /// Whether urxvt's OSC 777 notifications are taken (VTE's
    /// `enable-legacy-osc777`).
    pub fn set_enable_legacy_osc777(&mut self, enable: bool) {
        self.state.enable_legacy_osc777 = enable;
    }

    /// Sets the view's colour of `index`, or unsets it with `None`; the
    /// screen is drawn again if it changed (VTE's `set_color` and
    /// `reset_color` of the API source).
    pub fn set_colour(&mut self, index: u32, colour: Option<Rgb>) {
        let changed = match colour {
            Some(colour) => self.state.palette.set_api_colour(index, colour),
            None => self.state.palette.reset_api_colour(index),
        };
        if changed {
            self.state.invalidate_all();
            // The cursor's own colours are no part of a row.
            if matches!(index, CURSOR_BACKGROUND | CURSOR_FOREGROUND) {
                self.state.changes.cursor = true;
            }
        }
    }

    /// Sets the view's colours as [`Palette::set_colours`] says; the
    /// screen is drawn again (VTE's `set_colors`).
    pub fn set_colours(
        &mut self,
        foreground: Option<Rgb>,
        background: Option<Rgb>,
        palette: &[Rgb],
    ) {
        self.state
            .palette
            .set_colours(foreground, background, palette);
        self.state.invalidate_all();
        // The cursor's own colours are unset with the other special ones.
        self.state.changes.cursor = true;
    }

    /// Resets the terminal as RIS does, or only as DECSTR does when not
    /// `full` (VTE's `reset`).
    pub fn reset(&mut self, full: bool) {
        self.state.reset(full, full);
        self.state.reset_requested = false;
        self.parser.reset();
        self.decoder.reset();
        self.run.clear();
    }

    /// The replies queued for the program, taken.
    pub fn take_replies(&mut self) -> Vec<u8> {
        mem::take(&mut self.state.replies)
    }

    /// The events queued for the view and the daemon, taken.
    pub fn take_events(&mut self) -> Vec<Event> {
        mem::take(&mut self.state.events)
    }

    /// The changes not yet told, taken.
    pub fn take_changes(&mut self) -> Changes {
        mem::take(&mut self.state.changes)
    }

    /// The terminal properties changed since last taken, taken.
    pub fn take_property_changes(&mut self) -> Vec<Change> {
        self.state.properties.take_changes()
    }

    /// What changed on the screen shown since last taken, taken: how far
    /// its rows scrolled up, and the rows drawn anew after the scroll.
    pub fn take_damage(&mut self) -> Damage {
        let place = self.state.place();
        self.state.damage.take(place)
    }

    /// The columns.
    #[must_use]
    pub const fn columns(&self) -> i64 {
        self.state.column_count
    }

    /// The rows.
    #[must_use]
    pub const fn rows(&self) -> i64 {
        self.state.row_count
    }

    /// Whether the alternate screen is shown.
    #[must_use]
    pub const fn is_alternate_screen(&self) -> bool {
        self.state.active == ALTERNATE
    }

    /// The screen shown.
    #[must_use]
    pub fn screen(&self) -> &Screen {
        self.state.screen()
    }

    /// The screen `which`: [`NORMAL`] or [`ALTERNATE`].
    #[must_use]
    pub fn screen_of(&self, which: usize) -> Option<&Screen> {
        self.state.screens.get(which)
    }

    /// The cursor, its row from the screen's top.
    #[must_use]
    pub fn cursor(&self) -> Position {
        let screen = self.state.screen();
        Position {
            row: screen.cursor.row - screen.insert_delta,
            col: screen.cursor.col,
        }
    }

    /// The margins.
    #[must_use]
    pub const fn scrolling_region(&self) -> ScrollingRegion {
        self.state.scrolling_region
    }

    /// The ECMA-48 modes.
    #[must_use]
    pub const fn modes_ecma(&self) -> &EcmaModes {
        &self.state.modes_ecma
    }

    /// The private modes.
    #[must_use]
    pub const fn modes_private(&self) -> &PrivateModes {
        &self.state.modes_private
    }

    /// Whether the ECMA-48 mode `mode` is set.
    #[must_use]
    pub const fn ecma_mode(&self, mode: EcmaMode) -> bool {
        self.state.modes_ecma.get(mode)
    }

    /// Whether the private mode `mode` is set.
    #[must_use]
    pub const fn private_mode(&self, mode: PrivateMode) -> bool {
        self.state.modes_private.get(mode)
    }

    /// The tab stops.
    #[must_use]
    pub const fn tabstops(&self) -> &Tabstops {
        &self.state.tabstops
    }

    /// The attributes new characters take.
    #[must_use]
    pub const fn defaults(&self) -> Attributes {
        self.state.defaults.attr
    }

    /// The window's title.
    #[must_use]
    pub fn window_title(&self) -> &str {
        &self.state.window_title
    }

    /// The cursor's style.
    #[must_use]
    pub const fn cursor_style(&self) -> CursorStyle {
        self.state.cursor_style
    }

    /// The colours.
    #[must_use]
    pub const fn palette(&self) -> &Palette {
        &self.state.palette
    }

    /// The terminal properties.
    #[must_use]
    pub const fn properties(&self) -> &Properties {
        &self.state.properties
    }

    /// The kitty keyboard protocol's flags.
    #[must_use]
    pub const fn keyboard_flags(&self) -> &KeyboardFlags {
        &self.state.keyboard_flags
    }

    /// The row `row` of the screen shown, from its top, if written: this
    /// reads the screen, its rows `0` to [`Terminal::rows`] and the row
    /// above them, `-1`, which stay writable; none for any other row, and
    /// [`Terminal::read_row`] reads the history's.
    #[must_use]
    pub fn row(&self, row: i64) -> Option<&Row> {
        if !(-1..self.state.row_count).contains(&row) {
            return None;
        }
        let screen = self.state.screen();
        self.state.find_row_data(screen.insert_delta + row)
    }

    /// The cell at `row` and `col` of the screen shown, from its top, if
    /// written: this reads the screen, as [`Terminal::row`] does.
    #[must_use]
    pub fn cell(&self, row: i64, col: i64) -> Option<&Cell> {
        self.row(row).and_then(|data| data.get(index(col)))
    }

    /// The text of the row `row` of the screen shown, from its top: each
    /// cell's characters, the halves of wide ones once, trailing empty
    /// cells left out. This reads the screen, as [`Terminal::row`] does;
    /// empty for any other row, and [`Terminal::read_text`] reads the
    /// history's.
    #[must_use]
    pub fn text(&self, row: i64) -> String {
        self.row(row)
            .map_or_else(String::new, |data| row_text(data, &self.state.clusters))
    }

    /// The row `row` of the screen shown, from its top -- a row of the
    /// history above it where `row` is negative -- a frozen row thawed
    /// from the history's streams to be read (VTE's `find_row_data`); none
    /// beyond the rows the screen holds. A cell of a frozen row takes
    /// [`crate::ring::HYPERLINK_IN_HISTORY`] for a hyperlink the pool does
    /// not hold, and [`Terminal::hyperlink_at`] gives its `id;uri`.
    pub fn read_row(&mut self, row: i64) -> Option<&Row> {
        let state = &mut self.state;
        let position = state.screen().insert_delta.checked_add(row)?;
        state.read_row_data(position)
    }

    /// The text of the row `row` of the screen shown, from its top, as
    /// [`Terminal::text`] reads it, a row of the history as
    /// [`Terminal::read_row`] reads it.
    pub fn read_text(&mut self, row: i64) -> String {
        let state = &mut self.state;
        let Some(position) = state
            .screen()
            .insert_delta
            .checked_add(row)
            .filter(|&position| position >= 0)
        else {
            return String::new();
        };
        let (ring, clusters) = state.ring_and_clusters();
        ring.index(screen::ring_row(position), clusters)
            .map_or_else(String::new, |data| row_text(data, clusters))
    }

    /// The `id;uri` of the hyperlink of the cell at `row`, from the
    /// screen's top -- a row of the history where `row` is negative -- and
    /// `col`; none where it has none (VTE's `get_hyperlink_at_position`).
    pub fn hyperlink_at(&mut self, row: i64, col: i64) -> Option<String> {
        let state = &mut self.state;
        let position = state.screen().insert_delta.checked_add(row)?;
        if position < 0 || col < 0 {
            return None;
        }
        let (ring, clusters) = state.ring_and_clusters();
        ring.hyperlink_at(screen::ring_row(position), index(col), clusters)
    }
}

/// The text of the row `data`, its clusters those of `clusters`: each
/// cell's characters, the halves of wide ones once, trailing empty cells
/// left out.
fn row_text(data: &Row, clusters: &Clusters) -> String {
    let mut text = String::new();
    let end = data.nonempty_length();
    for cell in data.cells().get(..end).unwrap_or_default() {
        if cell.attr.fragment() {
            continue;
        }
        if cell.c == 0 {
            text.push(' ');
        } else {
            clusters.push_str(cell.c, &mut text);
        }
    }
    text
}

impl Default for Terminal {
    fn default() -> Self {
        Self::new(DEFAULT_SIZE.0, DEFAULT_SIZE.1, DEFAULT_SCROLLBACK_LINES)
    }
}

/// Whether `character` is a graphic character of one column, which a run
/// of single-width characters may hold (VTE's test in
/// `process_incoming_utf8`).
fn is_single_width(character: char) -> bool {
    let code = u32::from(character);
    (0x20..0x7f).contains(&code) || (code >= 0xa0 && atomos_terminal_text::columns(character) == 1)
}

/// Whether `character` continues the grapheme cluster `cluster`, which
/// begins at a boundary: the extended grapheme clusters of Unicode Standard
/// Annex 29, of the tree's one version, as `atomos-text`'s one segmenter
/// finds them (decision 0426), place no boundary between the two. A
/// printable ASCII character after another begins a cluster (rule GB999)
/// without the segmenter being asked.
fn continues(cluster: &str, character: char) -> bool {
    if character.is_ascii_graphic() && cluster.ends_with(|before: char| before.is_ascii_graphic()) {
        return false;
    }
    let mut text = String::with_capacity(cluster.len() + character.len_utf8());
    text.push_str(cluster);
    text.push(character);
    !atomos_text::segmentation::graphemes(&text).contains(cluster.len())
}

/// Cuts `row` at the screen's edge, `column_count`, if it is longer,
/// mending a wide character the edge cuts (the end of VTE's
/// `insert_char` and `insert_single_width_chars`, after a resize left the
/// row longer); whether the row must be drawn again.
fn cut_at_edge(row: &mut Row, column_count: usize) -> bool {
    let length = row.len();
    let mended = length > column_count && screen::mend_fragments(row, column_count, length);
    row.shrink(column_count);
    mended
}

/// A column count as the tab stops' size.
fn tab_index(columns: i64) -> u32 {
    u32::try_from(columns).unwrap_or(u32::MAX)
}

/// What one feed notes while it runs, to tell after (VTE's
/// `ProcessingContext`).
#[derive(Debug, Clone, Copy)]
struct Context {
    /// The first row graphic characters were written to.
    bbox_top: i64,
    /// The last row graphic characters were written to.
    bbox_bottom: i64,
    /// Whether anything changed.
    modified: bool,
    /// Whether rows were written that are not yet noted as damage.
    invalidated_text: bool,
    /// Whether the cursor stood inside restricted margins.
    in_scroll_region: bool,
    /// The cursor before.
    saved_cursor: CursorLook,
}

/// Where the cursor stands and whether it is shown: what a view draws of it
/// beside the rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CursorLook {
    /// Its place.
    position: Position,
    /// The screen it stands on.
    screen: usize,
    /// Whether it is shown (DECTCEM).
    shown: bool,
}

impl CursorLook {
    /// The cursor of `state` as it is now.
    fn of(state: &State) -> Self {
        Self {
            position: state.screen().cursor,
            screen: state.active,
            shown: state.modes_private.get(PrivateMode::DecTextCursor),
        }
    }
}

impl Context {
    /// The context of a feed about to start.
    fn new(state: &State) -> Self {
        Self {
            bbox_top: i64::MAX,
            bbox_bottom: i64::MIN,
            modified: false,
            invalidated_text: false,
            in_scroll_region: state.cursor_in_scroll_region(),
            saved_cursor: CursorLook::of(state),
        }
    }

    /// Before graphic characters: their first row.
    fn pre_graphic(&mut self, state: &State) {
        self.bbox_top = self.bbox_top.min(state.screen().cursor.row);
    }

    /// After graphic characters: their last row.
    fn post_graphic(&mut self, state: &State) {
        self.bbox_bottom = self.bbox_bottom.max(state.screen().cursor.row);
        self.invalidated_text = true;
        self.modified = true;
    }

    /// After a function: the rows written so far noted as damage if the
    /// cursor moved far from them or into restricted margins.
    fn post_command(&mut self, state: &mut State) {
        self.modified = true;
        let in_scroll_region = state.cursor_in_scroll_region();
        let row = state.screen().cursor.row;
        if self.invalidated_text
            && ((in_scroll_region && !self.in_scroll_region)
                || row > self.bbox_bottom.saturating_add(BBOX_SLACK)
                || row < self.bbox_top.saturating_sub(BBOX_SLACK))
        {
            state.invalidate_rows_and_context(self.bbox_top, self.bbox_bottom);
            self.invalidated_text = false;
            self.bbox_bottom = i64::MIN;
            self.bbox_top = i64::MAX;
        }
        self.in_scroll_region = in_scroll_region;
    }
}

impl State {
    /// Whether the cursor stands inside restricted margins' rows.
    fn cursor_in_scroll_region(&self) -> bool {
        let screen = self.screen();
        let region = self.scrolling_region;
        region.is_restricted()
            && screen.cursor.row >= screen.insert_delta + region.top()
            && screen.cursor.row <= screen.insert_delta + region.bottom()
    }

    /// Appends the characters of a cell's value to `text`.
    pub(crate) fn push_cell_text(&self, value: u32, text: &mut String) {
        if value >= CLUSTER_START {
            self.clusters.push_str(value, text);
        } else {
            // A cell below the clusters holds a character, or none if 0.
            text.extend(char::from_u32(value).filter(|&character| character != '\0'));
        }
    }

    /// How many columns `character` takes (VTE's `_vte_unichar_width`,
    /// ambiguous characters narrow).
    pub(crate) fn character_width(character: char) -> i64 {
        i64::try_from(atomos_terminal_text::columns(character)).unwrap_or(1)
    }

    /// GRAPHIC: shows the character (VTE's `GRAPHIC`).
    pub(crate) fn graphic(&mut self, sequence: &Sequence) {
        let character = sequence.terminator();
        self.insert_char(character, false);
    }

    /// Writes one character at the cursor: wrapping first if it does not
    /// fit, joining a combining mark to the character before, inserting
    /// in IRM, and moving the cursor past it (VTE's `insert_char`).
    pub(crate) fn insert_char(&mut self, unmapped: char, invalidate_now: bool) {
        let character = self.character_replacement(unmapped);
        // Mode 2027, an addition: a character that continues the cluster
        // before it joins that cluster's cell.
        let clustering = self.modes_private.get(PrivateMode::GraphemeClustering);
        if clustering
            && let Some((mut cluster, head)) = self.grapheme.take()
            && continues(&cluster, character)
            && self.join_cluster(head, character).is_some()
        {
            if cluster.chars().count() <= CLUSTER_LENGTH_MAX {
                cluster.push(character);
            }
            self.grapheme = Some((cluster, head));
            if invalidate_now {
                self.invalidate_rows_and_context(head.row, head.row);
            }
            self.screen_mut().cursor_advanced_by_graphic_character = true;
            self.changes.contents = true;
            return;
        }
        let columns = Self::character_width(character);
        let region = self.scrolling_region;
        let mut col = self.screen().cursor.col;
        let advanced = self.screen().cursor_advanced_by_graphic_character;
        let beyond_margin = col == region.right() + 1 && advanced;
        let crosses_margin = col <= region.right() && col + columns > region.right() + 1;
        if columns != 0 && (col + columns > self.column_count || beyond_margin || crosses_margin) {
            if self.modes_private.get(PrivateMode::DecAutowrap) {
                col = region.left();
                self.screen_mut().cursor.col = col;
                self.wrap_cursor_row();
            } else {
                col = if beyond_margin || crosses_margin {
                    region.right() + 1 - columns
                } else {
                    self.column_count - columns
                };
                self.screen_mut().cursor.col = col;
            }
        }
        if character == '\0' || (columns == 0 && !self.combine(character, col)) {
            return;
        }
        if columns != 0 {
            self.last_graphic_character = Some(unmapped);
            let cursor_row = self.write_character(character, col, columns, region);
            self.screen_mut().cursor.col = col + columns;
            if clustering {
                self.grapheme = Some((
                    String::from(character),
                    Position {
                        row: cursor_row,
                        col,
                    },
                ));
            }
        }
        if invalidate_now {
            let row = self.screen().cursor.row;
            self.invalidate_rows_and_context(row, row);
        }
        self.screen_mut().cursor_advanced_by_graphic_character = true;
        self.changes.contents = true;
    }

    /// Writes `character`, `columns` wide, at `col` of the cursor's row:
    /// the text after it moved right in IRM, the wide characters it cuts
    /// mended, the row cut at the screen's edge (the writing of VTE's
    /// `insert_char`). Returns the cursor's row.
    fn write_character(
        &mut self,
        character: char,
        col: i64,
        columns: i64,
        region: ScrollingRegion,
    ) -> i64 {
        self.ensure_cursor();
        let cursor_row = self.screen().cursor.row;
        if self.modes_ecma.get(EcmaMode::Irm) && col >= region.left() && col <= region.right() {
            let mut insert_region = region;
            let row = self.xterm_cursor_row();
            insert_region.set_vertical(row, row);
            insert_region.set_horizontal(col, region.right());
            self.scroll_text_right(insert_region, columns, false);
        } else {
            self.cleanup_cursor_fragments(col, col + columns);
        }
        let mut cell = Cell {
            c: u32::from(character),
            attr: self.defaults.attr,
        };
        cell.attr.set_columns(u32::try_from(columns).unwrap_or(1));
        let column_count = index(self.column_count);
        // The row exists: ensure_cursor made it.
        let mended = self.find_row_data_writable(cursor_row).is_some_and(|row| {
            row.fill(Cell::BASIC, index(col));
            row.fill(Cell::BASIC, index(col + columns));
            for (offset, target) in row
                .cells_mut()
                .iter_mut()
                .skip(index(col))
                .take(index(columns))
                .enumerate()
            {
                *target = cell;
                if offset == 0 {
                    cell.attr.set_fragment(true);
                }
            }
            cut_at_edge(row, column_count)
        });
        if mended {
            self.invalidate_rows_and_context(cursor_row, cursor_row);
        }
        cursor_row
    }

    /// Joins `character` to the cluster whose first cell is at `head`, the
    /// cursor standing right after it: the cluster widened to two columns
    /// where its text asks for two and the row has room, its width never
    /// narrowed (mode 2027, an addition past VTE 0.80.1, after contour's
    /// terminal-unicode-core). `None` if it was not joined: the cell is
    /// not a cluster's head the cursor stands right after.
    fn join_cluster(&mut self, head: Position, character: char) -> Option<()> {
        let cursor = self.screen().cursor;
        // The head of a cluster of graphic characters, the cursor right
        // after it, as insert_char left them; none otherwise.
        let cell = self
            .find_row_data(head.row)?
            .get(index(head.col))
            .copied()
            .filter(|cell| {
                !cell.attr.fragment()
                    && cell.c != 0
                    && cell.c != u32::from('\t')
                    && cursor.row == head.row
                    && cursor.col == head.col + i64::from(cell.attr.columns())
            })?;
        let width = i64::from(cell.attr.columns());
        let value = self.clusters.append(cell.c, character);
        let mut text = String::new();
        self.push_cell_text(value, &mut text);
        let wanted = i64::try_from(atomos_terminal_text::width(&text))
            .unwrap_or(2)
            .min(2);
        // Widened, the cluster stays inside the right margin it stands
        // inside, as a wide character would wrap rather than cross it.
        let right = self.scrolling_region.right();
        let room = if head.col <= right {
            right + 1
        } else {
            self.column_count
        };
        let columns = if wanted > width && head.col + wanted <= room {
            self.cleanup_fragments(head.row, head.col + width, head.col + wanted);
            wanted
        } else {
            width
        };
        let mut attr = cell.attr;
        attr.set_columns(u32::try_from(columns).unwrap_or(1));
        let row = self.find_row_data_writable(head.row)?;
        row.fill(Cell::BASIC, index(head.col + columns));
        for (offset, target) in row
            .cells_mut()
            .iter_mut()
            .skip(index(head.col))
            .take(index(columns))
            .enumerate()
        {
            *target = Cell { c: value, attr };
            if offset == 0 {
                attr.set_fragment(true);
            }
        }
        self.screen_mut().cursor.col = head.col + columns;
        Some(())
    }

    /// Joins a combining mark `character` to the cell before the cursor's
    /// column `col`, or to the end of the row before if it wrapped into
    /// the cursor's (the combining case of VTE's `insert_char`). Returns
    /// whether it was joined.
    fn combine(&mut self, character: char, col: i64) -> bool {
        let mut row_number = self.screen().cursor.row;
        let mut col = col;
        if col == 0 {
            if row_number <= 0 {
                return false;
            }
            row_number -= 1;
            match self.find_row_data(row_number) {
                Some(row) if row.soft_wrapped => col = i64::try_from(row.len()).unwrap_or(0),
                _ => return false,
            }
        }
        // The cell before `col`, or the head of the wide character or tab
        // it is part of; none if the row ends before `col`.
        let found = self
            .find_row_data(row_number)
            .and_then(|row| row.cells().get(..index(col)))
            .and_then(|before| {
                before
                    .iter()
                    .enumerate()
                    .rev()
                    .find(|&(at, cell)| at == 0 || !cell.attr.fragment())
            });
        let Some((at, &cell)) = found else {
            return false;
        };
        if cell.c == u32::from('\t') {
            return false;
        }
        let value = self.clusters.append(cell.c, character);
        let span = index(i64::from(cell.attr.columns()));
        // The row exists: the cell was found in it.
        self.find_row_data_writable(row_number).is_some_and(|row| {
            for target in row.cells_mut().iter_mut().skip(at).take(span) {
                target.c = value;
            }
            true
        })
    }

    /// The wrap before a character that does not fit: the cursor's row
    /// soft-wrapped, the cursor a row down, scrolling, and the new row
    /// taking the paragraph's bidirectional flags (VTE's autowrap in
    /// `insert_char`).
    fn wrap_cursor_row(&mut self) {
        self.ensure_row();
        let row = self.screen().cursor.row;
        let bidi_flags = self.find_row_data(row).map_or(0, |data| data.bidi_flags);
        self.set_soft_wrapped(row);
        // VTE fills the new row with the background colour only when an
        // explicit function scrolls, not when text wraps (vte issue 2219).
        self.cursor_down_with_scrolling(false);
        self.ensure_row();
        let row = self.screen().cursor.row;
        self.apply_bidi_attributes_masked(row, bidi_flags, BIDI_FLAG_ALL);
    }

    /// Writes a run of single-width characters at the cursor, wrapping
    /// between rows; where margins, line drawing, no autowrap or IRM make
    /// it unusual, one by one (VTE's `insert_single_width_chars`).
    pub(crate) fn insert_single_width_chars(&mut self, characters: &[char]) {
        if self.scrolling_region.is_restricted()
            || self.character_replacements.get(self.character_replacement)
                == Some(&Replacement::LineDrawing)
            || !self.modes_private.get(PrivateMode::DecAutowrap)
            || self.modes_ecma.get(EcmaMode::Irm)
            || self.modes_private.get(PrivateMode::GraphemeClustering)
        {
            for &character in characters {
                self.insert_char(character, false);
            }
            return;
        }
        let mut rest = characters;
        while !rest.is_empty() {
            let mut col = self.screen().cursor.col;
            if col >= self.column_count {
                col = 0;
                self.screen_mut().cursor.col = 0;
                self.wrap_cursor_row();
            }
            let room = index(self.column_count - col).max(1);
            let (run, after) = rest.split_at(rest.len().min(room));
            rest = after;
            let run_length = i64::try_from(run.len()).unwrap_or(i64::MAX);
            // VTE's ensure_cursor, cleanup_fragments, fill and expand, the
            // row looked up once where no wide character is cut.
            self.ensure_row();
            let cursor_row = self.screen().cursor.row;
            let (start, end) = (index(col), index(col) + run.len());
            let cuts = self.find_row_data(cursor_row).is_some_and(|row| {
                [start, end]
                    .iter()
                    .any(|&at| row.get(at).is_some_and(|cell| cell.attr.fragment()))
            });
            if cuts {
                self.cleanup_fragments(cursor_row, col, col + run_length);
            }
            let attr = self.defaults.attr;
            let column_count = index(self.column_count);
            // The row exists: ensure_row made it.
            let mended = self.find_row_data_writable(cursor_row).is_some_and(|row| {
                row.fill(Cell::BASIC, end);
                for (target, &character) in row.cells_mut().iter_mut().skip(start).zip(run) {
                    *target = Cell {
                        c: u32::from(character),
                        attr,
                    };
                }
                cut_at_edge(row, column_count)
            });
            if mended {
                self.invalidate_rows_and_context(cursor_row, cursor_row);
            }
            self.screen_mut().cursor.col = col + run_length;
            self.last_graphic_character = run.last().copied();
            self.screen_mut().cursor_advanced_by_graphic_character = true;
            self.changes.contents = true;
        }
    }

    /// Fits a screen to a new size, without rewrapping: rows dropped at
    /// the bottom below the cursor's paragraph as xterm does, the screen's
    /// top moved, the saved cursor kept where it was (VTE's
    /// `screen_set_size`, rewrapping left for the history's part).
    fn screen_set_size(&mut self, which: usize) {
        let row_count = self.row_count;
        let clusters = &mut self.clusters;
        let screen = screen::screen_at_mut(&mut self.screens, which);
        let saved_row = screen.saved.cursor.row + screen.insert_delta;
        let ring_next = row_number(screen.ring.next());
        let mut below_paragraph = screen.cursor.row + 1;
        while below_paragraph < ring_next
            && screen
                .ring
                .is_soft_wrapped(screen::ring_row(below_paragraph - 1))
        {
            below_paragraph += 1;
        }
        let old_top_lines = below_paragraph - screen.insert_delta;
        let length = row_number(screen.ring.length());
        if length > row_count {
            screen.insert_delta = ring_next - row_count;
            let new_top_lines = below_paragraph - screen.insert_delta;
            let drop = (length - row_count)
                .min(ring_next - below_paragraph)
                .min(old_top_lines - new_top_lines);
            if drop > 0 {
                let new_next = screen.insert_delta + row_count - drop;
                let kept = new_next - row_number(screen.ring.delta());
                screen.ring.shrink(screen::ring_row(kept), clusters);
            }
        }
        if row_number(screen.ring.length()) <= row_count {
            screen.insert_delta = row_number(screen.ring.delta());
        } else {
            screen.insert_delta = row_number(screen.ring.next()) - row_count;
        }
        screen.saved.cursor.row = saved_row - screen.insert_delta;
    }

    /// Changes the size (VTE's `set_size` without the PTY, which the
    /// daemon sizes).
    pub(crate) fn set_size(&mut self, columns: i64, rows: i64) {
        self.update_insert_delta();
        self.grapheme = None;
        let (old_columns, old_rows) = (self.column_count, self.row_count);
        self.row_count = rows;
        self.column_count = columns;
        self.tabstops.resize(tab_index(columns), true, TAB_WIDTH);
        if old_rows != rows || old_columns != columns {
            self.scrolling_region = ScrollingRegion::new(columns, rows);
            self.modes_private.set(PrivateMode::DecOrigin, false);
            for screen in &mut self.screens {
                screen
                    .ring
                    .set_visible_rows(rows.unsigned_abs(), &mut self.clusters);
            }
            self.screen_set_size(NORMAL);
            if self.active == ALTERNATE {
                self.screen_set_size(ALTERNATE);
            }
            self.set_scrollback_lines(self.scrollback_lines);
            let screen = self.screen_mut();
            let low = row_number(screen.ring.delta());
            let high = low.max(row_number(screen.ring.next()) - 1);
            screen.cursor.row = screen.cursor.row.clamp(low, high);
        }
        self.invalidate_all();
        self.changes.contents = true;
        // The cursor may stand elsewhere on the screen resized.
        self.changes.cursor = true;
    }

    /// Sets how many rows of history the normal screen keeps, at least a
    /// screen's; the alternate screen keeps none (VTE's
    /// `set_scrollback_lines`).
    pub(crate) fn set_scrollback_lines(&mut self, lines: u64) {
        self.scrollback_lines = lines;
        let row_count = self.row_count;
        let cursor_next = self.screen().cursor.row + 1;
        let normal = &mut self.screens[NORMAL];
        let lines = row_number(lines).max(row_count);
        let mut next = cursor_next.max(row_number(normal.ring.next()));
        normal.ring.resize(lines.unsigned_abs());
        let low = row_number(normal.ring.delta());
        let high = lines.saturating_add(low - row_count + 1);
        normal.insert_delta = normal.insert_delta.clamp(low, high.max(low));
        next = next.min(normal.insert_delta + row_count);
        // VTE shrinks where the ring's next row is past `next`, that is
        // where it holds more than `next - low` rows; elsewhere a shrink to
        // `next - low` rows drops none.
        normal
            .ring
            .shrink(screen::ring_row(next - low), &mut self.clusters);
        let alternate = &mut self.screens[ALTERNATE];
        alternate.ring.resize(row_count.unsigned_abs());
        alternate.insert_delta = row_number(alternate.ring.delta());
        // Resized to the rows, the ring holds no row past the screen's
        // bottom: VTE's shrink to the rows drops none.
        alternate
            .ring
            .shrink(row_count.unsigned_abs(), &mut self.clusters);
        self.invalidate_all();
        self.changes.contents = true;
    }

    /// Resets the terminal; with `clear_history` the screens too, as RIS
    /// does (VTE's `reset`). The parser and decoder are reset by
    /// [`Terminal`], which holds them.
    pub(crate) fn reset(&mut self, clear_tabstops: bool, clear_history: bool) {
        self.replies.clear();
        self.reset_requested = true;
        self.last_graphic_character = None;
        self.grapheme = None;
        self.modes_ecma.reset();
        self.modes_private.clear_saved();
        self.modes_private.reset();
        self.decsace_is_rectangle = false;
        if clear_tabstops {
            self.tabstops.reset(TAB_WIDTH);
        }
        if clear_history {
            self.window_title_stack.clear();
        }
        self.palette.reset_escape_colours();
        self.defaults = Cell::BASIC;
        self.colour_defaults = Cell::BASIC;
        self.character_replacements = [Replacement::None; 2];
        self.character_replacement = 0;
        if clear_history {
            self.active = NORMAL;
            for screen in &mut self.screens {
                let delta = row_number(screen.ring.reset());
                screen.insert_delta = delta;
                screen.cursor = Position { row: delta, col: 0 };
                screen.cursor_advanced_by_graphic_character = false;
            }
        }
        self.cursor_style = CursorStyle::default();
        self.changes.cursor = true;
        self.scrolling_region = ScrollingRegion::new(self.column_count, self.row_count);
        self.save_cursor(NORMAL);
        self.save_cursor(ALTERNATE);
        self.bidi_rtl = false;
        self.invalidate_all();
        self.xterm_wm_iconified = false;
        self.keyboard_flags = KeyboardFlags::default();
        self.window_title.clear();
        self.changes.title = true;
        self.properties.reset();
        self.changes.properties = true;
        self.changes.contents = true;
    }
}
