// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The screen as it is shown, in a form that means the same outside the
//! terminal that made it: the terminal's daemon sends it to its view in
//! another process, and a view in the daemon's own process reads it alike
//! (the study rustterminal, section 3.2). VTE draws from its cells in the
//! widget's process; here the cells stay the emulator's, and what leaves
//! it is:
//!
//! - [`ShownRow`]: a row's cells, one a column, each with its characters
//!   (a cluster's written out), the columns it takes, its colours as drawn
//!   -- the screen's reverse video (DECSCNM), the legacy colours, the bold
//!   colour and the cell's reverse video resolved to red, green and blue
//!   ([`Style`]) -- its other attributes, and its hyperlink by a
//!   [`HyperlinkId`], the same while a cell names the hyperlink and never
//!   given to another, whose address is asked for once
//!   ([`crate::terminal::Terminal::hyperlink`]);
//! - [`Damage`]: what changed since it was last taken, a scroll of the
//!   screen's rows and the rows drawn anew, bounded by the screen's rows,
//!   so that a line feed at the bottom is a scroll of one and one new row;
//! - [`ShownCursor`]: the cursor, which is no part of a row: where it
//!   stands, whether it is shown, its style and its colours;
//! - [`write()`] and [`read`]: the one encoding of these and of a
//!   hyperlink's address ([`Shown`]), which the daemon's stream carries.
//!
//! No index into a terminal's own tables -- its clusters, its hyperlinks'
//! pool -- leaves the crate: a cell's value and its hyperlink's index are
//! the crate's own.
//!
//! ```
//! use atomos_terminal_emulator::shown::{self, Emphasis, Shown};
//! use atomos_terminal_emulator::terminal::{DEFAULT_SIZE, Terminal};
//!
//! let mut terminal = Terminal::new(DEFAULT_SIZE, 100);
//! terminal.feed(b"\x1b[1;31mred\x1b[m \xe4\xb8\xad");
//! let row = terminal.shown_row(0).unwrap_or_default();
//! assert_eq!(row.cell_text(0), "r");
//! assert!(row.cell(0).is_some_and(|cell| cell.style().has(Emphasis::Bold)));
//! // The wide character's head takes two columns, the cell after it none.
//! assert_eq!(row.cell_text(4), "\u{4e2d}");
//! assert_eq!(row.cell(4).map(|cell| cell.width()), Some(2));
//! assert!(row.cell(5).is_some_and(|cell| cell.is_continuation()));
//! // Written and read again, by the one encoding.
//! let mut bytes = Vec::new();
//! shown::write(&Shown::Row(row.clone()), &mut bytes);
//! assert_eq!(shown::read(&bytes), Ok((Shown::Row(row), bytes.len())));
//! ```

mod damage;
mod encoding;

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use crate::cell::ShellIntegration;
use crate::cluster::CLUSTER_LENGTH_MAX;
use crate::colour::Rgb;
use crate::ring::HYPERLINK_URI_LENGTH_MAX;
use crate::terminal::{CursorStyle, SIZE_MAX};

pub use damage::Damage;
pub(crate) use damage::{DamageTracker, Place};
pub use encoding::{Fault, Refusal, read, write};

/// The most bytes a cell's characters take: a cluster's characters, each
/// of at most four bytes in UTF-8.
pub const CELL_TEXT_MAX: usize = (CLUSTER_LENGTH_MAX + 1) * 4;

/// A hyperlink as cells name it when shown: the same while a cell names
/// the hyperlink, and never given to another hyperlink of the terminal.
///
/// It is made of the serial number the hyperlink got when its index in the
/// pool was given, the screen, and that index, so that an index collected
/// and given again makes another id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HyperlinkId(NonZeroU64);

impl HyperlinkId {
    /// The bits of the index in the pool: [`crate::ring::HYPERLINK_COUNT_MAX`]
    /// is below 2^20.
    const INDEX_BITS: u32 = 20;

    /// Where the screen stands.
    const SCREEN_SHIFT: u32 = Self::INDEX_BITS;

    /// Where the serial number stands.
    pub(crate) const SERIAL_SHIFT: u32 = Self::SCREEN_SHIFT + 1;

    /// The id of the hyperlink given `serial` at `index` of the pool of
    /// `screen`, 0 or 1; `None` for the index 0, no hyperlink.
    pub(crate) fn new(serial: u64, screen: usize, index: u32) -> Option<Self> {
        let screen = u64::from(screen == 1);
        let value = (serial << Self::SERIAL_SHIFT)
            | (screen << Self::SCREEN_SHIFT)
            | u64::from(index & ((1 << Self::INDEX_BITS) - 1));
        NonZeroU64::new(value).filter(|_| index != 0).map(Self)
    }

    /// The id as the encoding writes it.
    pub(crate) const fn value(self) -> u64 {
        self.0.get()
    }

    /// The id the encoding read; `None` for 0, no hyperlink.
    pub(crate) fn of_value(value: u64) -> Option<Self> {
        NonZeroU64::new(value).map(Self)
    }

    /// The serial number, the screen (0 or 1) and the index in the pool.
    pub(crate) fn parts(self) -> (u64, usize, u32) {
        let value = self.0.get();
        let screen = usize::from(value & (1 << Self::SCREEN_SHIFT) != 0);
        let index = u32::try_from(value & ((1 << Self::INDEX_BITS) - 1)).unwrap_or(0);
        (value >> Self::SERIAL_SHIFT, screen, index)
    }
}

/// A hyperlink's address, asked for once by its id
/// ([`crate::terminal::Terminal::hyperlink`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hyperlink {
    /// Its id, as cells name it.
    id: HyperlinkId,
    /// The URI OSC 8 gave, at most 2083 bytes, VTE's bound.
    uri: String,
}

impl Hyperlink {
    /// The hyperlink `id` to `uri`, which OSC 8 bounds; `None` for an empty
    /// URI or one past VTE's bound of 2083 bytes.
    pub(crate) fn new(id: HyperlinkId, uri: &str) -> Option<Self> {
        (!uri.is_empty() && uri.len() <= HYPERLINK_URI_LENGTH_MAX).then(|| Self {
            id,
            uri: uri.to_owned(),
        })
    }

    /// Its id, as cells name it.
    #[must_use]
    pub const fn id(&self) -> HyperlinkId {
        self.id
    }

    /// The URI OSC 8 gave.
    #[must_use]
    pub fn uri(&self) -> &str {
        &self.uri
    }
}

/// How a cell is underlined (SGR 4 and its styles, SGR 21).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Underline {
    /// One straight line (SGR 4, 4:1).
    Single,
    /// Two straight lines (SGR 21, 4:2).
    Double,
    /// A wavy line (SGR 4:3).
    Curly,
    /// A dotted line (SGR 4:4).
    Dotted,
    /// A dashed line (SGR 4:5).
    Dashed,
}

impl Underline {
    /// The underline of a cell's three bits: 1 to 5; none for 0, and for
    /// 6 and 7, which only DECRARA's reversal of an underlined cell leaves
    /// (the underline reversed off).
    pub(crate) const fn of(value: u32) -> Option<Self> {
        match value {
            1 => Some(Self::Single),
            2 => Some(Self::Double),
            3 => Some(Self::Curly),
            4 => Some(Self::Dotted),
            5 => Some(Self::Dashed),
            _ => None,
        }
    }

    /// The number the cell's three bits and the encoding give it.
    pub(crate) const fn value(self) -> u8 {
        match self {
            Self::Single => 1,
            Self::Double => 2,
            Self::Curly => 3,
            Self::Dotted => 4,
            Self::Dashed => 5,
        }
    }
}

/// An attribute of a cell's characters, beside its colours and underline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Emphasis {
    /// Bold (SGR 1): the characters' weight; the colour it asks for is in
    /// the foreground already.
    Bold,
    /// Italic (SGR 3).
    Italic,
    /// Struck through (SGR 9).
    Strikethrough,
    /// Overlined (SGR 53).
    Overline,
    /// Blinking (SGR 5 and 6).
    Blink,
    /// Invisible (SGR 8): the view draws no characters; they are kept, to
    /// be selected and copied.
    Invisible,
}

impl Emphasis {
    /// Every attribute, in the order of their bits.
    pub const ALL: [Self; 6] = [
        Self::Bold,
        Self::Italic,
        Self::Strikethrough,
        Self::Overline,
        Self::Blink,
        Self::Invisible,
    ];

    /// Its bit in [`Style`] and in the encoding.
    const fn bit(self) -> u8 {
        match self {
            Self::Bold => 1,
            Self::Italic => 1 << 1,
            Self::Strikethrough => 1 << 2,
            Self::Overline => 1 << 3,
            Self::Blink => 1 << 4,
            Self::Invisible => 1 << 5,
        }
    }

    /// The bits every attribute can take.
    pub(crate) const MASK: u8 = (1 << 6) - 1;
}

/// How a cell is drawn: its colours as drawn, its underline, its other
/// attributes, and what OSC 133 says it belongs to.
///
/// The colours are resolved as VTE resolves them for drawing: the screen's
/// reverse video (DECSCNM) swaps the default foreground and background; a
/// legacy colour (SGR 30 to 37 and 90 to 97, 40 to 47 and 100 to 107) is
/// its colour of the palette; bold text in the default foreground takes the
/// bold colour where OSC 5 or the view set one (`color-bold`), and a legacy
/// colour stays as it is (VTE's `bold-is-bright`, off unless set, and
/// atomos sets it nowhere); faint text (SGR 2) has a foreground of the
/// palette at two thirds of each component, a direct one as it is; a
/// cell's reverse video (SGR 7) swaps foreground and background; the
/// decoration colour not set (SGR 59) is the foreground as drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Style {
    /// The characters' colour.
    foreground: Rgb,
    /// The cell's colour.
    background: Rgb,
    /// The underline's colour (SGR 58).
    decoration: Rgb,
    /// The underline, if any.
    underline: Option<Underline>,
    /// The bits of the [`Emphasis`] set.
    emphasis: u8,
    /// What OSC 133 says the cell belongs to.
    shell_integration: ShellIntegration,
}

impl Style {
    /// A style of `foreground`, `background` and `decoration`, with no
    /// underline or other attribute, of a command's output.
    pub(crate) const fn new(foreground: Rgb, background: Rgb, decoration: Rgb) -> Self {
        Self {
            foreground,
            background,
            decoration,
            underline: None,
            emphasis: 0,
            shell_integration: ShellIntegration::Output,
        }
    }

    /// The characters' colour.
    #[must_use]
    pub const fn foreground(&self) -> Rgb {
        self.foreground
    }

    /// The cell's colour.
    #[must_use]
    pub const fn background(&self) -> Rgb {
        self.background
    }

    /// The underline's colour.
    #[must_use]
    pub const fn decoration(&self) -> Rgb {
        self.decoration
    }

    /// The underline, if any.
    #[must_use]
    pub const fn underline(&self) -> Option<Underline> {
        self.underline
    }

    /// Whether the attribute `emphasis` is set.
    #[must_use]
    pub const fn has(&self, emphasis: Emphasis) -> bool {
        self.emphasis & emphasis.bit() != 0
    }

    /// What OSC 133 says the cell belongs to.
    #[must_use]
    pub const fn shell_integration(&self) -> ShellIntegration {
        self.shell_integration
    }

    /// The bits of the attributes set, as the encoding writes them.
    pub(crate) const fn emphasis_bits(&self) -> u8 {
        self.emphasis
    }

    /// The style with the underline `underline`.
    pub(crate) const fn with_underline(mut self, underline: Option<Underline>) -> Self {
        self.underline = underline;
        self
    }

    /// The style with the attribute `emphasis` set or cleared.
    pub(crate) const fn with(mut self, emphasis: Emphasis, set: bool) -> Self {
        if set {
            self.emphasis |= emphasis.bit();
        } else {
            self.emphasis &= !emphasis.bit();
        }
        self
    }

    /// The style with the attributes of `bits`, those of [`Emphasis::MASK`].
    pub(crate) const fn with_emphasis_bits(mut self, bits: u8) -> Self {
        self.emphasis = bits & Emphasis::MASK;
        self
    }

    /// The style of cells that belong to `mode`.
    pub(crate) const fn with_shell_integration(mut self, mode: ShellIntegration) -> Self {
        self.shell_integration = mode;
        self
    }
}

/// A cell of a row as shown: the columns it takes, how it is drawn and its
/// hyperlink; its characters are its row's ([`ShownRow::cell_text`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShownCell {
    /// Where its characters end in its row's text.
    text_end: u32,
    /// The columns it takes, 1 to [`crate::cell::TAB_WIDTH_MAX`]; 0 for a
    /// cell that continues a wide character or a tab to its left.
    width: u8,
    /// How it is drawn.
    style: Style,
    /// Its hyperlink, if any.
    hyperlink: Option<HyperlinkId>,
}

impl ShownCell {
    /// The columns it takes: 1 or 2 for a character, up to
    /// [`crate::cell::TAB_WIDTH_MAX`] for a tab; 0 for a cell that
    /// continues the wide character or the tab to its left.
    #[must_use]
    pub const fn width(&self) -> u8 {
        self.width
    }

    /// Whether it continues the wide character or the tab to its left,
    /// holding no characters of its own.
    #[must_use]
    pub const fn is_continuation(&self) -> bool {
        self.width == 0
    }

    /// How it is drawn.
    #[must_use]
    pub const fn style(&self) -> &Style {
        &self.style
    }

    /// Its hyperlink, if any.
    #[must_use]
    pub const fn hyperlink(&self) -> Option<HyperlinkId> {
        self.hyperlink
    }
}

/// A row of the screen as shown: a cell a column, each cell's characters
/// in the row's one text, and whether the row's text goes on in the next.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ShownRow {
    /// Every cell's characters, in the order of the cells.
    text: String,
    /// The cells, a column each.
    cells: Vec<ShownCell>,
    /// Whether the row wraps into the next, by the terminal rather than by
    /// a line feed.
    soft_wrapped: bool,
}

impl ShownRow {
    /// An empty row, with room for `columns` cells.
    pub(crate) fn with_capacity(columns: usize) -> Self {
        Self {
            text: String::with_capacity(columns),
            cells: Vec::with_capacity(columns),
            soft_wrapped: false,
        }
    }

    /// Appends a cell of `text`, at most [`CELL_TEXT_MAX`] bytes and none
    /// for a continuation, `width` columns wide.
    pub(crate) fn push(
        &mut self,
        text: &str,
        width: u8,
        style: Style,
        hyperlink: Option<HyperlinkId>,
    ) {
        self.text.push_str(text);
        self.cells.push(ShownCell {
            text_end: u32::try_from(self.text.len()).unwrap_or(u32::MAX),
            width,
            style,
            hyperlink,
        });
    }

    /// Notes whether the row wraps into the next.
    pub(crate) const fn set_soft_wrapped(&mut self, soft_wrapped: bool) {
        self.soft_wrapped = soft_wrapped;
    }

    /// The cells, a column each.
    #[must_use]
    pub fn cells(&self) -> &[ShownCell] {
        &self.cells
    }

    /// The cell at `column`, if the row reaches it.
    #[must_use]
    pub fn cell(&self, column: usize) -> Option<&ShownCell> {
        self.cells.get(column)
    }

    /// How many cells it holds: the terminal's columns.
    #[must_use]
    pub fn len(&self) -> usize {
        self.cells.len()
    }

    /// Whether it holds no cell.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cells.is_empty()
    }

    /// Every cell's characters, in the order of the cells: an empty cell's
    /// none, a cell that continues a wide character's none.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The characters of the cell at `column`: one character, a cluster's,
    /// or none for an empty cell, a continuation, or a column past the row.
    #[must_use]
    pub fn cell_text(&self, column: usize) -> &str {
        let Some(cell) = self.cells.get(column) else {
            return "";
        };
        let start = column
            .checked_sub(1)
            .and_then(|before| self.cells.get(before))
            .map_or(0, |before| before.text_end);
        self.text
            .get(usize::try_from(start).unwrap_or(0)..usize::try_from(cell.text_end).unwrap_or(0))
            .unwrap_or_default()
    }

    /// Whether the row's text goes on in the next row, wrapped by the
    /// terminal rather than by a line feed.
    #[must_use]
    pub const fn is_soft_wrapped(&self) -> bool {
        self.soft_wrapped
    }

    /// The hyperlinks its cells name, each once, in the order of the
    /// cells: those whose address a view asks for before it draws them.
    pub fn hyperlinks(&self) -> impl Iterator<Item = HyperlinkId> + '_ {
        let mut seen = BTreeSet::new();
        self.cells
            .iter()
            .filter_map(|cell| cell.hyperlink)
            .filter(move |&id| seen.insert(id))
    }
}

/// The cursor as a view draws it, beside the rows: where it stands,
/// whether it is shown, its style, and the colours OSC 12 or the view set
/// for it.
///
/// VTE draws no cursor while it is hidden (DECTCEM) or while it stands past
/// the last column, waiting to wrap (`paint_cursor`); on a wide character's
/// continuation it is drawn on the character's head. Its colours follow
/// `determine_colors`: where neither is set, the cell's foreground and
/// background swap; where one is set, it takes the place of the cell's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShownCursor {
    /// Its row, from the screen's top.
    row: u16,
    /// Its column, from 0; the screen's columns while it waits to wrap.
    column: u16,
    /// Whether it is shown (DECTCEM).
    shown: bool,
    /// Its style (DECSCUSR).
    style: CursorStyle,
    /// The cursor's background where one is set (VTE's `VTE_CURSOR_BG`).
    background: Option<Rgb>,
    /// The cursor's foreground where one is set (VTE's `VTE_CURSOR_FG`).
    foreground: Option<Rgb>,
}

impl ShownCursor {
    /// The cursor at `row` and `column`, shown or not, of `style`, of no
    /// colours of its own; `None` past the most rows (below
    /// [`SIZE_MAX`]) or columns (at most [`SIZE_MAX`]) a screen has.
    #[must_use]
    pub const fn new(row: u16, column: u16, shown: bool, style: CursorStyle) -> Option<Self> {
        if row >= SIZE_MAX || column > SIZE_MAX {
            return None;
        }
        Some(Self::at(row, column, shown, style))
    }

    /// The cursor at `row` and `column`, which the caller holds within a
    /// screen's bounds, as [`ShownCursor::new`] gives it.
    pub(crate) const fn at(row: u16, column: u16, shown: bool, style: CursorStyle) -> Self {
        Self {
            row,
            column,
            shown,
            style,
            background: None,
            foreground: None,
        }
    }

    /// The cursor with the colours set for it: its `background` and its
    /// `foreground`, each where one is set.
    #[must_use]
    pub const fn with_colours(self, background: Option<Rgb>, foreground: Option<Rgb>) -> Self {
        Self {
            background,
            foreground,
            ..self
        }
    }

    /// Its row, from the screen's top.
    #[must_use]
    pub const fn row(&self) -> u16 {
        self.row
    }

    /// Its column, from 0: the screen's columns while it waits to wrap,
    /// where VTE draws none.
    #[must_use]
    pub const fn column(&self) -> u16 {
        self.column
    }

    /// Whether it is shown (DECTCEM).
    #[must_use]
    pub const fn is_shown(&self) -> bool {
        self.shown
    }

    /// Its style.
    #[must_use]
    pub const fn style(&self) -> CursorStyle {
        self.style
    }

    /// Its background, where one is set.
    #[must_use]
    pub const fn background(&self) -> Option<Rgb> {
        self.background
    }

    /// Its foreground, where one is set.
    #[must_use]
    pub const fn foreground(&self) -> Option<Rgb> {
        self.foreground
    }
}

/// What the daemon's stream carries of the screen, in the one encoding
/// ([`write()`], [`read`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shown {
    /// A row as shown; a push gives the rows of its damage in order.
    Row(ShownRow),
    /// What changed since the last push: the rows that follow.
    Damage(Damage),
    /// A hyperlink's address, given before the first row that names it.
    Hyperlink(Hyperlink),
    /// The cursor, given whenever it changed
    /// ([`crate::terminal::Changes::cursor`]).
    Cursor(ShownCursor),
}
