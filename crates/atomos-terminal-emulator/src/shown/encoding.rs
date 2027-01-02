// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The one encoding of what is shown ([`Shown`]): a row, a damage, a
//! hyperlink's address, each an item of bytes the terminal's daemon writes
//! to its stream and its view reads back. Every number is little-endian.
//!
//! An item begins with its kind, one byte:
//!
//! - `1`, a row: a byte of flags (bit 0: the row wraps into the next; the
//!   other bits 0), the number of its cells (two bytes, at most
//!   [`ROW_LENGTH_MAX`]), then runs of cells that share a style and a
//!   hyperlink, until every cell is given. A run is its style -- the
//!   foreground, the background and the decoration colour, six bytes each
//!   (red, green, blue, two bytes each), the underline (0 none, 1 to 5 as
//!   [`Underline`] counts them), the bits of [`Emphasis`] in the order of
//!   [`Emphasis::ALL`] from bit 0, and the shell integration's mark (0
//!   output, 1 prompt, 2 command) --, its hyperlink (eight bytes, 0 for
//!   none), the number of its cells (two bytes, at least 1), and each cell:
//!   its columns (0 for a continuation, at most [`TAB_WIDTH_MAX`]), the
//!   length of its characters in bytes (at most [`CELL_TEXT_MAX`], 0 for a
//!   continuation) and the characters in UTF-8. A run never shares its
//!   style and hyperlink with the run before it, so that a row has one
//!   writing.
//! - `2`, a damage: how far the rows scrolled (two bytes, at most the
//!   rows), the rows (two bytes), and the set of rows drawn anew, a bit a
//!   row from bit 0 of the first of as many words of eight bytes as the
//!   rows need, the bits past the last row 0.
//! - `3`, a hyperlink: its id (eight bytes, not 0), the length of its URI
//!   (two bytes, 1 to 2083) and the URI in UTF-8.
//! - `4`, the cursor: its row (two bytes, below [`SIZE_MAX`]), its column
//!   (two bytes, at most [`SIZE_MAX`]), a byte of flags (bit 0: shown; bit
//!   1: a background of its own follows; bit 2: a foreground of its own
//!   follows; the other bits 0), its style (DECSCUSR's number, 0 to 6), and
//!   the colours the flags name, background first, six bytes each.
//!
//! A row's cells are laid as the terminal lays them: a cell of `n` columns
//! is followed by its `n - 1` continuations in its own run, and none runs
//! past the row's end; a continuation follows nothing else.
//!
//! The reader takes nothing the writer would not write, and says the first
//! byte it refuses: so an item read writes again as the bytes it was read
//! from.

use super::{
    CELL_TEXT_MAX, Damage, Emphasis, Hyperlink, HyperlinkId, Shown, ShownCell, ShownCursor,
    ShownRow, Style, Underline,
};
use crate::cell::{ShellIntegration, TAB_WIDTH_MAX};
use crate::colour::Rgb;
use crate::row::ROW_LENGTH_MAX;
use crate::terminal::{CursorStyle, SIZE_MAX};

/// The kind of a row.
const ROW: u8 = 1;

/// The kind of a damage.
const DAMAGE: u8 = 2;

/// The kind of a hyperlink's address.
const HYPERLINK: u8 = 3;

/// The kind of the cursor.
const CURSOR: u8 = 4;

/// The cursor's flag: it is shown.
const CURSOR_SHOWN: u8 = 1;

/// The cursor's flag: a background of its own follows.
const CURSOR_BACKGROUND: u8 = 1 << 1;

/// The cursor's flag: a foreground of its own follows.
const CURSOR_FOREGROUND: u8 = 1 << 2;

/// A row's flag: it wraps into the next.
const SOFT_WRAPPED: u8 = 1;

/// The bytes of a word of a damage's set of rows.
const WORD_BYTES: usize = 8;

/// Why an item is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    /// The input ends before the item is whole.
    #[error("the input ends before the item is whole")]
    Ended,
    /// The first byte names no kind of item.
    #[error("the byte {0} names no kind of item")]
    Kind(u8),
    /// A row's flags hold a bit other than its wrap.
    #[error("a row's flags hold a bit other than its wrap")]
    Flags,
    /// A row holds more cells than a row may.
    #[error("a row holds more cells than a row may")]
    Cells,
    /// A run holds no cell, or more than the row has left.
    #[error("a run holds no cell, or more than the row has left")]
    Run,
    /// A run shares its style and hyperlink with the run before it.
    #[error("a run shares its style and hyperlink with the run before it")]
    Repeated,
    /// An underline past the five there are.
    #[error("an underline past the five there are")]
    Underline,
    /// An attribute's bit past the six there are.
    #[error("an attribute's bit past the six there are")]
    Emphasis,
    /// A shell integration's mark past the three there are.
    #[error("a shell integration's mark past the three there are")]
    ShellIntegration,
    /// A cell wider than a tab may be.
    #[error("a cell wider than a tab may be")]
    Width,
    /// A cell's characters longer than a cell holds, or a continuation's
    /// characters.
    #[error("a cell's characters longer than a cell holds, or a continuation's")]
    TextLength,
    /// Characters that are not UTF-8.
    #[error("characters that are not UTF-8")]
    Text,
    /// A scroll past the rows, or a set of rows with a bit past them.
    #[error("a scroll past the rows, or a set of rows with a bit past them")]
    Rows,
    /// A hyperlink's id 0.
    #[error("a hyperlink's id 0")]
    Hyperlink,
    /// A hyperlink's URI empty or longer than 2083 bytes.
    #[error("a hyperlink's URI empty or longer than 2083 bytes")]
    Uri,
    /// A cell's columns out of step with the cells that continue it: a
    /// continuation after nothing it continues, a cell before its
    /// continuations are all given or past the row's end, or a run ending
    /// within a cell.
    #[error("a cell's columns out of step with the cells that continue it")]
    Span,
    /// A cursor past the most rows or columns a screen has.
    #[error("a cursor past the most rows or columns a screen has")]
    Position,
    /// A cursor's flags hold a bit past the three there are.
    #[error("a cursor's flags hold a bit past the three there are")]
    CursorFlags,
    /// A cursor's style past the seven there are.
    #[error("a cursor's style past the seven there are")]
    CursorStyle,
}

/// An item refused, and the first byte refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a shown item is refused at byte {at}: {fault}")]
pub struct Refusal {
    /// Why.
    pub fault: Fault,
    /// Where: the offset of the first byte refused.
    pub at: usize,
}

/// Appends the encoding of `shown` to `output`. Every row, damage and
/// hyperlink a terminal or [`read`] makes is within the encoding's bounds,
/// so that nothing is refused.
pub fn write(shown: &Shown, output: &mut Vec<u8>) {
    match shown {
        Shown::Row(row) => write_row(row, output),
        Shown::Damage(damage) => {
            output.push(DAMAGE);
            output.extend_from_slice(&damage.scrolled().to_le_bytes());
            output.extend_from_slice(&damage.height().to_le_bytes());
            for word in damage.words() {
                output.extend_from_slice(&word.to_le_bytes());
            }
        }
        Shown::Hyperlink(hyperlink) => {
            output.push(HYPERLINK);
            output.extend_from_slice(&hyperlink.id().value().to_le_bytes());
            // A URI of a hyperlink is at most 2083 bytes.
            let length = u16::try_from(hyperlink.uri().len()).unwrap_or(u16::MAX);
            output.extend_from_slice(&length.to_le_bytes());
            output.extend_from_slice(hyperlink.uri().as_bytes());
        }
        Shown::Cursor(cursor) => write_cursor(cursor, output),
    }
}

/// Writes the cursor: its place, its flags, its style and its colours.
fn write_cursor(cursor: &ShownCursor, output: &mut Vec<u8>) {
    output.push(CURSOR);
    output.extend_from_slice(&cursor.row().to_le_bytes());
    output.extend_from_slice(&cursor.column().to_le_bytes());
    let mut flags = 0;
    for (set, flag) in [
        (cursor.is_shown(), CURSOR_SHOWN),
        (cursor.background().is_some(), CURSOR_BACKGROUND),
        (cursor.foreground().is_some(), CURSOR_FOREGROUND),
    ] {
        if set {
            flags |= flag;
        }
    }
    output.push(flags);
    // DECSCUSR's numbers are 0 to 6.
    output.push(u8::try_from(cursor.style().number()).unwrap_or(0));
    for colour in [cursor.background(), cursor.foreground()]
        .into_iter()
        .flatten()
    {
        write_colour(colour, output);
    }
}

/// Writes a colour: red, green and blue, two bytes each.
fn write_colour(colour: Rgb, output: &mut Vec<u8>) {
    for component in [colour.red, colour.green, colour.blue] {
        output.extend_from_slice(&component.to_le_bytes());
    }
}

/// Reads the item `input` begins with: the item and the bytes it took.
///
/// # Errors
///
/// A [`Refusal`] naming the first byte that is not as [`write()`] writes an
/// item, or the end where the input ends before the item does.
pub fn read(input: &[u8]) -> Result<(Shown, usize), Refusal> {
    let mut reader = Reader { input, at: 0 };
    let kind = reader.byte()?;
    let shown = match kind {
        ROW => Shown::Row(reader.row()?),
        DAMAGE => Shown::Damage(reader.damage()?),
        HYPERLINK => Shown::Hyperlink(reader.hyperlink()?),
        CURSOR => Shown::Cursor(reader.cursor()?),
        other => {
            return Err(Refusal {
                fault: Fault::Kind(other),
                at: 0,
            });
        }
    };
    Ok((shown, reader.at))
}

/// Writes a row: its flags, its cells' number, and its runs.
fn write_row(row: &ShownRow, output: &mut Vec<u8>) {
    output.push(ROW);
    output.push(if row.is_soft_wrapped() {
        SOFT_WRAPPED
    } else {
        0
    });
    // A row holds at most ROW_LENGTH_MAX cells.
    let cells = row.cells();
    output.extend_from_slice(&u16::try_from(cells.len()).unwrap_or(u16::MAX).to_le_bytes());
    let mut start = 0;
    while let Some(first) = cells.get(start) {
        let key = (first.style(), first.hyperlink());
        let length = cells
            .get(start..)
            .unwrap_or_default()
            .iter()
            .take_while(|cell| (cell.style(), cell.hyperlink()) == key)
            .count();
        write_style(first.style(), output);
        output.extend_from_slice(
            &first
                .hyperlink()
                .map_or(0, HyperlinkId::value)
                .to_le_bytes(),
        );
        output.extend_from_slice(&u16::try_from(length).unwrap_or(u16::MAX).to_le_bytes());
        for column in start..start + length {
            let width = row.cell(column).map_or(0, ShownCell::width);
            let text = row.cell_text(column);
            output.push(width);
            // A cell's characters are at most CELL_TEXT_MAX bytes.
            output.push(u8::try_from(text.len()).unwrap_or(u8::MAX));
            output.extend_from_slice(text.as_bytes());
        }
        start += length;
    }
}

/// Writes a style: its three colours, its underline, its attributes and
/// its mark.
fn write_style(style: &Style, output: &mut Vec<u8>) {
    for colour in [style.foreground(), style.background(), style.decoration()] {
        write_colour(colour, output);
    }
    output.push(style.underline().map_or(0, Underline::value));
    output.push(style.emphasis_bits());
    output.push(match style.shell_integration() {
        ShellIntegration::Output => 0,
        ShellIntegration::Prompt => 1,
        ShellIntegration::Command => 2,
    });
}

/// The reading of one item: the input and where the next byte stands.
struct Reader<'a> {
    /// The input.
    input: &'a [u8],
    /// The offset of the next byte.
    at: usize,
}

impl<'a> Reader<'a> {
    /// A refusal for `fault` at the byte `at`.
    const fn refuse(fault: Fault, at: usize) -> Refusal {
        Refusal { fault, at }
    }

    /// The next `count` bytes.
    fn take(&mut self, count: usize) -> Result<&'a [u8], Refusal> {
        let end = self.at.saturating_add(count);
        let bytes = self
            .input
            .get(self.at..end)
            .ok_or_else(|| Self::refuse(Fault::Ended, self.input.len()))?;
        self.at = end;
        Ok(bytes)
    }

    /// The next `N` bytes, as an array.
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Refusal> {
        let mut array = [0; N];
        array.copy_from_slice(self.take(N)?);
        Ok(array)
    }

    /// The next byte.
    fn byte(&mut self) -> Result<u8, Refusal> {
        self.array::<1>().map(|[byte]| byte)
    }

    /// The next two bytes, a number.
    fn two(&mut self) -> Result<u16, Refusal> {
        self.array().map(u16::from_le_bytes)
    }

    /// The next eight bytes, a number.
    fn eight(&mut self) -> Result<u64, Refusal> {
        self.array().map(u64::from_le_bytes)
    }

    /// The next `length` bytes, characters in UTF-8.
    fn text(&mut self, length: usize) -> Result<&'a str, Refusal> {
        let at = self.at;
        let bytes = self.take(length)?;
        core::str::from_utf8(bytes).map_err(|_| Self::refuse(Fault::Text, at))
    }

    /// A row, after its kind.
    fn row(&mut self) -> Result<ShownRow, Refusal> {
        let at = self.at;
        let flags = self.byte()?;
        if flags & !SOFT_WRAPPED != 0 {
            return Err(Self::refuse(Fault::Flags, at));
        }
        let at = self.at;
        let count = usize::from(self.two()?);
        if count > ROW_LENGTH_MAX {
            return Err(Self::refuse(Fault::Cells, at));
        }
        // A cell takes two bytes at the least: room for no more than the
        // input holds, whatever the count says.
        let room = self.input.len().saturating_sub(self.at) / 2;
        let mut row = ShownRow::with_capacity(count.min(room));
        row.set_soft_wrapped(flags & SOFT_WRAPPED != 0);
        let mut before = None;
        // The continuations the last cell of more than one column is owed.
        let mut owed = 0_usize;
        while row.len() < count {
            let at = self.at;
            if owed > 0 {
                // The run before ended within a cell.
                return Err(Self::refuse(Fault::Span, at));
            }
            let style = self.style()?;
            let hyperlink = HyperlinkId::of_value(self.eight()?);
            if before == Some((style, hyperlink)) {
                return Err(Self::refuse(Fault::Repeated, at));
            }
            before = Some((style, hyperlink));
            let at = self.at;
            let length = usize::from(self.two()?);
            if length == 0 || length > count - row.len() {
                return Err(Self::refuse(Fault::Run, at));
            }
            for _ in 0..length {
                let at = self.at;
                let width = self.byte()?;
                if u32::from(width) > TAB_WIDTH_MAX {
                    return Err(Self::refuse(Fault::Width, at));
                }
                if width == 0 {
                    owed = owed
                        .checked_sub(1)
                        .ok_or_else(|| Self::refuse(Fault::Span, at))?;
                } else if owed > 0 || row.len() + usize::from(width) > count {
                    return Err(Self::refuse(Fault::Span, at));
                } else {
                    owed = usize::from(width) - 1;
                }
                let at = self.at;
                let text_length = usize::from(self.byte()?);
                if text_length > CELL_TEXT_MAX || (width == 0 && text_length != 0) {
                    return Err(Self::refuse(Fault::TextLength, at));
                }
                let text = self.text(text_length)?;
                row.push(text, width, style, hyperlink);
            }
        }
        Ok(row)
    }

    /// A style: its colours, underline, attributes and mark.
    fn style(&mut self) -> Result<Style, Refusal> {
        let foreground = self.colour()?;
        let background = self.colour()?;
        let decoration = self.colour()?;
        let at = self.at;
        let underline = self.byte()?;
        let underline = match underline {
            0 => None,
            value => Some(
                Underline::of(u32::from(value))
                    .ok_or_else(|| Self::refuse(Fault::Underline, at))?,
            ),
        };
        let at = self.at;
        let emphasis = self.byte()?;
        if emphasis & !Emphasis::MASK != 0 {
            return Err(Self::refuse(Fault::Emphasis, at));
        }
        let at = self.at;
        let mark = match self.byte()? {
            0 => ShellIntegration::Output,
            1 => ShellIntegration::Prompt,
            2 => ShellIntegration::Command,
            _ => return Err(Self::refuse(Fault::ShellIntegration, at)),
        };
        Ok(Style::new(foreground, background, decoration)
            .with_underline(underline)
            .with_emphasis_bits(emphasis)
            .with_shell_integration(mark))
    }

    /// A colour: red, green and blue, two bytes each.
    fn colour(&mut self) -> Result<Rgb, Refusal> {
        Ok(Rgb {
            red: self.two()?,
            green: self.two()?,
            blue: self.two()?,
        })
    }

    /// The cursor, after its kind.
    fn cursor(&mut self) -> Result<ShownCursor, Refusal> {
        let at = self.at;
        let row = self.two()?;
        if row >= SIZE_MAX {
            return Err(Self::refuse(Fault::Position, at));
        }
        let at = self.at;
        let column = self.two()?;
        if column > SIZE_MAX {
            return Err(Self::refuse(Fault::Position, at));
        }
        let at_flags = self.at;
        let flags = self.byte()?;
        if flags & !(CURSOR_SHOWN | CURSOR_BACKGROUND | CURSOR_FOREGROUND) != 0 {
            return Err(Self::refuse(Fault::CursorFlags, at_flags));
        }
        let at_style = self.at;
        let style = CursorStyle::from_number(i32::from(self.byte()?))
            .ok_or_else(|| Self::refuse(Fault::CursorStyle, at_style))?;
        let background = if flags & CURSOR_BACKGROUND == 0 {
            None
        } else {
            Some(self.colour()?)
        };
        let foreground = if flags & CURSOR_FOREGROUND == 0 {
            None
        } else {
            Some(self.colour()?)
        };
        // The place is within the bounds ShownCursor::new holds it to.
        Ok(
            ShownCursor::at(row, column, flags & CURSOR_SHOWN != 0, style)
                .with_colours(background, foreground),
        )
    }

    /// A damage, after its kind.
    fn damage(&mut self) -> Result<Damage, Refusal> {
        let at = self.at;
        let scrolled = self.two()?;
        let height = self.two()?;
        let words = usize::from(height).div_ceil(WORD_BYTES * 8);
        let mut rows = Vec::with_capacity(words);
        for _ in 0..words {
            rows.push(self.eight()?);
        }
        Damage::of_parts(scrolled, height, rows).ok_or_else(|| Self::refuse(Fault::Rows, at))
    }

    /// A hyperlink's address, after its kind.
    fn hyperlink(&mut self) -> Result<Hyperlink, Refusal> {
        let at = self.at;
        let id = HyperlinkId::of_value(self.eight()?)
            .ok_or_else(|| Self::refuse(Fault::Hyperlink, at))?;
        let at = self.at;
        let length = usize::from(self.two()?);
        let uri = self.text(length)?;
        Hyperlink::new(id, uri).ok_or_else(|| Self::refuse(Fault::Uri, at))
    }
}
