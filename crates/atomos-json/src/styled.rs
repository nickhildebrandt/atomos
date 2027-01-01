// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! JSON written for a person to read: indented by a text of the caller's
//! choice or compact, every character beyond ASCII escaped where the
//! caller asks, and each kind of value coloured on a terminal by the
//! Select Graphic Rendition of ECMA-48 (section 8.3.117) -- the style jq
//! writes in, its eight kinds as jq's `JQ_COLORS` names them.
//!
//! atomos's own, on the crate's one serializer: the text is the
//! serializer's, and the style adds only white space, escapes that read
//! back to the same characters, and the terminal's control sequences
//! around each token.

use std::io;

use serde::Serialize;

use crate::error::Error;
use crate::ser::{Bytes, CompactFormatter, Formatter, Output, PrettyFormatter, Serializer};

/// How a value is written for a person.
#[derive(Debug, Clone, Copy, Default)]
pub struct Style<'a> {
    /// The text each level of nesting is indented by, each member and
    /// element on a line of its own; `None` for the compact form, with no
    /// white space at all.
    pub indent: Option<&'a str>,
    /// Whether every character beyond ASCII is written as its `\u`
    /// escapes, UTF-16's surrogate pairs beyond the Basic Multilingual
    /// Plane (RFC 8259 section 7), so that the text is ASCII.
    pub ascii: bool,
    /// The colours of the kinds of value, where the text goes to a
    /// terminal.
    pub colours: Option<&'a Colours>,
}

/// The colour of each kind of value: the parameters of a Select Graphic
/// Rendition (`1;39`), written as `ESC [ <parameters> m` before a token
/// and `ESC [ 0 m` after it; an empty text leaves its kind uncoloured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Colours {
    /// `null`.
    pub null: String,
    /// `false`.
    pub false_value: String,
    /// `true`.
    pub true_value: String,
    /// A number.
    pub number: String,
    /// A string that is a value.
    pub string: String,
    /// An array's brackets and the commas between its elements.
    pub array: String,
    /// An object's braces, the colons between names and values and the
    /// commas between members.
    pub object: String,
    /// A member's name.
    pub name: String,
}

impl Default for Colours {
    /// jq 1.7.1's colours, as it writes them: `null` dark grey, booleans
    /// and numbers the terminal's own, strings green, arrays and objects
    /// bold, names bold blue.
    fn default() -> Self {
        Self {
            null: "0;90".to_owned(),
            false_value: "0;39".to_owned(),
            true_value: "0;39".to_owned(),
            number: "0;39".to_owned(),
            string: "0;32".to_owned(),
            array: "1;39".to_owned(),
            object: "1;39".to_owned(),
            name: "1;34".to_owned(),
        }
    }
}

/// Writes `value` to `writer` in `style`.
///
/// # Errors
///
/// What [`crate::to_writer`] refuses: a `Serialize` implementation's own
/// failure, a map with keys that are not strings, or the stream's failure.
pub fn to_writer_styled<W, T>(writer: W, value: &T, style: &Style<'_>) -> Result<(), Error>
where
    W: io::Write,
    T: ?Sized + Serialize,
{
    match style.indent {
        Some(indent) => value.serialize(&mut Serializer::with_formatter(
            Bytes(writer),
            Styled::new(PrettyFormatter::with_indent(indent), style),
        )),
        None => value.serialize(&mut Serializer::with_formatter(
            Bytes(writer),
            Styled::new(CompactFormatter, style),
        )),
    }
}

/// A formatter that writes what `F` writes, escaped to ASCII and coloured
/// as its style asks.
struct Styled<'a, F> {
    inner: F,
    ascii: bool,
    colours: Option<&'a Colours>,
    /// Whether the string being written is a member's name.
    naming: bool,
}

impl<'a, F: Formatter> Styled<'a, F> {
    fn new(inner: F, style: &Style<'a>) -> Self {
        Self {
            inner,
            ascii: style.ascii,
            colours: style.colours,
            naming: false,
        }
    }

    /// Writes what `write` writes inside the colour `pick` chooses.
    fn coloured<W>(
        &mut self,
        writer: &mut W,
        pick: fn(&Colours) -> &str,
        write: impl FnOnce(&mut F, &mut W) -> Result<(), io::Error>,
    ) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        let colour = self.colours.map(pick).filter(|colour| !colour.is_empty());
        if let Some(colour) = colour {
            writer.write_str("\x1b[")?;
            writer.write_str(colour)?;
            writer.write_str("m")?;
        }
        write(&mut self.inner, writer)?;
        if colour.is_some() {
            writer.write_str("\x1b[0m")?;
        }
        Ok(())
    }

    /// The colour of the string being written: a name's or a value's.
    fn string_colour(&self) -> fn(&Colours) -> &str {
        if self.naming {
            |colours| &colours.name
        } else {
            |colours| &colours.string
        }
    }
}

/// Writes `text` with every character beyond ASCII as its `\u` escapes.
fn write_ascii<W>(writer: &mut W, text: &str) -> Result<(), io::Error>
where
    W: ?Sized + Output,
{
    let mut start = 0;
    for (index, character) in text.char_indices() {
        if character.is_ascii() {
            continue;
        }
        writer.write_str(&text[start..index])?;
        let mut units = [0; 2];
        for unit in character.encode_utf16(&mut units) {
            writer.write_str(&format!("\\u{unit:04x}"))?;
        }
        start = index + character.len_utf8();
    }
    writer.write_str(&text[start..])
}

impl<F: Formatter> Formatter for Styled<'_, F> {
    fn write_null<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.coloured(writer, |colours| &colours.null, F::write_null)
    }

    fn write_bool<W>(&mut self, writer: &mut W, value: bool) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        let pick: fn(&Colours) -> &str = if value {
            |colours| &colours.true_value
        } else {
            |colours| &colours.false_value
        };
        self.coloured(writer, pick, |inner, writer| {
            inner.write_bool(writer, value)
        })
    }

    fn write_i8<W>(&mut self, writer: &mut W, value: i8) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.coloured(
            writer,
            |colours| &colours.number,
            |inner, writer| inner.write_i8(writer, value),
        )
    }

    fn write_i16<W>(&mut self, writer: &mut W, value: i16) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.coloured(
            writer,
            |colours| &colours.number,
            |inner, writer| inner.write_i16(writer, value),
        )
    }

    fn write_i32<W>(&mut self, writer: &mut W, value: i32) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.coloured(
            writer,
            |colours| &colours.number,
            |inner, writer| inner.write_i32(writer, value),
        )
    }

    fn write_i64<W>(&mut self, writer: &mut W, value: i64) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.coloured(
            writer,
            |colours| &colours.number,
            |inner, writer| inner.write_i64(writer, value),
        )
    }

    fn write_i128<W>(&mut self, writer: &mut W, value: i128) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.coloured(
            writer,
            |colours| &colours.number,
            |inner, writer| inner.write_i128(writer, value),
        )
    }

    fn write_u8<W>(&mut self, writer: &mut W, value: u8) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.coloured(
            writer,
            |colours| &colours.number,
            |inner, writer| inner.write_u8(writer, value),
        )
    }

    fn write_u16<W>(&mut self, writer: &mut W, value: u16) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.coloured(
            writer,
            |colours| &colours.number,
            |inner, writer| inner.write_u16(writer, value),
        )
    }

    fn write_u32<W>(&mut self, writer: &mut W, value: u32) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.coloured(
            writer,
            |colours| &colours.number,
            |inner, writer| inner.write_u32(writer, value),
        )
    }

    fn write_u64<W>(&mut self, writer: &mut W, value: u64) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.coloured(
            writer,
            |colours| &colours.number,
            |inner, writer| inner.write_u64(writer, value),
        )
    }

    fn write_u128<W>(&mut self, writer: &mut W, value: u128) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.coloured(
            writer,
            |colours| &colours.number,
            |inner, writer| inner.write_u128(writer, value),
        )
    }

    fn write_f32<W>(&mut self, writer: &mut W, value: f32) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.coloured(
            writer,
            |colours| &colours.number,
            |inner, writer| inner.write_f32(writer, value),
        )
    }

    fn write_f64<W>(&mut self, writer: &mut W, value: f64) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.coloured(
            writer,
            |colours| &colours.number,
            |inner, writer| inner.write_f64(writer, value),
        )
    }

    fn write_number_str<W>(&mut self, writer: &mut W, value: &str) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.coloured(
            writer,
            |colours| &colours.number,
            |inner, writer| inner.write_number_str(writer, value),
        )
    }

    fn begin_string<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        if let Some(colour) = self
            .colours
            .map(self.string_colour())
            .filter(|colour| !colour.is_empty())
        {
            writer.write_str("\x1b[")?;
            writer.write_str(colour)?;
            writer.write_str("m")?;
        }
        self.inner.begin_string(writer)
    }

    fn end_string<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.inner.end_string(writer)?;
        if self
            .colours
            .map(self.string_colour())
            .is_some_and(|colour| !colour.is_empty())
        {
            writer.write_str("\x1b[0m")?;
        }
        Ok(())
    }

    fn write_string_fragment<W>(&mut self, writer: &mut W, fragment: &str) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        if self.ascii {
            write_ascii(writer, fragment)
        } else {
            self.inner.write_string_fragment(writer, fragment)
        }
    }

    fn write_char_escape<W>(&mut self, writer: &mut W, escape: &str) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.inner.write_char_escape(writer, escape)
    }

    fn begin_array<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.coloured(writer, |colours| &colours.array, F::begin_array)
    }

    fn end_array<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.coloured(writer, |colours| &colours.array, F::end_array)
    }

    /// The comma before an element past the first in the array's colour,
    /// as jq colours it.
    fn begin_array_value<W>(&mut self, writer: &mut W, first: bool) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        if first {
            self.inner.begin_array_value(writer, true)
        } else {
            self.coloured(
                writer,
                |colours| &colours.array,
                |inner, writer| inner.begin_array_value(writer, false),
            )
        }
    }

    fn end_array_value<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.inner.end_array_value(writer)
    }

    fn begin_object<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.coloured(writer, |colours| &colours.object, F::begin_object)
    }

    fn end_object<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.coloured(writer, |colours| &colours.object, F::end_object)
    }

    /// The comma before a member past the first in the object's colour,
    /// as jq colours it; the name then in the name's.
    fn begin_object_key<W>(&mut self, writer: &mut W, first: bool) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        if first {
            self.inner.begin_object_key(writer, true)?;
        } else {
            self.coloured(
                writer,
                |colours| &colours.object,
                |inner, writer| inner.begin_object_key(writer, false),
            )?;
        }
        self.naming = true;
        Ok(())
    }

    fn end_object_key<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.naming = false;
        self.inner.end_object_key(writer)
    }

    fn begin_object_value<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.coloured(writer, |colours| &colours.object, F::begin_object_value)
    }

    fn end_object_value<W>(&mut self, writer: &mut W) -> Result<(), io::Error>
    where
        W: ?Sized + Output,
    {
        self.inner.end_object_value(writer)
    }
}
