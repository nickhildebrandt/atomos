// SPDX-License-Identifier: MIT OR Apache-2.0

//! Text from outside atomos, as its bytes: what of it a terminal must never
//! be handed as it is, and the one escaped form it is shown in.

use std::fmt::Write as _;
use std::str::Utf8Chunks;

/// What of a text a terminal must never be handed as it is: a character
/// that acts rather than draws.
///
/// A terminal reads a control as an instruction (ECMA-48): a C0 control
/// moves the cursor or rings, ESC and a C1 control begin a sequence that
/// moves it anywhere, clears the screen, sets the window's title or writes
/// the clipboard, and DEL rubs out. A bidirectional formatting character
/// (Unicode Standard Annex #9) reorders the text drawn around it, so that a
/// person reads something other than what is there. A text from another --
/// a program's output, a name, a registry's answer -- is shown with each of
/// them escaped ([`Foreign::escaped`]). The line feed is classified too: a
/// display that keeps a line for each of a text's lines keeps it, and one
/// that shows a name on one line does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    /// A C0 control, U+0000 to U+001F (ECMA-48 §5.2): ESC, which begins
    /// every escape sequence, among them, and the line feed.
    C0,
    /// DELETE, U+007F.
    Delete,
    /// A C1 control, U+0080 to U+009F (ECMA-48 §5.3): CSI, OSC and DCS,
    /// which a terminal reads as ESC's sequences, among them.
    C1,
    /// A bidirectional formatting character, Unicode's `Bidi_Control`: the
    /// marks U+061C, U+200E and U+200F, the embeddings and overrides U+202A
    /// to U+202E, and the isolates U+2066 to U+2069.
    Bidirectional,
}

impl Control {
    /// The class of `character`, where it is one a terminal must never be
    /// handed: none for a character that draws.
    #[must_use]
    pub const fn of(character: char) -> Option<Self> {
        match character {
            '\u{0}'..='\u{1f}' => Some(Self::C0),
            '\u{7f}' => Some(Self::Delete),
            '\u{80}'..='\u{9f}' => Some(Self::C1),
            '\u{61c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => Some(Self::Bidirectional),
            _ => None,
        }
    }
}

/// A text from outside atomos -- a program's output, a file's name, a
/// peer's answer -- held as its bytes, which need not be UTF-8.
///
/// It is shown only escaped ([`Foreign::escaped`]), which is also what
/// every display of `atomos-output` does with what it is handed; a display
/// of its own, such as a command's quoting of a name, builds on its pieces
/// ([`Foreign::pieces`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Foreign<'a> {
    bytes: &'a [u8],
}

impl<'a> Foreign<'a> {
    /// The text `bytes` are.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// The text in its pieces, in order: runs that draw as they are, each
    /// character a terminal must not be handed, and each byte that is no
    /// part of well-formed UTF-8.
    #[must_use]
    pub fn pieces(&self) -> Pieces<'a> {
        Pieces {
            chunks: self.bytes.utf8_chunks(),
            valid: "",
            invalid: &[],
        }
    }

    /// The text as a terminal is shown it: the one escaped form of atomos's
    /// output.
    ///
    /// Everything that draws is as it is, and the line feed is kept. Each
    /// other piece is written in a backslash's escape, as Rust and C write
    /// them:
    ///
    /// - the tab and the carriage return as `\t` and `\r`;
    /// - every other C0 control and DELETE as `\x` and its two hexadecimal
    ///   digits, ESC as `\x1b`;
    /// - a C1 control and a bidirectional formatting character as `\u{`,
    ///   its scalar value in hexadecimal, and `}`: `\u{9b}`, `\u{202e}`;
    /// - a byte that is no part of well-formed UTF-8 as `\x` and its two
    ///   digits, always 80 or above, where a control's are below;
    /// - a backslash of the text itself as `\\` where what follows it would
    ///   read as one of these -- a backslash, `t`, `r`, `x` or `u`, or an
    ///   escape -- and as it is everywhere else, so that `C:\Users` and a
    ///   program's `"a\nb"` read as they were written.
    ///
    /// Hexadecimal digits are lower case. No two texts are shown alike: the
    /// form is read back, escape by escape, into exactly the bytes it was
    /// made of.
    #[must_use]
    pub fn escaped(&self) -> String {
        let mut out = String::with_capacity(self.bytes.len());
        self.write(&mut out, Form::Lines);
        out
    }

    /// The text as one value among others on a line: its escaped form
    /// ([`Foreign::escaped`]) between double quotes, in which the line feed
    /// is written `\n` and a double quote `\"`, so that the value is one
    /// line and ends at its closing quote -- and a backslash of the text
    /// before an `n` or a double quote, or ending it, is doubled too. No two
    /// texts are quoted alike.
    #[must_use]
    pub fn quoted(&self) -> String {
        let mut out = String::with_capacity(self.bytes.len() + 2);
        out.push('"');
        self.write(&mut out, Form::Quoted);
        out.push('"');
        out
    }

    /// The text written to `out` in `form`.
    fn write(&self, out: &mut String, form: Form) {
        let mut pieces = self.pieces().peekable();
        while let Some(piece) = pieces.next() {
            match piece {
                Piece::Text(text) => {
                    let mut characters = text.chars().peekable();
                    while let Some(character) = characters.next() {
                        match character {
                            '"' if form == Form::Quoted => out.push_str("\\\""),
                            '\\' => {
                                out.push('\\');
                                let next = match characters.peek() {
                                    Some(&next) => Some(next),
                                    None => form.after(pieces.peek()),
                                };
                                if next.is_some_and(|next| form.begins_an_escape(next)) {
                                    out.push('\\');
                                }
                            }
                            _ => out.push(character),
                        }
                    }
                }
                Piece::Control(character, class) => push_control(out, character, class, form),
                Piece::Malformed(byte) => {
                    let _ = write!(out, "\\x{byte:02x}");
                }
            }
        }
    }
}

/// The form a text is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// Its lines kept: [`Foreign::escaped`].
    Lines,
    /// One value between double quotes: [`Foreign::quoted`].
    Quoted,
}

impl Form {
    /// Whether a backslash before `character` would read as the beginning
    /// of an escape: before a backslash -- an escape's own first character
    /// among them -- or a letter that names one, and in a quoted value
    /// before an `n` or a double quote too. In the form that keeps lines,
    /// the line feed begins none.
    fn begins_an_escape(self, character: char) -> bool {
        matches!(character, '\\' | 't' | 'r' | 'x' | 'u')
            || (self == Self::Quoted && matches!(character, 'n' | '"'))
    }

    /// What is written first after a run of text that `next` follows, or
    /// ends the text when it is none: what a backslash ending the run is
    /// judged by ([`Form::begins_an_escape`]). A run is followed by a
    /// control or a malformed byte, each written as an escape but the line
    /// feed the form that keeps lines keeps; the quoted form ends at its
    /// closing quote.
    fn after(self, next: Option<&Piece<'_>>) -> Option<char> {
        match next {
            Some(Piece::Control('\n', _)) if self == Self::Lines => Some('\n'),
            Some(_) => Some('\\'),
            None if self == Self::Quoted => Some('"'),
            None => None,
        }
    }
}

/// The bytes a value in the quoted form was made of ([`Foreign::quoted`]):
/// what reads a value a program of atomos quoted for another to read, such
/// as the sandbox's notices to the build that started it. None where
/// `shown` is not one: no double quote at each end, a double quote or a
/// line feed of its own inside, a closing quote a backslash escapes, or an
/// escape out of its grammar -- `\x` without two lower-case hexadecimal
/// digits, `\u{` without the lower-case digits of a character and `}`. A
/// backslash before anything else is itself.
#[must_use]
pub fn unquoted(shown: &str) -> Option<Vec<u8>> {
    let inside = shown.strip_prefix('"')?.strip_suffix('"')?.as_bytes();
    let mut bytes = Vec::with_capacity(inside.len());
    let mut rest = inside;
    while let Some((&byte, after)) = rest.split_first() {
        rest = after;
        match byte {
            b'"' | b'\n' => return None,
            b'\\' => {
                // A backslash that ends it escapes the closing quote.
                let (&escape, after) = rest.split_first()?;
                let (read, past): (&[u8], &[u8]) = match escape {
                    b'\\' | b'"' => (&[escape], after),
                    b't' => (b"\t", after),
                    b'r' => (b"\r", after),
                    b'n' => (b"\n", after),
                    b'x' => {
                        let (digits, past) = after.split_at_checked(2)?;
                        bytes.push(u8::try_from(hexadecimal(digits)?).ok()?);
                        rest = past;
                        continue;
                    }
                    b'u' => {
                        let inside = after.strip_prefix(b"{")?;
                        let end = inside.iter().position(|&byte| byte == b'}')?;
                        let character = char::from_u32(hexadecimal(&inside[..end])?)?;
                        let mut buffer = [0; 4];
                        bytes.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
                        rest = &inside[end + 1..];
                        continue;
                    }
                    _ => (b"\\", rest),
                };
                bytes.extend_from_slice(read);
                rest = past;
            }
            _ => bytes.push(byte),
        }
    }
    Some(bytes)
}

/// The number lower-case hexadecimal `digits` write, one or more of them:
/// none for anything else, or for more than 32 bits hold.
fn hexadecimal(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0_u32, |number, &digit| {
        let value = match digit {
            b'0'..=b'9' => digit - b'0',
            b'a'..=b'f' => digit - b'a' + 10,
            _ => return None,
        };
        number.checked_mul(16)?.checked_add(u32::from(value))
    })
}

impl<'a> From<&'a str> for Foreign<'a> {
    fn from(text: &'a str) -> Self {
        Self::new(text.as_bytes())
    }
}

impl<'a> From<&'a [u8]> for Foreign<'a> {
    fn from(bytes: &'a [u8]) -> Self {
        Self::new(bytes)
    }
}

/// `character`, of `class`, in its escaped form in `form`.
fn push_control(out: &mut String, character: char, class: Control, form: Form) {
    match (character, class) {
        ('\n', _) if form == Form::Lines => out.push('\n'),
        ('\n', _) => out.push_str("\\n"),
        ('\t', _) => out.push_str("\\t"),
        ('\r', _) => out.push_str("\\r"),
        (_, Control::C0 | Control::Delete) => {
            let _ = write!(out, "\\x{:02x}", u32::from(character));
        }
        (_, Control::C1 | Control::Bidirectional) => {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(character));
        }
    }
}

/// A piece of a text ([`Foreign::pieces`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Piece<'a> {
    /// A run of characters that draw, none of them a [`Control`]: never
    /// empty.
    Text(&'a str),
    /// A character a terminal must not be handed, with its class.
    Control(char, Control),
    /// A byte that is no part of well-formed UTF-8.
    Malformed(u8),
}

/// The pieces of a text, in order ([`Foreign::pieces`]).
#[derive(Debug, Clone)]
pub struct Pieces<'a> {
    chunks: Utf8Chunks<'a>,
    /// What is left of the well-formed run being read.
    valid: &'a str,
    /// The malformed bytes after it, still to be said.
    invalid: &'a [u8],
}

impl<'a> Iterator for Pieces<'a> {
    type Item = Piece<'a>;

    fn next(&mut self) -> Option<Piece<'a>> {
        loop {
            if let Some(character) = self.valid.chars().next() {
                if let Some(class) = Control::of(character) {
                    self.valid = &self.valid[character.len_utf8()..];
                    return Some(Piece::Control(character, class));
                }
                let end = self
                    .valid
                    .char_indices()
                    .find(|&(_, character)| Control::of(character).is_some())
                    .map_or(self.valid.len(), |(at, _)| at);
                let (text, rest) = self.valid.split_at(end);
                self.valid = rest;
                return Some(Piece::Text(text));
            }
            if let Some((&byte, rest)) = self.invalid.split_first() {
                self.invalid = rest;
                return Some(Piece::Malformed(byte));
            }
            let chunk = self.chunks.next()?;
            self.valid = chunk.valid();
            self.invalid = chunk.invalid();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Control, Foreign, Piece, unquoted};

    /// The escaped form of `bytes`.
    fn escaped(bytes: &[u8]) -> String {
        Foreign::new(bytes).escaped()
    }

    /// Verifies: REQ-OUT-1. Technique: partition, boundary. Oracle:
    /// specification (ECMA-48 §5.2 and §5.3; UAX #9's `Bidi_Control`).
    #[test]
    fn each_class_is_its_range_and_the_characters_around_it_draw() {
        for (character, class) in [
            ('\u{0}', Some(Control::C0)),
            ('\u{1b}', Some(Control::C0)),
            ('\u{1f}', Some(Control::C0)),
            (' ', None),
            ('~', None),
            ('\u{7f}', Some(Control::Delete)),
            ('\u{80}', Some(Control::C1)),
            ('\u{9b}', Some(Control::C1)),
            ('\u{9f}', Some(Control::C1)),
            ('\u{a0}', None),
            ('\u{61b}', None),
            ('\u{61c}', Some(Control::Bidirectional)),
            ('\u{61d}', None),
            ('\u{200d}', None),
            ('\u{200e}', Some(Control::Bidirectional)),
            ('\u{200f}', Some(Control::Bidirectional)),
            ('\u{2010}', None),
            ('\u{2029}', None),
            ('\u{202a}', Some(Control::Bidirectional)),
            ('\u{202e}', Some(Control::Bidirectional)),
            ('\u{202f}', None),
            ('\u{2065}', None),
            ('\u{2066}', Some(Control::Bidirectional)),
            ('\u{2069}', Some(Control::Bidirectional)),
            ('\u{206a}', None),
        ] {
            assert_eq!(Control::of(character), class, "{character:?}");
        }
    }

    /// Verifies: REQ-OUT-1, REQ-OUT-2. Technique: partition. Oracle:
    /// specification (the escaped form as `escaped` documents it).
    #[test]
    fn every_piece_has_its_one_escaped_form() {
        for (bytes, shown) in [
            (&b"plain words"[..], "plain words"),
            (b"two\nlines", "two\nlines"),
            (b"a\tb\rc", "a\\tb\\rc"),
            (b"\x1b]0;title\x07", "\\x1b]0;title\\x07"),
            (b"\x00\x7f", "\\x00\\x7f"),
            ("\u{9b}2J".as_bytes(), "\\u{9b}2J"),
            ("\u{202e}txt.exe".as_bytes(), "\\u{202e}txt.exe"),
            (b"\xff\xfe", "\\xff\\xfe"),
            (b"caf\xc3", "caf\\xc3"),
            ("\u{e9}t\u{e9}".as_bytes(), "\u{e9}t\u{e9}"),
        ] {
            assert_eq!(escaped(bytes), shown, "{bytes:?}");
        }
    }

    /// Verifies: REQ-OUT-2. Technique: decision-table (the backslash before
    /// each kind of what follows it). Oracle: specification.
    #[test]
    fn a_backslash_is_doubled_only_before_what_would_read_as_an_escape() {
        for (text, shown) in [
            (r"C:\Users\new", r"C:\Users\new"),
            (r#""a\nb""#, r#""a\nb""#),
            (r"\\", r"\\\"),
            (r"a\tb", r"a\\tb"),
            (r"a\rb", r"a\\rb"),
            (r"\x1b", r"\\x1b"),
            (r"\u{1b}", r"\\u{1b}"),
            ("\\\u{1b}", "\\\\\\x1b"),
            ("\\\n", "\\\n"),
            ("end\\", "end\\"),
        ] {
            assert_eq!(escaped(text.as_bytes()), shown, "{text:?}");
        }
        assert_eq!(escaped(b"\\\xff"), "\\\\\\xff", "before a malformed byte");
    }

    /// Verifies: REQ-OUT-2, REQ-OUT-5. Technique: decision-table (each
    /// character a quoted value escapes besides the escaped form's, and a
    /// backslash before each). Oracle: specification (the quoted form as
    /// `quoted` documents it).
    #[test]
    fn a_quoted_value_is_one_line_that_ends_at_its_closing_quote() {
        for (text, quoted) in [
            ("", r#""""#),
            ("plain", r#""plain""#),
            ("a\"b", r#""a\"b""#),
            ("two\nlines", r#""two\nlines""#),
            (r"C:\Users", r#""C:\Users""#),
            (r"a\nb", r#""a\\nb""#),
            (r#"\""#, r#""\\\"""#),
            ("\\\n", r#""\\\n""#),
            ("tab\there", r#""tab\there""#),
            ("a\\", r#""a\\""#),
            ("a\\\x1b", r#""a\\\x1b""#),
        ] {
            assert_eq!(Foreign::from(text).quoted(), quoted, "{text:?}");
        }
    }

    /// Verifies: REQ-OUT-5. Technique: decision-table (each escape the
    /// quoted form's grammar reads, and each way a text breaks it).
    /// Oracle: specification (the grammar as `unquoted` documents it).
    #[test]
    fn a_quoted_value_reads_back_by_its_grammar_and_nothing_else_does() {
        for (shown, read) in [
            (r#""""#, &b""[..]),
            (r#""plain""#, b"plain"),
            (r#""a\\b\"c""#, b"a\\b\"c"),
            (r#""\t\r\n""#, b"\t\r\n"),
            (r#""\x1b\xff""#, b"\x1b\xff"),
            (r#""\u{9b}\u{202e}""#, "\u{9b}\u{202e}".as_bytes()),
            (r#""C:\Users""#, b"C:\\Users"),
            (r#""\a""#, b"\\a"),
            (r#""\u{0000041}""#, b"A"),
        ] {
            assert_eq!(unquoted(shown).as_deref(), Some(read), "{shown:?}");
        }
        for shown in [
            "plain",
            "\"open",
            "\"",
            r#""a"b""#,
            "\"two\nlines\"",
            r#""ends\""#,
            r#""\x1""#,
            r#""\x1B""#,
            r#""\u9b""#,
            r#""\u{9b""#,
            r#""\u{}""#,
            r#""\u{1234567}""#,
            r#""\u{100000000}""#,
            r#""\u{110000}""#,
            r#""\u{d800}""#,
        ] {
            assert_eq!(unquoted(shown), None, "{shown:?}");
        }
    }

    /// Verifies: REQ-OUT-1. Technique: partition. Oracle: specification.
    #[test]
    fn the_pieces_are_runs_controls_and_malformed_bytes_in_order() {
        let pieces: Vec<Piece<'_>> = Foreign::new(b"ab\x1bc\xffd\n").pieces().collect();
        assert_eq!(
            pieces,
            [
                Piece::Text("ab"),
                Piece::Control('\u{1b}', Control::C0),
                Piece::Text("c"),
                Piece::Malformed(0xff),
                Piece::Text("d"),
                Piece::Control('\n', Control::C0),
            ]
        );
        assert_eq!(Foreign::from("").pieces().count(), 0);
        assert_eq!(
            Foreign::from(&b"\xc3"[..]).pieces().collect::<Vec<_>>(),
            [Piece::Malformed(0xc3)]
        );
    }
}
