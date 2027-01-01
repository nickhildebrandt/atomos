// SPDX-License-Identifier: Apache-2.0

//! SPA's JSON: the relaxed JSON PipeWire and WirePlumber write their
//! configuration in, read as PipeWire 1.6.12's tokenizer reads it
//! (`spa/include/spa/utils/json-core.h`, `json.h`) and its configuration
//! reader drives it (`src/pipewire/properties.c`).
//!
//! A file is an object: written in braces, or, where its first token is no
//! container, the pairs of an object without them. A key and its value may
//! stand side by side or be parted by `=` or `:`; commas are blanks; `#`
//! begins a comment to the line's end; a word needs no quotes, and runs to
//! a blank, `"`, `#`, `:`, `,`, `=`, `]` or `}` -- so `a{` is one word.
//!
//! Every refusal of the tokenizer is a refusal here, with its message, at
//! the line and column of the byte it is found at. What PipeWire bears
//! silently, this refuses too, so that no file is read otherwise than
//! PipeWire reads it without a word: text after a braced file's closing
//! brace, which PipeWire never reads; a key with no value, which it
//! passes by; a key of 1,024 bytes or more, which it passes by; a string
//! whose escapes decode to no UTF-8 or to a NUL, which C cuts.

use std::ops::Range;

/// A value of the file, with the bytes it is written in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value {
    /// Where it is written: its first byte and the byte past its last.
    pub at: Range<usize>,
    /// What it is.
    pub form: Form,
}

/// What a value is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Form {
    /// An object: its members in the order they are written, a key written
    /// twice twice.
    Object(Vec<Member>),
    /// An array: its values in order.
    Array(Vec<Value>),
    /// A string written in quotes, its escapes decoded.
    String(String),
    /// A word written without quotes, as written: `null`, `true`, `1.5`
    /// and any other.
    Word(String),
}

/// A member of an object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Its key, decoded where it is quoted.
    pub key: String,
    /// Its value.
    pub value: Value,
}

impl Value {
    /// The text of a string or a word; none for a container.
    #[must_use]
    pub fn text(&self) -> Option<&str> {
        match &self.form {
            Form::String(text) | Form::Word(text) => Some(text),
            Form::Object(_) | Form::Array(_) => None,
        }
    }

    /// The members of an object; none for anything else.
    #[must_use]
    pub fn members(&self) -> Option<&[Member]> {
        match &self.form {
            Form::Object(members) => Some(members),
            _ => None,
        }
    }

    /// The values of an array; none for anything else.
    #[must_use]
    pub fn values(&self) -> Option<&[Value]> {
        match &self.form {
            Form::Array(values) => Some(values),
            _ => None,
        }
    }

    /// The value of the last member of an object named `key`, as PipeWire
    /// takes a key written twice: the last wins.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.members()?
            .iter()
            .rev()
            .find(|member| member.key == key)
            .map(|member| &member.value)
    }
}

atomos_error::error! {
    /// Why a text is no SPA JSON.
    #[error("line {line}, column {column}: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error {
        /// The line, from 1.
        pub line: usize,
        /// The column, in bytes from 1.
        pub column: usize,
        /// What is wrong there.
        pub why: Refusal,
    }
}

atomos_error::error! {
    /// What is wrong, in the tokenizer's words where it refuses it
    /// (`json-core.h:355-370`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Refusal {
        /// `:` or `=` inside an array.
        #[error("Invalid array separator")]
        ArraySeparator,
        /// A separator or a container where a key belongs.
        #[error("Expected object key")]
        ObjectKey,
        /// An object closed, or the file ended, after a key.
        #[error("Expected object value")]
        ObjectValue,
        /// A container opened deeper than the tokenizer counts.
        #[error("Too deep nesting")]
        Nesting,
        /// `}` where an array is open.
        #[error("Expected array close bracket")]
        ArrayClose,
        /// `]` where an object is open.
        #[error("Expected object close brace")]
        ObjectClose,
        /// A closer with nothing open, or the file's end with something open.
        #[error("Mismatched bracket")]
        Mismatched,
        /// A backslash outside a string.
        #[error("Escape not allowed")]
        Escape,
        /// A byte the tokenizer reads in no token there.
        #[error("Character not allowed")]
        Character,
        /// A backslash in a string before a byte no escape begins with.
        #[error("Invalid escape")]
        InvalidEscape,
        /// The file ends inside a string.
        #[error("Unfinished string")]
        UnfinishedString,
        /// The file is an array, where a configuration is an object
        /// (`properties.c:222-226`: "Invalid object").
        #[error("Invalid object: the file is an array")]
        Array,
        /// Text after a braced file's closing brace, which PipeWire never reads.
        #[error("text after the closing brace, which PipeWire does not read")]
        Trailing,
        /// A key of 1,024 bytes or more, which PipeWire passes by.
        #[error("a key of 1024 bytes or more, which PipeWire passes by")]
        LongKey,
        /// A string whose escapes decode to no UTF-8 text.
        #[error("a string that decodes to no UTF-8 text")]
        Encoding,
        /// A string whose escapes decode to a NUL, at which PipeWire's C cuts it.
        #[error("a string that decodes to a NUL, where PipeWire would cut it")]
        Nul,
    }
}

/// The most containers open at once below the file's object: a value's own
/// bracket and 513 inside it (`json-core.h:174-179`, the configuration's
/// values measured by `spa_json_container_len`).
pub const MOST_DEPTH: usize = 514;

/// The longest key PipeWire's reader takes, in bytes as written, quotes
/// included (`properties.c:215`: a buffer of 1,024).
const LONGEST_KEY: usize = 1023;

/// `text`, read as a configuration file: its object.
///
/// # Errors
///
/// [`Error`]: the first byte the tokenizer refuses, or a file PipeWire would
/// read otherwise than it is written.
pub fn read(text: &[u8]) -> Result<Value, Error> {
    let mut reader = Reader { text, at: 0 };
    reader.blanks();
    let value = match reader.peek() {
        Some(b'{') => {
            let start = reader.at;
            reader.at += 1;
            let members = reader.object(1, true)?;
            let value = Value {
                at: start..reader.at,
                form: Form::Object(members),
            };
            reader.blanks();
            if reader.at < text.len() {
                return Err(reader.refused(Refusal::Trailing));
            }
            value
        }
        Some(b'[') => return Err(reader.refused(Refusal::Array)),
        _ => {
            let start = reader.at;
            let members = reader.object(0, false)?;
            Value {
                at: start..reader.at,
                form: Form::Object(members),
            }
        }
    };
    Ok(value)
}

/// What ends a word, besides a byte outside the printable ones.
fn ends_a_word(byte: u8) -> bool {
    matches!(
        byte,
        0 | b'\t' | b' ' | b'\r' | b'\n' | b'"' | b'#' | b':' | b',' | b'=' | b']' | b'}'
    )
}

/// A reader at a place of the text.
struct Reader<'a> {
    text: &'a [u8],
    at: usize,
}

/// A token where a value or a key may stand.
enum Token {
    /// A string or a word.
    Scalar(Value),
    /// `{` or `[`, not yet read past.
    Open,
    /// `}` or `]`.
    Close(u8),
    /// `:` or `=`.
    Separator,
    /// The text's end.
    End,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    /// The refusal `why` at the reader's place.
    fn refused(&self, why: Refusal) -> Error {
        self.refused_at(self.at, why)
    }

    /// The refusal `why` at the byte `at`, by its line and column.
    fn refused_at(&self, at: usize, why: Refusal) -> Error {
        let before = &self.text[..at.min(self.text.len())];
        let line = before.split(|byte| *byte == b'\n').count();
        let column = before
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(at + 1, |newline| at - newline);
        Error { line, column, why }
    }

    /// Past blanks, commas and comments.
    fn blanks(&mut self) {
        while let Some(byte) = self.peek() {
            match byte {
                0 | b'\t' | b' ' | b'\r' | b'\n' | b',' => self.at += 1,
                b'#' => {
                    while self
                        .peek()
                        .is_some_and(|byte| byte != b'\n' && byte != b'\r')
                    {
                        self.at += 1;
                    }
                }
                _ => break,
            }
        }
    }

    /// The next token, with the byte it begins at.
    fn token(&mut self) -> Result<(usize, Token), Error> {
        self.blanks();
        let at = self.at;
        let Some(byte) = self.peek() else {
            return Ok((at, Token::End));
        };
        let token = match byte {
            b'{' | b'[' => Ok(Token::Open),
            b'}' | b']' => {
                self.at += 1;
                Ok(Token::Close(byte))
            }
            b':' | b'=' => {
                self.at += 1;
                Ok(Token::Separator)
            }
            b'"' => self.string().map(Token::Scalar),
            b'\\' => Err(self.refused(Refusal::Escape)),
            32..=126 => self.word().map(Token::Scalar),
            _ => Err(self.refused(Refusal::Character)),
        };
        token.map(|token| (at, token))
    }

    /// A word, from its first byte to the byte that ends it.
    fn word(&mut self) -> Result<Value, Error> {
        let start = self.at;
        while let Some(byte) = self.peek() {
            if ends_a_word(byte) {
                break;
            }
            match byte {
                b'\\' => return Err(self.refused(Refusal::Escape)),
                32..=126 => self.at += 1,
                _ => return Err(self.refused(Refusal::Character)),
            }
        }
        let word = String::from_utf8_lossy(&self.text[start..self.at]).into_owned();
        Ok(Value {
            at: start..self.at,
            form: Form::Word(word),
        })
    }

    /// A string, from its opening quote past its closing one, decoded.
    fn string(&mut self) -> Result<Value, Error> {
        let start = self.at;
        self.at += 1;
        loop {
            let Some(byte) = self.peek() else {
                return Err(self.refused(Refusal::UnfinishedString));
            };
            match byte {
                b'"' => {
                    self.at += 1;
                    break;
                }
                b'\\' => {
                    self.at += 1;
                    match self.peek() {
                        None => return Err(self.refused(Refusal::UnfinishedString)),
                        Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' | b'u') => {
                            self.at += 1;
                        }
                        Some(_) => return Err(self.refused(Refusal::InvalidEscape)),
                    }
                }
                32..=127 => self.at += 1,
                0xC0..=0xF7 => {
                    let continuations = match byte {
                        0xC0..=0xDF => 1,
                        0xE0..=0xEF => 2,
                        _ => 3,
                    };
                    self.at += 1;
                    for _ in 0..continuations {
                        match self.peek() {
                            None => return Err(self.refused(Refusal::UnfinishedString)),
                            Some(0x80..=0xBF) => self.at += 1,
                            Some(_) => return Err(self.refused(Refusal::Character)),
                        }
                    }
                }
                _ => return Err(self.refused(Refusal::Character)),
            }
        }
        let decoded = decode(&self.text[start + 1..self.at - 1]);
        if decoded.contains(&0) {
            return Err(self.refused_at(start, Refusal::Nul));
        }
        let text =
            String::from_utf8(decoded).map_err(|_| self.refused_at(start, Refusal::Encoding))?;
        Ok(Value {
            at: start..self.at,
            form: Form::String(text),
        })
    }

    /// A container whose opener the reader is at, read past its closer.
    fn container(&mut self, depth: usize) -> Result<Value, Error> {
        let start = self.at;
        if depth > MOST_DEPTH {
            return Err(self.refused(Refusal::Nesting));
        }
        let opener = self.text[start];
        self.at += 1;
        let form = if opener == b'{' {
            Form::Object(self.object(depth, true)?)
        } else {
            Form::Array(self.array(depth)?)
        };
        Ok(Value {
            at: start..self.at,
            form,
        })
    }

    /// An object's members, up to and past its closing brace where it is
    /// `braced`, else to the text's end.
    fn object(&mut self, depth: usize, braced: bool) -> Result<Vec<Member>, Error> {
        let mut members = Vec::new();
        let mut key: Option<(usize, String)> = None;
        loop {
            let (at, token) = self.token()?;
            match token {
                Token::End => {
                    if braced {
                        return Err(self.refused(Refusal::Mismatched));
                    }
                    if key.is_some() {
                        return Err(self.refused(Refusal::ObjectValue));
                    }
                    return Ok(members);
                }
                Token::Close(b'}') if braced => {
                    if key.is_some() {
                        return Err(self.refused_at(at, Refusal::ObjectValue));
                    }
                    return Ok(members);
                }
                Token::Close(b'}') => return Err(self.refused_at(at, Refusal::Mismatched)),
                Token::Close(_) => return Err(self.refused_at(at, Refusal::ObjectClose)),
                Token::Separator if key.is_none() => {
                    return Err(self.refused_at(at, Refusal::ObjectKey));
                }
                Token::Separator => {}
                Token::Open => match key.take() {
                    Some((_, name)) => {
                        let value = self.container(depth + 1)?;
                        members.push(Member { key: name, value });
                    }
                    None => return Err(self.refused(Refusal::ObjectKey)),
                },
                Token::Scalar(value) => {
                    if let Some((_, name)) = key.take() {
                        members.push(Member { key: name, value });
                    } else {
                        if value.at.len() > LONGEST_KEY {
                            return Err(self.refused_at(value.at.start, Refusal::LongKey));
                        }
                        let name = value.text().unwrap_or_default().to_owned();
                        key = Some((value.at.start, name));
                    }
                }
            }
        }
    }

    /// An array's values, up to and past its closing bracket.
    fn array(&mut self, depth: usize) -> Result<Vec<Value>, Error> {
        let mut values = Vec::new();
        loop {
            let (at, token) = self.token()?;
            match token {
                Token::End => return Err(self.refused(Refusal::Mismatched)),
                Token::Close(b']') => return Ok(values),
                Token::Close(_) => return Err(self.refused_at(at, Refusal::ArrayClose)),
                Token::Separator => return Err(self.refused_at(at, Refusal::ArraySeparator)),
                Token::Open => values.push(self.container(depth + 1)?),
                Token::Scalar(value) => values.push(value),
            }
        }
    }
}

/// A string's bytes between its quotes, its escapes decoded as
/// `spa_json_parse_stringn` decodes them: `\uXXXX` as a UTF-16 unit, a pair
/// of surrogates as one character, a lone surrogate dropped, and `\u`
/// without four hexadecimal digits as the letter `u`.
fn decode(inside: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(inside.len());
    let mut at = 0;
    while at < inside.len() {
        let byte = inside[at];
        at += 1;
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        let escaped = inside[at];
        at += 1;
        match escaped {
            b'b' => out.push(0x08),
            b'f' => out.push(0x0C),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'u' => {
                let Some(unit) = hex4(&inside[at..]) else {
                    out.push(b'u');
                    continue;
                };
                at += 4;
                let point = if (0xD800..0xDC00).contains(&unit) {
                    let low = inside
                        .get(at..at + 2)
                        .filter(|marker| *marker == b"\\u")
                        .and_then(|_| hex4(&inside[at + 2..]))
                        .filter(|low| (0xDC00..0xE000).contains(low));
                    match low {
                        Some(low) => {
                            at += 6;
                            Some(0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00))
                        }
                        None => None,
                    }
                } else if (0xDC00..0xE000).contains(&unit) {
                    None
                } else {
                    Some(unit)
                };
                if let Some(character) = point.and_then(char::from_u32) {
                    let mut buffer = [0; 4];
                    out.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
                }
            }
            other => out.push(other),
        }
    }
    out
}

/// Four hexadecimal digits at the start of `text`, as a number.
fn hex4(text: &[u8]) -> Option<u32> {
    let digits = text.get(..4)?;
    let digits = std::str::from_utf8(digits).ok()?;
    if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(digits, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::{Error, Form, MOST_DEPTH, Refusal, Value, read};

    /// The members of a file, each key with its value's text, or its form's
    /// word for a container.
    fn pairs(text: &str) -> Vec<(String, String)> {
        let value = read(text.as_bytes()).expect("read");
        value
            .members()
            .expect("an object")
            .iter()
            .map(|member| {
                let shown = match &member.value.form {
                    Form::Object(_) => "{}".to_owned(),
                    Form::Array(values) => format!("[{}]", values.len()),
                    Form::String(text) => format!("\"{text}\""),
                    Form::Word(word) => word.clone(),
                };
                (member.key.clone(), shown)
            })
            .collect()
    }

    fn refused(text: &[u8]) -> (usize, usize, Refusal) {
        let Error { line, column, why } = read(text).expect_err("refused");
        (line, column, why)
    }

    /// Verifies: REQ-IMAGE-326. Technique: partition. Oracle: specification.
    /// A key and its value side by side or parted by `=` or `:`, commas as
    /// blanks, comments to the line's end, words without quotes that hold `[`
    /// and `{`, an object in braces or without them. Held to: PipeWire
    /// 1.6.12's `json-core.h:133-249`.
    #[test]
    fn pairs_are_read_however_spa_json_lets_them_be_written() {
        let read = pairs(
            "a = 1 b: \"two\" c 3, d = { x = y } # a comment\n e = [ 1, 2 3 ] f{ = g[ h := i",
        );
        let want: Vec<(String, String)> = [
            ("a", "1"),
            ("b", "\"two\""),
            ("c", "3"),
            ("d", "{}"),
            ("e", "[3]"),
            ("f{", "g["),
            ("h", "i"),
        ]
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect();
        assert_eq!(read, want);
        assert_eq!(
            pairs("{ a = 1 }\n# end\n"),
            [("a".to_owned(), "1".to_owned())]
        );
        assert_eq!(pairs(""), []);
        assert_eq!(pairs("# only a comment"), []);
        // A byte DEL is a string's, never a word's.
        assert_eq!(
            pairs("a = \"\x7f\""),
            [("a".to_owned(), "\"\x7f\"".to_owned())]
        );
    }

    /// Verifies: REQ-IMAGE-326. Technique: partition. Oracle: specification.
    /// A string's escapes decode as PipeWire decodes them: the seven of JSON,
    /// `\uXXXX` as UTF-16 with pairs joined, a lone surrogate dropped, `\u`
    /// without four digits the letter `u`. Held to: `json-core.h:533-594`.
    #[test]
    fn a_string_s_escapes_decode_as_pipewire_decodes_them() {
        let text = |written: &str| {
            let value = read(format!("a = \"{written}\"").as_bytes()).expect("read");
            value.get("a").and_then(Value::text).map(str::to_owned)
        };
        assert_eq!(
            text("\\\"\\\\\\/\\b\\f\\n\\r\\t").as_deref(),
            Some("\"\\/\u{8}\u{c}\n\r\t")
        );
        assert_eq!(
            text("\\u00e9\\ud83d\\ude00").as_deref(),
            Some("\u{e9}\u{1f600}")
        );
        assert_eq!(text("a\\ud83db").as_deref(), Some("ab"));
        assert_eq!(text("a\\ude00b").as_deref(), Some("ab"));
        assert_eq!(text("\\uzz").as_deref(), Some("uzz"));
        assert_eq!(text("\\u12g4").as_deref(), Some("u12g4"));
        assert_eq!(text("caf\u{e9}").as_deref(), Some("caf\u{e9}"));
        assert_eq!(
            text("\u{20ac}\u{1f600}").as_deref(),
            Some("\u{20ac}\u{1f600}")
        );
    }

    /// Verifies: REQ-IMAGE-326. Technique: partition. Oracle: specification.
    /// Every refusal of the tokenizer, each with its message and the line and
    /// column of the byte it is found at, a minimal input each, as PipeWire's
    /// own table names them. Held to: `json-core.h:355-370` and the places
    /// each is raised (`:139`, `:141`, `:162`, `:179`, `:189`, `:191`,
    /// `:194`, `:201`, `:218`, `:222`, `:243`, `:249`, `:274`, `:284`,
    /// `:294`, `:310`, `:315`, `:325`).
    #[test]
    fn every_refusal_of_the_tokenizer_is_said_where_it_is() {
        for (text, want) in [
            (&b"a = [:]"[..], (1, 6, Refusal::ArraySeparator)),
            (b"a = [b = c]", (1, 8, Refusal::ArraySeparator)),
            (b": a", (1, 1, Refusal::ObjectKey)),
            (b"= a", (1, 1, Refusal::ObjectKey)),
            (b"a 1 {}", (1, 5, Refusal::ObjectKey)),
            (b"a = { {} }", (1, 7, Refusal::ObjectKey)),
            (b"a = {b}", (1, 7, Refusal::ObjectValue)),
            (b"a = {b:}", (1, 8, Refusal::ObjectValue)),
            (b"a b c", (1, 6, Refusal::ObjectValue)),
            (b"a", (1, 2, Refusal::ObjectValue)),
            (b"a = [}", (1, 6, Refusal::ArrayClose)),
            (b"a = {]", (1, 6, Refusal::ObjectClose)),
            (b"]", (1, 1, Refusal::ObjectClose)),
            (b"}", (1, 1, Refusal::Mismatched)),
            (b"a = [", (1, 6, Refusal::Mismatched)),
            (b"{ a = 1", (1, 8, Refusal::Mismatched)),
            (b"\\", (1, 1, Refusal::Escape)),
            (b"a\\", (1, 2, Refusal::Escape)),
            (b"a = \x7f", (1, 5, Refusal::Character)),
            (b"a = \x0c", (1, 5, Refusal::Character)),
            (b"a = \xc3", (1, 5, Refusal::Character)),
            (b"a\x7f", (1, 2, Refusal::Character)),
            (b"a = \"\t\"", (1, 6, Refusal::Character)),
            (b"a = \"\x80\"", (1, 6, Refusal::Character)),
            (b"a = \"\xf8\"", (1, 6, Refusal::Character)),
            (b"a = \"\xc3a\"", (1, 7, Refusal::Character)),
            (b"a = \"\\q\"", (1, 7, Refusal::InvalidEscape)),
            (b"a = \"abc", (1, 9, Refusal::UnfinishedString)),
            (b"a = \"\\", (1, 7, Refusal::UnfinishedString)),
            (b"a = \"\xc3", (1, 7, Refusal::UnfinishedString)),
            (b"\n\n  b = ]", (3, 7, Refusal::ObjectClose)),
        ] {
            assert_eq!(refused(text), want, "{}", String::from_utf8_lossy(text));
        }
    }

    /// Verifies: REQ-IMAGE-326. Technique: partition. Oracle: specification.
    /// What PipeWire passes by without a word is refused, so that nothing is
    /// read otherwise than PipeWire reads it: text after a braced file's
    /// brace, an array for a file, a key of 1,024 bytes, a string that
    /// decodes to no text or to a NUL. Held to: `properties.c:215-226`,
    /// `json.h:144-155`.
    #[test]
    fn what_pipewire_passes_by_silently_is_refused() {
        assert_eq!(refused(b"{ a = 1 } b = 2").2, Refusal::Trailing);
        assert_eq!(refused(b"[ a ]").2, Refusal::Array);
        let long = format!("{} = 1", "k".repeat(1024));
        assert_eq!(refused(long.as_bytes()).2, Refusal::LongKey);
        assert!(read(format!("{} = 1", "k".repeat(1023)).as_bytes()).is_ok());
        assert_eq!(refused(b"a = \"\xc0\x80\"").2, Refusal::Encoding);
        assert_eq!(refused(b"a = \"\\u0000\"").2, Refusal::Nul);
    }

    /// Verifies: REQ-IMAGE-326. Technique: boundary. Oracle: specification.
    /// A value's own bracket and 513 inside it are read; one more is too
    /// deep. Held to: `json-core.h:172-180`.
    #[test]
    fn containers_nest_as_deep_as_the_tokenizer_counts_and_no_deeper() {
        let nested = |depth: usize| format!("a = {}{}", "[".repeat(depth), "]".repeat(depth));
        assert!(read(nested(MOST_DEPTH).as_bytes()).is_ok());
        assert_eq!(
            refused(nested(MOST_DEPTH + 1).as_bytes()).2,
            Refusal::Nesting
        );
    }

    /// Whether `value` and every value inside it lie within a text of
    /// `length` bytes.
    fn within(value: &Value, length: usize) -> bool {
        value.at.end <= length
            && match &value.form {
                Form::Object(members) => members.iter().all(|member| within(&member.value, length)),
                Form::Array(values) => values.iter().all(|value| within(value, length)),
                Form::String(_) | Form::Word(_) => true,
            }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-IMAGE-326. Technique: property. Oracle: invariant.
        /// Whatever the bytes, the reading ends, and what it reads lies inside
        /// the text: every value's bytes within it.
        #[test]
        fn every_text_reads_or_refuses_and_each_value_lies_within_it(
            text in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64),
        ) {
            if let Ok(value) = read(&text) {
                proptest::prop_assert!(within(&value, text.len()));
            }
        }
    }
}
