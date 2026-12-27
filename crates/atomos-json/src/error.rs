// SPDX-License-Identifier: Apache-2.0
//
// From serde_json 1.0.157's `src/error.rs` by Erick Tryzelaar and David
// Tolnay, under the MIT or Apache-2.0 licence; adopted and changed for
// atomos as roadmap M3.104 records.

//! What goes wrong reading or writing JSON: the error, its position and its
//! category.

use std::error;
use std::fmt::{self, Debug, Display};
use std::io;
use std::io::ErrorKind;
use std::str::FromStr;
use std::string::{String, ToString};

use atomos_text_location::Location;
use serde::{de, ser};

/// This type represents all possible errors that can occur when serializing or
/// deserializing JSON data.
pub struct Error {
    /// This `Box` allows us to keep the size of `Error` as small as possible. A
    /// larger `Error` type was substantially slower due to all the functions
    /// that pass around `Result<T, Error>`.
    inner: Box<ErrorImpl>,
}

impl Error {
    /// Where the error was detected: the place in the one place type of
    /// every text format atomos reads (CONTRIBUTING §6, rule C-REFUSALS-1),
    /// its line and its column counted from one -- the column in
    /// characters, as an editor counts them -- and the byte offset of the
    /// character it names; [`Location::UNKNOWN`] where the error has no
    /// place in a text, as one of a writer or of a value has none.
    ///
    /// The column is 0 where the error lies before a line's first
    /// character: at the end of an empty input, or right after a line
    /// feed, as a read from a stream that fails there.
    #[must_use]
    pub fn location(&self) -> Location {
        self.inner.at
    }

    /// One-based line number at which the error was detected, as
    /// [`Self::location`] says it; 0 where it has none.
    #[must_use]
    pub fn line(&self) -> usize {
        usize::try_from(self.inner.at.line()).unwrap_or(usize::MAX)
    }

    /// One-based column number at which the error was detected, in
    /// characters, as [`Self::location`] says it.
    ///
    /// The first character in the input and any characters immediately
    /// following a newline character are in column 1.
    ///
    /// Note that errors may occur in column 0, for example if a read from an
    /// I/O stream fails immediately following a previously read newline
    /// character.
    #[must_use]
    pub fn column(&self) -> usize {
        usize::try_from(self.inner.at.column()).unwrap_or(usize::MAX)
    }

    /// Categorizes the cause of this error.
    ///
    /// - `Category::Io` - failure to read or write bytes on an I/O stream
    /// - `Category::Syntax` - input that is not syntactically valid JSON
    /// - `Category::Data` - input data that is semantically incorrect
    /// - `Category::Eof` - unexpected end of the input data
    #[must_use]
    pub fn classify(&self) -> Category {
        match self.inner.code {
            ErrorCode::Message(_) => Category::Data,
            ErrorCode::Io(_) => Category::Io,
            ErrorCode::EofWhileParsingList
            | ErrorCode::EofWhileParsingObject
            | ErrorCode::EofWhileParsingString
            | ErrorCode::EofWhileParsingValue => Category::Eof,
            ErrorCode::ExpectedColon
            | ErrorCode::ExpectedListCommaOrEnd
            | ErrorCode::ExpectedObjectCommaOrEnd
            | ErrorCode::ExpectedSomeIdent
            | ErrorCode::ExpectedSomeValue
            | ErrorCode::ExpectedDoubleQuote
            | ErrorCode::InvalidEscape
            | ErrorCode::InvalidNumber
            | ErrorCode::NumberOutOfRange
            | ErrorCode::InvalidUnicodeCodePoint
            | ErrorCode::ControlCharacterWhileParsingString
            | ErrorCode::KeyMustBeAString
            | ErrorCode::ExpectedNumericKey
            | ErrorCode::FloatKeyMustBeFinite
            | ErrorCode::LoneLeadingSurrogateInHexEscape
            | ErrorCode::TrailingComma
            | ErrorCode::TrailingCharacters
            | ErrorCode::UnexpectedEndOfHexEscape
            | ErrorCode::RecursionLimitExceeded => Category::Syntax,
        }
    }

    /// What went wrong, in one of four wordings of atomos's, by the
    /// error's [`Category`] -- never what was read, which may be a secret
    /// (the coordinator's ruling of 2026-12-27, coretech-r5 Q1: the one JSON
    /// fault wording, here and nowhere else).
    #[must_use]
    pub fn fault(&self) -> &'static str {
        match self.classify() {
            Category::Data => "a value is not what the document holds there",
            Category::Eof => "it ends before it is whole",
            Category::Syntax => "it is no JSON",
            Category::Io => "it could not be read",
        }
    }
}

/// Categorizes the cause of a `atomos_json::Error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    /// The error was caused by a failure to read or write bytes on an I/O
    /// stream.
    Io,

    /// The error was caused by input that was not syntactically valid JSON.
    Syntax,

    /// The error was caused by input data that was semantically incorrect.
    ///
    /// For example, JSON containing a number is semantically incorrect when the
    /// type being deserialized into holds a String.
    Data,

    /// The error was caused by prematurely reaching the end of the input data.
    ///
    /// Callers that process streaming input may be interested in retrying the
    /// deserialization once more data is available.
    Eof,
}

impl From<Error> for io::Error {
    /// Convert a `atomos_json::Error` into an `io::Error`.
    ///
    /// JSON syntax and data errors are turned into `InvalidData` I/O errors.
    /// EOF errors are turned into `UnexpectedEof` I/O errors.
    ///
    /// ```
    /// use std::io;
    ///
    /// enum MyError {
    ///     Io(io::Error),
    ///     Json(atomos_json::Error),
    /// }
    ///
    /// impl From<atomos_json::Error> for MyError {
    ///     fn from(err: atomos_json::Error) -> MyError {
    ///         use atomos_json::Category;
    ///         match err.classify() {
    ///             Category::Io => {
    ///                 MyError::Io(err.into())
    ///             }
    ///             Category::Syntax | Category::Data | Category::Eof => {
    ///                 MyError::Json(err)
    ///             }
    ///         }
    ///     }
    /// }
    /// ```
    fn from(j: Error) -> Self {
        if let ErrorCode::Io(error) = j.inner.code {
            error
        } else {
            // An error of the category `Io` holds its `io::Error`, taken above.
            match j.classify() {
                Category::Io | Category::Syntax | Category::Data => {
                    io::Error::new(ErrorKind::InvalidData, j)
                }
                Category::Eof => io::Error::new(ErrorKind::UnexpectedEof, j),
            }
        }
    }
}

/// An error's cause and where it was detected: the reader's refusal, at its
/// place (`ci/text-readers.tsv`, a located reader).
struct ErrorImpl {
    /// What went wrong.
    code: ErrorCode,
    /// Where; [`Location::UNKNOWN`] where the error has no place in a text.
    at: Location,
}

/// What went wrong, without where: an error's cause.
pub(crate) enum ErrorCode {
    /// Catchall for syntax error messages
    Message(Box<str>),

    /// Some I/O error occurred while serializing or deserializing.
    Io(io::Error),

    /// EOF while parsing a list.
    EofWhileParsingList,

    /// EOF while parsing an object.
    EofWhileParsingObject,

    /// EOF while parsing a string.
    EofWhileParsingString,

    /// EOF while parsing a JSON value.
    EofWhileParsingValue,

    /// Expected this character to be a `':'`.
    ExpectedColon,

    /// Expected this character to be either a `','` or a `']'`.
    ExpectedListCommaOrEnd,

    /// Expected this character to be either a `','` or a `'}'`.
    ExpectedObjectCommaOrEnd,

    /// Expected to parse either a `true`, `false`, or a `null`.
    ExpectedSomeIdent,

    /// Expected this character to start a JSON value.
    ExpectedSomeValue,

    /// Expected this character to be a `"`.
    ExpectedDoubleQuote,

    /// Invalid hex escape code.
    InvalidEscape,

    /// Invalid number.
    InvalidNumber,

    /// Number is bigger than the maximum value of its type.
    NumberOutOfRange,

    /// Invalid unicode code point.
    InvalidUnicodeCodePoint,

    /// Control character found while parsing a string.
    ControlCharacterWhileParsingString,

    /// Object key is not a string.
    KeyMustBeAString,

    /// Contents of key were supposed to be a number.
    ExpectedNumericKey,

    /// Object key is a non-finite float value.
    FloatKeyMustBeFinite,

    /// Lone leading surrogate in hex escape.
    LoneLeadingSurrogateInHexEscape,

    /// JSON has a comma after the last value in an array or map.
    TrailingComma,

    /// JSON has non-whitespace trailing characters after the value.
    TrailingCharacters,

    /// Unexpected end of hex escape.
    UnexpectedEndOfHexEscape,

    /// Encountered nesting of JSON maps and arrays more than 128 layers deep.
    RecursionLimitExceeded,
}

impl Error {
    /// An error of `code` at `at` in the input, [`Location::UNKNOWN`] where
    /// it has no place in a text.
    #[cold]
    pub(crate) fn syntax(code: ErrorCode, at: Location) -> Self {
        Error {
            inner: Box::new(ErrorImpl { code, at }),
        }
    }

    /// An error of the category `Io`: `error`, a reader's or a writer's,
    /// at no position of the input.
    #[cold]
    pub(crate) fn io(error: io::Error) -> Self {
        Error {
            inner: Box::new(ErrorImpl {
                code: ErrorCode::Io(error),
                at: Location::UNKNOWN,
            }),
        }
    }

    /// The error, refused inside a string of a stream, moved back from the
    /// stream's count of bytes to characters: by the string's `continued`
    /// bytes that continue a character, and its offset by the `trailing`
    /// ones of the character read last, to that character's start. One
    /// refused at a line's start, after a line feed in the string, or with
    /// no place, stays.
    #[cold]
    pub(crate) fn within_string(mut self, continued: usize, trailing: usize) -> Self {
        let at = self.inner.at;
        if at.column() > 0 {
            self.inner.at = Location::new(
                at.line(),
                at.column()
                    .saturating_sub(u64::try_from(continued).unwrap_or(u64::MAX)),
                at.offset().saturating_sub(trailing),
            );
        }
        self
    }

    /// The error with the position `f` gives its cause, where it has none yet.
    #[cold]
    pub(crate) fn fix_position<F>(self, f: F) -> Self
    where
        F: FnOnce(ErrorCode) -> Error,
    {
        if self.inner.at.is_known() {
            self
        } else {
            f(self.inner.code)
        }
    }
}

impl Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            ErrorCode::Message(message) => f.write_str(message),
            ErrorCode::Io(error) => Display::fmt(error, f),
            ErrorCode::EofWhileParsingList => f.write_str("EOF while parsing a list"),
            ErrorCode::EofWhileParsingObject => f.write_str("EOF while parsing an object"),
            ErrorCode::EofWhileParsingString => f.write_str("EOF while parsing a string"),
            ErrorCode::EofWhileParsingValue => f.write_str("EOF while parsing a value"),
            ErrorCode::ExpectedColon => f.write_str("expected `:`"),
            ErrorCode::ExpectedListCommaOrEnd => f.write_str("expected `,` or `]`"),
            ErrorCode::ExpectedObjectCommaOrEnd => f.write_str("expected `,` or `}`"),
            ErrorCode::ExpectedSomeIdent => f.write_str("expected ident"),
            ErrorCode::ExpectedSomeValue => f.write_str("expected value"),
            ErrorCode::ExpectedDoubleQuote => f.write_str("expected `\"`"),
            ErrorCode::InvalidEscape => f.write_str("invalid escape"),
            ErrorCode::InvalidNumber => f.write_str("invalid number"),
            ErrorCode::NumberOutOfRange => f.write_str("number out of range"),
            ErrorCode::InvalidUnicodeCodePoint => f.write_str("invalid unicode code point"),
            ErrorCode::ControlCharacterWhileParsingString => {
                f.write_str("control character (\\u0000-\\u001F) found while parsing a string")
            }
            ErrorCode::KeyMustBeAString => f.write_str("key must be a string"),
            ErrorCode::ExpectedNumericKey => {
                f.write_str("invalid value: expected key to be a number in quotes")
            }
            ErrorCode::FloatKeyMustBeFinite => {
                f.write_str("float key must be finite (got NaN or +/-inf)")
            }
            ErrorCode::LoneLeadingSurrogateInHexEscape => {
                f.write_str("lone leading surrogate in hex escape")
            }
            ErrorCode::TrailingComma => f.write_str("trailing comma"),
            ErrorCode::TrailingCharacters => f.write_str("trailing characters"),
            ErrorCode::UnexpectedEndOfHexEscape => f.write_str("unexpected end of hex escape"),
            ErrorCode::RecursionLimitExceeded => f.write_str("recursion limit exceeded"),
        }
    }
}

impl serde::de::StdError for Error {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match &self.inner.code {
            ErrorCode::Io(error) => error.source(),
            _ => None,
        }
    }
}

impl Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        Display::fmt(&*self.inner, f)
    }
}

impl Display for ErrorImpl {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.at.is_known() {
            write!(
                f,
                "{} at line {} column {}",
                self.code,
                self.at.line(),
                self.at.column()
            )
        } else {
            Display::fmt(&self.code, f)
        }
    }
}

// Remove two layers of verbosity from the debug representation. Humans often
// end up seeing this representation because it is what unwrap() shows.
impl Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "Error({:?}, line: {}, column: {})",
            self.inner.code.to_string(),
            self.inner.at.line(),
            self.inner.at.column()
        )
    }
}

impl de::Error for Error {
    #[cold]
    fn custom<T: Display>(message: T) -> Error {
        make_error(message.to_string())
    }

    #[cold]
    fn invalid_type(unexp: de::Unexpected, exp: &dyn de::Expected) -> Self {
        Error::custom(format_args!(
            "invalid type: {}, expected {}",
            JsonUnexpected(unexp),
            exp,
        ))
    }

    #[cold]
    fn invalid_value(unexp: de::Unexpected, exp: &dyn de::Expected) -> Self {
        Error::custom(format_args!(
            "invalid value: {}, expected {}",
            JsonUnexpected(unexp),
            exp,
        ))
    }
}

impl ser::Error for Error {
    #[cold]
    fn custom<T: Display>(message: T) -> Error {
        make_error(message.to_string())
    }
}

struct JsonUnexpected<'a>(de::Unexpected<'a>);

impl Display for JsonUnexpected<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        match self.0 {
            de::Unexpected::Unit => formatter.write_str("null"),
            de::Unexpected::Float(value) => write!(
                formatter,
                "floating point `{}`",
                zmij::Buffer::new().format(value),
            ),
            unexp => Display::fmt(&unexp, formatter),
        }
    }
}

// Parse our own error message that looks like "{} at line {} column {}" to work
// around erased-serde round-tripping the error through de::Error::custom.
fn make_error(mut message: String) -> Error {
    // A place said back in a message has its line and column alone: no
    // byte offset came with it.
    let at = parse_line_col(&mut message).map_or(Location::UNKNOWN, |(line, column)| {
        Location::new(
            u64::try_from(line).unwrap_or(u64::MAX),
            u64::try_from(column).unwrap_or(u64::MAX),
            0,
        )
    });
    Error {
        inner: Box::new(ErrorImpl {
            code: ErrorCode::Message(message.into_boxed_str()),
            at,
        }),
    }
}

fn parse_line_col(message: &mut String) -> Option<(usize, usize)> {
    let start_of_suffix = message.rfind(" at line ")?;

    // Find start and end of line number.
    let start_of_line = start_of_suffix + " at line ".len();
    let mut end_of_line = start_of_line;
    while starts_with_digit(&message[end_of_line..]) {
        end_of_line += 1;
    }

    if !message[end_of_line..].starts_with(" column ") {
        return None;
    }

    // Find start and end of column number.
    let start_of_column = end_of_line + " column ".len();
    let mut end_of_column = start_of_column;
    while starts_with_digit(&message[end_of_column..]) {
        end_of_column += 1;
    }

    if end_of_column < message.len() {
        return None;
    }

    // Parse numbers.
    let Ok(line) = usize::from_str(&message[start_of_line..end_of_line]) else {
        return None;
    };
    let Ok(column) = usize::from_str(&message[start_of_column..end_of_column]) else {
        return None;
    };

    message.truncate(start_of_suffix);
    Some((line, column))
}

fn starts_with_digit(slice: &str) -> bool {
    match slice.as_bytes().first() {
        None => false,
        Some(&byte) => byte.is_ascii_digit(),
    }
}
