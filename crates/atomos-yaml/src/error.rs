// SPDX-License-Identifier: Apache-2.0

//! Why a text was refused, where, in the words of the file rather than of
//! YAML's grammar or of the program reading it.
//!
//! An error's words never quote a value: any value may be a secret written
//! where a reference belongs, and an error goes to terminals, logs and
//! screenshots (CONTRIBUTING.md §6, rules C-REFUSALS-1 and C-SECRET-1). It
//! names what was typed only where that is one of the short words other
//! readers of YAML misread, and says the place and the field. The line
//! itself is shown by whoever shows the refusal, every value in it masked
//! ([`crate::excerpt`]). A value a type refuses -- a number, a truth value,
//! text -- is said by its kind, as atomos-json says it ([`ValueKind`]); a
//! word none of a choice's, a key none of a table's and a key written twice
//! are not repeated: the error keeps an unknown key for its caller
//! ([`Key`]), and its text says the keys the table takes, or the two lines.

use std::fmt;

use atomos_text_location::{Location, ValueKind};

use crate::elsewhere::{Elsewhere, Other, Versions};

/// The most bytes a text may hold: as much as the template engine renders a
/// configuration to (decision 0021), and far past any file atomos reads.
pub const MOST_BYTES: usize = 16 * 1024 * 1024;

/// How deep lists and tables may be nested in one another: ten times the
/// deepest configuration atomos has, and short of a stack that runs out.
pub const MOST_DEPTH: usize = 64;

/// The most values a text may hold, every scalar, list, table and comment
/// counted: ten times the template's bound on what a configuration prints (decision
/// 0021), and a bound on what reading a text can hold in memory.
pub const MOST_VALUES: usize = 1_000_000;

/// The most characters a key may have, as YAML bounds a key on its line.
pub const LONGEST_KEY: usize = 1024;

/// The longest word a refusal names back where it is a value -- a word
/// another reader of YAML takes for a number or a truth value: past it, the
/// text may be a secret pasted in the wrong place, and it is said by its
/// kind alone.
pub const LONGEST_NAMED_WORD: usize = 8;

/// A text refused, and where.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("{location}: {kind}")]
pub struct Error {
    location: Location,
    /// Boxed, so that every `Result` the reader returns stays small.
    kind: Box<Kind>,
    field: String,
    key: Option<Location>,
}

impl Error {
    /// A refusal of `kind` at `location`.
    #[must_use]
    pub fn new(location: Location, kind: Kind) -> Self {
        Self {
            location,
            kind: Box::new(kind),
            field: String::new(),
            key: None,
        }
    }

    /// Where the key is written whose value was refused, where the value
    /// is an entry's: what a refusal of the key itself, rather than of
    /// what is written under it, is said at.
    #[must_use]
    pub const fn key(&self) -> Option<Location> {
        self.key
    }

    /// The refusal of the value of the key at `key`.
    #[must_use]
    pub(crate) const fn with_key(mut self, key: Option<Location>) -> Self {
        self.key = key;
        self
    }

    /// The path of the field it is at, as the configuration names a field
    /// ([`crate::document::field`]): `networks.pppoe.password`; empty at the
    /// text's root, and where the refusal is the grammar's, before any
    /// field is known.
    #[must_use]
    pub fn field(&self) -> &str {
        &self.field
    }

    /// The refusal at the field `field`.
    #[must_use]
    pub(crate) fn at_field(mut self, field: String) -> Self {
        self.field = field;
        self
    }

    /// Where the text was refused; [`Location::UNKNOWN`] where a value
    /// refused itself before it was placed, which a read never returns.
    #[must_use]
    pub const fn location(&self) -> Location {
        self.location
    }

    /// Why, without the place: what a caller says after the file's name and
    /// the place, in its own form.
    #[must_use]
    pub fn kind(&self) -> &Kind {
        &self.kind
    }

    /// The refusal placed at `location`, unless it has a place already: a
    /// value refuses itself without one, and the reader places it at the
    /// value.
    pub(crate) const fn placed(mut self, location: Location) -> Self {
        if !self.location.is_known() {
            self.location = location;
        }
        self
    }

    /// A refusal of `kind` without its place yet.
    pub(crate) fn unplaced(kind: Kind) -> Self {
        Self::new(Location::UNKNOWN, kind)
    }
}

impl serde::de::Error for Error {
    /// A type's refusal: whole, where the type handed it through
    /// [`crate::refuse`]; else its text.
    fn custom<T: fmt::Display>(message: T) -> Self {
        Self::unplaced(crate::refused::taken().map_or_else(
            || Kind::Custom(message.to_string()),
            |refused| Kind::Refused(Box::new(refused)),
        ))
    }

    fn invalid_type(found: serde::de::Unexpected<'_>, expected: &dyn serde::de::Expected) -> Self {
        Self::unplaced(Kind::Invalid {
            found: ValueKind::of(&found),
            expected: expected.to_string(),
        })
    }

    fn invalid_value(found: serde::de::Unexpected<'_>, expected: &dyn serde::de::Expected) -> Self {
        Self::unplaced(Kind::Invalid {
            found: ValueKind::of(&found),
            expected: expected.to_string(),
        })
    }

    fn invalid_length(length: usize, expected: &dyn serde::de::Expected) -> Self {
        Self::unplaced(Kind::Length {
            length,
            expected: expected.to_string(),
        })
    }

    fn unknown_variant(variant: &str, expected: &'static [&'static str]) -> Self {
        Self::unplaced(Kind::UnknownVariant {
            expected,
            nearest: crate::near::nearest(variant, expected.iter().copied()),
        })
    }

    fn unknown_field(field: &str, expected: &'static [&'static str]) -> Self {
        Self::unplaced(Kind::UnknownField {
            field: Key::new(field),
            expected,
        })
    }

    fn missing_field(field: &'static str) -> Self {
        Self::unplaced(Kind::MissingField(field))
    }

    fn duplicate_field(field: &'static str) -> Self {
        Self::unplaced(Kind::DuplicateField(field))
    }
}

/// Every refusal one reading said of a text: one at least, in the order of
/// the text ([`crate::document::Document::read_every`]).
#[derive(Debug, Clone, PartialEq)]
pub struct Refusals {
    first: Error,
    rest: Vec<Error>,
}

impl Refusals {
    /// `first`, and the refusals after it.
    pub(crate) fn of(first: Error, mut rest: Vec<Error>) -> Self {
        // Refusals at one place stay in the order they were found in: a
        // key nobody knows before the field missing beside it.
        rest.insert(0, first);
        rest.sort_by_key(|refused| refused.location().offset());
        let first = rest.remove(0);
        Self { first, rest }
    }

    /// The first, in the order of the text.
    #[must_use]
    pub const fn first(&self) -> &Error {
        &self.first
    }

    /// Each, in the order of the text.
    pub fn iter(&self) -> impl Iterator<Item = &Error> {
        std::iter::once(&self.first).chain(&self.rest)
    }

    /// How many: one at least.
    #[must_use]
    pub const fn len(&self) -> usize {
        1 + self.rest.len()
    }

    /// Never: a reading refused says one at least.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }
}

impl IntoIterator for Refusals {
    type Item = Error;
    type IntoIter = std::iter::Chain<std::iter::Once<Error>, std::vec::IntoIter<Error>>;

    fn into_iter(self) -> Self::IntoIter {
        std::iter::once(self.first).chain(self.rest)
    }
}

/// A key as the reader read it where the table takes none of its name:
/// kept for a caller that knows the file's keys and names them, and said by
/// neither the error's text nor its `Debug`, since it may be anything a
/// person typed -- a secret pasted on a line of its own among them.
#[derive(Clone, PartialEq, Eq)]
pub struct Key(String);

impl Key {
    /// A key as written: what a caller's own test hands the reader's
    /// refusal it reads.
    #[must_use]
    pub fn new(key: impl Into<String>) -> Self {
        Self(key.into())
    }

    /// The key, as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Key(..)")
    }
}

/// Why a text was refused.
#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    /// Longer than [`MOST_BYTES`].
    TooLarge,
    /// Nested past [`MOST_DEPTH`].
    TooDeep,
    /// More values and comments than [`MOST_VALUES`].
    TooMany,
    /// A key longer than [`LONGEST_KEY`] characters.
    KeyTooLong,
    /// A carriage return, which ends no line atomos reads.
    CarriageReturn,
    /// A character no YAML file may hold as it is.
    Character(char),
    /// A tab where YAML indents, or where atomos counts columns.
    Tab,
    /// A construct of YAML that atomos's subset leaves out.
    Unsupported(Construct),
    /// An indicator that begins no value.
    Indicator(char),
    /// A quote or a bracket never closed: refused where it opens.
    Unclosed(char),
    /// A closing bracket that closes nothing open, or another than the one
    /// open.
    Unopened(char),
    /// In a list or a table in brackets, something other than a `,` or the
    /// closing bracket after an entry.
    Separator(char),
    /// A `,` with no entry before it, in brackets.
    EmptyEntry,
    /// An escape in double quotes that YAML does not have.
    Escape,
    /// A block scalar's header with more than its indicators and a comment.
    BlockHeader,
    /// A block scalar whose leading blank lines are indented deeper than its
    /// first line of text.
    BlockIndentation,
    /// A `#` right after a value, which YAML reads as part of no comment.
    CommentAgainstValue,
    /// Text after a complete value on its line.
    AfterValue,
    /// A line among `key: value` lines that is no `key: value`.
    NotAnEntry,
    /// A list item among `key: value` lines.
    ItemAmongEntries,
    /// A `key: value` after a key, on its line.
    EntryAfterKey,
    /// A list item after a key, on its line.
    ItemAfterKey,
    /// A key with nothing before its `:`.
    NoKey,
    /// A plain key inside braces whose `:` has a bracket or a `,` right
    /// after it, which readers of YAML read three ways.
    UnspacedColon,
    /// A line indented deeper than a complete value above it, or as no line
    /// above it.
    Indentation,
    /// A line inside brackets indented no deeper than the block around
    /// them.
    FlowIndentation,
    /// A second value after the one a text holds.
    SecondValue,
    /// A plain word YAML 1.1 or 1.2 reads as another kind than text, where
    /// a value of any kind goes (Q-525): named where it is no longer than
    /// [`LONGEST_NAMED_WORD`] characters.
    ReadOtherwise {
        /// The word, where it is short enough to name.
        word: Option<String>,
        /// What the other readers take it for.
        elsewhere: Elsewhere,
    },
    /// A key written twice in one table: said by its two lines, never by
    /// the key, which may be anything a person typed.
    DuplicateKey {
        /// Where it was first written.
        first: Location,
    },
    /// A null where a value is needed.
    NoValue,
    /// A value of another shape than the field takes.
    Mismatch {
        /// What the field takes.
        expected: Expected,
        /// What was written.
        found: Found,
    },
    /// A type refused what it was handed: what it was, and what the type
    /// says it takes.
    Invalid {
        /// What it was, by its kind alone: it may be anything a person
        /// typed.
        found: ValueKind,
        /// What the type takes, in its own words.
        expected: String,
    },
    /// A list of the wrong length.
    Length {
        /// How long it was.
        length: usize,
        /// What the type takes.
        expected: String,
    },
    /// A key no field of the table has: said by the fields the table
    /// has, never by the key, which may be anything a person typed.
    UnknownField {
        /// The key, for a caller that knows the file's keys to name it
        /// (the configuration's refusal, which offers the nearest); never
        /// said by this error's own text.
        field: Key,
        /// The fields the table has.
        expected: &'static [&'static str],
    },
    /// A word that is none of a choice's, not repeated: it is a value, and
    /// may be anything a person typed.
    UnknownVariant {
        /// The choice's words.
        expected: &'static [&'static str],
        /// Those of them nearest the word written ([`crate::near`]): what
        /// it was probably meant to be, which names nothing of the word.
        nearest: Vec<&'static str>,
    },
    /// A field the table needs, not written.
    MissingField(&'static str),
    /// A field written twice, under two of its names.
    DuplicateField(&'static str),
    /// A type's own refusal, in its words.
    Custom(String),
    /// A type's own refusal, its parts each as the type said them
    /// ([`crate::refuse`]).
    Refused(Box<crate::Refused>),
}

impl Kind {
    /// What to write instead, where the reader knows it: a word of the
    /// choice near the one written, or the truth values. A key nobody knows
    /// is the caller's to suggest for, which knows the keys a block no
    /// longer takes.
    #[must_use]
    pub fn help(&self) -> Option<String> {
        match self {
            Self::UnknownVariant { nearest, .. } if !nearest.is_empty() => {
                Some(format!("did you mean {}?", crate::near::either(nearest)))
            }
            Self::Mismatch {
                expected: Expected::Boolean,
                found: Found::Shaped(_),
            } => Some("write `true` or `false`, without quotes".to_owned()),
            Self::Refused(refused) => Some(refused.help.clone()),
            _ => None,
        }
    }
}

impl fmt::Display for Kind {
    #[expect(
        clippy::too_many_lines,
        reason = "a table of what each kind of refusal says, one arm each"
    )]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(
                formatter,
                "the text is longer than {}, which no file atomos reads comes near",
                atomos_quantity_notation::Memory(u64::try_from(MOST_BYTES).unwrap_or(u64::MAX))
                    .written(&atomos_quantity_notation::Notation::ENGLISH)
            ),
            Self::TooDeep => write!(
                formatter,
                "lists and tables nested more than {MOST_DEPTH} deep, which no file atomos reads \
                 comes near"
            ),
            Self::TooMany => write!(
                formatter,
                "more than {MOST_VALUES} values and comments, which no file atomos reads comes \
                 near"
            ),
            Self::KeyTooLong => write!(
                formatter,
                "a key longer than {LONGEST_KEY} characters, more than YAML reads as a key"
            ),
            Self::CarriageReturn => formatter.write_str(
                "a carriage return: atomos reads lines that end with a line feed alone, as \
                 Unix writes them -- save the file with Unix line endings",
            ),
            Self::Character(character) => write!(
                formatter,
                "the character U+{:04X}, which a YAML file cannot hold as it is: write it as an \
                 escape inside double quotes",
                u32::from(*character)
            ),
            Self::Tab => {
                formatter.write_str("a tab where YAML counts the indentation: indent with spaces")
            }
            Self::Unsupported(construct) => construct.fmt(formatter),
            Self::Indicator(indicator) => write!(
                formatter,
                "`{indicator}` begins no value: put the text in quotes"
            ),
            Self::Unclosed(opening) => write!(formatter, "a `{opening}` that is never closed"),
            Self::Unopened(bracket) => {
                write!(formatter, "a `{bracket}` that closes no bracket open here")
            }
            Self::Separator(closing) => write!(
                formatter,
                "expected a `,` or a `{closing}` after the entry here"
            ),
            Self::EmptyEntry => formatter.write_str("a `,` with no entry before it"),
            Self::Escape => formatter.write_str(
                "an escape YAML does not have: a backslash in double quotes begins one of \
                 \\\\ \\\" \\/ \\0 \\a \\b \\t \\n \\v \\f \\r \\e \\N \\_ \\L \\P, \\x with two \
                 hexadecimal digits, \\u with four or \\U with eight -- write a backslash as \\\\",
            ),
            Self::BlockHeader => formatter.write_str(
                "a block scalar's header holds `|`, then at most a `+` or `-` and an \
                 indentation from 1 to 9, then a comment if any",
            ),
            Self::BlockIndentation => formatter.write_str(
                "a line of spaces before the block's first line of text that is longer than \
                 that line's indentation: give the block its indentation -- `|2` -- or take \
                 the spaces out",
            ),
            Self::CommentAgainstValue => formatter.write_str(
                "a `#` right after a value: a comment stands apart from it, after a space",
            ),
            Self::AfterValue => formatter.write_str(
                "more after a complete value on its line: a value is one word, one quoted text, \
                 or one list or table in brackets",
            ),
            Self::NotAnEntry => {
                formatter.write_str("expected a `key: value` line here, like the lines above it")
            }
            Self::ItemAmongEntries => formatter.write_str(
                "a list item among `key: value` lines: indent the list under the key it belongs \
                 to",
            ),
            Self::EntryAfterKey => formatter.write_str(
                "a `key: value` after a key on its line: put it on the next line, indented under \
                 the key, or in braces -- `{key: value}`",
            ),
            Self::ItemAfterKey => formatter.write_str(
                "a list item after a key on its line: start the list on the next line, or write \
                 it in brackets -- `[a, b]`",
            ),
            Self::NoKey => formatter.write_str("a `:` with no key before it"),
            Self::UnspacedColon => formatter.write_str(
                "a `:` after a key with no space after it, which readers of YAML read three \
                 ways: write a space after it -- `key: value`",
            ),
            Self::Indentation => formatter.write_str(
                "a line indented deeper than the value above it, or as no line above it: indent \
                 a key under the key it belongs to, and a list item under its key",
            ),
            Self::FlowIndentation => formatter.write_str(
                "a line inside brackets indented no deeper than the key or the dash the \
                 brackets belong to: indent it deeper, with spaces",
            ),
            Self::SecondValue => formatter.write_str(
                "a second value after the one the file holds: a file is one value -- `key: \
                 value` lines, a list, or a single value",
            ),
            Self::ReadOtherwise { word, elsewhere } => {
                let readers = match elsewhere.versions {
                    Versions::Yaml11 => "YAML 1.1 reads",
                    Versions::Yaml12 => "YAML 1.2 reads",
                    Versions::Both => "YAML 1.1 and 1.2 read",
                };
                let other = match elsewhere.other {
                    Other::Truth => "a truth value",
                    Other::Null => "no value",
                    Other::Number => "a number",
                    Other::Date => "a date",
                };
                match word {
                    Some(word) => write!(
                        formatter,
                        "`{word}` is text to atomos, but {readers} it as {other}: where a value \
                         of any kind goes, write it in quotes -- \"{word}\""
                    ),
                    None => write!(
                        formatter,
                        "text that {readers} as {other}: where a value of any kind goes, write \
                         it in quotes"
                    ),
                }
            }
            Self::DuplicateKey { first } => write!(
                formatter,
                "a key is written twice in one table, first on line {}",
                first.line()
            ),
            Self::NoValue => formatter.write_str(
                "expected a value here, and found none: nothing written, `~` and `null` all mean \
                 no value",
            ),
            Self::Mismatch { expected, found } => match found {
                Found::Shaped(shape) => {
                    write!(formatter, "expected {expected} here, and found {shape}")
                }
                Found::Word(trap) => write!(formatter, "expected {expected} here; {trap}"),
            },
            Self::Invalid { found, expected } => {
                write!(formatter, "expected {expected} here, and found {found}")
            }
            Self::Length { length, expected } => {
                write!(formatter, "a list of {length}, where {expected} goes")
            }
            Self::UnknownField { field: _, expected } => {
                if expected.is_empty() {
                    formatter.write_str("an unknown field where the table takes none")
                } else {
                    write!(
                        formatter,
                        "expected one of {} here, and found an unknown field",
                        expected.join(", ")
                    )
                }
            }
            Self::UnknownVariant { expected, .. } => {
                if expected.is_empty() {
                    formatter.write_str("a word where there are no words to choose from")
                } else {
                    write!(
                        formatter,
                        "expected one of {} here, and found another word",
                        expected.join(", ")
                    )
                }
            }
            Self::MissingField(field) => write!(formatter, "missing field `{field}`"),
            Self::DuplicateField(field) => write!(formatter, "duplicate field `{field}`"),
            Self::Custom(message) => formatter.write_str(message),
            Self::Refused(refused) => formatter.write_str(&refused.problem),
        }
    }
}

/// A construct of YAML that atomos's subset leaves out, each for its reason
/// ([the design](../../../docs/decisions/0126-atomos-yaml.md)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Construct {
    /// `&name`.
    Anchor,
    /// `*name`.
    Alias,
    /// `!tag`.
    Tag,
    /// `%YAML` and `%TAG`.
    Directive,
    /// `---` and `...`.
    DocumentMarker,
    /// `? key`.
    ExplicitKey,
    /// `>`.
    Folded,
    /// A plain value continued on the next line.
    PlainOverLines,
    /// A quoted value continued on the next line.
    QuotedOverLines,
    /// A key over several lines.
    KeyOverLines,
    /// A list or a table as a key.
    CollectionKey,
    /// `[key: value]`.
    PairInList,
    /// `{key}`, a key in braces without its `:`.
    KeyWithoutColon,
    /// A block scalar or a block list inside brackets.
    BlockInFlow,
}

impl fmt::Display for Construct {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Anchor => {
                "an anchor (`&`): atomos's YAML has no anchors and aliases -- write the value \
                 where it is used"
            }
            Self::Alias => {
                "an alias (`*`): atomos's YAML has no anchors and aliases -- write the value \
                 where it is used"
            }
            Self::Tag => {
                "a tag (`!`): atomos's YAML has no tags -- the field says what its value is"
            }
            Self::Directive => {
                "a directive (`%`): atomos reads one version of YAML, and a file says nothing \
                 of it"
            }
            Self::DocumentMarker => {
                "a document marker (`---` or `...`): a file is one document, with nothing \
                 before or after it"
            }
            Self::ExplicitKey => {
                "an explicit key (`? `): write the key on its line -- `key: value`"
            }
            Self::Folded => {
                "a folded block scalar (`>`): write text over several lines as a literal one \
                 (`|`), which keeps every line as written"
            }
            Self::PlainOverLines => {
                "a value continued on the next line: write it on one line, in quotes where it \
                 holds `: ` or ` #`, or as a literal block (`|`) over several"
            }
            Self::QuotedOverLines => {
                "a quoted value over several lines: close the quote on its line, or write the \
                 text as a literal block (`|`)"
            }
            Self::KeyOverLines => "a key over several lines: a key is written on its line",
            Self::CollectionKey => {
                "a list or a table as a key: a key is one word or one quoted text"
            }
            Self::PairInList => {
                "a `key: value` inside a list's brackets: write it in braces -- `[{key: value}]`"
            }
            Self::KeyWithoutColon => {
                "a key in braces without `: ` after it: write `{key: value}`, a space after the \
                 colon, and `~` for no value"
            }
            Self::BlockInFlow => {
                "a block scalar or a list item inside brackets: inside brackets, a value is one \
                 word, one quoted text, or one list or table in brackets"
            }
        })
    }
}

/// What a field takes, for a refusal to say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expected {
    /// A table: `key: value` lines, or braces.
    Mapping,
    /// A list.
    Sequence,
    /// One value: a word, a number, quoted text.
    Scalar,
    /// `true` or `false`.
    Boolean,
    /// A whole number between two bounds.
    Integer {
        /// The least it may be.
        least: i128,
        /// The most it may be.
        most: u128,
    },
    /// A number.
    Number,
    /// One character.
    Character,
    /// One of a choice's words, or a `word: value` for one that carries a
    /// value.
    Variant,
}

impl fmt::Display for Expected {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mapping => formatter.write_str("`key: value` lines"),
            Self::Sequence => formatter.write_str("a list"),
            Self::Scalar => formatter.write_str("a single value"),
            Self::Boolean => formatter.write_str("true or false"),
            Self::Integer { least, most } => {
                write!(formatter, "a whole number from {least} to {most}")
            }
            Self::Number => formatter.write_str("a number"),
            Self::Character => formatter.write_str("one character"),
            Self::Variant => formatter.write_str("one of the field's words"),
        }
    }
}

/// What was written where a field takes another shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// A value of its kind: said by its shape alone.
    Shaped(Shape),
    /// A word other YAML readers take for something it is not, said as such.
    Word(Trap),
}

/// The shape of what was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// `key: value` lines, or braces.
    Mapping,
    /// A list.
    Sequence,
    /// Text, plain or quoted.
    Text,
    /// Text in quotes, where the field takes a word written bare.
    Quoted,
    /// A number.
    Number,
    /// `true` or `false`.
    Boolean,
    /// A number past the field's bounds.
    OutOfRange,
    /// A number other than zero nearer zero than the field's type holds.
    NearerZero,
}

impl fmt::Display for Shape {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Mapping => "`key: value` lines",
            Self::Sequence => "a list",
            Self::Text => "text",
            Self::Quoted => "text in quotes, which is text whatever it says: write it without them",
            Self::Number => "a number",
            Self::Boolean => "true or false",
            Self::OutOfRange => "a number past those bounds",
            Self::NearerZero => "a number nearer zero than a float holds, which would read as zero",
        })
    }
}

/// A plain word another reader of YAML -- YAML 1.1, or a reader that
/// guesses -- takes for a number or a truth value where atomos reads text,
/// said so that the person sees why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trap {
    /// `yes`, `no`, `on`, `off`, `True` and their kind: a truth value in
    /// YAML 1.1, text in YAML 1.2.
    Truth(String),
    /// `0x1f`, `0o17`, `017`, `+5`, `1_000`, `.5`: a number to some
    /// readers, where a number goes -- a whole one if `whole`.
    Number {
        /// The word, as written.
        word: String,
        /// Whether the field takes whole numbers alone.
        whole: bool,
    },
}

impl fmt::Display for Trap {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truth(word) => write!(
                formatter,
                "`{word}` is text in YAML 1.2, which atomos reads, though YAML 1.1 took it for \
                 a truth value: write true or false"
            ),
            Self::Number { word, whole: true } => write!(
                formatter,
                "`{word}` is text in the YAML atomos reads: write a whole number in decimal \
                 digits, with `-` before it alone where it is negative, and no `+`, leading \
                 nought or separator"
            ),
            Self::Number { word, whole: false } => write!(
                formatter,
                "`{word}` is text in the YAML atomos reads: write a number as JSON does, in \
                 decimal digits with one before any point -- `0.5`, `-2`, `1e3` -- and no `+`, \
                 leading nought or separator"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_text_location::Location;
    use serde::de::Error as _;

    use super::{Construct, Error, Expected, Found, Kind, Shape, Trap};

    #[test]
    fn an_error_says_its_place_before_its_reason() {
        let error = Error::new(Location::new(3, 5, 20), Kind::NoKey);
        assert_eq!(
            error.to_string(),
            "line 3, column 5: a `:` with no key before it"
        );
        assert_eq!(error.location().line(), 3);
        assert_eq!(error.kind(), &Kind::NoKey);
    }

    #[test]
    fn a_placed_error_keeps_its_first_place() {
        let error = Error::unplaced(Kind::NoValue)
            .placed(Location::new(2, 1, 4))
            .placed(Location::new(9, 9, 99));
        assert_eq!(error.location(), Location::new(2, 1, 4));
    }

    #[test]
    fn a_word_other_readers_type_says_which_read_it_as_what() {
        use crate::elsewhere::{Elsewhere, Other, Versions};
        let said = |word: Option<&str>, other, versions| {
            Kind::ReadOtherwise {
                word: word.map(str::to_owned),
                elsewhere: Elsewhere { other, versions },
            }
            .to_string()
        };
        assert_eq!(
            said(Some("y"), Other::Truth, Versions::Yaml11),
            "`y` is text to atomos, but YAML 1.1 reads it as a truth value: where a value of \
             any kind goes, write it in quotes -- \"y\""
        );
        assert_eq!(
            said(Some("Null"), Other::Null, Versions::Both),
            "`Null` is text to atomos, but YAML 1.1 and 1.2 read it as no value: where a value \
             of any kind goes, write it in quotes -- \"Null\""
        );
        assert_eq!(
            said(None, Other::Number, Versions::Yaml12),
            "text that YAML 1.2 reads as a number: where a value of any kind goes, write it in \
             quotes"
        );
        assert_eq!(
            said(None, Other::Date, Versions::Yaml11),
            "text that YAML 1.1 reads as a date: where a value of any kind goes, write it in \
             quotes"
        );
    }

    #[test]
    fn serde_s_refusals_are_said_in_the_file_s_terms() {
        let said = |error: Error| error.kind().to_string();
        let unknown = Error::unknown_field("hunter2", &["hostname", "domain"]);
        assert_eq!(
            said(unknown.clone()),
            "expected one of hostname, domain here, and found an unknown field"
        );
        // The key stays with the error for a caller that names keys, and
        // neither its text nor its `Debug` says it.
        assert!(
            matches!(unknown.kind(), Kind::UnknownField { field, .. } if field.as_str() == "hunter2")
        );
        assert!(!format!("{unknown:?}").contains("hunter2"), "{unknown:?}");
        assert_eq!(
            said(Error::unknown_field("x", &[])),
            "an unknown field where the table takes none"
        );
        assert_eq!(
            said(Error::unknown_variant(
                "gateway",
                &["participant", "provider"]
            )),
            "expected one of participant, provider here, and found another word"
        );
        assert_eq!(
            said(Error::unknown_variant("x", &[])),
            "a word where there are no words to choose from"
        );
        assert_eq!(said(Error::missing_field("name")), "missing field `name`");
        assert_eq!(
            said(Error::duplicate_field("name")),
            "duplicate field `name`"
        );
        assert_eq!(said(Error::custom("a reason")), "a reason");
        assert_eq!(
            said(Error::invalid_type(
                serde::de::Unexpected::Str("hunter2"),
                &"a mode"
            )),
            "expected a mode here, and found text"
        );
        assert_eq!(
            said(Error::invalid_value(
                serde::de::Unexpected::Char('x'),
                &"a digit"
            )),
            "expected a digit here, and found text"
        );
        assert_eq!(
            said(Error::invalid_value(
                serde::de::Unexpected::Bytes(b"x"),
                &"a digit"
            )),
            "expected a digit here, and found bytes"
        );
        assert_eq!(
            said(Error::invalid_value(
                serde::de::Unexpected::Unsigned(7),
                &"a digit"
            )),
            "expected a digit here, and found an integer"
        );
        assert_eq!(
            said(Error::invalid_length(3, &"a pair")),
            "a list of 3, where a pair goes"
        );
    }

    #[test]
    fn a_mismatch_names_what_was_expected_and_what_was_found() {
        let said = |expected, found| Kind::Mismatch { expected, found }.to_string();
        assert_eq!(
            said(Expected::Mapping, Found::Shaped(Shape::Sequence)),
            "expected `key: value` lines here, and found a list"
        );
        assert_eq!(
            said(Expected::Sequence, Found::Shaped(Shape::Mapping)),
            "expected a list here, and found `key: value` lines"
        );
        assert_eq!(
            said(Expected::Scalar, Found::Shaped(Shape::Text)),
            "expected a single value here, and found text"
        );
        assert_eq!(
            said(
                Expected::Integer {
                    least: 0,
                    most: 65535
                },
                Found::Shaped(Shape::OutOfRange)
            ),
            "expected a whole number from 0 to 65535 here, and found a number past those bounds"
        );
        assert_eq!(
            said(
                Expected::Boolean,
                Found::Word(Trap::Truth("yes".to_owned()))
            ),
            "expected true or false here; `yes` is text in YAML 1.2, which atomos reads, though \
             YAML 1.1 took it for a truth value: write true or false"
        );
        assert_eq!(
            said(
                Expected::Number,
                Found::Word(Trap::Number {
                    word: "0x1f".to_owned(),
                    whole: false
                })
            ),
            "expected a number here; `0x1f` is text in the YAML atomos reads: write a number as \
             JSON does, in decimal digits with one before any point -- `0.5`, `-2`, `1e3` -- \
             and no `+`, leading nought or separator"
        );
        for (expected, words) in [
            (Expected::Character, "one character"),
            (Expected::Variant, "one of the field's words"),
        ] {
            assert_eq!(expected.to_string(), words);
        }
        for (shape, words) in [
            (Shape::Number, "a number"),
            (Shape::Boolean, "true or false"),
            (
                Shape::Quoted,
                "text in quotes, which is text whatever it says: write it without them",
            ),
        ] {
            assert_eq!(shape.to_string(), words);
        }
    }

    #[test]
    fn every_construct_left_out_says_what_to_write_instead() {
        for construct in [
            Construct::Anchor,
            Construct::Alias,
            Construct::Tag,
            Construct::Directive,
            Construct::DocumentMarker,
            Construct::ExplicitKey,
            Construct::Folded,
            Construct::PlainOverLines,
            Construct::QuotedOverLines,
            Construct::KeyOverLines,
            Construct::CollectionKey,
            Construct::PairInList,
            Construct::KeyWithoutColon,
            Construct::BlockInFlow,
        ] {
            let said = Kind::Unsupported(construct).to_string();
            assert!(
                said.contains(':') && said.len() > 30,
                "{construct:?} says {said}"
            );
        }
    }
}
