// SPDX-License-Identifier: Apache-2.0

//! A Rust file's tokens read flat: every token of the file once, in the
//! order the lexer gives them, a group followed by what it holds -- one
//! sequence of plain data that a rule walks by reference, on any thread
//! (roadmap M0.524).
//!
//! The rules that read a file's tokens walked proc-macro2's own, which
//! copies every token of a stream another holder shares as it is walked --
//! an allocation for each word and literal -- and which stays on the
//! thread that lexed it, its places kept in that thread's map of the
//! sources (measurement 0220, "The reading's cost" and "The rules on
//! several threads"). Here each file is lexed by proc-macro2 once, as the
//! compiler lexes it, and written down flat as it is read: each token's
//! kind, its text in one buffer of the file's, and its line and column,
//! read from proc-macro2's place of it then and there. What a rule asks of
//! a token -- its word, its character and spacing, its literal and a string
//! literal's value, its group's delimiter and what the group holds, where
//! it is, and the text proc-macro2 prints for it -- is answered from that,
//! the same answer proc-macro2's own token gives; nothing is copied as a
//! rule walks, and the reading is `Send` and `Sync`, so that a run of the
//! rules on several threads lexes each file once for all of them
//! ([`crate::syntax`]). A token's bytes are found from the line and column
//! proc-macro2 gives and the file's own lines, not by proc-macro2's
//! `byte_range`, which keeps a map of every place it was asked for -- a
//! quarter of a reading's processor time, and memory a run kept to its end.

use std::fmt::{self, Display, Write as _};

pub(crate) use proc_macro2::{Delimiter, Spacing};

/// One token as it is kept: what it is, and where it starts.
#[derive(Debug, Clone, Copy)]
struct Node {
    /// What it is.
    kind: Kind,
    /// Where it is: a group's opening delimiter.
    at: Place,
}

/// Where a token, or a group's delimiter, lies in its file, as proc-macro2
/// places it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Place {
    /// Its line, from one.
    line: u32,
    /// Its column, from zero, in characters.
    column: u32,
    /// Its first byte in the file's text.
    start: u32,
    /// The byte after its last.
    end: u32,
}

/// What a kept token is.
#[derive(Debug, Clone, Copy)]
enum Kind {
    /// A group: its delimiter, and how many tokens it holds, at every
    /// depth -- those that follow it.
    Group {
        /// Its delimiter.
        delimiter: Delimiter,
        /// The tokens it holds, at every depth.
        within: u32,
        /// Where its closing delimiter is.
        close: Place,
    },
    /// A word: its text, a raw word's `r#` with it.
    Ident(Text),
    /// A punctuation character, and whether the next joins it.
    Punct(char, Spacing),
    /// A literal: its text as written, and a string's value.
    Literal {
        /// Its text, as proc-macro2 prints it.
        text: Text,
        /// The value of a string, a byte string or a C string, and which
        /// of them it is; none for a number or a character.
        value: Option<(Text, Strung)>,
    },
}

/// Which of the literals that hold a text a literal is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Strung {
    /// A string, `"x"` or `r#"x"#`.
    Str,
    /// A byte string, `b"x"`, its value read as UTF-8, lossily.
    Bytes,
    /// A C string, `c"x"`, its value read as UTF-8, lossily.
    C,
}

/// A text of a file's buffer: where it starts and ends in it.
#[derive(Debug, Clone, Copy)]
struct Text {
    /// Its first byte in the buffer.
    start: u32,
    /// The byte after its last.
    end: u32,
}

impl Text {
    /// It, of `buffer`.
    fn of(self, buffer: &str) -> &str {
        buffer
            .get(self.start as usize..self.end as usize)
            .unwrap_or_default()
    }
}

/// A file's tokens, read flat.
#[derive(Debug)]
pub(crate) struct Tokens {
    /// Every token, a group followed by what it holds.
    nodes: Box<[Node]>,
    /// The words' and literals' texts, and string literals' values.
    text: Box<str>,
}

/// Why a file's tokens cannot be kept flat: the file holds more tokens or
/// text than a reading counts -- four thousand million -- which no file a
/// rule reads comes near.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TooLarge;

impl Tokens {
    /// `stream`, proc-macro2's tokens of `text`, the file it lexed, kept
    /// flat: each token's place asked of proc-macro2 as it is read, on the
    /// thread that lexed them, and found in `text`'s bytes ([`Lines`]).
    ///
    /// # Errors
    ///
    /// [`TooLarge`]: the file holds more than a reading counts.
    pub(crate) fn of(text: &str, stream: proc_macro2::TokenStream) -> Result<Self, TooLarge> {
        let lines = Lines::of(text);
        let mut nodes: Vec<Node> = Vec::new();
        let mut written_down = String::new();
        // The groups being read, each with its tokens still to read and
        // the place of its node.
        let mut open: Vec<(proc_macro2::token_stream::IntoIter, usize)> =
            vec![(stream.into_iter(), usize::MAX)];
        while let Some((tokens, at)) = open.last_mut() {
            let Some(token) = tokens.next() else {
                let group = *at;
                open.pop();
                // The group's node, which the file's own stream has none of.
                let within = count(nodes.len().saturating_sub(group.saturating_add(1)))?;
                if let Some(Node {
                    kind: Kind::Group { within: held, .. },
                    ..
                }) = nodes.get_mut(group)
                {
                    *held = within;
                }
                continue;
            };
            let (kind, at) = match &token {
                proc_macro2::TokenTree::Group(group) => (
                    Kind::Group {
                        delimiter: group.delimiter(),
                        within: 0,
                        close: delimiter(&lines, group.span_close())?,
                    },
                    delimiter(&lines, group.span_open())?,
                ),
                proc_macro2::TokenTree::Ident(word) => {
                    let shown = written(&mut written_down, word)?;
                    let at = placed(&lines, word.span(), shown.of(&written_down))?;
                    (Kind::Ident(shown), at)
                }
                proc_macro2::TokenTree::Punct(punct) => (
                    Kind::Punct(punct.as_char(), punct.spacing()),
                    placed(
                        &lines,
                        punct.span(),
                        punct.as_char().encode_utf8(&mut [0; 4]),
                    )?,
                ),
                proc_macro2::TokenTree::Literal(literal) => {
                    let written_as = written(&mut written_down, literal)?;
                    let shown = written_as.of(&written_down);
                    let at = placed(&lines, literal.span(), shown)?;
                    // A string's value, asked of syn only where the literal
                    // holds a `"`: a number or a character never does but
                    // `'"'`, which syn reads as no string.
                    let value = if shown.contains('"') {
                        match syn::Lit::new(literal.clone()) {
                            syn::Lit::Str(string) => {
                                Some((written(&mut written_down, &string.value())?, Strung::Str))
                            }
                            syn::Lit::ByteStr(bytes) => Some((
                                written(
                                    &mut written_down,
                                    &String::from_utf8_lossy(&bytes.value()),
                                )?,
                                Strung::Bytes,
                            )),
                            syn::Lit::CStr(string) => Some((
                                written(&mut written_down, &string.value().to_string_lossy())?,
                                Strung::C,
                            )),
                            _ => None,
                        }
                    } else {
                        None
                    };
                    (
                        Kind::Literal {
                            text: written_as,
                            value,
                        },
                        at,
                    )
                }
            };
            nodes.push(Node { kind, at });
            if let proc_macro2::TokenTree::Group(group) = token {
                // The group let go before what it holds is read: a stream
                // no other holds is read by moving its tokens, not copying
                // each of them.
                let within = group.stream();
                drop(group);
                open.push((within.into_iter(), nodes.len() - 1));
            }
        }
        Ok(Self {
            nodes: nodes.into_boxed_slice(),
            text: written_down.into_boxed_str(),
        })
    }

    /// `text`, lexed by proc-macro2 and kept flat: a test's.
    #[cfg(test)]
    pub(crate) fn lexed(text: &str) -> Self {
        Self::of(text, text.parse().expect("lexes")).expect("counts")
    }

    /// Every token of the file, as its stream.
    pub(crate) fn stream(&self) -> Stream<'_> {
        Stream {
            tokens: self,
            from: 0,
            to: self.nodes.len(),
        }
    }

    /// The text `text` names in the buffer.
    fn text(&self, text: Text) -> &str {
        text.of(&self.text)
    }
}

/// A file's text by its lines, as proc-macro2 counts them -- each begun
/// after a `\n` -- so that a place it gives in a line and the characters
/// before it on the line is found in the text's bytes.
struct Lines<'t> {
    /// The text.
    text: &'t str,
    /// Each line's first byte, and whether the line is ASCII alone: its
    /// characters its bytes.
    starts: Vec<(usize, bool)>,
}

impl<'t> Lines<'t> {
    /// The lines of `text`.
    fn of(text: &'t str) -> Self {
        let bytes = text.as_bytes();
        let ascii = |from: usize, to: usize| bytes.get(from..to).is_some_and(<[u8]>::is_ascii);
        let mut starts = Vec::new();
        let mut start = 0;
        for newline in memchr::memchr_iter(b'\n', bytes) {
            starts.push((start, ascii(start, newline)));
            start = newline + 1;
        }
        starts.push((start, ascii(start, bytes.len())));
        Self { text, starts }
    }

    /// The byte at `line`, from one, after `column` characters of it --
    /// the text's end past its last.
    fn byte(&self, line: usize, column: usize) -> usize {
        let Some(&(start, ascii)) = line.checked_sub(1).and_then(|line| self.starts.get(line))
        else {
            return if line == 0 { 0 } else { self.text.len() };
        };
        if ascii {
            return start.saturating_add(column).min(self.text.len());
        }
        let rest = self.text.get(start..).unwrap_or_default();
        start
            + rest
                .char_indices()
                .nth(column)
                .map_or(rest.len(), |(at, _)| at)
    }
}

/// Where the token proc-macro2 placed at `span` lies in `lines`, `shown`
/// its text: from where proc-macro2 says it starts to the end of `shown`
/// where the file holds `shown` there, and to where proc-macro2 says it
/// ends otherwise -- every token of a documentation comment, `#[doc =
/// "..."]`, lies where the comment does, which begins with a `/` that no
/// such token is.
fn placed(lines: &Lines<'_>, span: proc_macro2::Span, shown: &str) -> Result<Place, TooLarge> {
    let start = span.start();
    let from = lines.byte(start.line, start.column);
    let end = from.saturating_add(shown.len());
    let to = if !shown.is_empty() && lines.text.get(from..end) == Some(shown) {
        end
    } else {
        let end = span.end();
        lines.byte(end.line, end.column)
    };
    Ok(Place {
        line: count(start.line)?,
        column: count(start.column)?,
        start: count(from)?,
        end: count(to)?,
    })
}

/// Where a group's delimiter proc-macro2 placed at `span` lies in `lines`:
/// one character, as proc-macro2's `span_open` and `span_close` give it --
/// a documentation comment's first and last.
fn delimiter(lines: &Lines<'_>, span: proc_macro2::Span) -> Result<Place, TooLarge> {
    let start = span.start();
    let from = lines.byte(start.line, start.column);
    let to = from
        + lines
            .text
            .get(from..)
            .and_then(|rest| rest.chars().next())
            .map_or(0, char::len_utf8);
    Ok(Place {
        line: count(start.line)?,
        column: count(start.column)?,
        start: count(from)?,
        end: count(to)?,
    })
}

/// `number` as a reading counts it, or [`TooLarge`].
fn count(number: usize) -> Result<u32, TooLarge> {
    u32::try_from(number).map_err(|_| TooLarge)
}

/// `shown` written at the end of `text`, and where it lies there.
fn written(text: &mut String, shown: &impl Display) -> Result<Text, TooLarge> {
    let start = count(text.len())?;
    // Writing to a `String` cannot fail.
    let _ = write!(text, "{shown}");
    let end = count(text.len())?;
    Ok(Text { start, end })
}

/// Where a token lies, as proc-macro2 places it: a group's span from its
/// opening delimiter to its closing one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Span {
    /// Its line, from one.
    line: usize,
    /// Its column, from zero, in characters.
    column: usize,
    /// Its bytes in the file's text.
    bytes: (usize, usize),
}

/// A line and a column, as proc-macro2's `LineColumn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LineColumn {
    /// The line, from one.
    pub(crate) line: usize,
    /// The column, from zero, in characters.
    pub(crate) column: usize,
}

impl Span {
    /// Where it starts.
    pub(crate) fn start(self) -> LineColumn {
        LineColumn {
            line: self.line,
            column: self.column,
        }
    }

    /// Its bytes in the file's text, as proc-macro2's `byte_range`.
    pub(crate) fn byte_range(self) -> std::ops::Range<usize> {
        self.bytes.0..self.bytes.1
    }

    /// The span of `place`.
    fn of(place: Place) -> Self {
        Self {
            line: place.line as usize,
            column: place.column as usize,
            bytes: (place.start as usize, place.end as usize),
        }
    }
}

/// A sequence of tokens: a file's, or what a group holds.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Stream<'a> {
    /// The file's tokens.
    tokens: &'a Tokens,
    /// Its first node.
    from: usize,
    /// The node after its last.
    to: usize,
}

impl Stream<'_> {
    /// Whether it holds no token.
    pub(crate) fn is_empty(self) -> bool {
        self.from >= self.to
    }
}

impl<'a> IntoIterator for Stream<'a> {
    type Item = Token<'a>;
    type IntoIter = Iter<'a>;

    fn into_iter(self) -> Iter<'a> {
        Iter {
            tokens: self.tokens,
            at: self.from,
            to: self.to,
        }
    }
}

/// The tokens of a stream, one after the other, a group's as one.
#[derive(Debug, Clone)]
pub(crate) struct Iter<'a> {
    /// The file's tokens.
    tokens: &'a Tokens,
    /// The next node.
    at: usize,
    /// The node after the stream's last.
    to: usize,
}

impl<'a> Iterator for Iter<'a> {
    type Item = Token<'a>;

    fn next(&mut self) -> Option<Token<'a>> {
        if self.at >= self.to {
            return None;
        }
        let at = self.at;
        let node = self.tokens.nodes.get(at)?;
        self.at = match node.kind {
            Kind::Group { within, .. } => at + 1 + within as usize,
            _ => at + 1,
        };
        let tokens = self.tokens;
        let place = node.at;
        Some(match node.kind {
            Kind::Group {
                delimiter,
                within,
                close,
            } => Token::Group(Group {
                tokens,
                at,
                delimiter,
                within: within as usize,
                place,
                close,
            }),
            Kind::Ident(text) => Token::Ident(Ident {
                text: tokens.text(text),
                place,
            }),
            Kind::Punct(character, spacing) => Token::Punct(Punct {
                character,
                spacing,
                place,
                of: std::marker::PhantomData,
            }),
            Kind::Literal { text, value } => Token::Literal(Literal {
                text: tokens.text(text),
                value: value.map(|(value, strung)| (tokens.text(value), strung)),
                place,
            }),
        })
    }
}

/// One token of a file read flat, as proc-macro2's `TokenTree` is one.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Token<'a> {
    /// A group.
    Group(Group<'a>),
    /// A word.
    Ident(Ident<'a>),
    /// A punctuation character.
    Punct(Punct<'a>),
    /// A literal.
    Literal(Literal<'a>),
}

impl Token<'_> {
    /// Where it starts.
    pub(crate) fn span(&self) -> Span {
        match self {
            Self::Group(group) => group.span(),
            Self::Ident(word) => word.span(),
            Self::Punct(punct) => punct.span(),
            Self::Literal(literal) => literal.span(),
        }
    }
}

/// A group of tokens within a delimiter.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Group<'a> {
    /// The file's tokens.
    tokens: &'a Tokens,
    /// Its node.
    at: usize,
    /// Its delimiter.
    delimiter: Delimiter,
    /// The tokens it holds, at every depth: those that follow its node.
    within: usize,
    /// Where its opening delimiter is.
    place: Place,
    /// Where its closing delimiter is.
    close: Place,
}

impl<'a> Group<'a> {
    /// Its delimiter.
    pub(crate) fn delimiter(&self) -> Delimiter {
        self.delimiter
    }

    /// What it holds.
    pub(crate) fn stream(&self) -> Stream<'a> {
        Stream {
            tokens: self.tokens,
            from: self.at + 1,
            to: self.at + 1 + self.within,
        }
    }

    /// Where it lies, from its opening delimiter to its closing one, as
    /// proc-macro2's `Group::span`.
    pub(crate) fn span(&self) -> Span {
        Span {
            bytes: (self.place.start as usize, self.close.end as usize),
            ..Span::of(self.place)
        }
    }

    /// Where its opening delimiter is.
    pub(crate) fn span_open(&self) -> Span {
        Span::of(self.place)
    }

    /// Where its closing delimiter is.
    pub(crate) fn span_close(&self) -> Span {
        Span::of(self.close)
    }
}

/// A word: an identifier or a keyword.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Ident<'a> {
    /// Its text, a raw word's `r#` with it, as proc-macro2 prints it.
    text: &'a str,
    /// Where it is.
    place: Place,
}

impl<'a> Ident<'a> {
    /// Its text, a raw word's `r#` with it, as proc-macro2 prints it.
    pub(crate) fn as_str(&self) -> &'a str {
        self.text
    }

    /// Where it starts.
    pub(crate) fn span(&self) -> Span {
        Span::of(self.place)
    }
}

impl<T: AsRef<str> + ?Sized> PartialEq<T> for Ident<'_> {
    fn eq(&self, other: &T) -> bool {
        self.as_str() == other.as_ref()
    }
}

/// A punctuation character.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Punct<'a> {
    /// Its character.
    character: char,
    /// Whether the next token joins it.
    spacing: Spacing,
    /// Where it is.
    place: Place,
    /// Borrowed of the file's tokens, as every token of them is.
    of: std::marker::PhantomData<&'a Tokens>,
}

impl Punct<'_> {
    /// Its character.
    pub(crate) fn as_char(&self) -> char {
        self.character
    }

    /// Whether the next token joins it.
    pub(crate) fn spacing(&self) -> Spacing {
        self.spacing
    }

    /// Where it is.
    pub(crate) fn span(&self) -> Span {
        Span::of(self.place)
    }
}

/// A literal: a number, a character, a string, a byte string.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Literal<'a> {
    /// Its text, as proc-macro2 prints it.
    text: &'a str,
    /// The value of a string, a byte string or a C string, and which it
    /// is; none for a number or a character.
    value: Option<(&'a str, Strung)>,
    /// Where it is.
    place: Place,
}

impl<'a> Literal<'a> {
    /// Its text, as proc-macro2 prints it.
    pub(crate) fn as_str(&self) -> &'a str {
        self.text
    }

    /// The value of a string literal, `"x"` and `r#"x"#` alike, as syn
    /// reads it; none for any other literal.
    pub(crate) fn value(&self) -> Option<&'a str> {
        self.text_value()
            .and_then(|(value, strung)| (strung == Strung::Str).then_some(value))
    }

    /// The value of a string, a byte string or a C string, as syn reads it
    /// -- a byte string's and a C string's as UTF-8, lossily -- and which
    /// it is; none for a number or a character.
    pub(crate) fn text_value(&self) -> Option<(&'a str, Strung)> {
        self.value
    }

    /// Where it starts.
    pub(crate) fn span(&self) -> Span {
        Span::of(self.place)
    }
}

/// Each written as proc-macro2 writes its own: a stream's tokens a space
/// apart but after a joint punctuation character, a group within its
/// delimiters -- braces a space inside -- a word, a character and a literal
/// as written.
impl Display for Stream<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut joint = false;
        for (index, token) in self.into_iter().enumerate() {
            if index != 0 && !joint {
                formatter.write_str(" ")?;
            }
            joint = matches!(token, Token::Punct(punct) if punct.spacing() == Spacing::Joint);
            Display::fmt(&token, formatter)?;
        }
        Ok(())
    }
}

impl Display for Token<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Group(group) => Display::fmt(group, formatter),
            Self::Ident(word) => Display::fmt(word, formatter),
            Self::Punct(punct) => Display::fmt(punct, formatter),
            Self::Literal(literal) => Display::fmt(literal, formatter),
        }
    }
}

impl Display for Group<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (open, close) = match self.delimiter() {
            Delimiter::Parenthesis => ("(", ")"),
            Delimiter::Brace => ("{ ", "}"),
            Delimiter::Bracket => ("[", "]"),
            Delimiter::None => ("", ""),
        };
        formatter.write_str(open)?;
        let stream = self.stream();
        Display::fmt(&stream, formatter)?;
        if self.delimiter() == Delimiter::Brace && !stream.is_empty() {
            formatter.write_str(" ")?;
        }
        formatter.write_str(close)
    }
}

impl Display for Ident<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl Display for Punct<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_char(self.as_char())
    }
}

impl Display for Literal<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// `tokens` as proc-macro2's own, each at the place proc-macro2 gives a
/// token it makes: what syn parses where a rule that reads tokens asks of
/// an attribute what syn's parser says of it ([`crate::syntax`]'s `meta`).
/// A literal is lexed anew from its text, which proc-macro2 wrote.
pub(crate) fn rebuilt<'a>(tokens: impl IntoIterator<Item = Token<'a>>) -> proc_macro2::TokenStream {
    tokens
        .into_iter()
        .filter_map(|token| -> Option<proc_macro2::TokenTree> {
            Some(match token {
                Token::Group(group) => {
                    proc_macro2::Group::new(group.delimiter(), rebuilt(group.stream())).into()
                }
                Token::Ident(word) => match word.as_str().strip_prefix("r#") {
                    Some(raw) => proc_macro2::Ident::new_raw(raw, proc_macro2::Span::call_site()),
                    None => proc_macro2::Ident::new(word.as_str(), proc_macro2::Span::call_site()),
                }
                .into(),
                Token::Punct(punct) => {
                    proc_macro2::Punct::new(punct.as_char(), punct.spacing()).into()
                }
                Token::Literal(literal) => literal
                    .as_str()
                    .parse::<proc_macro2::Literal>()
                    .ok()?
                    .into(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Lines, Token, Tokens, rebuilt};

    /// Verifies: REQ-CI-42 (one reading of a file's tokens). Technique:
    /// boundary, over the shapes no lexing of a file makes: a group of no
    /// delimiter, which a macro's expansion holds, a raw word, and a line
    /// before the first and past the last. Oracle: proc-macro2 -- each
    /// printed and rebuilt as it prints its own; a line out of the text
    /// placed at the text's start or its end.
    #[test]
    fn a_group_of_no_delimiter_and_a_raw_word_print_and_rebuild_as_proc_macro2_s() {
        let inner: proc_macro2::TokenStream = "a b".parse().expect("lexed");
        let stream = proc_macro2::TokenStream::from(proc_macro2::TokenTree::Group(
            proc_macro2::Group::new(proc_macro2::Delimiter::None, inner),
        ));
        let tokens = Tokens::of("a b", stream.clone()).expect("read");
        assert_eq!(tokens.stream().to_string(), stream.to_string());
        assert_eq!(rebuilt(tokens.stream()).to_string(), stream.to_string());
        let raw = Tokens::lexed("r#type");
        assert_eq!(rebuilt(raw.stream()).to_string(), "r#type");
        let lines = Lines::of("ab\ncd");
        assert_eq!((lines.byte(0, 0), lines.byte(9, 0)), (0, 5));
    }

    /// Where a token lies: its line and column, its bytes, and a group's
    /// opening and closing delimiters' bytes.
    type Placed = (
        usize,
        usize,
        std::ops::Range<usize>,
        Option<[std::ops::Range<usize>; 2]>,
    );

    /// Every token of `tokens` placed, in the order they are read.
    fn flat_places(tokens: &Tokens) -> Vec<Placed> {
        let mut placed = Vec::new();
        let mut open = vec![tokens.stream()];
        while let Some(stream) = open.pop() {
            for token in stream {
                let span = token.span();
                let start = span.start();
                let delimiters = match token {
                    Token::Group(group) => {
                        open.push(group.stream());
                        Some([
                            group.span_open().byte_range(),
                            group.span_close().byte_range(),
                        ])
                    }
                    _ => None,
                };
                placed.push((start.line, start.column, span.byte_range(), delimiters));
            }
        }
        placed
    }

    /// Every token of `stream` placed by proc-macro2, in the same order.
    fn lexed_places(stream: proc_macro2::TokenStream) -> Vec<Placed> {
        let mut placed = Vec::new();
        let mut open = vec![stream];
        while let Some(stream) = open.pop() {
            for token in stream {
                let span = token.span();
                let start = span.start();
                let delimiters = match &token {
                    proc_macro2::TokenTree::Group(group) => {
                        open.push(group.stream());
                        Some([
                            group.span_open().byte_range(),
                            group.span_close().byte_range(),
                        ])
                    }
                    _ => None,
                };
                placed.push((start.line, start.column, span.byte_range(), delimiters));
            }
        }
        placed
    }

    /// Verifies: REQ-CI-42. Technique: partition (what a token is, and
    /// what the line before it holds: ASCII alone, a character of two, three
    /// or four bytes, a byte-order mark, a carriage return) and boundary (a
    /// token at the file's end with no line after it). Oracle: proc-macro2's
    /// own places of the same tokens -- each token's line, column and bytes,
    /// and each group's delimiters' bytes -- as `byte_range` gives them.
    #[test]
    fn each_token_lies_where_proc_macro2_places_it() {
        for text in [
            "\u{feff}fn f() {}\n",
            "const A: &str = \"\u{e9}\"; const B: u8 = 1;\r\nfn g() -> [u8; 0] { [] }\r\n",
            "//! Inner \u{2603}.\n/// Outer \u{1f600}\n/** Block\n \u{e9} */\n/*! Inner block. */\nfn f() {}",
            "#[doc = \"\u{e9}\"] /* \u{e9} */ struct S<'a>(&'a r#fn, char);",
            "fn f() { let _ = (r#\"a\n\u{e9}\"#, b\"x\", c\"y\", '\"', '\u{e9}', 1.0e3_f64); }",
            "m! { a => { b [ c ( d ) ] } }\n\u{e9}; x",
            "fn f() {}\n// \u{e9} a line comment last",
            "x",
            "",
        ] {
            let lexed: proc_macro2::TokenStream = text.parse().expect("lexes");
            let flat = Tokens::lexed(text);
            assert_eq!(flat_places(&flat), lexed_places(lexed), "{text:?}");
        }
    }
}
