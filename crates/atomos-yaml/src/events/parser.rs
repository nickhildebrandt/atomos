// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The grammar: atomos's subset of YAML 1.2, read by recursive descent.
//!
//! A block collection is read by its lines' indentation, a flow collection
//! by its brackets, and a scalar where it stands. Every construct the
//! subset leaves out is refused where it begins, naming what to write
//! instead; nothing is read as anything but what the subset says.

use std::borrow::Cow;
use std::collections::HashMap;

use atomos_text_location::{Lines, Span};

use super::scalar::{self, Token, ends_at_colon, is_marker, line_end, skip_blank};
use super::{Event, Notation, Sink, Style};
use crate::error::{Construct, Error, Kind, LONGEST_KEY, MOST_BYTES, MOST_DEPTH, MOST_VALUES};

/// Where a scalar stands: in a block, where only a line's end, a `: ` and a
/// ` #` end a plain one, or inside brackets, where a flow indicator does too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Context {
    /// In a block.
    Block,
    /// Inside brackets.
    Flow,
}

/// The refusal of `kind` at the byte `at` of `text`.
pub(crate) fn refused(text: &str, at: usize, kind: Kind) -> Error {
    Error::new(Lines::of(text).location(at), kind)
}

/// Read `text`, every event handed to `sink` as it is read -- where the
/// text is refused, the comments read before the refusal too.
pub(crate) fn read<'a, S: Sink<'a>>(text: &'a str, sink: &mut S) -> Result<(), Error> {
    let mut parser = Parser {
        text,
        bytes: text.as_bytes(),
        sink,
        depth: 0,
        values: 0,
        pending: Vec::new(),
    };
    let read = parser.document();
    parser.flush();
    read
}

/// The first line of a node, found: where its first character is, and how
/// many spaces stand before it on its line.
#[derive(Debug, Clone, Copy)]
struct Content {
    at: usize,
    indentation: usize,
}

/// What follows a node: where it ends, the next line with anything on it,
/// and whether the node ended with a plain scalar -- which a deeper line
/// after it would continue, as YAML reads it.
#[derive(Debug, Clone, Copy)]
struct After {
    end: usize,
    next: Option<Content>,
    plain: bool,
}

/// The keys of one table, with where each is written.
type Keys<'a> = HashMap<Cow<'a, str>, usize>;

/// The parser of one text.
struct Parser<'a, 's, S> {
    text: &'a str,
    bytes: &'a [u8],
    sink: &'s mut S,
    /// How many collections are open.
    depth: usize,
    /// How many values were read.
    values: usize,
    /// Comments read and not yet handed on, in the order of the text: each
    /// goes before the first event that begins after it.
    pending: Vec<(Event<'a>, Span)>,
}

impl<'a, S: Sink<'a>> Parser<'a, '_, S> {
    /// The refusal of `kind` at `at`.
    fn refuse(&self, at: usize, kind: Kind) -> Error {
        refused(self.text, at, kind)
    }

    /// Hand on `event`, a node or a collection's end, the comments that
    /// begin before it first; count a node, and refuse it past the bounds.
    /// A comment is handed on by [`Self::flush_before`] alone.
    fn emit(&mut self, event: Event<'a>, span: Span) -> Result<(), Error> {
        self.flush_before(span.start);
        if matches!(event, Event::SequenceEnd | Event::MappingEnd) {
            self.depth -= 1;
        } else {
            self.values += 1;
            if self.values > MOST_VALUES {
                return Err(self.refuse(span.start, Kind::TooMany));
            }
            if !matches!(event, Event::Scalar { .. }) {
                self.depth += 1;
                if self.depth > MOST_DEPTH {
                    return Err(self.refuse(span.start, Kind::TooDeep));
                }
            }
        }
        self.sink.event(event, span);
        Ok(())
    }

    /// Hand on the comments read so far.
    fn flush(&mut self) {
        self.flush_before(usize::MAX);
    }

    /// Hand on the comments read so far that begin before `at`, so that
    /// every event comes in the order of where it begins: a comment after
    /// a value written as nothing stays behind it, and one inside brackets
    /// goes before their end.
    fn flush_before(&mut self, at: usize) {
        let before = self.pending.partition_point(|(_, span)| span.start < at);
        for (event, span) in self.pending.drain(..before) {
            self.sink.event(event, span);
        }
    }

    /// The comment whose `#` is at `at`, to the end of its line, kept for
    /// the next node; where its line ends. A comment counts against
    /// [`MOST_VALUES`] as a value does, since it is kept as one.
    fn comment(&mut self, at: usize) -> Result<usize, Error> {
        self.values += 1;
        if self.values > MOST_VALUES {
            return Err(self.refuse(at, Kind::TooMany));
        }
        let end = line_end(self.bytes, at);
        self.pending
            .push((Event::Comment(&self.text[at + 1..end]), Span::new(at, end)));
        Ok(end)
    }

    /// The whole text: one node, with nothing but comments and blank lines
    /// around it.
    fn document(&mut self) -> Result<(), Error> {
        if self.text.len() > MOST_BYTES {
            return Err(self.refuse(0, Kind::TooLarge));
        }
        self.characters()?;
        let start = if self.text.starts_with('\u{feff}') {
            '\u{feff}'.len_utf8()
        } else {
            0
        };
        if let Some(first) = self.next_content(start)? {
            let after = self.block_node(first, -1)?;
            if let Some(next) = after.next {
                let kind = if after.plain && next.indentation > first.indentation {
                    Kind::Unsupported(Construct::PlainOverLines)
                } else if next.indentation == first.indentation {
                    Kind::SecondValue
                } else {
                    Kind::Indentation
                };
                return Err(self.refuse(next.at, kind));
            }
        }
        self.flush();
        Ok(())
    }

    /// Refuse a character no YAML file may hold as it is: a control
    /// character but a tab and a line feed, a carriage return, DEL, a C1
    /// control, a byte order mark past the first character, and the two
    /// noncharacters U+FFFE and U+FFFF.
    fn characters(&self) -> Result<(), Error> {
        for (at, &byte) in self.bytes.iter().enumerate() {
            let refused = match byte {
                b'\r' => Some(Kind::CarriageReturn),
                b'\t' | b'\n' => None,
                0..0x20 | 0x7F => Some(Kind::Character(char::from(byte))),
                0xC2 if matches!(self.bytes.get(at + 1), Some(0x80..=0x9F)) => {
                    Some(Kind::Character(self.character_at(at)))
                }
                0xEF if at > 0 && self.bytes.get(at + 1..at + 3) == Some(&[0xBB, 0xBF]) => {
                    Some(Kind::Character('\u{feff}'))
                }
                0xEF if matches!(self.bytes.get(at + 1..at + 3), Some([0xBF, 0xBE | 0xBF])) => {
                    Some(Kind::Character(self.character_at(at)))
                }
                _ => None,
            };
            if let Some(kind) = refused {
                return Err(self.refuse(at, kind));
            }
        }
        Ok(())
    }

    /// The character that begins at `at`.
    fn character_at(&self, at: usize) -> char {
        self.text[at..].chars().next().unwrap_or('\u{fffd}')
    }

    /// The next line with anything on it from the line that begins at
    /// `from`: blank lines passed over, and comments kept.
    fn next_content(&mut self, from: usize) -> Result<Option<Content>, Error> {
        let mut position = from;
        while position < self.bytes.len() {
            let indentation = self.bytes[position..]
                .iter()
                .take_while(|&&byte| byte == b' ')
                .count();
            let first = skip_blank(self.bytes, position + indentation);
            match self.bytes.get(first) {
                None => break,
                Some(b'\n') => position = first + 1,
                Some(b'#') => position = self.comment(first)? + 1,
                Some(_) => {
                    if first > position + indentation {
                        return Err(self.refuse(position + indentation, Kind::Tab));
                    }
                    if indentation == 0 && is_marker(self.bytes, first) {
                        return Err(
                            self.refuse(first, Kind::Unsupported(Construct::DocumentMarker))
                        );
                    }
                    if indentation == 0 && self.bytes[first] == b'%' {
                        return Err(self.refuse(first, Kind::Unsupported(Construct::Directive)));
                    }
                    return Ok(Some(Content {
                        at: first,
                        indentation,
                    }));
                }
            }
        }
        Ok(None)
    }

    /// After a value that ends at `end`: a comment if any, and the line's
    /// end. Where the next line begins.
    fn rest_of_line(&mut self, end: usize) -> Result<usize, Error> {
        let at = skip_blank(self.bytes, end);
        match self.bytes.get(at) {
            None => Ok(at),
            Some(b'\n') => Ok(at + 1),
            Some(b'#') if at > end => Ok(self.comment(at)? + 1),
            Some(b'#') => Err(self.refuse(at, Kind::CommentAgainstValue)),
            Some(_) => Err(self.refuse(at, Kind::AfterValue)),
        }
    }

    /// Whether the byte at `at` is a `-` that begins a list item.
    fn is_item(&self, at: usize) -> bool {
        self.bytes.get(at) == Some(&b'-') && self.separated(at + 1)
    }

    /// Whether white space, a line's end or the text's end is at `at`.
    fn separated(&self, at: usize) -> bool {
        matches!(self.bytes.get(at), None | Some(b' ' | b'\t' | b'\n'))
    }

    /// Whether a `:` at `at` says that what stands before it is a key.
    fn is_value_indicator(&self, at: usize, context: Context) -> bool {
        self.bytes.get(at) == Some(&b':') && ends_at_colon(self.bytes.get(at + 1).copied(), context)
    }

    /// A node in a block, from its first line `content`, inside a block
    /// indented `parent` deep.
    fn block_node(&mut self, content: Content, parent: isize) -> Result<After, Error> {
        let at = content.at;
        match self.bytes[at] {
            b'-' if self.separated(at + 1) => self.block_sequence(content),
            b'[' | b'{' => {
                let end = self.flow(at, parent)?;
                self.after_flow(at, end)
            }
            b'|' => self.literal(at, parent),
            _ => {
                let token = self.scalar(at, Context::Block)?;
                let colon = skip_blank(self.bytes, token.span.end);
                if self.is_value_indicator(colon, Context::Block) {
                    return self.block_mapping(content.indentation, token, colon);
                }
                self.single(token)
            }
        }
    }

    /// A scalar alone on its line, read: its line's end, and the next line.
    fn single(&mut self, token: Token<'a>) -> Result<After, Error> {
        let (end, plain) = (token.span.end, token.style == Style::Plain);
        self.emit_scalar(token)?;
        let line = self.rest_of_line(end)?;
        Ok(After {
            end,
            next: self.next_content(line)?,
            plain,
        })
    }

    /// Hand on `token` as a scalar event.
    fn emit_scalar(&mut self, token: Token<'a>) -> Result<(), Error> {
        self.emit(
            Event::Scalar {
                text: token.text,
                style: token.style,
            },
            token.span,
        )
    }

    /// A scalar at `at`, quoted or plain; a refusal for every other thing
    /// that can stand there.
    fn scalar(&self, at: usize, context: Context) -> Result<Token<'a>, Error> {
        let text = self.text;
        let refuse = |kind| Err(self.refuse(at, kind));
        let separated_here = |position: usize| match self.bytes.get(position) {
            None | Some(b' ' | b'\t' | b'\n') => true,
            Some(byte) => context == Context::Flow && scalar::FLOW_INDICATORS.contains(byte),
        };
        match self.bytes[at] {
            b'"' => scalar::double_quoted(text, at),
            b'\'' => scalar::single_quoted(text, at),
            b'>' => refuse(Kind::Unsupported(Construct::Folded)),
            b'|' => refuse(Kind::Unsupported(Construct::BlockInFlow)),
            b'-' if separated_here(at + 1) => refuse(match context {
                Context::Block => Kind::ItemAfterKey,
                Context::Flow => Kind::Unsupported(Construct::BlockInFlow),
            }),
            // Inside brackets, readers of YAML take a `?` before any text
            // for an explicit key, though YAML 1.2 reads `?x` as text.
            b'?' if separated_here(at + 1) || context == Context::Flow => {
                refuse(Kind::Unsupported(Construct::ExplicitKey))
            }
            b':' if separated_here(at + 1) => refuse(Kind::NoKey),
            b'&' => refuse(Kind::Unsupported(Construct::Anchor)),
            b'*' => refuse(Kind::Unsupported(Construct::Alias)),
            b'!' => refuse(Kind::Unsupported(Construct::Tag)),
            b'[' | b'{' => refuse(Kind::Unsupported(Construct::CollectionKey)),
            byte @ (b']' | b'}') => refuse(Kind::Unopened(char::from(byte))),
            byte @ (b'%' | b'@' | b'`' | b',' | b'#') => refuse(Kind::Indicator(char::from(byte))),
            _ => Ok(scalar::plain(text, at, context)),
        }
    }

    /// A table in a block, indented `indentation` deep, whose first key is
    /// `first` with its `:` at `colon`.
    fn block_mapping(
        &mut self,
        indentation: usize,
        first: Token<'a>,
        colon: usize,
    ) -> Result<After, Error> {
        self.emit(
            Event::MappingStart(Notation::Block),
            Span::at(first.span.start),
        )?;
        let mut keys = Keys::new();
        let (mut key, mut colon) = (first, colon);
        loop {
            self.key(&mut keys, key)?;
            let after = self.mapping_value(indentation, colon)?;
            match after.next {
                Some(next) if next.indentation == indentation => {
                    let at = next.at;
                    if self.is_item(at) {
                        return Err(self.refuse(at, Kind::ItemAmongEntries));
                    }
                    if self.bytes[at] == b'|' {
                        return Err(self.refuse(at, Kind::NotAnEntry));
                    }
                    key = self.scalar(at, Context::Block)?;
                    colon = skip_blank(self.bytes, key.span.end);
                    if !self.is_value_indicator(colon, Context::Block) {
                        return Err(self.refuse(at, Kind::NotAnEntry));
                    }
                }
                Some(next) if next.indentation > indentation => {
                    return Err(self.refuse(next.at, continued(after.plain)));
                }
                _ => {
                    self.emit(Event::MappingEnd, Span::at(after.end))?;
                    return Ok(After {
                        plain: false,
                        ..after
                    });
                }
            }
        }
    }

    /// A key of a table: refused past [`LONGEST_KEY`] and where the table
    /// has it already, and handed on.
    fn key(&mut self, keys: &mut Keys<'a>, key: Token<'a>) -> Result<(), Error> {
        if self.text[key.span.range()].chars().count() > LONGEST_KEY {
            return Err(self.refuse(key.span.start, Kind::KeyTooLong));
        }
        if let Some(&first) = keys.get(&key.text) {
            let lines = Lines::of(self.text);
            return Err(Error::new(
                lines.location(key.span.start),
                Kind::DuplicateKey {
                    key: key.text.into_owned(),
                    first: lines.location(first),
                },
            ));
        }
        keys.insert(key.text.clone(), key.span.start);
        self.emit_scalar(key)
    }

    /// The value after a key's `:` at `colon`, in a table indented
    /// `indentation` deep: on its line, on the lines below, or none.
    fn mapping_value(&mut self, indentation: usize, colon: usize) -> Result<After, Error> {
        let parent = isize::try_from(indentation).unwrap_or(isize::MAX);
        let at = skip_blank(self.bytes, colon + 1);
        match self.bytes.get(at) {
            None | Some(b'\n' | b'#') => {
                let line = self.rest_of_line(colon + 1)?;
                let next = self.next_content(line)?;
                match next {
                    Some(content) if content.indentation > indentation => {
                        self.block_node(content, parent)
                    }
                    Some(content)
                        if content.indentation == indentation && self.is_item(content.at) =>
                    {
                        self.block_sequence(content)
                    }
                    _ => self.null(colon + 1, next),
                }
            }
            Some(b'|') => self.literal(at, parent),
            Some(b'[' | b'{') => {
                let end = self.flow(at, parent)?;
                self.after_flow(at, end)
            }
            Some(_) => {
                let token = self.scalar(at, Context::Block)?;
                if self.is_value_indicator(skip_blank(self.bytes, token.span.end), Context::Block) {
                    return Err(self.refuse(at, Kind::EntryAfterKey));
                }
                self.single(token)
            }
        }
    }

    /// A null written as nothing, after the indicator that ends at `at`.
    fn null(&mut self, at: usize, next: Option<Content>) -> Result<After, Error> {
        self.emit(
            Event::Scalar {
                text: Cow::Borrowed(""),
                style: Style::Plain,
            },
            Span::at(at),
        )?;
        Ok(After {
            end: at,
            next,
            plain: false,
        })
    }

    /// A list in a block, whose first `-` is `content`.
    fn block_sequence(&mut self, content: Content) -> Result<After, Error> {
        let indentation = content.indentation;
        self.emit(Event::SequenceStart(Notation::Block), Span::at(content.at))?;
        let mut dash = content.at;
        loop {
            let after = self.sequence_item(indentation, dash)?;
            match after.next {
                Some(next) if next.indentation == indentation && self.is_item(next.at) => {
                    dash = next.at;
                }
                Some(next) if next.indentation > indentation => {
                    return Err(self.refuse(next.at, continued(after.plain)));
                }
                _ => {
                    self.emit(Event::SequenceEnd, Span::at(after.end))?;
                    return Ok(After {
                        plain: false,
                        ..after
                    });
                }
            }
        }
    }

    /// The item after the `-` at `dash`, in a list indented `indentation`
    /// deep.
    fn sequence_item(&mut self, indentation: usize, dash: usize) -> Result<After, Error> {
        let parent = isize::try_from(indentation).unwrap_or(isize::MAX);
        let at = skip_blank(self.bytes, dash + 1);
        let gap = &self.bytes[dash + 1..at];
        if gap.contains(&b'\t') && !matches!(self.bytes.get(at), None | Some(b'\n' | b'#')) {
            let tab = gap.iter().position(|&byte| byte == b'\t').unwrap_or(0);
            return Err(self.refuse(dash + 1 + tab, Kind::Tab));
        }
        match self.bytes.get(at) {
            None | Some(b'\n' | b'#') => {
                let line = self.rest_of_line(dash + 1)?;
                let next = self.next_content(line)?;
                match next {
                    Some(content) if content.indentation > indentation => {
                        self.block_node(content, parent)
                    }
                    _ => self.null(dash + 1, next),
                }
            }
            Some(_) if self.is_item(at) => self.block_sequence(Content {
                at,
                indentation: indentation + (at - dash),
            }),
            Some(b'|') => self.literal(at, parent),
            Some(b'[' | b'{') => {
                let end = self.flow(at, parent)?;
                self.after_flow(at, end)
            }
            Some(_) => {
                let token = self.scalar(at, Context::Block)?;
                let colon = skip_blank(self.bytes, token.span.end);
                if self.is_value_indicator(colon, Context::Block) {
                    return self.block_mapping(indentation + (at - dash), token, colon);
                }
                self.single(token)
            }
        }
    }

    /// A literal block scalar from its `|` at `at`, in a block indented
    /// `parent` deep.
    fn literal(&mut self, at: usize, parent: isize) -> Result<After, Error> {
        let literal = scalar::literal(self.text, at, parent)?;
        let end = literal.token.span.end;
        self.emit_scalar(literal.token)?;
        // The header's comment stands after the scalar's beginning, its `|`,
        // and goes out with the next event that begins after it.
        if let Some(comment) = literal.comment {
            self.comment(comment.start)?;
        }
        Ok(After {
            end,
            next: self.next_content(literal.next)?,
            plain: false,
        })
    }

    /// After a list or table in brackets from `start` to `end`, in a block:
    /// refused as a key, and its line's end.
    fn after_flow(&mut self, start: usize, end: usize) -> Result<After, Error> {
        if self.is_value_indicator(skip_blank(self.bytes, end), Context::Block) {
            return Err(self.refuse(start, Kind::Unsupported(Construct::CollectionKey)));
        }
        let line = self.rest_of_line(end)?;
        Ok(After {
            end,
            next: self.next_content(line)?,
            plain: false,
        })
    }

    /// A list or a table in brackets, from its opening bracket at `open`,
    /// in a block indented `parent` deep. Where it ends: after its closing
    /// bracket.
    fn flow(&mut self, open: usize, parent: isize) -> Result<usize, Error> {
        let mapping = self.bytes[open] == b'{';
        let closing = if mapping { b'}' } else { b']' };
        let start = if mapping {
            Event::MappingStart(Notation::Flow)
        } else {
            Event::SequenceStart(Notation::Flow)
        };
        self.emit(start, Span::new(open, open + 1))?;
        let mut keys = Keys::new();
        let mut at = open + 1;
        loop {
            at = self.flow_space(at, parent, open)?;
            match self.bytes[at] {
                byte if byte == closing => {
                    let end = if mapping {
                        Event::MappingEnd
                    } else {
                        Event::SequenceEnd
                    };
                    self.emit(end, Span::new(at, at + 1))?;
                    return Ok(at + 1);
                }
                byte @ (b']' | b'}') => {
                    return Err(self.refuse(at, Kind::Unopened(char::from(byte))));
                }
                b',' => return Err(self.refuse(at, Kind::EmptyEntry)),
                _ if mapping => at = self.flow_entry(at, parent, open, &mut keys)?,
                _ => {
                    let end = self.flow_node(at, parent)?;
                    if self.bytes.get(skip_blank(self.bytes, end)) == Some(&b':') {
                        return Err(self.refuse(at, Kind::Unsupported(Construct::PairInList)));
                    }
                    at = end;
                }
            }
            at = self.flow_space(at, parent, open)?;
            match self.bytes[at] {
                b',' => at += 1,
                byte if byte == closing => {}
                byte @ (b']' | b'}') => {
                    return Err(self.refuse(at, Kind::Unopened(char::from(byte))));
                }
                _ => return Err(self.refuse(at, Kind::Separator(char::from(closing)))),
            }
        }
    }

    /// Past white space, line ends and comments inside the brackets opened
    /// at `open`, to the next thing in them. A line inside them is indented
    /// deeper than the block `parent` around them, but for one that closes
    /// a bracket.
    fn flow_space(&mut self, from: usize, parent: isize, open: usize) -> Result<usize, Error> {
        let mut at = from;
        let mut line = None;
        loop {
            match self.bytes.get(at) {
                None => {
                    return Err(self.refuse(open, Kind::Unclosed(char::from(self.bytes[open]))));
                }
                Some(b' ' | b'\t') => at += 1,
                Some(b'\n') => {
                    at += 1;
                    line = Some(at);
                }
                Some(b'#') if matches!(self.bytes[at - 1], b' ' | b'\t' | b'\n') => {
                    at = self.comment(at)?;
                }
                Some(&byte) => {
                    if let Some(start) = line {
                        // A document's marker begins a line wherever it is,
                        // inside brackets too.
                        if at == start && is_marker(self.bytes, at) {
                            return Err(
                                self.refuse(at, Kind::Unsupported(Construct::DocumentMarker))
                            );
                        }
                        let spaces = self.bytes[start..]
                            .iter()
                            .take_while(|&&byte| byte == b' ')
                            .count();
                        let deeper = isize::try_from(spaces).is_ok_and(|spaces| spaces > parent);
                        if !deeper && !matches!(byte, b']' | b'}') {
                            return Err(self.refuse(at, Kind::FlowIndentation));
                        }
                    }
                    return Ok(at);
                }
            }
        }
    }

    /// A node inside brackets at `at`: a list or a table in brackets, or a
    /// scalar on one line. Where it ends.
    fn flow_node(&mut self, at: usize, parent: isize) -> Result<usize, Error> {
        if matches!(self.bytes[at], b'[' | b'{') {
            return self.flow(at, parent);
        }
        let token = self.scalar(at, Context::Flow)?;
        let end = token.span.end;
        if token.style == Style::Plain {
            self.plain_on_one_line(end)?;
        }
        self.emit_scalar(token)?;
        Ok(end)
    }

    /// Refuse a plain scalar inside brackets that ends at `end` and goes on
    /// on a line after it: YAML would read the lines as one text.
    fn plain_on_one_line(&self, end: usize) -> Result<(), Error> {
        let after = skip_blank(self.bytes, end);
        if self.bytes.get(after) != Some(&b'\n') {
            return Ok(());
        }
        let next = after
            + self.bytes[after..]
                .iter()
                .take_while(|byte| byte.is_ascii_whitespace())
                .count();
        match self.bytes.get(next) {
            None | Some(b',' | b']' | b'}' | b'#') => Ok(()),
            Some(b':') => Err(self.refuse(next, Kind::Unsupported(Construct::KeyOverLines))),
            Some(_) => Err(self.refuse(next, Kind::Unsupported(Construct::PlainOverLines))),
        }
    }

    /// An entry of a table in braces, whose key is at `at`. Where it ends.
    fn flow_entry(
        &mut self,
        at: usize,
        parent: isize,
        open: usize,
        keys: &mut Keys<'a>,
    ) -> Result<usize, Error> {
        let key = self.scalar(at, Context::Flow)?;
        if key.style == Style::Plain {
            self.plain_on_one_line(key.span.end)?;
        }
        let colon = skip_blank(self.bytes, key.span.end);
        // A quoted key may have its `:` right after it, as JSON writes one.
        let indicated = self.bytes.get(colon) == Some(&b':')
            && (key.style != Style::Plain || self.is_value_indicator(colon, Context::Flow));
        if !indicated {
            return Err(self.refuse(at, Kind::Unsupported(Construct::KeyWithoutColon)));
        }
        // `{a:}`: YAML 1.2 reads a key and a null, libyaml refuses it, and
        // other readers take `a:` for the key.
        if key.style == Style::Plain
            && !ends_at_colon(self.bytes.get(colon + 1).copied(), Context::Block)
        {
            return Err(self.refuse(colon, Kind::UnspacedColon));
        }
        self.key(keys, key)?;
        let value = self.flow_space(colon + 1, parent, open)?;
        match self.bytes[value] {
            // Nothing written: a null right after the colon, and the entry
            // ends where the space after it does, its comments read once.
            b',' | b'}' => {
                self.null(colon + 1, None)?;
                Ok(value)
            }
            _ => self.flow_node(value, parent),
        }
    }
}

/// What a line indented deeper after a complete value is: the plain value
/// continued, as YAML reads it, or a line out of place.
const fn continued(plain: bool) -> Kind {
    if plain {
        Kind::Unsupported(Construct::PlainOverLines)
    } else {
        Kind::Indentation
    }
}
