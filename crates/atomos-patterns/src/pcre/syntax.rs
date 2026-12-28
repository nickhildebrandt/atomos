// SPDX-License-Identifier: Apache-2.0

//! The pattern as PCRE2 writes it, read into a tree: PCRE2's syntax in its
//! 8-bit mode without UTF, its default character tables (the C locale's)
//! and its default newline, the line feed -- the mode Suricata compiles a
//! rule's `pcre` in and `ModSecurity`'s `@rx` reads a CRS rule's expression
//! in. Option letters set inside the pattern are applied as the reader
//! meets them, so the tree's literals, classes and assertions already have
//! the meaning their place gives them. What reaches beyond a linear
//! automaton is refused by name ([`Refusal`]).

use regex_syntax::hir::{ClassBytes, ClassBytesRange};

use crate::pcre::{Error, Flags, Refusal};

/// How deeply groups may nest: the reader descends once per group, and
/// PCRE2's own default bound is 250.
const NESTING_LIMIT: usize = 250;

/// The largest count a quantifier may give, PCRE2's own.
pub(crate) const REPETITION_LIMIT: u32 = 65_535;

/// An assertion of a position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Assertion {
    /// The start of the subject: `\A`, and `^` outside multiline mode.
    Start,
    /// The start of a line, `^` in multiline mode: the subject's start, or
    /// after a line feed that is not its last byte.
    LineStart,
    /// The end of the subject, or before a line feed that is its last
    /// byte: `\Z`, and `$` outside multiline mode.
    EndOrFinalLineFeed,
    /// The very end of the subject: `\z`, and `$` with dollar-end-only.
    End,
    /// The end of a line, `$` in multiline mode: before any line feed, or
    /// at the subject's end.
    LineEnd,
    /// A word boundary, `\b`.
    WordBoundary,
    /// No word boundary, `\B`.
    NotWordBoundary,
}

/// A part of a pattern, with the meaning the options at its place give it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Node {
    /// Matches the empty string.
    Empty,
    /// One of a set of bytes.
    Class(ClassBytes),
    /// An assertion, and the offset where it stands.
    Assert(Assertion, usize),
    /// A capturing group, its number counted from 1 and its name.
    Group {
        /// The group's number.
        index: u32,
        /// The group's name, if it has one.
        name: Option<String>,
        /// What the group holds.
        node: Box<Node>,
    },
    /// Parts one after the other.
    Concat(Vec<Node>),
    /// Alternatives in their order of priority.
    Alternation(Vec<Node>),
    /// A repetition.
    Repeat {
        /// What is repeated.
        node: Box<Node>,
        /// The fewest times.
        min: u32,
        /// The most times, or none for no bound.
        max: Option<u32>,
        /// Whether as many as possible are taken first.
        greedy: bool,
    },
}

/// The options in force at a place of the pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one of PCRE2's options, set apart from every other"
)]
struct Options {
    /// `i`: ASCII letters match either case.
    caseless: bool,
    /// `s`: `.` matches a line feed too.
    dot_all: bool,
    /// `m`: `^` and `$` match at lines.
    multiline: bool,
    /// `x`: white space and `#` comments outside classes are ignored.
    extended: bool,
    /// `xx`: spaces and tabs inside classes are ignored too.
    extended_more: bool,
    /// `n`: a group without a name does not capture.
    no_auto_capture: bool,
    /// `U`: quantifiers are lazy unless followed by `?`.
    ungreedy: bool,
}

/// The reader's state: the pattern and where it stands.
#[derive(Debug)]
pub(crate) struct Reader<'p> {
    /// The pattern.
    pattern: &'p [u8],
    /// The offset of the next byte.
    at: usize,
    /// The options at the place.
    options: Options,
    /// `$` means the very end only; `\Z` keeps its meaning.
    dollar_end_only: bool,
    /// How many capturing groups were opened so far.
    groups: u32,
    /// The names of the named groups opened so far.
    names: Vec<String>,
    /// How deeply groups nest at the place.
    depth: usize,
}

impl<'p> Reader<'p> {
    /// A reader at the start of `pattern` with `flags`.
    pub(crate) fn new(pattern: &'p [u8], flags: Flags) -> Self {
        Self {
            pattern,
            at: 0,
            options: Options {
                caseless: flags.caseless,
                dot_all: flags.dot_all,
                multiline: flags.multiline,
                extended: flags.extended,
                extended_more: false,
                no_auto_capture: false,
                ungreedy: flags.ungreedy,
            },
            dollar_end_only: flags.dollar_end_only,
            groups: 0,
            names: Vec::new(),
            depth: 0,
        }
    }

    /// A refusal at the reader's place.
    fn refused(&self, what: Refusal) -> Error {
        Error { what, at: self.at }
    }

    /// A refusal at `at`.
    fn refused_at(what: Refusal, at: usize) -> Error {
        Error { what, at }
    }

    /// The next byte, unconsumed.
    fn peek(&self) -> Option<u8> {
        self.pattern.get(self.at).copied()
    }

    /// The byte `ahead` places after the next one, unconsumed.
    fn peek_at(&self, ahead: usize) -> Option<u8> {
        self.pattern.get(self.at + ahead).copied()
    }

    /// Whether the pattern continues with `text` at the place.
    fn looking_at(&self, text: &[u8]) -> bool {
        self.pattern
            .get(self.at..)
            .is_some_and(|rest| rest.starts_with(text))
    }

    /// Consumes and returns the next byte.
    fn next_byte(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.at += 1;
        Some(byte)
    }

    /// Reads the whole pattern.
    pub(crate) fn read(mut self) -> Result<Node, Error> {
        let node = self.alternation()?;
        if self.peek() == Some(b')') {
            return Err(self.refused(Refusal::UnmatchedParenthesis));
        }
        Ok(node)
    }

    /// Passes over white space and comments in extended mode.
    fn skip_ignored(&mut self) {
        if !self.options.extended {
            return;
        }
        while let Some(byte) = self.peek() {
            // The C locale's white space, and the next line control, which
            // PCRE2 built with Unicode skips in every mode.
            if matches!(byte, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r' | 0x85) {
                self.at += 1;
            } else if byte == b'#' {
                while let Some(byte) = self.next_byte() {
                    if byte == b'\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    /// Reads alternatives up to the end of the pattern or the group.
    fn alternation(&mut self) -> Result<Node, Error> {
        let mut branches = vec![self.concatenation()?];
        while self.peek() == Some(b'|') {
            self.at += 1;
            branches.push(self.concatenation()?);
        }
        Ok(if branches.len() == 1 {
            branches.pop().unwrap_or(Node::Empty)
        } else {
            Node::Alternation(branches)
        })
    }

    /// Reads one alternative: items, each with its quantifier.
    fn concatenation(&mut self) -> Result<Node, Error> {
        let mut items = Vec::new();
        // Where the last item began and whether it took a quantifier, while
        // a quantifier may still follow it.
        let mut last: Option<(usize, bool)> = None;
        loop {
            self.skip_ignored();
            let byte = match self.peek() {
                None | Some(b'|' | b')') => break,
                Some(byte) => byte,
            };
            let start = self.at;
            let ignorable =
                self.looking_at(b"\\E") || self.looking_at(b"\\Q") || self.looking_at(b"(?#");
            let quoted = self.looking_at(b"\\Q");
            let Some(item) = self.item(byte)? else {
                // `\E`, an empty `\Q\E` and a comment are nothing at all in
                // PCRE2: a quantifier after one repeats the item before it.
                // An option setting is no item, and nothing follows it to
                // repeat.
                if !ignorable {
                    last = None;
                    continue;
                }
                self.skip_ignored();
                let at = self.at;
                if self.quantifier()?.is_none() {
                    continue;
                }
                self.at = at;
                match (last, items.pop()) {
                    (Some((_, true)), _) => {
                        return Err(Self::refused_at(Refusal::QuantifierAfterQuantifier, at));
                    }
                    (Some((start, false)), Some(item)) => {
                        let (item, _) = self.quantified(item, start)?;
                        items.push(item);
                        last = Some((start, true));
                    }
                    _ => return Err(Self::refused_at(Refusal::NothingToRepeat, at)),
                }
                continue;
            };
            // A quantifier after `\Q...\E` repeats its last byte alone.
            let item = match item {
                Node::Concat(mut bytes) if quoted => {
                    let last_byte = bytes.pop().unwrap_or(Node::Empty);
                    items.extend(bytes);
                    last_byte
                }
                item => item,
            };
            self.skip_ignored();
            let (item, quantified) = self.quantified(item, start)?;
            items.push(item);
            last = Some((start, quantified));
        }
        Ok(match items.len() {
            0 => Node::Empty,
            1 => items.pop().unwrap_or(Node::Empty),
            _ => Node::Concat(items),
        })
    }

    /// Applies the quantifier that follows `item`, which began at `start`,
    /// if one does, and says whether one did. A second quantifier after it
    /// is refused, as PCRE2 refuses it.
    fn quantified(&mut self, item: Node, start: usize) -> Result<(Node, bool), Error> {
        let at = self.at;
        let Some((min, max)) = self.quantifier()? else {
            return Ok((item, false));
        };
        if matches!(item, Node::Assert(..)) {
            return Err(Self::refused_at(Refusal::NothingToRepeat, start));
        }
        let mut greedy = !self.options.ungreedy;
        match self.peek() {
            Some(b'?') => {
                self.at += 1;
                greedy = !greedy;
            }
            Some(b'+') => return Err(Self::refused_at(Refusal::PossessiveQuantifier, at)),
            _ => {}
        }
        self.skip_ignored();
        let after = self.at;
        if self.quantifier()?.is_some() {
            return Err(Self::refused_at(Refusal::QuantifierAfterQuantifier, after));
        }
        self.at = after;
        Ok((
            Node::Repeat {
                node: Box::new(item),
                min,
                max,
                greedy,
            },
            true,
        ))
    }

    /// Reads a quantifier at the place, if one stands there.
    fn quantifier(&mut self) -> Result<Option<(u32, Option<u32>)>, Error> {
        match self.peek() {
            Some(b'*') => {
                self.at += 1;
                Ok(Some((0, None)))
            }
            Some(b'+') => {
                self.at += 1;
                Ok(Some((1, None)))
            }
            Some(b'?') => {
                self.at += 1;
                Ok(Some((0, Some(1))))
            }
            Some(b'{') => self.counted(),
            _ => Ok(None),
        }
    }

    /// Reads `{n}`, `{n,}`, `{n,m}` or `{,m}`, spaces and tabs allowed
    /// inside as PCRE2 allows them; a brace that begins none of them is a
    /// literal and is left to be read as one.
    fn counted(&mut self) -> Result<Option<(u32, Option<u32>)>, Error> {
        let start = self.at;
        let mut at = start + 1;
        let blanks = |pattern: &[u8], mut at: usize| {
            while matches!(pattern.get(at), Some(b' ' | b'\t')) {
                at += 1;
            }
            at
        };
        let digits = |pattern: &[u8], mut at: usize| {
            let begin = at;
            let mut value: u64 = 0;
            while let Some(&digit) = pattern.get(at).filter(|byte| byte.is_ascii_digit()) {
                value = (value * 10 + u64::from(digit - b'0')).min(u64::from(u32::MAX));
                at += 1;
            }
            (at > begin).then_some((value, at))
        };
        at = blanks(self.pattern, at);
        let lower = digits(self.pattern, at);
        if let Some((_, after)) = lower {
            at = blanks(self.pattern, after);
        }
        let (min, max) = match self.pattern.get(at) {
            Some(b'}') if lower.is_some() => {
                at += 1;
                let value = lower.map_or(0, |(value, _)| value);
                (value, Some(value))
            }
            Some(b',') => {
                at = blanks(self.pattern, at + 1);
                let upper = digits(self.pattern, at);
                if let Some((_, after)) = upper {
                    at = blanks(self.pattern, after);
                }
                if self.pattern.get(at) != Some(&b'}') || (lower.is_none() && upper.is_none()) {
                    return Ok(None);
                }
                at += 1;
                (
                    lower.map_or(0, |(value, _)| value),
                    upper.map(|(value, _)| value),
                )
            }
            _ => return Ok(None),
        };
        let limit = u64::from(REPETITION_LIMIT);
        if min > limit || max.is_some_and(|max| max > limit) {
            return Err(Self::refused_at(Refusal::RepetitionTooLarge, start));
        }
        if max.is_some_and(|max| max < min) {
            return Err(Self::refused_at(Refusal::RepetitionOutOfOrder, start));
        }
        self.at = at;
        // Both are at most REPETITION_LIMIT here, so they fit.
        let narrow = |value: u64| u32::try_from(value).unwrap_or(REPETITION_LIMIT);
        Ok(Some((narrow(min), max.map(narrow))))
    }

    /// Reads one item: `None` for what matches nothing and repeats nothing
    /// (an option setting, a comment, an empty quotation).
    fn item(&mut self, byte: u8) -> Result<Option<Node>, Error> {
        let start = self.at;
        self.at += 1;
        let node = match byte {
            b'(' => return self.group(start),
            b'[' => {
                if let Some((terminator, _)) = self.posix_end(start) {
                    return Err(Self::refused_at(
                        if terminator == b':' {
                            Refusal::PosixClassOutsideClass
                        } else {
                            Refusal::PosixCollatingElement
                        },
                        start,
                    ));
                }
                Node::Class(self.class(start)?)
            }
            b'.' => Node::Class(if self.options.dot_all {
                any_byte()
            } else {
                not_line_feed()
            }),
            b'^' => Node::Assert(
                if self.options.multiline {
                    Assertion::LineStart
                } else {
                    Assertion::Start
                },
                start,
            ),
            b'$' => Node::Assert(
                if self.options.multiline {
                    Assertion::LineEnd
                } else if self.dollar_end_only {
                    Assertion::End
                } else {
                    Assertion::EndOrFinalLineFeed
                },
                start,
            ),
            b'\\' => return self.escape(start),
            b'*' | b'+' | b'?' => return Err(Self::refused_at(Refusal::NothingToRepeat, start)),
            b'{' => {
                self.at = start;
                if self.counted()?.is_some() {
                    return Err(Self::refused_at(Refusal::NothingToRepeat, start));
                }
                self.at = start + 1;
                self.literal(b'{')
            }
            _ => self.literal(byte),
        };
        Ok(Some(node))
    }

    /// One byte as a literal, in either case where the options say so.
    fn literal(&self, byte: u8) -> Node {
        Node::Class(byte_class(byte, self.options.caseless))
    }

    /// Reads what follows a backslash outside a class.
    fn escape(&mut self, start: usize) -> Result<Option<Node>, Error> {
        let Some(byte) = self.next_byte() else {
            return Err(Self::refused_at(Refusal::TrailingBackslash, start));
        };
        let node = match byte {
            b'A' => Node::Assert(Assertion::Start, start),
            b'z' => Node::Assert(Assertion::End, start),
            b'Z' => Node::Assert(Assertion::EndOrFinalLineFeed, start),
            b'b' => Node::Assert(Assertion::WordBoundary, start),
            b'B' => Node::Assert(Assertion::NotWordBoundary, start),
            b'G' => return Err(Self::refused_at(Refusal::ContinuationAnchor, start)),
            b'K' => return Err(Self::refused_at(Refusal::MatchStartReset, start)),
            b'R' => return Err(Self::refused_at(Refusal::NewlineSequence, start)),
            b'X' => return Err(Self::refused_at(Refusal::GraphemeCluster, start)),
            b'p' | b'P' => return Err(Self::refused_at(Refusal::UnicodeProperty, start)),
            b'g' | b'k' => return Err(Self::refused_at(Refusal::BackReference, start)),
            // `\N{U+..}` names a code point in UTF mode alone.
            b'N' if self.looking_at(b"{U+") => {
                return Err(Self::refused_at(Refusal::MalformedEscape, start));
            }
            b'N' => Node::Class(not_line_feed()),
            b'C' => Node::Class(any_byte()),
            b'Q' => return Ok(self.quotation()),
            b'E' => return Ok(None),
            b'1'..=b'9' => {
                self.at = start + 1;
                return self.number_escape(start).map(Some);
            }
            _ => {
                self.at = start + 1;
                let class = self.class_escape(false, start)?;
                Node::Class(self.cased(class))
            }
        };
        Ok(Some(node))
    }

    /// Reads `\Q...\E`: every byte up to `\E`, or to the pattern's end, a
    /// literal.
    fn quotation(&mut self) -> Option<Node> {
        let mut items = Vec::new();
        while let Some(byte) = self.next_byte() {
            if byte == b'\\' && self.peek() == Some(b'E') {
                self.at += 1;
                break;
            }
            items.push(self.literal(byte));
        }
        match items.len() {
            0 => None,
            1 => items.pop(),
            _ => Some(Node::Concat(items)),
        }
    }

    /// Reads `\` followed by a digit other than 0: a back-reference, which
    /// is refused, or an octal escape, PCRE2's rule deciding which.
    fn number_escape(&mut self, start: usize) -> Result<Node, Error> {
        let mut value: u32 = 0;
        let mut at = self.at;
        while let Some(&digit) = self.pattern.get(at).filter(|byte| byte.is_ascii_digit()) {
            value = value
                .saturating_mul(10)
                .saturating_add(u32::from(digit - b'0'));
            at += 1;
        }
        let first = self.peek().unwrap_or(b'0');
        if value < 10 || matches!(first, b'8' | b'9') || value <= self.groups {
            return Err(Self::refused_at(Refusal::BackReference, start));
        }
        let byte = self.octal(3, start)?;
        Ok(self.literal(byte))
    }

    /// Reads up to `most` octal digits as one byte.
    fn octal(&mut self, most: usize, start: usize) -> Result<u8, Error> {
        let mut value: u32 = 0;
        for _ in 0..most {
            match self.peek() {
                Some(digit @ b'0'..=b'7') => {
                    value = value * 8 + u32::from(digit - b'0');
                    self.at += 1;
                }
                _ => break,
            }
        }
        u8::try_from(value).map_err(|_| Self::refused_at(Refusal::CodePointTooLarge, start))
    }

    /// Reads up to `most` hexadecimal digits.
    fn hexadecimal(&mut self, most: usize) -> (u32, usize) {
        let mut value: u32 = 0;
        let mut count = 0;
        while count < most {
            let Some(digit) = self.peek().and_then(|byte| char::from(byte).to_digit(16)) else {
                break;
            };
            value = value.saturating_mul(16).saturating_add(digit);
            self.at += 1;
            count += 1;
        }
        (value, count)
    }

    /// Reads the escape after a backslash (the reader at the byte after it)
    /// that stands for a set of bytes or one byte, inside a class if
    /// `in_class`.
    fn class_escape(&mut self, in_class: bool, start: usize) -> Result<ClassBytes, Error> {
        let Some(byte) = self.next_byte() else {
            return Err(Self::refused_at(Refusal::TrailingBackslash, start));
        };
        let single = |byte: u8| ClassBytes::new([ClassBytesRange::new(byte, byte)]);
        Ok(match byte {
            b'd' => digits(),
            b'D' => negated(digits()),
            b's' => spaces(),
            b'S' => negated(spaces()),
            b'w' => word(),
            b'W' => negated(word()),
            b'h' => horizontal_spaces(),
            b'H' => negated(horizontal_spaces()),
            b'v' => vertical_spaces(),
            b'V' => negated(vertical_spaces()),
            b'a' => single(0x07),
            b'e' => single(0x1B),
            b'f' => single(0x0C),
            b'n' => single(b'\n'),
            b'r' => single(b'\r'),
            b't' => single(b'\t'),
            b'b' if in_class => single(0x08),
            b'0' => single(self.octal(2, start)?),
            b'1'..=b'7' if in_class => {
                self.at -= 1;
                single(self.octal(3, start)?)
            }
            b'8' | b'9' if in_class => single(byte),
            b'o' => {
                if self.next_byte() != Some(b'{') {
                    return Err(Self::refused_at(Refusal::MalformedEscape, start));
                }
                let mut value: u32 = 0;
                let mut count = 0;
                while let Some(digit @ b'0'..=b'7') = self.peek() {
                    value = value
                        .saturating_mul(8)
                        .saturating_add(u32::from(digit - b'0'));
                    self.at += 1;
                    count += 1;
                }
                if count == 0 || self.next_byte() != Some(b'}') {
                    return Err(Self::refused_at(Refusal::MalformedEscape, start));
                }
                single(
                    u8::try_from(value)
                        .map_err(|_| Self::refused_at(Refusal::CodePointTooLarge, start))?,
                )
            }
            b'x' => {
                if self.peek() == Some(b'{') {
                    self.at += 1;
                    let (value, count) = self.hexadecimal(usize::MAX);
                    if count == 0 || self.next_byte() != Some(b'}') {
                        return Err(Self::refused_at(Refusal::MalformedEscape, start));
                    }
                    single(
                        u8::try_from(value)
                            .map_err(|_| Self::refused_at(Refusal::CodePointTooLarge, start))?,
                    )
                } else {
                    let (value, _) = self.hexadecimal(2);
                    single(u8::try_from(value).unwrap_or(u8::MAX))
                }
            }
            b'c' => {
                let Some(control) = self.next_byte().filter(|byte| (0x20..0x7F).contains(byte))
                else {
                    return Err(Self::refused_at(Refusal::MalformedEscape, start));
                };
                single(control.to_ascii_uppercase() ^ 0x40)
            }
            b'N' | b'R' | b'X' | b'B' if in_class => {
                return Err(Self::refused_at(Refusal::MalformedEscape, start));
            }
            b'p' | b'P' => return Err(Self::refused_at(Refusal::UnicodeProperty, start)),
            _ if byte.is_ascii_alphanumeric() => {
                return Err(Self::refused_at(Refusal::UnknownEscape, start));
            }
            _ => single(byte),
        })
    }

    /// `class` with the other case of every ASCII letter in it, where the
    /// options say so.
    fn cased(&self, class: ClassBytes) -> ClassBytes {
        if self.options.caseless {
            folded(class)
        } else {
            class
        }
    }

    /// Reads a class after its `[`, which stood at `start`.
    fn class(&mut self, start: usize) -> Result<ClassBytes, Error> {
        let negate = self.peek() == Some(b'^');
        if negate {
            self.at += 1;
        }
        let mut class = ClassBytes::empty();
        let mut first = true;
        loop {
            let Some(byte) = self.peek() else {
                return Err(Self::refused_at(Refusal::UnclosedClass, start));
            };
            if self.options.extended_more && matches!(byte, b' ' | b'\t') {
                self.at += 1;
                continue;
            }
            if byte == b']' && !first {
                self.at += 1;
                break;
            }
            first = false;
            if self.looking_at(b"\\E") {
                self.at += 2;
                continue;
            }
            if self.looking_at(b"\\Q") {
                self.quoted_members(&mut class);
                if self.peek() == Some(b'-') && self.peek_at(1).is_some_and(|after| after != b']') {
                    return Err(self.refused(Refusal::QuotationInClass));
                }
                continue;
            }
            if byte == b'['
                && let Some((terminator, close)) = self.posix_end(self.at)
            {
                class.union(&self.posix(terminator, close)?);
                continue;
            }
            let item_start = self.at;
            let low = self.class_atom()?;
            let range_follows =
                self.peek() == Some(b'-') && self.peek_at(1).is_some_and(|after| after != b']');
            let Some(low) = low.single() else {
                if range_follows {
                    return Err(Self::refused_at(Refusal::InvalidRange, item_start));
                }
                class.union(&low.set);
                continue;
            };
            if !range_follows {
                class.union(&ClassBytes::new([ClassBytesRange::new(low, low)]));
                continue;
            }
            self.at += 1;
            if self.peek() == Some(b'[') && self.peek_at(1) == Some(b':') {
                return Err(Self::refused_at(Refusal::InvalidRange, item_start));
            }
            let high = self.class_atom()?;
            let Some(high) = high.single() else {
                return Err(Self::refused_at(Refusal::InvalidRange, item_start));
            };
            if high < low {
                return Err(Self::refused_at(Refusal::InvalidRange, item_start));
            }
            class.union(&ClassBytes::new([ClassBytesRange::new(low, high)]));
        }
        let mut class = self.cased(class);
        if negate {
            class.negate();
        }
        Ok(class)
    }

    /// Reads `\Q...\E` inside a class, at the place: every byte up to `\E`,
    /// or to the pattern's end, a member.
    fn quoted_members(&mut self, class: &mut ClassBytes) {
        self.at += 2;
        while let Some(byte) = self.next_byte() {
            if byte == b'\\' && self.peek() == Some(b'E') {
                self.at += 1;
                break;
            }
            class.union(&ClassBytes::new([ClassBytesRange::new(byte, byte)]));
        }
    }

    /// Reads one member of a class: a byte or an escape.
    fn class_atom(&mut self) -> Result<Atom, Error> {
        // A member is read where the class goes on: a byte stands there.
        let byte = self.next_byte().unwrap_or(b']');
        if byte != b'\\' {
            return Ok(Atom::byte(byte));
        }
        let escape = self.at - 1;
        let is_set = matches!(
            self.peek(),
            Some(b'd' | b'D' | b's' | b'S' | b'w' | b'W' | b'h' | b'H' | b'v' | b'V')
        );
        if self.looking_at(b"Q") || self.looking_at(b"E") {
            return Err(Self::refused_at(Refusal::QuotationInClass, escape));
        }
        let set = self.class_escape(true, escape)?;
        Ok(if is_set {
            Atom { set, single: None }
        } else {
            let single = set.ranges().first().map(ClassBytesRange::start);
            Atom { set, single }
        })
    }

    /// Where a POSIX construct beginning at `from` -- a `[` and then `:`,
    /// `.` or `=` -- closes, as PCRE2's `check_posix_syntax` finds it: its
    /// terminator and the offset of the terminator before its `]`; none
    /// where no `]` comes first, and the `[` is a literal.
    fn posix_end(&self, from: usize) -> Option<(u8, usize)> {
        let terminator = *self.pattern.get(from + 1)?;
        if !matches!(terminator, b':' | b'.' | b'=') {
            return None;
        }
        let mut at = from + 2;
        while let Some(&byte) = self.pattern.get(at) {
            let next = self.pattern.get(at + 1).copied();
            if byte == b'\\' && matches!(next, Some(b']' | b'\\')) {
                at += 2;
                continue;
            }
            if (byte == b'[' && next == Some(terminator)) || byte == b']' {
                return None;
            }
            if byte == terminator && next == Some(b']') {
                return Some((terminator, at));
            }
            at += 1;
        }
        None
    }

    /// Reads the POSIX construct at the place, whose `terminator` stands at
    /// `close`: a class, `[:name:]` or `[:^name:]`, or a collating element,
    /// which is refused. In caseless mode `lower` and `upper` are `alpha`,
    /// as PCRE2 reads them, before a `^` negates them.
    fn posix(&mut self, terminator: u8, close: usize) -> Result<ClassBytes, Error> {
        let start = self.at;
        if terminator != b':' {
            return Err(Self::refused_at(Refusal::PosixCollatingElement, start));
        }
        let inner = self.pattern.get(start + 2..close).unwrap_or(&[]);
        let (negate, name) = match inner.split_first() {
            Some((b'^', name)) => (true, name),
            _ => (false, inner),
        };
        let name = match name {
            b"lower" | b"upper" if self.options.caseless => &b"alpha"[..],
            name => name,
        };
        let ranges: &[(u8, u8)] = match name {
            b"alnum" => &[(b'0', b'9'), (b'A', b'Z'), (b'a', b'z')],
            b"alpha" => &[(b'A', b'Z'), (b'a', b'z')],
            b"ascii" => &[(0, 0x7F)],
            b"blank" => &[(b'\t', b'\t'), (b' ', b' ')],
            b"cntrl" => &[(0, 0x1F), (0x7F, 0x7F)],
            b"digit" => &[(b'0', b'9')],
            b"graph" => &[(0x21, 0x7E)],
            b"lower" => &[(b'a', b'z')],
            b"print" => &[(0x20, 0x7E)],
            b"punct" => &[(0x21, 0x2F), (0x3A, 0x40), (0x5B, 0x60), (0x7B, 0x7E)],
            b"space" => &[(b'\t', b'\r'), (b' ', b' ')],
            b"upper" => &[(b'A', b'Z')],
            b"word" => &[(b'0', b'9'), (b'A', b'Z'), (b'_', b'_'), (b'a', b'z')],
            b"xdigit" => &[(b'0', b'9'), (b'A', b'F'), (b'a', b'f')],
            _ => return Err(Self::refused_at(Refusal::UnknownPosixClass, start)),
        };
        self.at = close + 2;
        let mut class = ClassBytes::new(
            ranges
                .iter()
                .map(|&(low, high)| ClassBytesRange::new(low, high)),
        );
        if negate {
            class.negate();
        }
        Ok(class)
    }

    /// Reads a group after its `(`, which stood at `start`; `None` for an
    /// option setting or a comment, which match nothing.
    fn group(&mut self, start: usize) -> Result<Option<Node>, Error> {
        if self.peek() == Some(b'*') {
            return Err(Self::refused_at(Refusal::BacktrackingVerb, start));
        }
        if self.peek() != Some(b'?') {
            if self.options.no_auto_capture {
                return self.group_body(start, None).map(Some);
            }
            self.groups += 1;
            let index = self.groups;
            return self.group_body(start, Some((index, None))).map(Some);
        }
        self.at += 1;
        let Some(kind) = self.next_byte() else {
            return Err(Self::refused_at(Refusal::UnclosedGroup, start));
        };
        match kind {
            b':' => self.group_body(start, None).map(Some),
            b'#' => {
                loop {
                    match self.next_byte() {
                        Some(b')') => break,
                        Some(_) => {}
                        None => return Err(Self::refused_at(Refusal::UnclosedComment, start)),
                    }
                }
                Ok(None)
            }
            b'=' | b'!' => Err(Self::refused_at(Refusal::Lookahead, start)),
            b'>' => Err(Self::refused_at(Refusal::AtomicGroup, start)),
            b'|' => Err(Self::refused_at(Refusal::BranchReset, start)),
            b'(' => Err(Self::refused_at(Refusal::Conditional, start)),
            b'C' => Err(Self::refused_at(Refusal::Callout, start)),
            b'R' | b'0'..=b'9' | b'+' | b'&' => Err(Self::refused_at(Refusal::Subroutine, start)),
            b'-' if self.peek().is_some_and(|byte| byte.is_ascii_digit()) => {
                Err(Self::refused_at(Refusal::Subroutine, start))
            }
            b'<' => match self.peek() {
                Some(b'=' | b'!') => Err(Self::refused_at(Refusal::Lookbehind, start)),
                _ => self.named_group(start, b'>'),
            },
            b'\'' => self.named_group(start, b'\''),
            b'P' => match self.next_byte() {
                Some(b'<') => self.named_group(start, b'>'),
                Some(b'=') => Err(Self::refused_at(Refusal::BackReference, start)),
                Some(b'>') => Err(Self::refused_at(Refusal::Subroutine, start)),
                _ => Err(Self::refused_at(Refusal::UnknownGroup, start)),
            },
            _ => {
                self.at -= 1;
                self.option_setting(start)
            }
        }
    }

    /// Reads a named group's name up to `close`, then its body.
    fn named_group(&mut self, start: usize, close: u8) -> Result<Option<Node>, Error> {
        let name_start = self.at;
        while self
            .peek()
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            self.at += 1;
        }
        let name = self.pattern.get(name_start..self.at).unwrap_or(&[]);
        if name.is_empty()
            || name.first().is_some_and(u8::is_ascii_digit)
            || self.next_byte() != Some(close)
        {
            return Err(Self::refused_at(Refusal::MalformedGroupName, start));
        }
        let name = String::from_utf8_lossy(name).into_owned();
        // PCRE2 refuses a name given twice unless its DUPNAMES option is
        // set, which `(?J)` sets and no flag here reads.
        if self.names.contains(&name) {
            return Err(Self::refused_at(Refusal::DuplicateGroupName, start));
        }
        self.names.push(name.clone());
        self.groups += 1;
        let index = self.groups;
        self.group_body(start, Some((index, Some(name)))).map(Some)
    }

    /// Reads option letters: `(?i-sm)`, which sets them to the end of the
    /// enclosing group, or `(?i-sm:...)`, which sets them for its own body;
    /// a leading `^` unsets `i`, `m`, `n`, `s` and `x` first, and may not be
    /// followed by `-`.
    fn option_setting(&mut self, start: usize) -> Result<Option<Node>, Error> {
        let mut options = self.options;
        let mut on = true;
        let mut reset = false;
        if self.peek() == Some(b'^') {
            self.at += 1;
            reset = true;
            options.caseless = false;
            options.multiline = false;
            options.no_auto_capture = false;
            options.dot_all = false;
            options.extended = false;
            options.extended_more = false;
        }
        loop {
            let at = self.at;
            let Some(byte) = self.next_byte() else {
                return Err(Self::refused_at(Refusal::UnclosedGroup, start));
            };
            match byte {
                b'i' => options.caseless = on,
                b's' => options.dot_all = on,
                b'm' => options.multiline = on,
                b'n' => options.no_auto_capture = on,
                b'x' if on && self.peek() == Some(b'x') => {
                    self.at += 1;
                    options.extended = true;
                    options.extended_more = true;
                }
                b'x' => {
                    options.extended = on;
                    if !on {
                        options.extended_more = false;
                    }
                }
                b'U' => options.ungreedy = on,
                b'-' if on && !reset => on = false,
                b')' => {
                    self.options = options;
                    return Ok(None);
                }
                b':' => {
                    let outer = self.options;
                    self.options = options;
                    let node = self.group_body(start, None);
                    self.options = outer;
                    return node.map(Some);
                }
                _ => return Err(Self::refused_at(Refusal::UnknownOption, at)),
            }
        }
    }

    /// Reads a group's alternatives up to its `)`, with its options kept
    /// to it; captured as group `capture` if one is given.
    fn group_body(
        &mut self,
        start: usize,
        capture: Option<(u32, Option<String>)>,
    ) -> Result<Node, Error> {
        self.depth += 1;
        if self.depth > NESTING_LIMIT {
            return Err(Self::refused_at(Refusal::NestedTooDeeply, start));
        }
        let outer = self.options;
        let node = self.alternation()?;
        self.options = outer;
        self.depth -= 1;
        if self.next_byte() != Some(b')') {
            return Err(Self::refused_at(Refusal::UnclosedGroup, start));
        }
        Ok(match capture {
            Some((index, name)) => Node::Group {
                index,
                name,
                node: Box::new(node),
            },
            None => node,
        })
    }
}

/// A member of a class: a set of bytes, and the one byte it is where it is
/// one, which a range may begin or end with.
#[derive(Debug, Clone)]
struct Atom {
    /// The bytes.
    set: ClassBytes,
    /// The one byte, if the member is one byte.
    single: Option<u8>,
}

impl Atom {
    /// The member of one byte.
    fn byte(byte: u8) -> Self {
        Self {
            set: ClassBytes::new([ClassBytesRange::new(byte, byte)]),
            single: Some(byte),
        }
    }

    /// The one byte, if the member is one byte.
    fn single(&self) -> Option<u8> {
        self.single
    }
}

/// Every byte.
pub(crate) fn any_byte() -> ClassBytes {
    ClassBytes::new([ClassBytesRange::new(0, u8::MAX)])
}

/// Every byte but a line feed.
fn not_line_feed() -> ClassBytes {
    ClassBytes::new([
        ClassBytesRange::new(0, b'\n' - 1),
        ClassBytesRange::new(b'\n' + 1, u8::MAX),
    ])
}

/// `\d`: the ASCII digits.
fn digits() -> ClassBytes {
    ClassBytes::new([ClassBytesRange::new(b'0', b'9')])
}

/// `\s`: PCRE2's white space in the C locale -- the tab, the line feed,
/// the vertical tab, the form feed, the carriage return and the space.
fn spaces() -> ClassBytes {
    ClassBytes::new([
        ClassBytesRange::new(b'\t', b'\r'),
        ClassBytesRange::new(b' ', b' '),
    ])
}

/// `\w`: ASCII letters, digits and `_`.
fn word() -> ClassBytes {
    ClassBytes::new([
        ClassBytesRange::new(b'0', b'9'),
        ClassBytesRange::new(b'A', b'Z'),
        ClassBytesRange::new(b'_', b'_'),
        ClassBytesRange::new(b'a', b'z'),
    ])
}

/// `\h`: horizontal white space below 256 -- the tab, the space and the
/// no-break space.
fn horizontal_spaces() -> ClassBytes {
    ClassBytes::new([
        ClassBytesRange::new(b'\t', b'\t'),
        ClassBytesRange::new(b' ', b' '),
        ClassBytesRange::new(0xA0, 0xA0),
    ])
}

/// `\v`: vertical white space below 256 -- the line feed to the carriage
/// return, and the next-line byte.
fn vertical_spaces() -> ClassBytes {
    ClassBytes::new([
        ClassBytesRange::new(b'\n', b'\r'),
        ClassBytesRange::new(0x85, 0x85),
    ])
}

/// `class` negated.
fn negated(mut class: ClassBytes) -> ClassBytes {
    class.negate();
    class
}

/// The class of `byte`, with its other case if `caseless` and it is an
/// ASCII letter.
pub(crate) fn byte_class(byte: u8, caseless: bool) -> ClassBytes {
    let class = ClassBytes::new([ClassBytesRange::new(byte, byte)]);
    if caseless { folded(class) } else { class }
}

/// `class` with the other case of every ASCII letter it holds: the C
/// locale's case, which gives no byte above 0x7F another.
pub(crate) fn folded(mut class: ClassBytes) -> ClassBytes {
    let mut other = Vec::new();
    for range in class.ranges() {
        for (from, to) in [(b'a', b'z'), (b'A', b'Z')] {
            let low = range.start().max(from);
            let high = range.end().min(to);
            if low <= high {
                other.push(ClassBytesRange::new(low ^ 0x20, high ^ 0x20));
            }
        }
    }
    class.union(&ClassBytes::new(other));
    class
}
