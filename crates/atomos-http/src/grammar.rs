// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The grammar a head is read and written by (RFC 9112, RFC 9110 section
//! 5): what a token, a request target, a field value and a reason phrase
//! may hold, a head cut into its lines, and a field line read. One
//! definition, which the readers judge what they read by and the
//! constructors judge what they are given by, so that a head written is
//! one that reads.
//!
//! One tokenizer cuts a head into its parts for both of the crate's
//! readers: [`cut`] a line, [`request_line`] and [`status_line`] a start
//! line, [`field_line`] a field line. Each yields the parts as a lenient
//! reader takes them and every deviation from the grammar beside them;
//! the strict reader refuses at the first, the observer reports them all
//! (decision 0336: one reading of a head, so that a detector and a server
//! never read one apart).

use crate::{Error, Field, Fields, Limits};

/// The one version atomos reads and writes, as a head writes it.
pub(crate) const VERSION: &[u8] = b"HTTP/1.1";

/// Whether `bytes` is `HTTP/1.1`: true, or false where they are no
/// `HTTP-version` at all (RFC 9112 section 2.3).
///
/// # Errors
///
/// [`Error::Version`] for an `HTTP-version` of another number, HTTP/1.0
/// among them.
pub(crate) fn version(bytes: &[u8]) -> Result<bool, Error> {
    match bytes {
        VERSION => Ok(true),
        [b'H', b'T', b'T', b'P', b'/', major, b'.', minor]
            if major.is_ascii_digit() && minor.is_ascii_digit() =>
        {
            Err(Error::Version)
        }
        _ => Ok(false),
    }
}

/// Whether `byte` is a `tchar` (RFC 9110 section 5.6.2): a letter, a
/// digit, or one of ``!#$%&'*+-.^_`|~``.
pub(crate) const fn tchar(byte: u8) -> bool {
    matches!(
        byte,
        b'a'..=b'z'
            | b'A'..=b'Z'
            | b'0'..=b'9'
            | b'!'
            | b'#'..=b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
    )
}

/// Whether `bytes` is a `token` (RFC 9110 section 5.6.2): one `tchar` or
/// more -- a method, a field's name.
pub(crate) fn token(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|&byte| is(byte, TCHAR))
}

/// A byte's class: a `tchar`.
const TCHAR: u8 = 1;
/// A byte's class: one a request target holds.
const TARGET: u8 = 2;
/// A byte's class: text, of a field's value or a reason phrase.
const TEXT: u8 = 4;

/// Every byte's classes, by the byte: what a head's every byte is judged
/// by, looked up once rather than reckoned from ranges, for a head's
/// values and targets are its most bytes.
const CLASSES: [u8; 256] = classes();

/// Every byte's classes, reckoned from the predicates: [`CLASSES`]'s
/// making, run once while compiling.
const fn classes() -> [u8; 256] {
    let mut classes = [0; 256];
    let mut byte = 0;
    while byte < 256 {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the loop's index is below 256, a byte's every value"
        )]
        let value = byte as u8;
        classes[byte] = if tchar(value) { TCHAR } else { 0 }
            | if target_byte(value) { TARGET } else { 0 }
            | if text(value) { TEXT } else { 0 };
        byte += 1;
    }
    classes
}

/// Whether `byte` is of `class`.
fn is(byte: u8, class: u8) -> bool {
    CLASSES[usize::from(byte)] & class != 0
}

/// Whether `bytes` may be a request target as this crate reads one: one
/// character or more of those a URI holds (RFC 9112 section 3.2, whose
/// four forms are each of them alone; RFC 3986 section 2) -- no space, no
/// control, nothing beyond ASCII, no fragment's `#`, which no request
/// target holds, and none of the visible characters no URI holds, `"`, `<`,
/// `>`, `\`, `^`, `` ` ``, `{`, `|` and `}`.
pub(crate) fn target(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|&byte| is(byte, TARGET))
}

/// Whether `byte` may stand in a request target, as [`target`] reads one.
pub(crate) const fn target_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'$'..=b';' | b'=' | b'?'..=b'[' | b']' | b'_' | b'a'..=b'z' | b'~'
    )
}

/// Whether `byte` may stand inside a field's value or a reason phrase: a
/// visible character, `obs-text` (0x80 to 0xFF), a space or a tab (RFC
/// 9110 section 5.5, RFC 9112 section 4) -- never another control.
pub(crate) const fn text(byte: u8) -> bool {
    byte.is_ascii_graphic() || byte >= 0x80 || byte == b' ' || byte == b'\t'
}

/// Whether `bytes` is a field's value as it is written: text alone, no
/// space or tab before or after it (RFC 9110 section 5.5, which leaves
/// that white space out of the value).
pub(crate) fn value(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| is(byte, TEXT))
        && !bytes.first().is_some_and(|&byte| white(byte))
        && !bytes.last().is_some_and(|&byte| white(byte))
}

/// Whether `bytes` is a reason phrase (RFC 9112 section 4): text alone.
pub(crate) fn reason(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| is(byte, TEXT))
}

/// Whether `byte` is optional white space, `OWS` (RFC 9110 section 5.6.3).
pub(crate) fn white(byte: u8) -> bool {
    byte == b' ' || byte == b'\t'
}

/// A line cut off the front of a head's bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cut<'input> {
    /// The line, its end not included: the line feed and one carriage
    /// return before it.
    pub(crate) content: &'input [u8],
    /// The bytes it took, its end included.
    pub(crate) taken: usize,
    /// Deviation: ended by a line feed alone (RFC 9112 section 2.2).
    pub(crate) bare_line_feed: bool,
    /// Deviation: holds a carriage return that no line feed follows.
    pub(crate) carriage_return: bool,
}

/// The line `bytes` begin with, none where no line feed has come yet.
pub(crate) fn cut(bytes: &[u8]) -> Option<Cut<'_>> {
    let end = line_feed(bytes)?;
    let (content, bare_line_feed) = match bytes[..end].strip_suffix(b"\r") {
        Some(content) => (content, false),
        None => (&bytes[..end], true),
    };
    Some(Cut {
        content,
        taken: end + 1,
        bare_line_feed,
        carriage_return: content.contains(&b'\r'),
    })
}

/// A request line cut into its parts, as a server that takes white space
/// RFC 9112 refuses reads them: the method its first token, the version
/// its last where that begins as one (`HTTP/`, in any case), the target
/// all between.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RequestLine<'input> {
    /// The method.
    pub(crate) method: &'input [u8],
    /// The target, empty where the line names none.
    pub(crate) target: &'input [u8],
    /// The version, none for a line of none (HTTP/0.9's form).
    pub(crate) version: Option<&'input [u8]>,
    /// Deviation: white space at the line's ends, or other than one space
    /// between its parts.
    pub(crate) spaced: bool,
}

/// The parts of the request line `line`.
pub(crate) fn request_line(line: &[u8]) -> RequestLine<'_> {
    // The grammar's form, three parts one space apart and white space
    // nowhere else around them, is cut at its first and last space: what
    // the lenient cutting below makes of it, without its scans.
    if let (Some(first), Some(last)) = (
        line.iter().position(|&byte| white(byte)),
        line.iter().rposition(|&byte| white(byte)),
    ) && first > 0
        && first + 1 < last
        && line[first] == b' '
        && line[last] == b' '
        && !white(line[first + 1])
        && !white(line[last - 1])
        && versioned(&line[last + 1..])
    {
        return RequestLine {
            method: &line[..first],
            target: &line[first + 1..last],
            version: Some(&line[last + 1..]),
            spaced: false,
        };
    }
    spread(line)
}

/// The parts of the request line `line` however white space stands in it.
fn spread(line: &[u8]) -> RequestLine<'_> {
    let whole = trimmed(line);
    let mut spaced = whole.len() != line.len();
    let (method, rest, single) = first(whole);
    spaced |= !single;
    let (target, version) = match rest.iter().rposition(|&byte| white(byte)) {
        Some(at) if versioned(&rest[at + 1..]) => {
            let before = &rest[..=at];
            let target = trimmed(before);
            spaced |= before.len() - target.len() != 1 || rest[at] != b' ';
            (target, Some(&rest[at + 1..]))
        }
        None if versioned(rest) => (&rest[..0], Some(rest)),
        _ => (rest, None),
    };
    RequestLine {
        method,
        target,
        version,
        spaced,
    }
}

/// A status line cut into its parts: the version its first token, the
/// status its second, the reason all after the one byte that follows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StatusLine<'input> {
    /// The version.
    pub(crate) version: &'input [u8],
    /// The white space between version and status: one space in the
    /// grammar.
    pub(crate) gap: &'input [u8],
    /// The status.
    pub(crate) status: &'input [u8],
    /// The byte after the status, a space in the grammar; none where the
    /// line ends with it.
    pub(crate) separator: Option<u8>,
    /// The reason phrase.
    pub(crate) reason: &'input [u8],
    /// Deviation: white space before the version.
    pub(crate) indented: bool,
}

impl StatusLine<'_> {
    /// Whether white space stands where the grammar has none or one space
    /// alone: before the version, between version and status, after the
    /// status.
    pub(crate) fn spaced(&self) -> bool {
        self.indented || self.gap.len() > 1 || self.gap == b"\t" || self.separator == Some(b'\t')
    }
}

/// The parts of the status line `line`.
pub(crate) fn status_line(line: &[u8]) -> StatusLine<'_> {
    let start = line
        .iter()
        .position(|&byte| !white(byte))
        .unwrap_or(line.len());
    let version_end = start
        + line[start..]
            .iter()
            .position(|&byte| white(byte))
            .unwrap_or(line.len() - start);
    let rest = &line[version_end..];
    let gap = rest
        .iter()
        .position(|&byte| !white(byte))
        .unwrap_or(rest.len());
    let after = &rest[gap..];
    let end = after
        .iter()
        .position(|&byte| white(byte))
        .unwrap_or(after.len());
    StatusLine {
        version: &line[start..version_end],
        gap: &rest[..gap],
        status: &after[..end],
        separator: after.get(end).copied(),
        reason: after.get(end + 1..).unwrap_or_default(),
        indented: start != 0,
    }
}

/// The first token of `line` and what follows the white space after it;
/// whether that white space was one space alone, or none.
fn first(line: &[u8]) -> (&[u8], &[u8], bool) {
    let end = line
        .iter()
        .position(|&byte| white(byte))
        .unwrap_or(line.len());
    let rest = &line[end..];
    let gap = rest
        .iter()
        .position(|&byte| !white(byte))
        .unwrap_or(rest.len());
    (
        &line[..end],
        &rest[gap..],
        gap == 1 && rest[0] == b' ' || gap == 0,
    )
}

/// Whether `token` begins as a version does: `HTTP/`, in any case.
fn versioned(token: &[u8]) -> bool {
    token.len() >= 5 && token[..5].eq_ignore_ascii_case(b"HTTP/")
}

/// A field line cut into its parts (RFC 9112 section 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FieldLine<'input> {
    /// Deviation: a line that begins with white space, the continuation
    /// of a field folded over lines (`obs-fold`, RFC 9112 section 5.2), its
    /// white space taken off.
    Folded(&'input [u8]),
    /// Deviation: a line of no colon, which is no field line.
    Unnamed,
    /// A name and its value, white space around each taken off.
    Named {
        /// The name.
        name: &'input [u8],
        /// The value.
        value: &'input [u8],
        /// Deviation: white space before the colon.
        name_white: bool,
        /// Deviation: a name that is no token.
        name_invalid: bool,
        /// Deviation: a value that holds a control other than a tab.
        value_invalid: bool,
    },
}

/// The parts of the field line `content`.
pub(crate) fn field_line(content: &[u8]) -> FieldLine<'_> {
    if content.first().is_some_and(|&byte| white(byte)) {
        return FieldLine::Folded(trimmed(content));
    }
    let Some(colon) = content.iter().position(|&byte| byte == b':') else {
        return FieldLine::Unnamed;
    };
    // The line begins with no white space: only white space before the
    // colon can stand around the name, looked for where it would end.
    let written = &content[..colon];
    let name_white = written.last().is_some_and(|&byte| white(byte));
    let name = if name_white {
        trimmed(written)
    } else {
        written
    };
    let value = trimmed(&content[colon + 1..]);
    FieldLine::Named {
        name,
        value,
        name_white,
        name_invalid: !token(name),
        value_invalid: !value.iter().all(|&byte| is(byte, TEXT)),
    }
}

/// Where the first line feed of `bytes` stands: eight bytes looked at
/// at once, as a word, for a head's lines are tens of bytes long.
pub(crate) fn line_feed(bytes: &[u8]) -> Option<usize> {
    const ONES: u64 = u64::from_ne_bytes([1; 8]);
    const HIGHS: u64 = u64::from_ne_bytes([0x80; 8]);
    const FEEDS: u64 = u64::from_ne_bytes([b'\n'; 8]);
    let (words, rest) = bytes.as_chunks::<8>();
    let mut at = 0;
    for &word in words {
        // A byte of zero where the word holds a line feed; the lowest such
        // byte has its high bit set, and no byte below it has.
        let feeds = u64::from_le_bytes(word) ^ FEEDS;
        let found = feeds.wrapping_sub(ONES) & !feeds & HIGHS;
        if found != 0 {
            return Some(at + (found.trailing_zeros() / 8) as usize);
        }
        at += 8;
    }
    rest.iter()
        .position(|&byte| byte == b'\n')
        .map(|found| at + found)
}

/// How many bytes of a line's `before`, its bytes before its line feed,
/// show a carriage return no line feed follows (RFC 9112 section 2.2):
/// the first carriage return and the byte after it; none where no
/// carriage return has another byte after it -- one last may still be
/// followed by the line feed that ends the line.
pub(crate) fn bare_return(before: &[u8]) -> Option<usize> {
    before
        .iter()
        .position(|&byte| byte == b'\r')
        .map(|at| at + 2)
        .filter(|&shown| shown <= before.len())
}

/// The fault of `faults` a line's first bytes show, its `before` -- its
/// bytes before its line feed, or all that came of it: each fault with how
/// many bytes show it, and the one fewest show among those as many have
/// come of; none where no fault is shown yet. Every judgement of a line
/// goes through it, so that the same bytes are refused for the same fault
/// whether they come at once or apart (RFC 9112 section 2.2): a fault whose
/// bytes have not all come is never chosen before one whose have.
pub(crate) fn first_shown<F>(
    before: &[u8],
    faults: impl IntoIterator<Item = (Option<usize>, F)>,
) -> Option<F> {
    faults
        .into_iter()
        .filter_map(|(shown, fault)| {
            shown
                .filter(|&shown| shown <= before.len())
                .map(|shown| (shown, fault))
        })
        .min_by_key(|(shown, _)| *shown)
        .map(|(_, fault)| fault)
}

/// `bytes` without the optional white space around it.
pub(crate) fn trimmed(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&byte| !white(byte))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&byte| !white(byte))
        .map_or(start, |last| last + 1);
    &bytes[start..end]
}

/// The elements of a list's field lines, `values` (RFC 9110 section
/// 5.6.1): each value cut at its commas, the optional white space around
/// each element left out, the empty ones a recipient passes over passed
/// over.
pub(crate) fn elements<'value>(
    values: impl IntoIterator<Item = &'value [u8]>,
) -> impl Iterator<Item = &'value [u8]> {
    values
        .into_iter()
        .flat_map(|value| value.split(|&byte| byte == b','))
        .map(trimmed)
        .filter(|element| !element.is_empty())
}

/// How far a head that has not ended was read: what a reading of more of
/// it need not read again. A peer that sends its head a byte at a time
/// would otherwise have it read again from its start at every byte, a
/// cost that grows with the square of its length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Unended {
    /// The bytes of the input read when it last did not end.
    seen: usize,
    /// Where its last line begins: after its last line feed.
    line: usize,
}

impl Unended {
    /// After a reading of `input` that waited for more.
    pub(crate) fn after(input: &[u8]) -> Self {
        Self {
            seen: input.len(),
            line: input
                .iter()
                .rposition(|&byte| byte == b'\n')
                .map_or(0, |end| end + 1),
        }
    }

    /// Whether `input` -- the input read last and more of it -- would be
    /// waited on again by a reading under `limits`: no line has ended in
    /// what came, no carriage return came, and no limit is reached. A
    /// reading's every refusal of a line not ended needs one of them, so
    /// that waiting without a reading never waits where a reading refuses.
    pub(crate) fn waits(&self, input: &[u8], limits: &Limits) -> bool {
        self.seen > 0
            && input.len() >= self.seen
            && input[..self.seen].last() != Some(&b'\r')
            && !input[self.seen..]
                .iter()
                .any(|&byte| byte == b'\n' || byte == b'\r')
            && input.len() - self.line <= limits.line
            && input.len() < limits.head
    }
}

/// The lines of a head, cut off its input one at a time, each held to the
/// limits as it is met.
pub(crate) struct Lines<'input> {
    input: &'input [u8],
    limits: &'input Limits,
    /// Where the next line begins.
    at: usize,
    /// The number of the next line, the first 1.
    number: usize,
}

impl<'input> Lines<'input> {
    /// The lines of `input`, held to `limits`.
    pub(crate) fn new(input: &'input [u8], limits: &'input Limits) -> Self {
        Self {
            input,
            limits,
            at: 0,
            number: 1,
        }
    }

    /// How many bytes the lines taken so far hold, their ends included.
    pub(crate) fn taken(&self) -> usize {
        self.at
    }

    /// The next line, without its end; none where it has not ended yet.
    ///
    /// # Errors
    ///
    /// The line ends in a line feed alone, holds a carriage return that
    /// no line feed follows, is longer than the limit, or ends beyond the
    /// head's limit -- or, where it has not ended, is already one of the
    /// last two.
    pub(crate) fn next(&mut self) -> Result<Option<&'input [u8]>, Error> {
        let line = self.number;
        let rest = &self.input[self.at..];
        let end = line_feed(rest);
        // The line's bytes before its end, judged each fault at the byte
        // that shows it and the first refused -- so that the same bytes are
        // refused alike, whether they come at once or apart: a carriage
        // return another byte than a line feed follows, the line past its
        // limit -- a carriage return last may still be its end -- and the
        // head past its own.
        let before = &rest[..end.unwrap_or(rest.len())];
        let long = before
            .get(self.limits.line)
            .map(|&byte| self.limits.line + if byte == b'\r' { 2 } else { 1 });
        let faults = [
            (bare_return(before), Error::BareCarriageReturn { line }),
            (
                long,
                Error::Long {
                    line,
                    most: self.limits.line,
                },
            ),
            (
                Some(self.limits.head.saturating_sub(self.at)),
                Error::Large {
                    most: self.limits.head,
                },
            ),
        ];
        if let Some(fault) = first_shown(before, faults) {
            return Err(fault);
        }
        let Some(end) = end else {
            return Ok(None);
        };
        let Some(content) = before.strip_suffix(b"\r") else {
            return Err(Error::BareLineFeed { line });
        };
        self.at += end + 1;
        self.number += 1;
        Ok(Some(content))
    }

    /// The fields after the start line, to the empty line that ends the
    /// head; none where the head has not ended yet.
    ///
    /// # Errors
    ///
    /// A line [`Self::next`] refuses, a line that begins with white space
    /// -- a field folded over lines, or white space after the start line
    /// -- a line that is no field line, and more fields than the limit.
    pub(crate) fn fields(&mut self) -> Result<Option<Fields>, Error> {
        let mut fields = Vec::new();
        loop {
            let line = self.number;
            let Some(content) = self.next()? else {
                return Ok(None);
            };
            if content.is_empty() {
                return Ok(Some(Fields::of(fields)));
            }
            if fields.len() == self.limits.fields {
                return Err(Error::Crowded {
                    most: self.limits.fields,
                });
            }
            if fields.is_empty() {
                // Room for a head's usual fields at once, not grown to it.
                fields.reserve(self.limits.fields.min(16));
            }
            fields.push(field(content, line)?);
        }
    }
}

/// The field line `content` is, the `line`-th: `field-name ":" OWS
/// field-value OWS` (RFC 9112 section 5), the name a token directly
/// before its colon, the value text.
fn field(content: &[u8], line: usize) -> Result<Field, Error> {
    match field_line(content) {
        FieldLine::Named {
            name,
            value,
            name_white: false,
            name_invalid: false,
            value_invalid: false,
        } => Ok(Field::trusted(name, value)),
        FieldLine::Folded(_) => Err(Error::Folded { line }),
        FieldLine::Unnamed => Err(Error::FieldLine { line }),
        FieldLine::Named {
            name_white: true, ..
        }
        | FieldLine::Named {
            name_invalid: true, ..
        } => Err(Error::FieldName { line }),
        FieldLine::Named { .. } => Err(Error::FieldValue { line }),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        CLASSES, Cut, FieldLine, Lines, RequestLine, StatusLine, TARGET, TCHAR, TEXT, Unended,
        classes, cut, field_line, first_shown, is, line_feed, reason, request_line, spread,
        status_line, target, target_byte, tchar, text, token, trimmed, value, version,
    };
    use crate::{Error, Limits};

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// A request line cut at once, in the grammar's form, is cut as
        /// the lenient cutting cuts it.
        #[test]
        fn a_request_line_is_cut_alike_at_once_and_spread(
            parts in prop::collection::vec(
                prop::sample::select(vec!["GET", "/a", "x", "HTTP/1.1", "http/1.0", " ", "  ", "\t", ""]),
                0..8,
            ),
        ) {
            let line = parts.concat().into_bytes();
            prop_assert_eq!(request_line(&line), spread(&line));
        }
    }

    #[test]
    fn every_byte_s_classes_are_its_predicates_answers() {
        // Exhaustive: each of the 256 bytes, the table made at run time
        // and the one made while compiling, against each predicate.
        let made = classes();
        assert_eq!(made, CLASSES);
        for byte in u8::MIN..=u8::MAX {
            assert_eq!(is(byte, TCHAR), tchar(byte), "{byte}");
            assert_eq!(is(byte, TARGET), target_byte(byte), "{byte}");
            assert_eq!(is(byte, TEXT), text(byte), "{byte}");
        }
    }

    #[test]
    fn a_line_is_cut_with_each_deviation_of_its_end() {
        // Partition: a line ended in the grammar, by a line feed alone,
        // with a carriage return inside, none ended yet.
        assert_eq!(
            cut(b"ab\r\ncd"),
            Some(Cut {
                content: b"ab",
                taken: 4,
                bare_line_feed: false,
                carriage_return: false,
            })
        );
        assert_eq!(
            cut(b"a\rb\n"),
            Some(Cut {
                content: b"a\rb",
                taken: 4,
                bare_line_feed: true,
                carriage_return: true,
            })
        );
        assert_eq!(cut(b"\r\r\n").map(|line| line.carriage_return), Some(true));
        assert_eq!(cut(b"ab\r"), None);
    }

    #[test]
    fn a_start_line_is_cut_into_its_parts_and_its_white_space_judged() {
        // Partition of the request line: the grammar's, white space at an
        // end, a tab or two spaces between parts, a target of a space, no
        // version, a version alone after the method, no target at all.
        let line = |method, target, version, spaced| RequestLine {
            method,
            target,
            version,
            spaced,
        };
        for (written, read) in [
            (
                &b"GET / HTTP/1.1"[..],
                line(b"GET", b"/", Some(&b"HTTP/1.1"[..]), false),
            ),
            (
                b" GET / HTTP/1.1",
                line(b"GET", b"/", Some(b"HTTP/1.1"), true),
            ),
            (
                b"GET\t/ HTTP/1.1",
                line(b"GET", b"/", Some(b"HTTP/1.1"), true),
            ),
            (
                b"GET /  HTTP/1.1",
                line(b"GET", b"/", Some(b"HTTP/1.1"), true),
            ),
            (
                b"GET / x HTTP/1.1",
                line(b"GET", b"/ x", Some(b"HTTP/1.1"), false),
            ),
            (b"GET /", line(b"GET", b"/", None, false)),
            (b"GET http/1.1", line(b"GET", b"", Some(b"http/1.1"), false)),
            (b"GET", line(b"GET", b"", None, false)),
        ] {
            assert_eq!(request_line(written), read, "{written:?}");
        }
        // Partition of the status line: the grammar's, no reason, white
        // space before it, between version and status, after the status.
        let read = status_line(b"HTTP/1.1 200 OK x");
        assert_eq!(
            read,
            StatusLine {
                version: b"HTTP/1.1",
                gap: b" ",
                status: b"200",
                separator: Some(b' '),
                reason: b"OK x",
                indented: false,
            }
        );
        assert!(!read.spaced());
        let read = status_line(b"HTTP/1.1 204");
        assert_eq!((read.separator, read.reason), (None, &b""[..]));
        assert!(!read.spaced());
        for spaced in [
            &b" HTTP/1.1 200 OK"[..],
            b"HTTP/1.1  200 OK",
            b"HTTP/1.1\t200 OK",
            b"HTTP/1.1 200\tOK",
        ] {
            assert!(status_line(spaced).spaced(), "{spaced:?}");
        }
        let read = status_line(b"HTTP/1.1");
        assert_eq!((read.gap, read.status), (&b""[..], &b""[..]));
        assert!(!read.spaced());
    }

    #[test]
    fn a_field_line_is_cut_with_each_deviation_of_its_parts() {
        // Partition: a field of the grammar, a fold, no colon, white space
        // before the colon, a name of no token, a value of a control.
        let named = |name, value, name_white, name_invalid, value_invalid| FieldLine::Named {
            name,
            value,
            name_white,
            name_invalid,
            value_invalid,
        };
        for (written, read) in [
            (&b"A: b c \t"[..], named(b"A", b"b c", false, false, false)),
            (b" \tmore ", FieldLine::Folded(b"more")),
            (b"no colon", FieldLine::Unnamed),
            (b"A : b", named(b"A", b"b", true, false, false)),
            (b"A(b):c", named(b"A(b)", b"c", false, true, false)),
            (b": c", named(b"", b"c", false, true, false)),
            (b"A: b\x7f", named(b"A", b"b\x7f", false, false, true)),
            (b"A:\x01", named(b"A", b"\x01", false, false, true)),
        ] {
            assert_eq!(field_line(written), read, "{written:?}");
        }
    }

    /// Verifies: REQ-HTTP-2. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_head_not_ended_is_waited_on_unread_only_where_a_reading_would_wait() {
        // Partition of the conditions: nothing read yet, less input than
        // read, a carriage return last read or come, a line feed come, the
        // line's and the head's limits at their boundaries.
        let limits = Limits {
            line: 10,
            fields: 4,
            head: 16,
        };
        let unended = Unended::after(b"GET / HTTP/1.1\r\nA");
        assert_eq!(unended, Unended { seen: 17, line: 16 });
        assert_eq!(Unended::after(b""), Unended::default());
        assert!(!Unended::default().waits(b"GET", &limits));
        let short = Unended::after(b"GET /a");
        assert!(short.waits(b"GET /ab", &limits));
        assert!(short.waits(b"GET /a", &limits));
        assert!(!short.waits(b"GET", &limits));
        assert!(!short.waits(b"GET /a\r", &limits));
        assert!(!short.waits(b"GET /a\n", &limits));
        assert!(!Unended::after(b"GET /a\r").waits(b"GET /a\rb", &limits));
        // The line's limit, ten bytes, then eleven.
        assert!(short.waits(b"GET /abcde", &limits));
        assert!(!short.waits(b"GET /abcdef", &limits));
        // The head's limit, fifteen bytes, then sixteen.
        let second = Unended::after(b"GET /\r\nAB");
        assert!(second.waits(b"GET /\r\nABCDEFGH", &limits));
        assert!(!second.waits(b"GET /\r\nABCDEFGHI", &limits));
    }

    /// Verifies: REQ-HTTP-1. Technique: boundary. Oracle: specification.
    #[test]
    fn a_line_feed_is_found_in_a_word_and_in_the_bytes_after_the_last() {
        // Boundary: each place in a word of eight, a second word, the
        // bytes past the last word, none at all.
        for at in 0..20 {
            let mut bytes = vec![b'a'; 20];
            bytes[at] = b'\n';
            bytes[19] = b'\n';
            assert_eq!(line_feed(&bytes), Some(at), "{at}");
        }
        assert_eq!(line_feed(&[b'a'; 20]), None);
        assert_eq!(line_feed(b""), None);
        assert_eq!(line_feed(&[0x8a; 9]), None);
    }

    /// Verifies: REQ-HTTP-4. Technique: partition. Oracle: specification.
    #[test]
    fn http_1_1_is_the_version_and_every_other_number_is_refused() {
        // Partition: the version, another number (1.0 and 2.0 among them),
        // no version at all.
        assert_eq!(version(b"HTTP/1.1"), Ok(true));
        for other in [&b"HTTP/1.0"[..], b"HTTP/2.0", b"HTTP/0.9", b"HTTP/3.3"] {
            assert_eq!(version(other), Err(Error::Version), "{other:?}");
        }
        for none in [&b"HTTP/1.10"[..], b"http/1.1", b"HTTP/1.x", b""] {
            assert_eq!(version(none), Ok(false), "{none:?}");
        }
    }

    /// Verifies: REQ-HTTP-1. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_token_is_one_tchar_or_more_and_nothing_else() {
        // Partition: the tchar set, its boundaries, the empty string.
        assert!(token(b"GET"));
        assert!(token(b"!#$%&'*+-.^_`|~09azAZ"));
        for refused in [&b""[..], b"G T", b"GET:", b"\"", b"(", b"\x7f", b"\xc3\xa4"] {
            assert!(!token(refused), "{refused:?}");
        }
    }

    /// Verifies: REQ-HTTP-5, REQ-HTTP-1. Technique: syntax, partition. Oracle: specification.
    #[test]
    fn a_target_holds_a_uri_s_characters_and_a_value_text_without_white_space_around_it() {
        assert!(target(b"/"));
        assert!(target(b"http://a.test/x?y=1"));
        assert!(!target(b"http://a.test/x?y=1#z"));
        assert!(target(b"[::1]:8080"));
        assert!(target(b"/a-b._~!$&'()*+,;=:@%20?c/d"));
        for refused in [
            &b"/\""[..],
            b"/<",
            b"/>",
            b"/\\",
            b"/^",
            b"/`",
            b"/{",
            b"/|",
            b"/}",
        ] {
            assert!(!target(refused), "{refused:?}");
        }
        assert!(!target(b""));
        assert!(!target(b"/a b"));
        assert!(!target(b"/\x7f"));
        assert!(!target(b"/\xc3\xa4"));
        assert!(value(b""));
        assert!(value(b"a\tb c \xff"));
        assert!(!value(b" a"));
        assert!(!value(b"a\t"));
        assert!(!value(b"a\x00b"));
        assert!(!value(b"a\x7fb"));
        assert!(reason(b" OK\t\xe4"));
        assert!(!reason(b"O\x01K"));
    }

    /// Verifies: REQ-HTTP-7. Technique: partition. Oracle: specification.
    #[test]
    fn white_space_is_trimmed_from_both_ends_alone() {
        assert_eq!(trimmed(b" \t a b \t"), b"a b");
        assert_eq!(trimmed(b" \t "), b"");
        assert_eq!(trimmed(b""), b"");
    }

    /// Verifies: M0.611. Technique: boundary. Oracle: specification.
    ///
    /// The fault a line's first bytes show: of the faults as many bytes
    /// have come of as show them -- the boundary one byte each side -- the
    /// one fewest show, the first given where two are shown alike; a fault
    /// whose bytes have not all come never chosen, whatever its place.
    #[test]
    fn the_fault_chosen_is_the_first_the_bytes_come_show() {
        let before = b"abc";
        for (faults, chosen) in [
            (vec![(Some(4), 'a'), (Some(3), 'b')], Some('b')),
            (vec![(Some(4), 'a')], None),
            (vec![(Some(3), 'a'), (Some(2), 'b')], Some('b')),
            (vec![(Some(2), 'a'), (Some(2), 'b')], Some('a')),
            (vec![(None, 'a'), (Some(1), 'b')], Some('b')),
            (vec![(None, 'a')], None),
            (Vec::new(), None),
        ] {
            assert_eq!(first_shown(before, faults.clone()), chosen, "{faults:?}");
        }
    }

    /// Verifies: M0.611. Technique: partition. Oracle: specification.
    ///
    /// A head's line is refused for the same fault whether its bytes come
    /// at once or apart (RFC 9112 section 2.2). The classes are pairs of
    /// faults in one line -- a carriage return alone before a line feed
    /// alone, a line past its limit before one or after it, the two shown
    /// by one byte, and the head past its limit before a line feed alone --
    /// the faults a chunk's line had whole and apart (the fuzz target
    /// `frame_link_response`, 2026-12-29). Each is refused for the fault
    /// the line's first bytes show, read whole and from every beginning of
    /// it.
    #[test]
    fn a_line_is_refused_for_the_fault_its_first_bytes_show() {
        let limits = Limits {
            line: 6,
            fields: 4,
            head: 24,
        };
        let read = |input: &[u8]| -> Result<(), Error> {
            let mut lines = Lines::new(input, &limits);
            while lines.next()?.is_some() {}
            Ok(())
        };
        for (input, why) in [
            (&b"GET\rx\n"[..], Error::BareCarriageReturn { line: 1 }),
            (b"A\r\nB\rC\n", Error::BareCarriageReturn { line: 2 }),
            (b"GET /abcd\n", Error::Long { line: 1, most: 6 }),
            (b"GET /ab\rcd\n", Error::Long { line: 1, most: 6 }),
            (b"GET /a\rbcd\n", Error::BareCarriageReturn { line: 1 }),
            (
                b"A\r\nA\r\nA\r\nA\r\nA\r\nA\r\nA\r\nBBBB\n",
                Error::Large { most: 24 },
            ),
        ] {
            let said = String::from_utf8_lossy(input);
            assert_eq!(read(input), Err(why), "{said:?} whole");
            let first = (0..=input.len()).find_map(|end| read(&input[..end]).err());
            assert_eq!(first, Some(why), "{said:?} from its beginnings");
        }
    }
}
