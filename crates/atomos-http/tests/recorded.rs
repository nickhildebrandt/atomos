// SPDX-License-Identifier: Apache-2.0

//! The readers held to a second implementation's recorded answers (§4:
//! what atomos builds itself is tested against a reference; decisions 0336
//! and 0395). `tests/fixtures/recorded/` holds 4,096 request heads, 4,096
//! response heads and 4,096 chunk lines, atomos's own seeded corpus, each
//! with what the reader of hyper and of ureq's protocol crate answered of
//! it -- its release, its digest, how and when it was asked are in each
//! file's header, and `make-fixtures.rs` beside them, by the recipe in its
//! header, asks it again. The
//! reference is asked there, never here: no crate of atomos's links it.
//!
//! Wherever this reader takes a head, the reference took the same -- the
//! same method, target, version, status, reason, fields and length -- so
//! that atomos never reads a head another reader would read otherwise;
//! where this reader waits, the reference took nothing either. Where the
//! reference took a head this reader refuses, the refusal is one this
//! reader makes on purpose, and the head itself shows its cause -- the line
//! the refusal names, or the part of the start line the reference read: a
//! line feed alone, a carriage return alone, a field folded, a field's name
//! no token or white space before its colon, a control in a value or a
//! reason phrase, a request's target beyond ASCII or of a character no URI
//! holds or a fragment, a status outside 100 to 599, HTTP/1.0 (the owner,
//! D-20261226-1648), more than one empty line before a request line, any
//! before a status line. A refusal of the right kind whose cause the head
//! does not show is a fault, as a head taken otherwise is. Values are
//! compared without the white space around them, which RFC 9110 section
//! 5.5 leaves out of a value and the reference leaves in.
//! A chunk's line is held to the reference alike: where this decoder takes
//! one, the reference took the same line to the same size, and where it
//! refuses one the reference took, the refusal is RFC 9112 section 7.1's
//! stricter reading -- no size at all, an extension or white space not of
//! its grammar, a line feed or carriage return alone, a bound.

use atomos_http::{
    Decoder, Delimitation, Error, Framing, Head, Limits, Malformed, MessageLimits, Request,
    Response,
};

/// The recorded request heads.
const REQUESTS: &str = include_str!("fixtures/recorded/requests.tsv");

/// The recorded response heads.
const RESPONSES: &str = include_str!("fixtures/recorded/responses.tsv");

/// The recorded chunk lines.
const CHUNK_LINES: &str = include_str!("fixtures/recorded/chunk-lines.tsv");

/// The bytes a row of a recorded file escapes: `\\`, `\t`, `\r`, `\n` and
/// `\xHH`, every other byte printable ASCII as it is.
fn unescaped(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        match bytes.next() {
            Some(b'\\') => out.push(b'\\'),
            Some(b't') => out.push(b'\t'),
            Some(b'r') => out.push(b'\r'),
            Some(b'n') => out.push(b'\n'),
            Some(b'x') => {
                let digits = [bytes.next(), bytes.next()];
                let byte = digits
                    .iter()
                    .flatten()
                    .map(|&digit| char::from(digit).to_digit(16))
                    .collect::<Option<Vec<u32>>>()
                    .filter(|digits| digits.len() == 2)
                    .and_then(|digits| u8::try_from(digits[0] * 16 + digits[1]).ok())
                    .unwrap_or_else(|| panic!("{text:?} escapes no byte after \\x"));
                out.push(byte);
            }
            other => panic!("{text:?} holds an escape it does not name: {other:?}"),
        }
    }
    out
}

/// What the reference answered of an input.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answer {
    /// It waited for more.
    Partial,
    /// It refused the input, for the reason it names.
    Refused(String),
    /// It took the input: the columns of what it read.
    Taken(Vec<Vec<u8>>),
}

/// A row: the input, and the reference's answer.
type Row = (Vec<u8>, Answer);

/// The rows of a recorded `file`, as many as its header says.
fn recorded_rows(file: &str) -> Vec<Row> {
    let header: Vec<&str> = file
        .lines()
        .take_while(|line| line.starts_with('#'))
        .collect();
    let said = header
        .iter()
        .find_map(|line| line.strip_prefix("# Rows: "))
        .and_then(|rest| rest.split('.').next())
        .and_then(|count| count.parse::<usize>().ok())
        .unwrap_or_else(|| panic!("the file's header says no count of rows"));
    let rows: Vec<Row> = file
        .lines()
        .skip(header.len())
        .map(|line| {
            let mut columns = line.split('\t');
            let input = unescaped(columns.next().unwrap_or_default());
            let answer = match columns.next() {
                Some("partial") => Answer::Partial,
                Some("refused") => Answer::Refused(columns.next().unwrap_or_default().to_owned()),
                Some("taken") => Answer::Taken(columns.map(unescaped).collect()),
                other => panic!("{line:?} holds no answer, but {other:?}"),
            };
            (input, answer)
        })
        .collect();
    assert_eq!(rows.len(), said, "the rows the header counts");
    rows
}

/// A number the reference answered.
fn number<T: std::str::FromStr>(column: &[u8]) -> T {
    std::str::from_utf8(column)
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or_else(|| panic!("{:?} is no number", column.escape_ascii().to_string()))
}

/// Fields as both readers list them: each name, and its value without the
/// white space around it.
type Listed = Vec<(Vec<u8>, Vec<u8>)>;

/// The fields the reference read: of its columns, a name and a value
/// each.
fn reference_fields(columns: &[Vec<u8>]) -> Listed {
    columns
        .chunks(2)
        .map(|pair| match pair {
            [name, value] => (name.clone(), value.trim_ascii().to_vec()),
            _ => panic!("a field's name without its value"),
        })
        .collect()
}

/// The fields of a head this reader read.
fn listed(fields: &atomos_http::Fields) -> Listed {
    fields
        .iter()
        .map(|field| (field.name().as_bytes().to_vec(), field.value().to_vec()))
        .collect()
}

/// The characters of a token (RFC 9110 section 5.6.2).
const TCHAR: &[u8] =
    b"!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Whether `byte` is a control no field value and no reason phrase holds:
/// any but the tab (RFC 9110 section 5.5, RFC 9112 section 4).
fn control(byte: u8) -> bool {
    (byte < 0x20 && byte != b'\t') || byte == 0x7f
}

/// The `number`-th line of `input`, the first 1, without its line feed.
fn line(input: &[u8], number: usize) -> &[u8] {
    input
        .split(|&byte| byte == b'\n')
        .nth(number.saturating_sub(1))
        .unwrap_or_default()
}

/// Whether `error`, this reader's refusal of a head the reference took, is
/// one of the stricter readings decision 0336 chose, and the line it names
/// shows why: a line feed alone ends it; a carriage return stands alone in
/// it; it begins with white space, a field folded; its field's name is no
/// token, or white space stands before its colon; its field's value holds
/// a control. A refusal of another reading, or of a line that shows no
/// such cause, is no reading of the grammar's but a fault.
fn shown_by_its_line(error: Error, input: &[u8]) -> bool {
    let content = |number| {
        let whole = line(input, number);
        whole.strip_suffix(b"\r").unwrap_or(whole)
    };
    match error {
        // The line is one a line feed ends -- a piece of the input follows
        // it -- and no carriage return before that line feed.
        Error::BareLineFeed { line: number } => {
            number >= 1
                && input.split(|&byte| byte == b'\n').nth(number).is_some()
                && !line(input, number).ends_with(b"\r")
        }
        Error::BareCarriageReturn { line: number } => content(number).contains(&b'\r'),
        Error::Folded { line: number } => content(number)
            .first()
            .is_some_and(|&byte| byte == b' ' || byte == b'\t'),
        Error::FieldName { line: number } => {
            let name = content(number)
                .split(|&byte| byte == b':')
                .next()
                .unwrap_or_default();
            name.is_empty() || !name.iter().all(|byte| TCHAR.contains(byte))
        }
        Error::FieldValue { line: number } => {
            let field = content(number);
            field
                .iter()
                .position(|&byte| byte == b':')
                .is_some_and(|colon| field[colon + 1..].iter().any(|&byte| control(byte)))
        }
        _ => false,
    }
}

/// How the two readers came out on one input.
#[derive(Debug, Default)]
struct Tally {
    /// Both took the same head.
    taken: usize,
    /// Both waited for more.
    waited: usize,
    /// Both refused.
    refused: usize,
    /// The reference took what this reader refuses on purpose.
    stricter: usize,
    /// The reference refused what this reader waits on: it judges a line
    /// before its end, this reader only whole lines.
    sooner: usize,
    /// This reader refused what the reference waits on: a line ended, or
    /// a bound passed, where the reference has not looked yet.
    before: usize,
    /// Every other outcome, said: each a fault of this reader's.
    faults: Vec<String>,
}

impl Tally {
    /// No outcome a fault, and every one a corpus must reach met at least
    /// once: taken alike, refused alike, refused by this reader alone.
    fn held(&self) {
        assert!(
            self.faults.is_empty(),
            "{} inputs read otherwise than the reference read them:\n{}",
            self.faults.len(),
            self.faults.join("\n")
        );
        for (count, outcome) in [
            (self.taken, "taken alike"),
            (self.refused, "refused alike"),
            (self.stricter, "refused by this reader alone"),
        ] {
            assert!(count > 0, "no input was {outcome}: {self:?}");
        }
    }
}

/// The verdicts of this reader of heads against the reference's answers
/// in `file`: `parts` is what this reader read of a head, as the
/// reference's columns say it; `shown` whether a refusal of this reader's
/// of a head the reference took is one it makes on purpose, as the input
/// and the reference's columns show -- the line it names
/// ([`shown_by_its_line`]) or the start line's parts.
fn row_judged<H: Head>(
    file: &str,
    parts: impl Fn(&H, usize, &[Vec<u8>]) -> Option<String>,
    shown: impl Fn(Error, &[u8], &[Vec<u8>]) -> bool,
) -> Tally {
    let mut tally = Tally::default();
    for (input, answer) in recorded_rows(file) {
        let escaped = input.escape_ascii().to_string();
        match (H::read(&input, &Limits::STANDARD), &answer) {
            (Ok(Some(whole)), Answer::Taken(columns)) => {
                match parts(&whole.head, whole.length, columns) {
                    None => tally.taken += 1,
                    Some(fault) => tally.faults.push(format!("{escaped}: {fault}")),
                }
            }
            (Ok(None), Answer::Partial) => tally.waited += 1,
            (Ok(None), Answer::Refused(_)) => tally.sooner += 1,
            (Err(_), Answer::Refused(_)) => tally.refused += 1,
            (Err(_), Answer::Partial) => tally.before += 1,
            (Err(error), Answer::Taken(columns))
                if shown_by_its_line(error, &input) || shown(error, &input, columns) =>
            {
                tally.stricter += 1;
            }
            (read, answer) => tally.faults.push(format!(
                "{escaped}: this reader {}, the reference {answer:?}",
                match read {
                    Ok(Some(_)) => "took it".to_owned(),
                    Ok(None) => "waits".to_owned(),
                    Err(error) => format!("refused it: {}", atomos_error::said(&error)),
                }
            )),
        }
    }
    tally
}

/// The minor version the reference names HTTP/1.1 by, the one this reader
/// reads.
const MINOR: u8 = 1;

/// Verifies: M3.238, decision 0336. Technique: differential, syntax.
/// Oracle: reference -- the recorded answers of a second reader of
/// heads (`tests/fixtures/recorded/requests.tsv`'s header names it).
#[test]
fn a_request_head_this_reader_takes_the_recorded_reader_took_alike() {
    let tally = row_judged::<Request>(
        REQUESTS,
        |head, length, columns| {
            let read = (
                head.method().as_bytes(),
                head.target().as_bytes(),
                MINOR,
                listed(head.fields()),
                length,
            );
            let reference = match columns {
                [taken, method, target, minor, fields @ ..] => (
                    method.as_slice(),
                    target.as_slice(),
                    number::<u8>(minor),
                    reference_fields(fields),
                    number::<usize>(taken),
                ),
                _ => return Some(format!("an answer of too few parts: {columns:?}")),
            };
            (read != reference).then(|| format!("read {read:?}, the reference {reference:?}"))
        },
        |error, input, columns| match (error, columns) {
            // The reference passes over any number of empty lines before a
            // request line; this reader over one alone (RFC 9112 section
            // 2.2).
            (Error::RequestLine, _) => input.starts_with(b"\r\n\r\n"),
            // A character no URI holds, or a fragment (RFC 3986 section 2;
            // decision 0336 as amended 2026-12-26).
            (Error::Target, [_, _, target, ..]) => target
                .iter()
                .any(|&byte| !(0x21..=0x7e).contains(&byte) || b"\"<>\\^`{|}#".contains(&byte)),
            // HTTP/1.0 (the owner, D-20261226-1648).
            (Error::Version, [_, _, _, minor, ..]) => number::<u8>(minor) != MINOR,
            _ => false,
        },
    );
    tally.held();
    assert!(tally.waited > 0, "no head was waited on alike: {tally:?}");
}

/// Verifies: M3.238, decision 0336. Technique: differential, syntax.
/// Oracle: reference -- the recorded answers of a second reader of
/// heads (`tests/fixtures/recorded/responses.tsv`'s header names it).
#[test]
fn a_response_head_this_reader_takes_the_recorded_reader_took_alike() {
    let tally = row_judged::<Response>(
        RESPONSES,
        |head, length, columns| {
            let read = (head.status(), MINOR, listed(head.fields()), length);
            let (reference, reason) = match columns {
                [taken, status, minor, reason, fields @ ..] => (
                    (
                        number::<u16>(status),
                        number::<u8>(minor),
                        reference_fields(fields),
                        number::<usize>(taken),
                    ),
                    reason,
                ),
                _ => return Some(format!("an answer of too few parts: {columns:?}")),
            };
            // The reference says a reason phrase of obsolete text as none.
            let phrase = head.line().reason();
            let alike = if reason.is_empty() {
                phrase.is_empty() || !phrase.is_ascii()
            } else {
                phrase == reason.as_slice()
            };
            (read != reference || !alike).then(|| {
                format!(
                    "read {read:?} and the reason {:?}, the reference {reference:?} and {:?}",
                    phrase.escape_ascii().to_string(),
                    reason.escape_ascii().to_string()
                )
            })
        },
        |error, input, columns| match (error, columns) {
            // The reference passes over any number of empty lines before a
            // status line; this reader over none, as RFC 9112 section 2.2
            // asks a server alone to pass over one before a request line.
            (Error::StatusLine, _) => input.starts_with(b"\r\n"),
            // A status outside 100 to 599 (RFC 9110 section 15).
            (Error::Status, [_, status, ..]) => !(100..=599).contains(&number::<u16>(status)),
            // HTTP/1.0 (the owner, D-20261226-1648).
            (Error::Version, [_, _, minor, ..]) => number::<u8>(minor) != MINOR,
            // A reason phrase that holds a control.
            (Error::Reason, _) => line(input, 1)
                .iter()
                .any(|&byte| byte != b'\r' && control(byte)),
            _ => false,
        },
    );
    tally.held();
    assert!(tally.waited > 0, "no head was waited on alike: {tally:?}");
}

/// The bounds a chunk's line is read under: a content of 64 KiB at most,
/// extensions well past any line recorded.
const CHUNKS: MessageLimits = MessageLimits {
    head: Limits::STANDARD,
    length: 1 << 16,
    extension: 256,
    trailers: 1 << 10,
    interim: 4,
};

/// A chunk's line as this decoder reads it at the start of `input`, which
/// holds more than the size it may say after the line: how many bytes the
/// line takes and the size it says, none where it waits, or its refusal.
fn this_chunk(input: &[u8]) -> Result<Option<(usize, u64)>, Malformed> {
    let mut decoder = Decoder::new(Delimitation::Framed(Framing::Chunked), CHUNKS);
    let piece = decoder.read(input)?;
    if piece.taken == 0 {
        return Ok(None);
    }
    // A line taken ended at the first line feed; a size of none reads on
    // into the trailer section, which tells nothing of the line.
    let line = input
        .iter()
        .position(|&byte| byte == b'\n')
        .map_or(input.len(), |end| end + 1);
    assert!(
        piece.content.is_empty() || piece.content.start == line,
        "a content at {:?} after a line of {line} bytes",
        piece.content
    );
    Ok(Some((line, piece.content.len() as u64)))
}

/// Whether `why`, this decoder's refusal of `input`'s chunk line, is one
/// it makes where the reference reads the line to `size`: RFC 9112
/// section 7.1's stricter readings, and the bounds.
fn stricter_chunk(why: Malformed, input: &[u8], size: u64) -> bool {
    let line = input
        .iter()
        .position(|&byte| byte == b'\r' || byte == b'\n')
        .map_or(input, |end| &input[..end]);
    match why {
        // No digits at all, or bytes after them that are no extension of
        // the grammar (the reference passes over white space and any byte
        // of an extension).
        Malformed::ChunkLine => line.is_empty() || !line.iter().all(u8::is_ascii_hexdigit),
        Malformed::BareLineFeed | Malformed::BareCarriageReturn | Malformed::Extensions { .. } => {
            true
        }
        Malformed::Long { most } => size > most,
        _ => false,
    }
}

/// Verifies: M4.225, decision 0395. Technique: differential, syntax.
/// Oracle: reference -- the recorded answers of a second reader of
/// chunk lines (`tests/fixtures/recorded/chunk-lines.tsv`'s header names
/// it).
#[test]
fn a_chunk_line_this_decoder_takes_the_recorded_reader_took_alike() {
    let mut tally = Tally::default();
    for (line, answer) in recorded_rows(CHUNK_LINES) {
        // The line, its end, an empty trailer section for a size of none,
        // and more bytes than any size the bounds let a line say: what the
        // reference was given.
        let input = [&line[..], b"\r\n\r\n", &vec![b'x'; 1 << 16]].concat();
        let shown = line.escape_ascii().to_string();
        let reference = match &answer {
            Answer::Taken(columns) => match columns.as_slice() {
                [taken, size] => Some((number::<usize>(taken), number::<u64>(size))),
                _ => panic!("{shown}: an answer of other parts than two: {columns:?}"),
            },
            Answer::Partial | Answer::Refused(_) => None,
        };
        match this_chunk(&input) {
            Ok(Some(read)) if reference == Some(read) => tally.taken += 1,
            Ok(read) => tally
                .faults
                .push(format!("{shown}: read {read:?}, the reference {answer:?}")),
            // A size of none read, and the trailer section after it
            // refused: the line was taken, as the reference took it.
            Err(Malformed::Trailers(_) | Malformed::Untrailed { .. }) => {
                let end = input
                    .iter()
                    .position(|&byte| byte == b'\n')
                    .map_or(0, |end| end + 1);
                if reference == Some((end, 0)) {
                    tally.taken += 1;
                } else {
                    tally.faults.push(format!(
                        "{shown}: a size of none read, the reference {answer:?}"
                    ));
                }
            }
            Err(_) if reference.is_none() => tally.refused += 1,
            Err(why) if reference.is_some_and(|(_, size)| stricter_chunk(why, &input, size)) => {
                tally.stricter += 1;
            }
            Err(why) => tally.faults.push(format!(
                "{shown}: refused, {}, the reference {answer:?}",
                atomos_error::said(&why)
            )),
        }
    }
    tally.held();
}
