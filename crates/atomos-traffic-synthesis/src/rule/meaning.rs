// SPDX-License-Identifier: Apache-2.0

//! What a buffer's matches mean, as Suricata 8's documentation states it
//! ("Payload Keywords", "Transformations"): a naive evaluator that tries
//! every place of every content, so that what it answers is the
//! documentation's meaning and nothing cleverer. The generator holds every
//! case it writes to it: a flow made to raise a rule is kept only where
//! its buffers mean a match here, a near miss only where one of them does
//! not ([`super`]).
//!
//! The meaning, keyword by keyword:
//!
//! - `content`: the pattern's bytes, letters of either case under
//!   `nocase`; `offset` the first byte it may begin at, `depth` how many
//!   bytes from the offset it must end within; `distance` how far after the
//!   end of the match before it it may begin (negative: before that end),
//!   `within` how many bytes from there it must end within -- to `distance`
//!   what `depth` is to `offset` ([`Within`]);
//!   `startswith` at the buffer's first byte, `endswith` ending at its
//!   last. A negated content holds where the pattern is nowhere its
//!   modifiers allow; it moves no match.
//! - `isdataat`: a byte at the position, counted from the buffer's start or
//!   (`relative`) from the end of the match before it; negated, no byte
//!   there.
//! - `bsize`: the buffer's length compared.
//! - `byte_test`: the number of bytes given read at the offset, counted
//!   from the buffer's start or (`relative`) from the end of the match
//!   before it -- in binary, big endian unless `little` is given, or under
//!   `string` as digits of its base, every byte a digit; with a `bitmask`
//!   the number masked by it (a bitwise AND) and shifted right by the
//!   mask's trailing zeros; then compared with the value by `<`, `>`, `=`, `<=`, `>=`, or
//!   `&` (a bit both share), `!` negating the comparison. Too few bytes
//!   there hold nothing. It moves no match.
//! - The transforms, applied in order before any match: `dotprefix` a dot
//!   before the buffer, `to_lowercase` every ASCII letter in lower case,
//!   `strip_whitespace` every space, tab, line feed, vertical tab, form feed
//!   and carriage return taken out, `url_decode` every `%` and two
//!   hexadecimal digits decoded and every `+` a space.
//!
//! The rest of the language's matches -- `pcre`, the other byte keywords,
//! `base64_decode`, `asn1` -- and the other transforms are not evaluated
//! here, nor a `byte_test` the documentation leaves open: `^`, which it
//! calls a bitwise OR without saying when one holds; `dce`, whose order a
//! DCE/RPC request decides; a string of no bytes; a variable's number. A
//! buffer that holds one is [`Unevaluated`], and its rule is said
//! unsatisfied by the generator.

use atomos_intrusion_rules::{
    Base, ByteOrder, ByteTest, Comparison, Content, DataAt, Match, Operand, Operator, Transform,
};

atomos_error::error! {
    /// A match or a transform this evaluator does not give a meaning, by its
    /// keyword.
    #[error("{0} is not evaluated by the generator")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct Unevaluated(pub &'static str);
}

/// Whether `matches`, after `transforms`, hold in `raw`, the buffer as the
/// traffic carries it.
///
/// # Errors
///
/// [`Unevaluated`], for a match or a transform not given a meaning here.
pub fn holds(transforms: &[Transform], matches: &[Match], raw: &[u8]) -> Result<bool, Unevaluated> {
    let buffer = transformed(transforms, raw)?;
    for one in matches {
        keyword(one)?;
    }
    Ok(from(matches, &buffer, 0))
}

/// The keyword of `one` where it is not evaluated here.
fn keyword(one: &Match) -> Result<(), Unevaluated> {
    match one {
        Match::Content(_) | Match::DataAt(_) | Match::Size(_) => Ok(()),
        Match::ByteTest(test) => evaluated(test),
        Match::Pcre(_) => Err(Unevaluated("pcre")),
        Match::ByteJump(_) => Err(Unevaluated("byte_jump")),
        Match::ByteExtract(_) => Err(Unevaluated("byte_extract")),
        Match::ByteMath(_) => Err(Unevaluated("byte_math")),
        Match::Base64Decode(_) => Err(Unevaluated("base64_decode")),
        Match::Asn1(_) => Err(Unevaluated("asn1")),
    }
}

/// `raw` after `transforms`, in order.
///
/// # Errors
///
/// [`Unevaluated`], for a transform not given a meaning here.
pub fn transformed(transforms: &[Transform], raw: &[u8]) -> Result<Vec<u8>, Unevaluated> {
    let mut buffer = raw.to_vec();
    for transform in transforms {
        buffer = match transform {
            Transform::DotPrefix => [b".", buffer.as_slice()].concat(),
            Transform::ToLowercase => buffer.to_ascii_lowercase(),
            Transform::StripWhitespace => buffer
                .into_iter()
                .filter(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r'))
                .collect(),
            Transform::UrlDecode => decoded(&buffer),
            Transform::HeaderLowercase => return Err(Unevaluated("header_lowercase")),
            Transform::StripPseudoHeaders => return Err(Unevaluated("strip_pseudo_headers")),
            Transform::ToSha1 => return Err(Unevaluated("to_sha1")),
        };
    }
    Ok(buffer)
}

/// `bytes` with each `%` and two hexadecimal digits decoded, and each `+`
/// a space; a `%` not followed by two digits kept as it is.
pub(crate) fn decoded(bytes: &[u8]) -> Vec<u8> {
    let digit = |byte: u8| char::from(byte).to_digit(16);
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        let pair = bytes
            .get(at + 1)
            .copied()
            .and_then(digit)
            .zip(bytes.get(at + 2).copied().and_then(digit));
        match (byte, pair) {
            (b'%', Some((high, low))) => {
                // Two hexadecimal digits are below 256.
                out.push(u8::try_from(high * 16 + low).unwrap_or(0));
                at += 3;
            }
            (b'+', _) => {
                out.push(b' ');
                at += 1;
            }
            _ => {
                out.push(byte);
                at += 1;
            }
        }
    }
    out
}

/// Whether the matches hold in `buffer`, the match before them ending at
/// `cursor`.
fn from(matches: &[Match], buffer: &[u8], cursor: usize) -> bool {
    let Some((first, rest)) = matches.split_first() else {
        return true;
    };
    match first {
        Match::Content(content) if content.negated => {
            places(content, buffer, cursor).next().is_none() && from(rest, buffer, cursor)
        }
        Match::Content(content) => places(content, buffer, cursor)
            .any(|start| from(rest, buffer, start + content.pattern.len())),
        Match::DataAt(at) => data_at(at, buffer, cursor) && from(rest, buffer, cursor),
        Match::Size(comparison) => {
            compares(comparison, u64::try_from(buffer.len()).unwrap_or(u64::MAX))
                && from(rest, buffer, cursor)
        }
        Match::ByteTest(test) => {
            read_number(test, buffer, cursor).is_some_and(|read| tests(test, read))
                && from(rest, buffer, cursor)
        }
        // Refused before any evaluation ([`keyword`]).
        _ => false,
    }
}

/// A number an operand writes; none for a variable's name.
#[must_use]
pub const fn number(operand: Option<&Operand>) -> Option<Option<i64>> {
    match operand {
        None => Some(None),
        Some(Operand::Number(number)) => Some(Some(*number)),
        Some(Operand::Variable(_)) => None,
    }
}

/// The places `content`'s pattern begins at in `buffer` where its
/// modifiers allow it, the match before it ending at `cursor`, in order.
fn places<'a>(
    content: &'a Content,
    buffer: &'a [u8],
    cursor: usize,
) -> impl Iterator<Item = usize> + 'a {
    let length = content.pattern.len();
    let window = window(content, buffer.len(), cursor);
    window
        .into_iter()
        .flat_map(|(first, last)| first..=last)
        .filter(move |start| {
            buffer.get(*start..*start + length).is_some_and(|there| {
                if content.nocase {
                    there.eq_ignore_ascii_case(&content.pattern)
                } else {
                    there == content.pattern.as_slice()
                }
            })
        })
}

/// Where `within` counts from. The evaluator reads it as `depth` is read
/// beside `offset`: from the place `distance` lets the content begin at.
/// The documentation's words ("within N bytes of the previous match") also
/// bear a reading from the end of the match before; the generator lays
/// each content where both readings agree, and a content moved out of its
/// window past both, so that no case's verdict hangs on the reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Within {
    /// From the place `distance` lets the content begin at.
    FromDistance,
    /// From the end of the match before.
    FromMatch,
}

/// The first and last place `content` may begin at in a buffer of
/// `length` bytes, the match before it ending at `cursor`; none where it
/// may begin nowhere. `within` is read [`Within::FromDistance`].
#[must_use]
pub fn window(content: &Content, length: usize, cursor: usize) -> Option<(usize, usize)> {
    window_as(content, length, cursor, Within::FromDistance)
}

/// [`window`], `within` read as `reading` says.
#[must_use]
pub fn window_as(
    content: &Content,
    length: usize,
    cursor: usize,
    reading: Within,
) -> Option<(usize, usize)> {
    let pattern = content.pattern.len();
    let latest = length.checked_sub(pattern)?;
    let signed = |value: usize| i64::try_from(value).unwrap_or(i64::MAX);
    let place = |value: i64| usize::try_from(value.max(0)).unwrap_or(usize::MAX);
    let (first, last) = if content.startswith {
        (0, 0)
    } else if content.is_relative() {
        let distance = number(content.distance.as_ref())?.unwrap_or(0);
        let first = place(signed(cursor).saturating_add(distance));
        let from = match reading {
            Within::FromDistance => signed(cursor).saturating_add(distance),
            Within::FromMatch => signed(cursor),
        };
        let last = match number(content.within.as_ref())? {
            Some(within) => {
                let end = from.saturating_add(within);
                if end < signed(pattern) {
                    return None;
                }
                place(end - signed(pattern))
            }
            None => latest,
        };
        (first, last)
    } else {
        let offset = place(number(content.offset.as_ref())?.unwrap_or(0));
        let last = match number(content.depth.as_ref())? {
            Some(depth) => {
                let end = signed(offset).saturating_add(depth);
                if end < signed(pattern) {
                    return None;
                }
                place(end - signed(pattern))
            }
            None => latest,
        };
        (offset, last)
    };
    let (first, last) = if content.endswith {
        (first.max(latest), last.min(latest))
    } else {
        (first, last.min(latest))
    };
    (first <= last).then_some((first, last))
}

/// Whether `at` holds in `buffer`, the match before it ending at `cursor`.
fn data_at(at: &DataAt, buffer: &[u8], cursor: usize) -> bool {
    let Some(Some(position)) = number(Some(&at.position)) else {
        return false;
    };
    let base = if at.relative { cursor } else { 0 };
    let place = i64::try_from(base)
        .unwrap_or(i64::MAX)
        .saturating_add(position);
    let there = usize::try_from(place).is_ok_and(|place| place < buffer.len());
    there != at.negated
}

/// Where `test` is evaluated here, or the part of it that is not.
///
/// # Errors
///
/// [`Unevaluated`], naming what the documentation leaves open.
pub fn evaluated(test: &ByteTest) -> Result<(), Unevaluated> {
    let numbers = [&test.bytes, &test.value, &test.offset];
    if numbers
        .iter()
        .any(|operand| matches!(operand, Operand::Variable(_)))
    {
        return Err(Unevaluated("byte_test with a variable"));
    }
    if test.operator == Operator::Or {
        return Err(Unevaluated("byte_test ^"));
    }
    if test.byte_order == Some(ByteOrder::Dce) {
        return Err(Unevaluated("byte_test dce"));
    }
    if test.bytes == Operand::Number(0) {
        return Err(Unevaluated("byte_test of no bytes"));
    }
    Ok(())
}

/// Where `test`'s bytes begin and how many there are, the match before
/// it ending at `cursor`; none before the buffer, or for a variable.
#[must_use]
pub fn byte_place(test: &ByteTest, cursor: usize) -> Option<(usize, usize)> {
    let Operand::Number(count) = test.bytes else {
        return None;
    };
    let Operand::Number(offset) = test.offset else {
        return None;
    };
    let base = if test.relative { cursor } else { 0 };
    let start = i64::try_from(base).ok()?.checked_add(offset)?;
    Some((usize::try_from(start).ok()?, usize::try_from(count).ok()?))
}

/// The number `test` reads in `buffer`, masked and shifted, the match
/// before it ending at `cursor`; none where its bytes are not all there or
/// are not a number of the form it reads.
fn read_number(test: &ByteTest, buffer: &[u8], cursor: usize) -> Option<u64> {
    let (start, count) = byte_place(test, cursor)?;
    let bytes = buffer.get(start..start.checked_add(count)?)?;
    let read = match test.string {
        Some(base) => {
            let radix = match base {
                Base::Hexadecimal => 16,
                Base::Decimal => 10,
                Base::Octal => 8,
            };
            bytes.iter().try_fold(0_u64, |number, byte| {
                let digit = char::from(*byte).to_digit(radix)?;
                number
                    .checked_mul(u64::from(radix))?
                    .checked_add(u64::from(digit))
            })?
        }
        None if count > 8 => return None,
        None => {
            let mut wide = [0_u8; 8];
            if test.byte_order == Some(ByteOrder::Little) {
                wide[..count].copy_from_slice(bytes);
                u64::from_le_bytes(wide)
            } else {
                wide[8 - count..].copy_from_slice(bytes);
                u64::from_be_bytes(wide)
            }
        }
    };
    Some(masked(test, read))
}

/// `read` under `test`'s bitmask: masked by it and shifted right by its
/// trailing zeros; `read` itself where none is given.
#[must_use]
pub fn masked(test: &ByteTest, read: u64) -> u64 {
    test.bitmask.map_or(read, |mask| {
        (read & u64::from(mask))
            .checked_shr(mask.trailing_zeros())
            .unwrap_or(0)
    })
}

/// Whether the masked number `read` holds `test`'s comparison, after its
/// negation.
#[must_use]
pub fn tests(test: &ByteTest, read: u64) -> bool {
    // The rule language reads no negative value.
    let Some(value) = (match test.value {
        Operand::Number(value) => u64::try_from(value).ok(),
        Operand::Variable(_) => None,
    }) else {
        return false;
    };
    let compared = match test.operator {
        Operator::Less => read < value,
        Operator::Greater => read > value,
        Operator::Equal => read == value,
        Operator::LessOrEqual => read <= value,
        Operator::GreaterOrEqual => read >= value,
        Operator::And => read & value != 0,
        // Refused before any evaluation ([`evaluated`]).
        Operator::Or => return false,
    };
    compared != test.negated
}

/// Whether `value` compares as `comparison` says.
#[must_use]
pub const fn compares(comparison: &Comparison, value: u64) -> bool {
    match *comparison {
        Comparison::Equal(number) => value == number,
        Comparison::NotEqual(number) => value != number,
        Comparison::Less(number) => value < number,
        Comparison::LessOrEqual(number) => value <= number,
        Comparison::Greater(number) => value > number,
        Comparison::GreaterOrEqual(number) => value >= number,
        Comparison::Between(low, high) => low < value && value < high,
        Comparison::Outside(low, high) => value <= low || value >= high,
        Comparison::Masked {
            mask,
            value: wanted,
        } => value & mask == wanted,
        Comparison::MaskedNot {
            mask,
            value: wanted,
        } => value & mask != wanted,
    }
}

#[cfg(test)]
mod tests {
    //! The documentation's examples, evaluated.

    use atomos_intrusion_rules::{
        Classifications, Context, Inspection, Transform, Variables, rules,
    };

    use super::{Unevaluated, decoded, holds, transformed};

    /// The one inspection of the rule whose options are `options`.
    fn inspection(options: &str) -> Inspection {
        let context = Context {
            variables: Variables::new(),
            classifications: Classifications::read("").expect("no classification"),
        };
        let protocol = if options.contains("http.") {
            "http"
        } else if options.contains("dns.") {
            "dns"
        } else {
            "tcp"
        };
        let text = format!("alert {protocol} any any -> any any ({options} sid:1000001; rev:1;)");
        let read = rules(&text, &context);
        assert!(read.refusals.is_empty(), "{:?}", read.refusals);
        read.rules[0].rule.inspections[0].clone()
    }

    /// Whether the rule of `options` holds in `buffer`.
    fn matched(options: &str, buffer: &[u8]) -> bool {
        let inspection = inspection(options);
        holds(&inspection.transforms, &inspection.matches, buffer).expect("evaluated")
    }

    /// Verifies: REQ-IDS-36. Technique: partition, boundary. Oracle:
    /// specification (Suricata 8, "Payload Keywords": offset, depth,
    /// startswith, endswith, nocase, the negated content).
    #[test]
    fn a_content_holds_where_its_absolute_modifiers_allow() {
        assert!(matched(r#"content:"abc";"#, b"xxabcxx"));
        assert!(!matched(r#"content:"abc";"#, b"xxabxcx"));
        assert!(matched(r#"content:"ABC"; nocase;"#, b"xxabcxx"));
        assert!(!matched(r#"content:"ABC";"#, b"xxabcxx"));
        // offset 2: from the third byte on.
        assert!(matched(r#"content:"abc"; offset:2;"#, b"xxabc"));
        assert!(!matched(r#"content:"abc"; offset:3;"#, b"xxabcx"));
        // depth 5: ending within the first five bytes.
        assert!(matched(r#"content:"abc"; depth:5;"#, b"xxabcx"));
        assert!(!matched(r#"content:"abc"; depth:4;"#, b"xxabcx"));
        // depth counts from the offset.
        assert!(matched(r#"content:"abc"; offset:2; depth:3;"#, b"xxabcx"));
        assert!(matched(r#"content:"abc"; startswith;"#, b"abcx"));
        assert!(!matched(r#"content:"abc"; startswith;"#, b"xabc"));
        assert!(matched(r#"content:"abc"; endswith;"#, b"xabc"));
        assert!(!matched(r#"content:"abc"; endswith;"#, b"abcx"));
        assert!(matched(r#"content:!"abc";"#, b"xxx"));
        assert!(!matched(r#"content:!"abc";"#, b"xabcx"));
        // A pattern longer than the buffer holds nowhere.
        assert!(!matched(r#"content:"abcdef";"#, b"abc"));
    }

    /// Verifies: REQ-IDS-36. Technique: partition, boundary. Oracle:
    /// specification (Suricata 8, "Payload Keywords": distance counts from
    /// the end of the match before, within from where distance lets the
    /// content begin; every earlier place is tried).
    #[test]
    fn a_relative_content_counts_from_the_match_before_it() {
        let rule = r#"content:"ab"; content:"cd"; distance:1; within:4;"#;
        assert!(matched(rule, b"ab_cd"));
        assert!(matched(rule, b"ab__cd"));
        assert!(!matched(rule, b"abcd"), "distance 1: not at once");
        // within 4 from where distance lets it begin: ending by the
        // seventh byte.
        assert!(matched(rule, b"ab___cd"));
        assert!(!matched(rule, b"ab____cd"), "within 4: past it");
        // The first "ab" does not serve, the second does.
        assert!(matched(rule, b"ab______ab_cd"));
        // A negative distance: before the end of the match before.
        assert!(matched(
            r#"content:"bc"; content:"ab"; distance:-3; within:2;"#,
            b"abc"
        ));
        // A negated relative content: nowhere after the match.
        assert!(matched(
            r#"content:"ab"; content:!"cd"; distance:0;"#,
            b"cdab"
        ));
        assert!(!matched(
            r#"content:"ab"; content:!"cd"; distance:0;"#,
            b"abcd"
        ));
    }

    /// Verifies: REQ-IDS-36. Technique: boundary. Oracle: specification
    /// (Suricata 8, "Payload Keywords": isdataat, its negation and
    /// `relative`; "bsize").
    #[test]
    fn isdataat_and_bsize_hold_on_the_buffer_s_length() {
        assert!(matched(r#"content:"a"; isdataat:3;"#, b"axxx"));
        assert!(!matched(r#"content:"a"; isdataat:4;"#, b"axxx"));
        assert!(matched(r#"content:"a"; isdataat:!4;"#, b"axxx"));
        assert!(matched(r#"content:"a"; isdataat:2,relative;"#, b"axxx"));
        // The byte just past the end is left out: the generator keeps a
        // byte away from it on either side (`buffer::made`).
        assert!(!matched(r#"content:"a"; isdataat:4,relative;"#, b"axxx"));
        assert!(matched(r#"http.uri; content:"a"; bsize:4;"#, b"axxx"));
        assert!(!matched(r#"http.uri; content:"a"; bsize:>4;"#, b"axxx"));
        assert!(matched(r#"http.uri; content:"a"; bsize:2<>5;"#, b"axxx"));
    }

    /// Verifies: REQ-IDS-36. Technique: partition, boundary. Oracle:
    /// specification (Suricata 8, `byte_test`: the bytes, the operators
    /// and their negation, the offset and `relative`, the byte order,
    /// `string` and its base, `bitmask` and its shift).
    #[test]
    fn byte_test_reads_a_number_and_compares_it() {
        assert!(matched("byte_test:2,=,258,0;", &[1, 2]));
        assert!(!matched("byte_test:2,=,258,0;", &[1, 3]));
        assert!(matched("byte_test:2,=,258,0,little;", &[2, 1]));
        assert!(matched("byte_test:2,=,258,1;", &[9, 1, 2]));
        assert!(matched("byte_test:3,>,99,0,string,dec;", b"100"));
        assert!(!matched("byte_test:3,>,99,0,string,dec;", b"099"));
        assert!(matched("byte_test:2,=,255,0,string,hex;", b"fF"));
        assert!(matched("byte_test:2,=,8,0,string,oct;", b"10"));
        assert!(matched(
            r#"content:"ab"; byte_test:1,=,7,1,relative;"#,
            b"ab\x00\x07"
        ));
        assert!(!matched(
            r#"content:"ab"; byte_test:1,=,7,1,relative;"#,
            b"ab\x07"
        ));
        // 0x13ff ANDed with 0x0f00 is 0x0300, shifted by eight bits 3.
        assert!(matched("byte_test:2,=,3,0,bitmask 0x0f00;", &[0x13, 0xff]));
        assert!(matched("byte_test:1,&,4,0;", &[5]));
        assert!(!matched("byte_test:1,&,4,0;", &[3]));
        assert!(matched("byte_test:1,<=,4,0;", &[4]));
        assert!(matched("byte_test:1,>=,4,0;", &[4]));
        assert!(!matched("byte_test:1,<,4,0;", &[4]));
        assert!(matched("byte_test:1,!=,4,0;", &[5]));
        assert!(!matched("byte_test:1,!=,4,0;", &[4]));
        // Too few bytes there: no number, nothing holds, negated or not.
        assert!(!matched("byte_test:4,>,0,0;", &[1, 2]));
        assert!(!matched("byte_test:4,!>,0,0;", &[1, 2]));
    }

    /// Verifies: REQ-IDS-36. Technique: partition. Oracle: specification
    /// (Suricata 8, "Transformations": `dotprefix`, `to_lowercase`,
    /// `strip_whitespace`, `url_decode`).
    #[test]
    fn the_transforms_change_the_buffer_before_any_match() {
        assert!(matched(
            r#"dns.query; dotprefix; content:".example.org"; endswith;"#,
            b"www.example.org"
        ));
        assert!(matched(
            r#"dns.query; dotprefix; content:".example.org"; endswith;"#,
            b"example.org"
        ));
        assert!(!matched(
            r#"dns.query; dotprefix; content:".example.org"; endswith;"#,
            b"badexample.org"
        ));
        assert!(matched(
            r#"http.uri; to_lowercase; content:"/abc";"#,
            b"/ABC"
        ));
        assert_eq!(
            transformed(&[Transform::StripWhitespace], b" a\tb\r\nc\x0b\x0c").expect("evaluated"),
            b"abc"
        );
        assert_eq!(decoded(b"%41+%4"), b"A %4");
        assert_eq!(decoded(b"%zz%"), b"%zz%");
        assert_eq!(
            transformed(&[Transform::ToSha1], b""),
            Err(Unevaluated("to_sha1"))
        );
        assert_eq!(
            transformed(&[Transform::HeaderLowercase], b""),
            Err(Unevaluated("header_lowercase"))
        );
        assert_eq!(
            transformed(&[Transform::StripPseudoHeaders], b""),
            Err(Unevaluated("strip_pseudo_headers"))
        );
    }

    /// Verifies: REQ-IDS-36. Technique: partition. Oracle: specification
    /// (the matches given no meaning here are named, never guessed).
    #[test]
    fn a_match_given_no_meaning_here_is_named() {
        for (options, keyword) in [
            (r#"content:"a"; pcre:"/a/";"#, "pcre"),
            (r#"content:"a"; byte_test:1,^,2,0;"#, "byte_test ^"),
            (r#"content:"a"; byte_test:1,>,2,0,dce;"#, "byte_test dce"),
            (
                r#"content:"a"; byte_test:0,>,2,0,string,dec;"#,
                "byte_test of no bytes",
            ),
            (r#"content:"a"; byte_jump:1,0;"#, "byte_jump"),
            (r#"content:"a"; byte_extract:1,0,size;"#, "byte_extract"),
            (
                r#"content:"a"; byte_math:bytes 1,offset 0,oper +,rvalue 1,result sum;"#,
                "byte_math",
            ),
            (r#"content:"a"; base64_decode;"#, "base64_decode"),
            (r#"content:"a"; asn1:oversize_length 10;"#, "asn1"),
        ] {
            let inspection = inspection(options);
            assert_eq!(
                holds(&inspection.transforms, &inspection.matches, b"a"),
                Err(Unevaluated(keyword)),
                "{options}"
            );
            assert_eq!(
                Unevaluated(keyword).to_string(),
                format!("{keyword} is not evaluated by the generator")
            );
        }
    }
}
