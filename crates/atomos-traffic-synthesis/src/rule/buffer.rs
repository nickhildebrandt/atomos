// SPDX-License-Identifier: Apache-2.0

//! One buffer's bytes made from its matches: each content laid at the first
//! place its modifiers allow and the bytes laid before it agree with, each
//! negated content kept out of its window, `isdataat` and `bsize` met by
//! the buffer's length, the rest filled with a byte the buffer's kind
//! carries -- and, for a near miss, exactly one of those conditions
//! broken ([`Breach`]). The bytes are the buffer as the rule inspects it,
//! after its transforms; [`untransformed`] gives what the traffic carries.
//!
//! Every buffer made is held to [`super::meaning`] by the caller: a flow
//! is written only where the evaluator agrees with what it was made for.

use atomos_intrusion_rules::{
    Base, ByteOrder, ByteTest, Comparison, Content, DataAt, Inspection, Match, Operand, Transform,
};
use atomos_uri::percent::{self, Bare};

use super::meaning::{
    Unevaluated, Within, byte_place, compares, evaluated, masked, number, tests, window_as,
};

/// The longest buffer made: what a flow carries in one transaction.
const LONGEST: usize = 16_384;

/// One condition of a buffer's matches broken: the match's place among
/// the inspection's matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Breach {
    /// A content's pattern laid with one byte changed.
    Changed(usize),
    /// A content laid one byte outside the window its modifiers allow.
    Moved(usize),
    /// A negated content laid where it must not be.
    Present(usize),
    /// An `isdataat` broken by the buffer's length.
    Length(usize),
    /// A `bsize` broken.
    Size(usize),
    /// A `byte_test` given a number it does not hold for.
    Tested(usize),
}

impl Breach {
    /// The word a case broken so is named by, with the match's place.
    #[must_use]
    pub fn word(self) -> String {
        match self {
            Self::Changed(at) => format!("changed-{at}"),
            Self::Moved(at) => format!("moved-{at}"),
            Self::Present(at) => format!("present-{at}"),
            Self::Length(at) => format!("data-at-{at}"),
            Self::Size(at) => format!("size-{at}"),
            Self::Tested(at) => format!("tested-{at}"),
        }
    }
}

/// Why no buffer was made.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Unmade {
    /// A match or a transform the generator does not make, by its keyword.
    #[error("{0} is not made by the generator")]
    Keyword(&'static str),
    /// A number of the rule that a variable stores.
    #[error("a match's place is a variable's")]
    Variable,
    /// Conditions that no buffer meets together, or not unambiguously.
    #[error("{0}")]
    Conflict(&'static str),
}

/// A buffer's kind: the byte it begins with where its form asks one, and
/// the bytes it is filled with, in the order they are tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Kind {
    /// What the buffer begins with, after its transforms.
    pub lead: &'static [u8],
    /// The bytes tried, one after the other, to fill what the matches
    /// leave free.
    pub fillers: &'static [u8],
    /// Whether the buffer carries any byte; else a number `byte_test`
    /// reads in binary is laid only where its bytes are letters and
    /// digits.
    pub binary: bool,
    /// Whether the buffer is a name of labels joined by dots, which no
    /// dot begins: a content beginning with one is laid after a label.
    pub named: bool,
}

/// The breaches `inspection`'s matches allow, each a near miss: a content
/// changed and, where its modifiers bound it, moved; a negated content
/// present; an `isdataat`, a `bsize` and a `byte_test` broken.
#[must_use]
pub fn breaches(inspection: &Inspection) -> Vec<Breach> {
    let mut out = Vec::new();
    for (at, one) in inspection.matches.iter().enumerate() {
        match one {
            Match::Content(content) if content.negated => out.push(Breach::Present(at)),
            Match::Content(content) => {
                out.push(Breach::Changed(at));
                if bounded(content) {
                    out.push(Breach::Moved(at));
                }
            }
            Match::DataAt(_) => out.push(Breach::Length(at)),
            Match::Size(_) => out.push(Breach::Size(at)),
            Match::ByteTest(_) => out.push(Breach::Tested(at)),
            _ => {}
        }
    }
    out
}

/// Whether `content`'s modifiers bound where it may lie, so that a place
/// outside them exists.
fn bounded(content: &Content) -> bool {
    let positive = |operand: Option<&atomos_intrusion_rules::Operand>| matches!(number(operand), Some(Some(value)) if value > 0);
    content.startswith
        || content.endswith
        || content.depth.is_some()
        || content.within.is_some()
        || positive(content.offset.as_ref())
        || positive(content.distance.as_ref())
}

/// The bytes being laid: each place's byte where a match set it.
struct Layout {
    bytes: Vec<Option<u8>>,
    /// The fewest bytes the buffer holds.
    least: usize,
    /// The most bytes it holds.
    most: usize,
    /// Whether no dot may begin it: a name's, with no dot laid before it.
    named: bool,
}

impl Layout {
    /// Whether `pattern` agrees with what is laid from `start` on.
    fn agrees(&self, start: usize, pattern: &[u8], nocase: bool) -> bool {
        pattern.iter().enumerate().all(|(index, byte)| {
            match self.bytes.get(start + index).copied().flatten() {
                None => true,
                Some(laid) if nocase => laid.eq_ignore_ascii_case(byte),
                Some(laid) => laid == *byte,
            }
        })
    }

    /// `pattern` laid from `start` on.
    fn lay(&mut self, start: usize, pattern: &[u8]) {
        let end = start + pattern.len();
        if self.bytes.len() < end {
            self.bytes.resize(end, None);
        }
        for (slot, byte) in self.bytes[start..end].iter_mut().zip(pattern) {
            *slot = Some(*byte);
        }
    }
}

/// The buffer `inspection`'s matches hold in, after its transforms, of
/// `kind`, filled with `filler`; with `breach` broken where one is given.
///
/// # Errors
///
/// [`Unmade`]: a match or transform not made here, a variable's place,
/// conditions no buffer meets together, or a breach the other conditions
/// leave no room for.
pub fn made(
    inspection: &Inspection,
    kind: Kind,
    filler: u8,
    breach: Option<Breach>,
) -> Result<Vec<u8>, Unmade> {
    let lead: &[u8] = if inspection.transforms.first() == Some(&Transform::DotPrefix) {
        b"."
    } else {
        kind.lead
    };
    let mut layout = Layout {
        bytes: lead.iter().copied().map(Some).collect(),
        least: lead.len(),
        most: LONGEST,
        named: kind.named && lead.is_empty(),
    };
    let mut cursor = 0;
    let mut ending = None;
    let mut sizes = Vec::new();
    for (at, one) in inspection.matches.iter().enumerate() {
        match one {
            Match::Content(content) if content.negated => {
                if breach == Some(Breach::Present(at)) {
                    let start = first_free(&layout, content, cursor, None)
                        .ok_or(Unmade::Conflict("a negated content has no room"))?;
                    layout.lay(start, &content.pattern);
                }
            }
            Match::Content(content) => {
                let pattern = if breach == Some(Breach::Changed(at)) {
                    changed(&content.pattern, filler)
                } else {
                    content.pattern.clone()
                };
                let moved = breach == Some(Breach::Moved(at));
                // A content that only ends the buffer is moved by a byte
                // after it; any other bounded one outside its window.
                let after_end = moved
                    && content.endswith
                    && !bounded(&Content {
                        endswith: false,
                        ..content.clone()
                    });
                let start = if moved && !after_end {
                    outside(&layout, content, cursor)?
                } else {
                    first_free(&layout, content, cursor, Some(&pattern))
                        .ok_or(Unmade::Conflict("two contents claim the same bytes"))?
                };
                let end = start + pattern.len();
                if let Some(ending) = ending
                    && end > ending
                {
                    return Err(Unmade::Conflict(
                        "a content lies past one that ends the buffer",
                    ));
                }
                layout.lay(start, &pattern);
                if after_end {
                    layout.least = layout.least.max(end + 1);
                } else if content.endswith && !moved {
                    ending = Some(end);
                }
                cursor = end;
            }
            Match::DataAt(at_place) => {
                let present = at_place.negated == (breach == Some(Breach::Length(at)));
                bound(&mut layout, at_place, cursor, present)?;
            }
            Match::Size(comparison) => sizes.push((at, *comparison)),
            Match::Pcre(_) => return Err(Unmade::Keyword("pcre")),
            Match::ByteTest(test) => {
                let holding = breach != Some(Breach::Tested(at));
                lay_number(&mut layout, test, cursor, holding, kind.binary)?;
            }
            Match::ByteJump(_) => return Err(Unmade::Keyword("byte_jump")),
            Match::ByteExtract(_) => return Err(Unmade::Keyword("byte_extract")),
            Match::ByteMath(_) => return Err(Unmade::Keyword("byte_math")),
            Match::Base64Decode(_) => return Err(Unmade::Keyword("base64_decode")),
            Match::Asn1(_) => return Err(Unmade::Keyword("asn1")),
        }
    }
    finished(layout, ending, &sizes, breach, filler)
}

/// The bytes `layout` holds, of the length `ending` sets or `sizes` allow,
/// the free ones `filler`.
fn finished(
    layout: Layout,
    ending: Option<usize>,
    sizes: &[(usize, Comparison)],
    breach: Option<Breach>,
    filler: u8,
) -> Result<Vec<u8>, Unmade> {
    let laid = layout.bytes.len();
    let least = layout.least.max(laid);
    let length = match ending {
        Some(ending) if ending < least => {
            return Err(Unmade::Conflict(
                "a content ends the buffer before its length",
            ));
        }
        Some(ending) => ending,
        None => sized(sizes, breach, least, layout.most)?,
    };
    if length > layout.most || length < least {
        return Err(Unmade::Conflict(
            "the buffer's length cannot meet its matches",
        ));
    }
    let counted = u64::try_from(length).unwrap_or(u64::MAX);
    if ending.is_some()
        && sizes.iter().any(|(at, comparison)| {
            compares(comparison, counted) == (breach == Some(Breach::Size(*at)))
        })
    {
        return Err(Unmade::Conflict(
            "a content ends the buffer at a length bsize refuses",
        ));
    }
    let mut bytes: Vec<u8> = layout
        .bytes
        .into_iter()
        .map(|byte| byte.unwrap_or(filler))
        .collect();
    bytes.resize(length, filler);
    Ok(bytes)
}

/// `layout`'s length bounded by `at_place`, the match before it ending at
/// `cursor`: a byte there where it is `present`, else none.
fn bound(
    layout: &mut Layout,
    at_place: &DataAt,
    cursor: usize,
    present: bool,
) -> Result<(), Unmade> {
    let position = number(Some(&at_place.position))
        .flatten()
        .ok_or(Unmade::Variable)?;
    let base = if at_place.relative { cursor } else { 0 };
    let place = usize::try_from(
        i64::try_from(base)
            .unwrap_or(i64::MAX)
            .saturating_add(position)
            .max(0),
    )
    .unwrap_or(usize::MAX);
    // Away from the place by a byte on either side, so that a reading of
    // `relative` from the byte after the match agrees.
    if present {
        layout.least = layout.least.max(place.saturating_add(2));
    } else {
        layout.most = layout.most.min(place.saturating_sub(1));
    }
    Ok(())
}

/// The number `test` reads laid in `layout`, the match before it ending at
/// `cursor`: one it holds for, or (`holding` false) does not.
fn lay_number(
    layout: &mut Layout,
    test: &ByteTest,
    cursor: usize,
    holding: bool,
    binary: bool,
) -> Result<(), Unmade> {
    evaluated(test).map_err(|Unevaluated(keyword)| Unmade::Keyword(keyword))?;
    let (start, count) =
        byte_place(test, cursor).ok_or(Unmade::Conflict("a byte_test reads before the buffer"))?;
    let number = number_bytes(test, count, holding, binary)
        .ok_or(Unmade::Conflict("no number byte_test reads meets it"))?;
    if !layout.agrees(start, &number, false) {
        return Err(Unmade::Conflict("a byte_test reads another match's bytes"));
    }
    layout.lay(start, &number);
    Ok(())
}

/// The length of a buffer of at least `least` and at most `most` bytes
/// that every `bsize` of `sizes` holds for -- or, where `breach` names
/// one, that one does not.
fn sized(
    sizes: &[(usize, Comparison)],
    breach: Option<Breach>,
    least: usize,
    most: usize,
) -> Result<usize, Unmade> {
    (least..=most)
        .find(|length| {
            let length = u64::try_from(*length).unwrap_or(u64::MAX);
            sizes.iter().all(|(at, comparison)| {
                compares(comparison, length) != (breach == Some(Breach::Size(*at)))
            })
        })
        .ok_or(Unmade::Conflict("no length meets bsize"))
}

/// The `count` bytes `test` reads a number from that it holds for -- or,
/// `holding` false, does not -- written as it reads them: the number, or
/// one beside it, or the least or the greatest; only letters and digits
/// where the buffer is not `binary`.
fn number_bytes(test: &ByteTest, count: usize, holding: bool, binary: bool) -> Option<Vec<u8>> {
    let Operand::Number(value) = test.value else {
        return None;
    };
    let value = u64::try_from(value).ok()?;
    let candidates = [
        value,
        value.wrapping_add(1),
        value.wrapping_sub(1),
        value.wrapping_add(2),
        value.wrapping_sub(2),
        0,
        1,
        u64::MAX,
    ];
    candidates.into_iter().find_map(|wanted| {
        if tests(test, wanted) != holding {
            return None;
        }
        // The number before the mask: the wanted one in the mask's place.
        let read = match test.bitmask {
            Some(mask) => {
                let read = wanted.checked_shl(mask.trailing_zeros())?;
                (read >> mask.trailing_zeros() == wanted && read & !u64::from(mask) == 0)
                    .then_some(read)?
            }
            None => wanted,
        };
        if masked(test, read) != wanted {
            return None;
        }
        let bytes = written(test, read, count)?;
        (binary || test.string.is_some() || bytes.iter().all(u8::is_ascii_alphanumeric))
            .then_some(bytes)
    })
}

/// `read` in the `count` bytes `test` reads it from: in binary in its byte
/// order, or as digits of its base with zeros before them; none where it
/// takes more.
fn written(test: &ByteTest, read: u64, count: usize) -> Option<Vec<u8>> {
    match test.string {
        Some(Base::Decimal) => digits(format!("{read:0count$}"), count),
        Some(Base::Hexadecimal) => digits(format!("{read:0count$x}"), count),
        Some(Base::Octal) => digits(format!("{read:0count$o}"), count),
        None if count > 8 || (count < 8 && read >> (8 * count) != 0) => None,
        None if test.byte_order == Some(ByteOrder::Little) => {
            Some(read.to_le_bytes().get(..count)?.to_vec())
        }
        None => Some(read.to_be_bytes().get(8 - count..)?.to_vec()),
    }
}

/// `text`'s bytes where they are `count`.
fn digits(text: String, count: usize) -> Option<Vec<u8>> {
    (text.len() == count).then(|| text.into_bytes())
}

/// The first place at or after where `content`'s window begins that
/// `pattern` (none: the content's own, as a negated content is laid)
/// agrees with what is laid, the match before ending at `cursor`.
fn first_free(
    layout: &Layout,
    content: &Content,
    cursor: usize,
    pattern: Option<&[u8]>,
) -> Option<usize> {
    let pattern = pattern.unwrap_or(&content.pattern);
    let (first, last) = agreed(content, cursor, true)?;
    // An unbounded window is searched no further than past what is laid.
    let last = last.min(layout.bytes.len().max(first) + pattern.len());
    (first..=last).find(|start| {
        layout.agrees(*start, pattern, content.nocase)
            && !(layout.named && *start == 0 && pattern.first() == Some(&b'.'))
    })
}

/// A place just outside `content`'s window that what is laid agrees with:
/// one past its last place, or else one before its first.
fn outside(layout: &Layout, content: &Content, cursor: usize) -> Result<usize, Unmade> {
    let unbounded = Unmade::Conflict("a content's window has no outside");
    let (first, last) = agreed(content, cursor, false).ok_or(unbounded.clone())?;
    let pattern = &content.pattern;
    let bounded_after = content.startswith || content.depth.is_some() || content.within.is_some();
    let mut tried = Vec::new();
    if bounded_after {
        tried.push(last + 1);
    }
    if first > 0 {
        tried.push(first - 1);
    }
    tried
        .into_iter()
        .find(|start| layout.agrees(*start, pattern, content.nocase))
        .ok_or(unbounded)
}

/// `content`'s window as both readings of `within` ([`Within`]) agree it
/// may begin in (`narrow`), or as either lets it (else), while the buffer
/// is laid.
fn agreed(content: &Content, cursor: usize, narrow: bool) -> Option<(usize, usize)> {
    let content = unended(content);
    let ours = window_as(&content, LONGEST, cursor, Within::FromDistance);
    let other = window_as(&content, LONGEST, cursor, Within::FromMatch);
    match (ours, other) {
        (Some((first, last)), Some((_, other_last))) => {
            let last = if narrow {
                last.min(other_last)
            } else {
                last.max(other_last)
            };
            (first <= last).then_some((first, last))
        }
        (Some(only), None) | (None, Some(only)) if !narrow => Some(only),
        _ => None,
    }
}

/// `content` as its window is while the buffer is laid: before its length
/// is known, `endswith` bounds no place.
fn unended(content: &Content) -> Content {
    Content {
        endswith: false,
        ..content.clone()
    }
}

/// `pattern` with its middle byte changed to one no letter's case turns
/// it back into: `filler`, or another where the byte is the filler.
fn changed(pattern: &[u8], filler: u8) -> Vec<u8> {
    let mut changed = pattern.to_vec();
    let middle = pattern.len() / 2;
    if let Some(byte) = changed.get_mut(middle) {
        *byte = [filler, b'~', b'#', b'0']
            .into_iter()
            .find(|candidate| !candidate.eq_ignore_ascii_case(byte))
            .unwrap_or(filler);
    }
    changed
}

/// What `url_decode` leaves as it is: every ASCII byte but `%` and `+`,
/// which it reads as an escape and a space.
const UNDECODED: Bare = Bare::ASCII.without(b"+");

/// What the traffic carries for `buffer`, the bytes the rule inspects
/// after `transforms`: a `dotprefix`'s dot taken off; under `url_decode`
/// written by atomos's one percent-encoder, `%`, `+` and every byte
/// outside ASCII escaped; the others keep what they are
/// given, which their transform leaves as it is.
#[must_use]
pub fn untransformed(transforms: &[Transform], buffer: &[u8]) -> Vec<u8> {
    let mut raw = buffer.to_vec();
    for transform in transforms.iter().rev() {
        raw = match transform {
            Transform::DotPrefix => raw.get(1..).unwrap_or_default().to_vec(),
            Transform::UrlDecode => percent::write(&raw, UNDECODED).into_bytes(),
            _ => raw,
        };
    }
    raw
}

#[cfg(test)]
mod tests {
    //! Buffers made, and broken, held to the evaluator.

    use atomos_intrusion_rules::{
        Classifications, Context, Inspection, Transform, Variables, rules,
    };

    use super::{Breach, Kind, Unmade, breaches, changed, made, untransformed};
    use crate::rule::meaning::holds;

    const PLAIN: Kind = Kind {
        lead: b"",
        fillers: b"_",
        binary: true,
        named: false,
    };

    fn inspection(protocol: &str, options: &str) -> Inspection {
        let context = Context {
            variables: Variables::new(),
            classifications: Classifications::read("").expect("no classification"),
        };
        let text = format!("alert {protocol} any any -> any any ({options} sid:1000001; rev:1;)");
        let read = rules(&text, &context);
        assert!(read.refusals.is_empty(), "{:?}", read.refusals);
        read.rules[0].rule.inspections[0].clone()
    }

    /// Verifies: REQ-IDS-36. Technique: partition. Oracle: specification
    /// (Suricata 8, "Payload Keywords"; each buffer made holds, each
    /// breach of one condition does not).
    #[test]
    fn a_buffer_made_holds_and_each_breach_of_it_does_not() {
        for options in [
            r#"content:"abc";"#,
            r#"content:"abc"; offset:4; depth:6;"#,
            r#"content:"GET"; startswith; content:"/x.php"; distance:1; within:10;"#,
            r#"content:"tail"; endswith;"#,
            r#"content:"a"; content:!"b"; distance:0; isdataat:5,relative;"#,
            r#"content:"ABC"; nocase; content:"d"; distance:2;"#,
            r#"content:"a"; isdataat:!6;"#,
            r#"content:"ab"; byte_test:2,>,1000,1,relative;"#,
            "byte_test:4,=,1234,0,string,dec;",
            "byte_test:2,&,48,0,bitmask 0x0ff0;",
            "byte_test:2,!<,7,0,little;",
        ] {
            let inspection = inspection("tcp", options);
            let positive = made(&inspection, PLAIN, b'_', None).expect("made");
            assert_eq!(
                holds(&inspection.transforms, &inspection.matches, &positive),
                Ok(true),
                "{options}: {positive:?}"
            );
            let found = breaches(&inspection);
            let mut built = 0;
            for breach in found {
                let Ok(broken) = made(&inspection, PLAIN, b'_', Some(breach)) else {
                    continue;
                };
                built += 1;
                assert_eq!(
                    holds(&inspection.transforms, &inspection.matches, &broken),
                    Ok(false),
                    "{options}: {} {broken:?}",
                    breach.word()
                );
            }
            assert!(built > 0, "{options}: no breach built");
        }
    }

    /// Verifies: REQ-IDS-36. Technique: example. Oracle: specification
    /// (Suricata 8, "Payload Keywords": the bytes written by hand -- depth
    /// counted from the offset, distance from the match before, within
    /// ending by both readings of it; the content moved one past where
    /// either reading lets it end).
    #[test]
    fn a_relative_content_is_laid_where_both_readings_of_within_agree() {
        let relative = inspection(
            "tcp",
            r#"content:"beacon"; depth:10; content:"|00 01|"; distance:2; within:4;"#,
        );
        let positive = made(&relative, PLAIN, b'_', None).expect("made");
        assert_eq!(positive, b"beacon__\x00\x01");
        let moved = made(&relative, PLAIN, b'_', Some(Breach::Moved(1))).expect("made");
        assert_eq!(moved, b"beacon_____\x00\x01");
        let moved = made(&relative, PLAIN, b'_', Some(Breach::Moved(0))).expect("made");
        assert!(moved.starts_with(b"_____beacon"), "{moved:?}");
        // A name begins with no dot: a content that does is laid after a
        // label.
        let named = Kind {
            lead: b"",
            fillers: b"a",
            binary: false,
            named: true,
        };
        let suffix = inspection("dns", r#"dns.query; content:".example.org"; endswith;"#);
        assert_eq!(
            made(&suffix, named, b'a', None).expect("made"),
            b"a.example.org"
        );
    }

    /// Verifies: REQ-IDS-36. Technique: partition. Oracle: specification
    /// (Suricata 8, "bsize"; "Transformations": `dotprefix` and `url_decode`).
    #[test]
    fn bsize_and_the_transforms_are_met_and_undone() {
        let sized = inspection("http", r#"http.uri; content:"/a"; bsize:>8;"#);
        let bytes = made(&sized, PLAIN, b'_', None).expect("made");
        assert_eq!(bytes.len(), 9);
        let short = made(&sized, PLAIN, b'_', Some(Breach::Size(1))).expect("made");
        assert_eq!(short.len(), 2);
        let named = inspection(
            "dns",
            r#"dns.query; dotprefix; content:".example.org"; endswith;"#,
        );
        let bytes = made(&named, PLAIN, b'a', None).expect("made");
        assert_eq!(bytes, b".example.org");
        let raw = untransformed(&named.transforms, &bytes);
        assert_eq!(raw, b"example.org");
        assert_eq!(holds(&named.transforms, &named.matches, &raw), Ok(true));
        assert_eq!(untransformed(&[Transform::UrlDecode], b"%+a"), b"%25%2Ba");
        assert_eq!(untransformed(&[Transform::UrlDecode], b"\xff /"), b"%FF /");
        assert_eq!(untransformed(&[Transform::ToLowercase], b"ab"), b"ab");
    }

    /// Verifies: REQ-IDS-36. Technique: partition. Oracle: specification
    /// (what the generator does not make is named: pcre, the byte
    /// keywords but `byte_test`, conditions no buffer meets).
    #[test]
    fn what_no_buffer_is_made_for_is_named() {
        let pcre = inspection("tcp", r#"content:"a"; pcre:"/a/";"#);
        assert_eq!(made(&pcre, PLAIN, b'_', None), Err(Unmade::Keyword("pcre")));
        let clash = inspection(
            "tcp",
            r#"content:"ab"; startswith; content:"cd"; startswith;"#,
        );
        assert!(matches!(
            made(&clash, PLAIN, b'_', None),
            Err(Unmade::Conflict(_))
        ));
        assert_eq!(
            Unmade::Keyword("pcre").to_string(),
            "pcre is not made by the generator"
        );
        assert_eq!(changed(b"abc", b'_'), b"a_c");
        assert_eq!(changed(b"a_c", b'_'), b"a~c");
        assert_eq!(Breach::Moved(2).word(), "moved-2");
        assert_eq!(Breach::Length(1).word(), "data-at-1");
        assert_eq!(Breach::Tested(0).word(), "tested-0");
        let unreadable = inspection("tcp", "byte_test:1,>,255,0;");
        assert!(matches!(
            made(&unreadable, PLAIN, b'_', None),
            Err(Unmade::Conflict(_))
        ));
        let open = inspection("tcp", "byte_test:1,^,1,0;");
        assert_eq!(
            made(&open, PLAIN, b'_', None),
            Err(Unmade::Keyword("byte_test ^"))
        );
    }
}
