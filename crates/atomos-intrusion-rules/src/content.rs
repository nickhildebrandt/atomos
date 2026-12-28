// SPDX-License-Identifier: Apache-2.0

//! A content and its modifiers (Suricata 8, "Payload Keywords":
//! `content`, `nocase`, `depth`, `offset`, `distance`, `within`,
//! `startswith`, `endswith`, `rawbytes`; "Prefiltering Keywords":
//! `fast_pattern`): the pattern's bytes decoded from the rule's text --
//! printable characters, `|..|` runs of hexadecimal bytes, the escapes
//! `\;` `\"` `\\` -- and each modifier in its own field.

use std::fmt;

use crate::bytes::Operand;
use crate::refusal::Error;

/// A content: the bytes looked for in its buffer, and where.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each modifier of the rule language without a value is one switch of its own"
)]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Content {
    /// The bytes, as decoded.
    pub pattern: Vec<u8>,
    /// `!`: the buffer must not hold the pattern where the modifiers say.
    pub negated: bool,
    /// `nocase`: ASCII letters match either case.
    pub nocase: bool,
    /// `rawbytes`: kept for Snort's rules, no meaning in Suricata 8's; on
    /// the payload's content only.
    pub rawbytes: bool,
    /// `offset`: from which byte of the buffer.
    pub offset: Option<Operand>,
    /// `depth`: within how many bytes of the offset.
    pub depth: Option<Operand>,
    /// `distance`: how far after the end of the match before it in the
    /// buffer, negative before it.
    pub distance: Option<Operand>,
    /// `within`: within how many bytes after the match before it.
    pub within: Option<Operand>,
    /// `startswith`: at the buffer's first byte.
    pub startswith: bool,
    /// `endswith`: ending at the buffer's last byte.
    pub endswith: bool,
    /// `fast_pattern`, where the rule names this content its fast
    /// pattern.
    pub fast_pattern: Option<Chosen>,
}

/// How a rule names a content its fast pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Chosen {
    /// `fast_pattern`: the whole pattern.
    Whole,
    /// `fast_pattern:only`: the whole pattern, the only one, never
    /// checked again (Suricata 8 notices this itself; kept as written).
    Only,
    /// `fast_pattern:<offset>,<length>`: the part of the pattern from
    /// the offset, so long.
    Part {
        /// Where the part begins in the pattern.
        offset: u16,
        /// How long it is.
        length: u16,
    },
}

impl Chosen {
    /// The choice `fast_pattern`'s value says, of a pattern `length`
    /// bytes long: none, `only`, or a part inside the pattern.
    pub(crate) fn read(value: Option<&str>, length: usize) -> Result<Self, Error> {
        let Some(value) = value else {
            return Ok(Self::Whole);
        };
        if value == "only" {
            return Ok(Self::Only);
        }
        let (offset, part) = value.split_once(',').ok_or_else(|| {
            format!("fast_pattern:{value}: write only, or an offset and a length")
        })?;
        let number = |text: &str| -> Result<u16, Error> {
            let text = text.trim();
            if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(Error::Malformed(format!(
                    "fast_pattern:{value}: {text:?} is no number"
                )));
            }
            text.parse().map_err(|_| {
                Error::Malformed(format!("fast_pattern:{value}: {text} is past 65535"))
            })
        };
        let (offset, part) = (number(offset)?, number(part)?);
        if part == 0 || usize::from(offset) + usize::from(part) > length {
            return Err(Error::Malformed(format!(
                "fast_pattern:{value}: the part is inside the content's {length} bytes and not empty"
            )));
        }
        Ok(Self::Part {
            offset,
            length: part,
        })
    }
}

impl fmt::Display for Chosen {
    /// The option as written: `fast_pattern`, `fast_pattern:only` or
    /// `fast_pattern:<offset>,<length>`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Whole => formatter.write_str("fast_pattern"),
            Self::Only => formatter.write_str("fast_pattern:only"),
            Self::Part { offset, length } => write!(formatter, "fast_pattern:{offset},{length}"),
        }
    }
}

/// The bytes of a quoted value -- a content's, a message's -- with its
/// escapes `\;` `\"` `\\` decoded and, where `hex` holds, its `|..|` runs
/// of hexadecimal bytes. The value is the text between the quotes.
pub(crate) fn unquoted(text: &str, hex: bool) -> Result<Vec<u8>, Error> {
    let inside = text
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .filter(|inside| !inside.ends_with('\\') || inside.ends_with("\\\\"))
        .ok_or_else(|| Error::Malformed(format!("{text} is no value in quotes")))?;
    let mut out = Vec::new();
    let mut bytes = inside.bytes();
    let mut digits = Vec::new();
    let mut in_hex = false;
    // Where the open run's bar is in `text`, its quote first.
    let mut run = 0;
    while let Some(byte) = bytes.next() {
        match byte {
            b'|' if hex => {
                if in_hex {
                    hexadecimal(&digits, run, &mut out)?;
                    digits.clear();
                } else {
                    run = inside.len() - bytes.len();
                }
                in_hex = !in_hex;
            }
            _ if in_hex => digits.push(byte),
            b'\\' => match bytes.next() {
                Some(escaped @ (b';' | b'"' | b'\\')) => out.push(escaped),
                // `\:` is no escape the documentation names, and Suricata
                // 8.0.9 reads it as the colon (ET Open writes it in six
                // rules, every one loaded in the comparison lab).
                Some(b':') if hex => out.push(b':'),
                // A message keeps any other backslash as written, as
                // Suricata 8.0.9 loads ET Open's messages with `\d`,
                // `\.` and the like.
                Some(other) if !hex => out.extend([b'\\', other]),
                Some(other) => {
                    return Err(Error::Malformed(format!(
                        "\\{} is no escape: the escapes are \\; \\\" \\\\ and \\:",
                        char::from(other)
                    )));
                }
                None => {
                    return Err(Error::Malformed(
                        "a value ends with a lone backslash".to_owned(),
                    ));
                }
            },
            b'"' | b';' => {
                return Err(Error::Malformed(format!(
                    "{} in a value is escaped with a backslash",
                    char::from(byte)
                )));
            }
            _ => out.push(byte),
        }
    }
    if in_hex {
        return Err(Error::Malformed(format!(
            "the run of hexadecimal bytes at byte {run} of the value is not closed by |"
        )));
    }
    Ok(out)
}

/// The bytes of a run of hexadecimal digits, spaces between pairs, whose
/// bar is at byte `run` of the quoted value: decoded by the one
/// hexadecimal codec (decision 0053), and refused by its place -- never by
/// the digits it read, which are whoever wrote the rule's.
fn hexadecimal(digits: &[u8], run: usize, out: &mut Vec<u8>) -> Result<(), Error> {
    let compact: Vec<u8> = digits
        .iter()
        .copied()
        .filter(|byte| *byte != b' ')
        .collect();
    let bytes = atomos_hexadecimal::decode_either_case::<Vec<u8>>(compact).map_err(|_| {
        Error::Malformed(format!(
            "the run of hexadecimal bytes at byte {run} of the value is no run of bytes: two \
             hexadecimal digits each"
        ))
    })?;
    out.extend(bytes);
    Ok(())
}

/// A quoted value written back: printable ASCII as itself, but for `"`,
/// `;`, `\`, `|` and `:`, which are written as hexadecimal runs, as is
/// every other byte.
pub(crate) fn quoted(bytes: &[u8]) -> String {
    let mut out = String::from("\"");
    let mut in_hex = false;
    for &byte in bytes {
        let plain = (0x20..0x7f).contains(&byte) && !b"\";\\|:".contains(&byte);
        if plain {
            if in_hex {
                out.push('|');
                in_hex = false;
            }
            out.push(char::from(byte));
        } else {
            out.push_str(if in_hex { " " } else { "|" });
            in_hex = true;
            out.push_str(&atomos_hexadecimal::encode_upper([byte]));
        }
    }
    if in_hex {
        out.push('|');
    }
    out.push('"');
    out
}

impl Content {
    /// The content `content`'s value writes: `!` for its negation, then
    /// the quoted pattern, which is not empty. Every modifier unset.
    pub(crate) fn read(text: &str) -> Result<Self, Error> {
        let (negated, quoted) = match text.strip_prefix('!') {
            Some(rest) => (true, rest.trim_start()),
            None => (false, text),
        };
        let pattern = unquoted(quoted, true)?;
        if pattern.is_empty() {
            return Err(Error::Malformed(
                "a content's pattern is not empty".to_owned(),
            ));
        }
        Ok(Self {
            pattern,
            negated,
            nocase: false,
            rawbytes: false,
            offset: None,
            depth: None,
            distance: None,
            within: None,
            startswith: false,
            endswith: false,
            fast_pattern: None,
        })
    }

    /// Whether a modifier places this content after the match before it
    /// in its buffer: `distance` or `within`.
    #[must_use]
    pub fn is_relative(&self) -> bool {
        self.distance.is_some() || self.within.is_some()
    }
}

impl fmt::Display for Content {
    /// The content and its modifiers as options, in one order: the
    /// pattern, `nocase`, `rawbytes`, `startswith`, `offset`, `depth`,
    /// `distance`, `within`, `endswith`, `fast_pattern`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let negation = if self.negated { "!" } else { "" };
        write!(formatter, "content:{negation}{};", quoted(&self.pattern))?;
        for (set, word) in [
            (self.nocase, "nocase"),
            (self.rawbytes, "rawbytes"),
            (self.startswith, "startswith"),
        ] {
            if set {
                write!(formatter, " {word};")?;
            }
        }
        for (value, word) in [
            (&self.offset, "offset"),
            (&self.depth, "depth"),
            (&self.distance, "distance"),
            (&self.within, "within"),
        ] {
            if let Some(value) = value {
                write!(formatter, " {word}:{value};")?;
            }
        }
        if self.endswith {
            formatter.write_str(" endswith;")?;
        }
        if let Some(chosen) = self.fast_pattern {
            write!(formatter, " {chosen};")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Chosen, Content, quoted, unquoted};
    use crate::bytes::Operand;

    /// Verifies: REQ-IDS-3. Technique: syntax. Oracle: specification.
    /// A content's pattern is decoded as the documentation writes it:
    /// characters, `|..|` runs of hexadecimal bytes with or without
    /// spaces, the escapes `\;` `\"` `\\`, `!` for its negation (Suricata
    /// 8, "Payload Keywords", "content").
    #[test]
    fn a_content_s_pattern_is_decoded_as_the_documentation_writes_it() {
        for (text, pattern, negated) in [
            (r#""a|0D|bc""#, b"a\rbc".to_vec(), false),
            (r#""|61 0D 62 63|""#, b"a\rbc".to_vec(), false),
            (r#""a|0D|b|63|""#, b"a\rbc".to_vec(), false),
            (r#""http|3A|//""#, b"http://".to_vec(), false),
            (r#"!"Firefox/3.6.13""#, b"Firefox/3.6.13".to_vec(), true),
            (r#"! "x""#, b"x".to_vec(), true),
            (r#""a\;b\"c\\""#, b"a;b\"c\\".to_vec(), false),
            (r#""|0d0a|""#, b"\r\n".to_vec(), false),
            (r#""a:b""#, b"a:b".to_vec(), false),
        ] {
            let content = Content::read(text).expect(text);
            assert_eq!(content.pattern, pattern, "{text}");
            assert_eq!(content.negated, negated, "{text}");
            assert!(!content.is_relative());
        }
    }

    /// Verifies: REQ-IDS-3. Technique: syntax. Oracle: specification.
    /// What is no pattern is refused: no quotes, an empty pattern, an
    /// odd or foreign hexadecimal run, an unclosed one, an unescaped `"`
    /// or `;`, an escape the documentation does not give, a lone
    /// backslash at the end.
    #[test]
    fn what_is_no_pattern_is_refused() {
        for text in [
            "abc",
            r#""""#,
            r#""|0|""#,
            r#""|0G|""#,
            r#""|41""#,
            r#""a"b""#,
            r#""a;b""#,
            r#""\x41""#,
            r#""abc\""#,
            r#""x\\\""#,
            "\"",
        ] {
            assert!(Content::read(text).is_err(), "{text}");
        }
        assert!(unquoted(r#""a\"#, false).is_err());
        assert_eq!(unquoted(r#""a|41|""#, false), Ok(b"a|41|".to_vec()));
    }

    /// Verifies: REQ-IDS-3. Technique: partition. Oracle: specification.
    /// A run that is no bytes -- a digit that is none, an odd number of
    /// digits, spaced or not, first in the value or after text -- is
    /// refused by the place of its bar in the quoted value, and never by
    /// the digits it read.
    #[test]
    fn a_run_that_is_no_bytes_is_refused_by_its_place_and_not_its_digits() {
        for (text, run, digits) in [
            (r#""ab|0g|""#, 3, "0g"),
            (r#""|414|c""#, 1, "414"),
            (r#""x|41 4|""#, 2, "41 4"),
            (r#""a|41|b|9Z 00|""#, 7, "9Z 00"),
        ] {
            let error = unquoted(text, true).expect_err(text);
            assert_eq!(
                error.why(),
                format!(
                    "the run of hexadecimal bytes at byte {run} of the value is no run of \
                     bytes: two hexadecimal digits each"
                ),
                "{text}"
            );
            assert!(!error.why().contains(digits), "{text}");
        }
    }

    /// Verifies: REQ-IDS-5. Technique: partition. Oracle: specification.
    /// A run of hexadecimal bytes not closed -- first in the value or after
    /// text and other runs -- is refused by the place of its bar, and the
    /// refusal says neither the value nor the digits it read.
    #[test]
    fn a_run_not_closed_is_refused_by_its_place_alone() {
        for (text, run) in [(r#""|41""#, 1), (r#""ab|41|c|42""#, 8)] {
            let error = unquoted(text, true).expect_err(text);
            assert_eq!(
                error.why(),
                format!(
                    "the run of hexadecimal bytes at byte {run} of the value is not closed by |"
                ),
                "{text}"
            );
            assert!(
                !error.why().contains("42") && !error.why().contains("41"),
                "{text}"
            );
        }
    }

    /// Verifies: REQ-IDS-8. Technique: partition. Oracle: relation.
    /// A pattern written back in the one spelling -- printable bytes as
    /// themselves, the rule language's own characters and every other
    /// byte in a hexadecimal run -- reads back as the same bytes.
    #[test]
    fn a_pattern_written_reads_back_as_the_same_bytes() {
        let every: Vec<u8> = (0..=255).collect();
        assert_eq!(unquoted(&quoted(&every), true), Ok(every));
        assert_eq!(quoted(b"GET /a;b"), r#""GET /a|3B|b""#);
        assert_eq!(quoted(b"\r\n\x00"), r#""|0D 0A 00|""#);
    }

    /// Verifies: REQ-IDS-3. Technique: syntax. Oracle: specification.
    /// `fast_pattern` reads bare, as `only`, and as a part inside the
    /// pattern; a part outside it, empty, or of no numbers is refused
    /// (Suricata 8, "Prefiltering Keywords").
    #[test]
    fn fast_pattern_reads_bare_only_and_as_a_part() {
        assert_eq!(Chosen::read(None, 4), Ok(Chosen::Whole));
        assert_eq!(Chosen::read(Some("only"), 4), Ok(Chosen::Only));
        assert_eq!(
            Chosen::read(Some("8,4"), 12),
            Ok(Chosen::Part {
                offset: 8,
                length: 4
            })
        );
        for value in ["8,5", "1,0", "x,1", "1", "70000,1", "1, "] {
            assert!(Chosen::read(Some(value), 12).is_err(), "{value}");
        }
        for chosen in [
            Chosen::Whole,
            Chosen::Only,
            Chosen::Part {
                offset: 1,
                length: 2,
            },
        ] {
            let written = chosen.to_string();
            let value = written.split_once(':').map(|(_, value)| value);
            assert_eq!(Chosen::read(value, 3), Ok(chosen));
        }
    }

    /// Verifies: REQ-IDS-8. Technique: partition. Oracle: specification.
    /// A content with every modifier is written as options in the one
    /// order.
    #[test]
    fn a_content_is_written_with_its_modifiers_in_one_order() {
        let mut content = Content::read(r#""GET""#).expect("a content");
        content.negated = true;
        content.nocase = true;
        content.rawbytes = true;
        content.startswith = true;
        content.endswith = true;
        content.offset = Some(Operand::Number(1));
        content.depth = Some(Operand::Number(4));
        content.distance = Some(Operand::Number(-2));
        content.within = Some(Operand::Variable("size".to_owned()));
        content.fast_pattern = Some(Chosen::Only);
        assert!(content.is_relative());
        assert_eq!(
            content.to_string(),
            r#"content:!"GET"; nocase; rawbytes; startswith; offset:1; depth:4; distance:-2; within:size; endswith; fast_pattern:only;"#
        );
    }
}
