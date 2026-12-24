// SPDX-License-Identifier: Apache-2.0

//! The grammar a head is read and written by (RFC 9112, RFC 9110 section
//! 5): what a token, a request target, a field value and a reason phrase
//! may hold, a head cut into its lines, and a field line read. One
//! definition, which the readers judge what they read by and the
//! constructors judge what they are given by, so that a head written is
//! one that reads.

use crate::{Error, Field, Fields, Limits};

/// Whether `byte` is a `tchar` (RFC 9110 section 5.6.2): a letter, a
/// digit, or one of ``!#$%&'*+-.^_`|~``.
fn tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// Whether `bytes` is a `token` (RFC 9110 section 5.6.2): one `tchar` or
/// more -- a method, a field's name.
pub(crate) fn token(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|&byte| tchar(byte))
}

/// Whether `bytes` may be a request target as this crate reads one: one
/// visible ASCII character or more (RFC 9112 section 3.2, whose four forms
/// are each of them alone) -- no space, no control, nothing beyond ASCII.
pub(crate) fn target(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(u8::is_ascii_graphic)
}

/// Whether `byte` may stand inside a field's value or a reason phrase: a
/// visible character, `obs-text` (0x80 to 0xFF), a space or a tab (RFC
/// 9110 section 5.5, RFC 9112 section 4) -- never another control.
fn text(byte: u8) -> bool {
    byte.is_ascii_graphic() || byte >= 0x80 || byte == b' ' || byte == b'\t'
}

/// Whether `bytes` is a field's value as it is written: text alone, no
/// space or tab before or after it (RFC 9110 section 5.5, which leaves
/// that white space out of the value).
pub(crate) fn value(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| text(byte))
        && !bytes.first().is_some_and(|&byte| white(byte))
        && !bytes.last().is_some_and(|&byte| white(byte))
}

/// Whether `bytes` is a reason phrase (RFC 9112 section 4): text alone.
pub(crate) fn reason(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| text(byte))
}

/// Whether `byte` is optional white space, `OWS` (RFC 9110 section 5.6.3).
fn white(byte: u8) -> bool {
    byte == b' ' || byte == b'\t'
}

/// `bytes` without the optional white space around it.
fn trimmed(bytes: &[u8]) -> &[u8] {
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
        let Some(end) = rest.iter().position(|&byte| byte == b'\n') else {
            // Not ended yet: refused at once where it cannot read whatever
            // comes, waited for otherwise -- a carriage return last may
            // still be followed by its line feed.
            let held = rest.strip_suffix(b"\r").unwrap_or(rest);
            if held.contains(&b'\r') {
                return Err(Error::BareCarriageReturn { line });
            }
            if held.len() > self.limits.line {
                return Err(Error::Long {
                    line,
                    most: self.limits.line,
                });
            }
            if self.input.len() >= self.limits.head {
                return Err(Error::Large {
                    most: self.limits.head,
                });
            }
            return Ok(None);
        };
        let Some(content) = rest[..end].strip_suffix(b"\r") else {
            return Err(Error::BareLineFeed { line });
        };
        if content.contains(&b'\r') {
            return Err(Error::BareCarriageReturn { line });
        }
        if content.len() > self.limits.line {
            return Err(Error::Long {
                line,
                most: self.limits.line,
            });
        }
        if self.at + end + 1 > self.limits.head {
            return Err(Error::Large {
                most: self.limits.head,
            });
        }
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
            fields.push(field(content, line)?);
        }
    }
}

/// The field line `content` is, the `line`-th: `field-name ":" OWS
/// field-value OWS` (RFC 9112 section 5), the name a token directly
/// before its colon, the value text.
fn field(content: &[u8], line: usize) -> Result<Field, Error> {
    if content.first().is_some_and(|&byte| white(byte)) {
        return Err(Error::Folded { line });
    }
    let Some(colon) = content.iter().position(|&byte| byte == b':') else {
        return Err(Error::FieldLine { line });
    };
    let name = &content[..colon];
    if !token(name) {
        return Err(Error::FieldName { line });
    }
    let value = trimmed(&content[colon + 1..]);
    if !self::value(value) {
        return Err(Error::FieldValue { line });
    }
    // A token is ASCII, and so text.
    let name = String::from_utf8_lossy(name).into_owned();
    Ok(Field::trusted(name, value.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::{reason, target, token, trimmed, value};

    #[test]
    fn a_token_is_one_tchar_or_more_and_nothing_else() {
        // Partition: the tchar set, its boundaries, the empty string.
        assert!(token(b"GET"));
        assert!(token(b"!#$%&'*+-.^_`|~09azAZ"));
        for refused in [&b""[..], b"G T", b"GET:", b"\"", b"(", b"\x7f", b"\xc3\xa4"] {
            assert!(!token(refused), "{refused:?}");
        }
    }

    #[test]
    fn a_target_is_visible_ascii_and_a_value_text_without_white_space_around_it() {
        assert!(target(b"/"));
        assert!(target(b"http://a.test/x?y=1#z"));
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

    #[test]
    fn white_space_is_trimmed_from_both_ends_alone() {
        assert_eq!(trimmed(b" \t a b \t"), b"a b");
        assert_eq!(trimmed(b" \t "), b"");
        assert_eq!(trimmed(b""), b"");
    }
}
