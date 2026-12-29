// SPDX-License-Identifier: Apache-2.0
//
// From quick-xml 0.43.0's `src/events/attributes.rs` and the normalisation
// of `src/escape.rs` by Johann Tuffe and the quick-xml contributors, under
// the MIT licence (ATTRIBUTION.md); one pass over the value, its runs
// copied whole, is atomos's own.

//! An attribute's value as XML 1.0 normalises it (section 3.3.3), every
//! attribute being of type CDATA where no document type declares one: each
//! line end, a carriage return and a line feed together among them, and
//! each tab and line feed a space; each reference the character it stands
//! for, a whitespace character among them kept as itself.

use std::borrow::Cow;

use crate::error::{Invalid, Malformed};
use crate::read::references::reference;

/// The value `written` normalises to: borrowed where nothing in it
/// changes.
///
/// # Errors
///
/// The refusal of a reference in it, as [`reference`] refuses one; one the
/// value ends inside is not written as XML writes one, for the value ends
/// at its quotation mark and the document goes on.
pub(crate) fn normalised(written: &str) -> Result<Cow<'_, str>, Invalid> {
    let bytes = written.as_bytes();
    let Some(first) = bytes
        .iter()
        .position(|byte| matches!(byte, b'\t' | b'\n' | b'\r' | b'&'))
    else {
        return Ok(Cow::Borrowed(written));
    };
    let mut value = String::with_capacity(written.len());
    value.push_str(&written[..first]);
    let mut at = first;
    while let Some(&byte) = bytes.get(at) {
        match byte {
            b'\r' => {
                value.push(' ');
                at += if bytes.get(at + 1) == Some(&b'\n') {
                    2
                } else {
                    1
                };
            }
            b'\t' | b'\n' => {
                value.push(' ');
                at += 1;
            }
            b'&' => {
                let (character, length) =
                    reference(&written[at..]).map_err(|error| match error {
                        Invalid::Syntax(Malformed::Unclosed(construct)) => {
                            Invalid::Syntax(Malformed::Written(construct))
                        }
                        error => error,
                    })?;
                value.push(character);
                at += length;
            }
            _ => {
                let run = bytes[at..]
                    .iter()
                    .position(|byte| matches!(byte, b'\t' | b'\n' | b'\r' | b'&'))
                    .unwrap_or(bytes.len() - at);
                value.push_str(&written[at..at + run]);
                at += run;
            }
        }
    }
    Ok(Cow::Owned(value))
}

/// The value `normalised` as XML normalises that of an attribute declared
/// of a type other than CDATA further (XML 1.0, section 3.3.3): its
/// leading and trailing spaces dropped and each run of spaces made one.
pub(crate) fn tokenized(normalised: Cow<'_, str>) -> Cow<'_, str> {
    if !normalised.starts_with(' ') && !normalised.ends_with(' ') && !normalised.contains("  ")
    {
        return normalised;
    }
    Cow::Owned(
        normalised
            .split(' ')
            .filter(|token| !token.is_empty())
            .collect::<Vec<_>>()
            .join(" "),
    )
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::{normalised, tokenized};
    use crate::error::{Construct, Invalid, Malformed};

    #[test]
    fn white_space_written_is_a_space_and_referred_to_is_itself() {
        assert!(matches!(normalised("plain"), Ok(Cow::Borrowed("plain"))));
        for (written, value) in [
            ("a\tb\nc\rd\r\ne", "a b c d e"),
            ("\r\r\n", "  "),
            ("x&#9;&#10;&#13;y", "x\t\n\ry"),
            ("&lt;&amp;&#x20AC;", "<&\u{20ac}"),
            ("\u{e9}&amp;\u{e9}", "\u{e9}&\u{e9}"),
        ] {
            assert_eq!(
                normalised(written).ok().as_deref(),
                Some(value),
                "{written:?}"
            );
        }
        assert!(matches!(normalised("a&b;"), Err(Invalid::Entity(name)) if name == "b"));
        assert!(matches!(normalised("a&#0;"), Err(Invalid::Character)));
        assert!(matches!(
            normalised("a&amp"),
            Err(Invalid::Syntax(Malformed::Written(Construct::Reference)))
        ));
    }

    /// Verifies: XML 1.0 section 3.3.3, the further normalisation of a
    /// value whose attribute is declared of a type other than CDATA.
    /// Technique: equivalence classes of where spaces stand. Oracle: the
    /// specification's rule.
    #[test]
    fn a_tokenized_value_loses_its_outer_spaces_and_its_runs_of_them() {
        assert!(matches!(
            tokenized(Cow::Borrowed("a b")),
            Cow::Borrowed("a b")
        ));
        for (value, further) in [
            (" urn:xyzzy ", "urn:xyzzy"),
            ("a  b   c", "a b c"),
            ("   ", ""),
            ("\ta\t", "\ta\t"),
        ] {
            assert_eq!(tokenized(Cow::Borrowed(value)), further, "{value:?}");
        }
    }
}
