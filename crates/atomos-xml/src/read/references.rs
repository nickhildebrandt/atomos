// SPDX-License-Identifier: Apache-2.0

//! Follows `quick-xml`: `src/escape.rs`; the number read to a bound of its
//! digits is atomos's own.
//!
//! A reference read where it stands, in text or in an attribute's value:
//! a character's, by its number (XML 1.0, production 66), or one of XML's
//! five predefined entities (section 4.6). Every other entity is the
//! document's own, which is not read.

use crate::characters::{holds, name_length};
use crate::error::{Construct, Malformed, Refused, Unread};

/// The most digits after its leading zeros a character's number is read
/// to: U+10FFFF is seven decimal digits and six hexadecimal ones; a longer
/// number names no character XML holds either way, and so the number is
/// never read past its bound, however many zeros lead it.
const MOST_DIGITS: usize = 8;

/// The character the reference at the start of `text` stands for, and how
/// many bytes of `text` it takes: `text` begins with its `&`.
///
/// # Errors
///
/// [`Malformed::Written`] for an `&` that begins no reference,
/// [`Malformed::Unclosed`] for one the text ends inside,
/// [`Malformed::Character`] for a number that names no character XML
/// holds, [`Unread::Entity`] for an entity of the document's own.
pub fn reference(text: &str) -> Result<(char, usize), Refused> {
    let malformed = || Refused::Malformed(Malformed::Written(Construct::Reference));
    let body = text.get(1..).unwrap_or_default();
    let Some(end) = memchr::memchr(b';', body.as_bytes()) else {
        // Where the text ends in what a reference may hold, it ends inside one.
        let open = body
            .strip_prefix('#')
            .map_or(name_length(body) == body.len(), |number| {
                number.bytes().all(|byte| byte.is_ascii_alphanumeric())
            });
        return Err(if open {
            Refused::Malformed(Malformed::Unclosed(Construct::Reference))
        } else {
            malformed()
        });
    };
    let name = &body[..end];
    let character = match name.strip_prefix('#') {
        Some(number) => numbered(number).ok_or_else(malformed)?,
        None if !name.is_empty() && name_length(name) == name.len() => predefined(name)
            .ok_or_else(|| Refused::Unread(Unread::Entity(crate::read::abridged(name))))?,
        None => return Err(malformed()),
    };
    if !holds(character) {
        return Err(Refused::Malformed(Malformed::Character));
    }
    // The `&`, the name and the `;`.
    Ok((character, end + 2))
}

/// The character `number` names, decimal or after an `x` hexadecimal,
/// with no sign; U+0000 for a number past Unicode's, which XML holds no
/// more than a surrogate's; none where `number` is no number.
fn numbered(number: &str) -> Option<char> {
    let (digits, radix) = match number.strip_prefix('x') {
        Some(hexadecimal) => (hexadecimal, 16),
        None => (number, 10),
    };
    if digits.is_empty()
        || !digits
            .bytes()
            .all(|digit| char::from(digit).is_digit(radix))
    {
        return None;
    }
    let significant = digits.trim_start_matches('0');
    if significant.len() > MOST_DIGITS {
        return Some('\0');
    }
    let value = u32::from_str_radix(significant, radix).unwrap_or(0);
    Some(char::from_u32(value).unwrap_or('\0'))
}

/// The character one of XML's five predefined entities stands for.
fn predefined(name: &str) -> Option<char> {
    match name {
        "lt" => Some('<'),
        "gt" => Some('>'),
        "amp" => Some('&'),
        "apos" => Some('\''),
        "quot" => Some('"'),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{numbered, predefined, reference};
    use crate::error::{Construct, Malformed, Refused, Unread};

    #[test]
    fn the_five_predefined_entities_stand_for_their_characters() {
        assert_eq!(
            ["lt", "gt", "amp", "apos", "quot"].map(predefined),
            [Some('<'), Some('>'), Some('&'), Some('\''), Some('"')]
        );
        assert_eq!(predefined("nbsp"), None);
    }

    #[test]
    fn a_number_is_decimal_or_after_an_x_hexadecimal_and_never_signed() {
        assert_eq!(numbered("65"), Some('A'));
        assert_eq!(numbered("x41"), Some('A'));
        assert_eq!(numbered("x10FFFF"), Some('\u{10ffff}'));
        assert_eq!(numbered("0000000000000000065"), Some('A'));
        assert_eq!(numbered("x0000000000000041"), Some('A'));
        for none in ["", "x", "X41", "+65", "-65", "6 5", "x4g", "\u{663}"] {
            assert_eq!(numbered(none), None, "{none:?}");
        }
        // Past Unicode, a surrogate, and a number longer than any
        // character's: no character XML holds.
        for unheld in ["x110000", "xD800", "100000065", "99999999999", "0", "x000"] {
            assert_eq!(numbered(unheld), Some('\0'), "{unheld:?}");
        }
    }

    #[test]
    fn a_reference_takes_its_ampersand_its_name_and_its_semicolon() {
        assert_eq!(reference("&amp;rest").ok(), Some(('&', 5)));
        assert_eq!(reference("&#x20AC;").ok(), Some(('\u{20ac}', 8)));
        assert_eq!(reference("&#9;").ok(), Some(('\t', 4)));
        for malformed in [
            "&;", "&#;", "&#x;", "&1a;", "& amp;", "&a b;", "&amp ", "&#x2-",
        ] {
            assert!(
                matches!(
                    reference(malformed),
                    Err(Refused::Malformed(Malformed::Written(Construct::Reference)))
                ),
                "{malformed:?}"
            );
        }
        for unclosed in ["&", "&amp", "&#", "&#x20A"] {
            assert!(
                matches!(
                    reference(unclosed),
                    Err(Refused::Malformed(Malformed::Unclosed(
                        Construct::Reference
                    )))
                ),
                "{unclosed:?}"
            );
        }
        for unheld in ["&#0;", "&#xFFFE;", "&#xD800;", "&#1;"] {
            assert!(
                matches!(
                    reference(unheld),
                    Err(Refused::Malformed(Malformed::Character))
                ),
                "{unheld:?}"
            );
        }
        assert!(
            matches!(reference("&nbsp;"), Err(Refused::Unread(Unread::Entity(name))) if name == "nbsp")
        );
    }
}
