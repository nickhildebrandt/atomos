// SPDX-License-Identifier: MIT OR Apache-2.0

//! The escaped form over any bytes: it hands a terminal nothing that acts
//! but the line feed, it is read back into exactly the bytes it was made
//! of -- so that no two texts are shown alike -- and it leaves a text with
//! nothing to escape as it is.

use atomos_terminal_text::{Foreign, unquoted};
use proptest::prelude::*;

/// The bidirectional formatting characters, as Unicode's PropList.txt 18.0.0
/// lists `Bidi_Control`.
const BIDI_CONTROLS: [char; 12] = [
    '\u{61c}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}',
    '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
];

/// Whether `text` hands a terminal a character ECMA-48 or UAX #9 says acts
/// rather than draws, the line feed aside: a C0 control, DELETE, a C1
/// control or a bidirectional formatting character.
fn acts(text: &str) -> bool {
    text.chars().any(|character| {
        let code = u32::from(character);
        (code < 0x20 && character != '\n')
            || (0x7f..=0x9f).contains(&code)
            || BIDI_CONTROLS.contains(&character)
    })
}

/// The escaped form read back, by its grammar as `Foreign::escaped`
/// documents it: `\\`, `\t`, `\r`, `\x` and two lower-case hexadecimal
/// digits, `\u{` and lower-case hexadecimal digits and `}`, and a backslash
/// before anything else, or at the end, as itself. None where the form
/// breaks its grammar.
fn read_back(shown: &str) -> Option<Vec<u8>> {
    read_form(shown, false)
}

/// The quoted form read back, by its grammar as `Foreign::quoted`
/// documents it: the escaped form's, between double quotes, with `\n` and
/// `\"` besides, and no line feed or double quote of its own inside: the
/// closing quote is none a backslash escapes.
fn read_quoted(shown: &str) -> Option<Vec<u8>> {
    let inside = shown.strip_prefix('"')?.strip_suffix('"')?;
    let unescaped_quote = inside
        .char_indices()
        .any(|(at, character)| character == '"' && !preceded_by_an_odd_run(inside, at));
    let escaped_close = preceded_by_an_odd_run(inside, inside.len());
    if inside.contains('\n') || unescaped_quote || escaped_close {
        return None;
    }
    read_form(inside, true)
}

/// Whether the character at `at` of `text` follows an odd number of
/// backslashes: it is escaped.
fn preceded_by_an_odd_run(text: &str, at: usize) -> bool {
    text[..at]
        .bytes()
        .rev()
        .take_while(|byte| *byte == b'\\')
        .count()
        % 2
        == 1
}

/// A form read back; `quoted` for the quoted form's escapes besides.
fn read_form(shown: &str, quoted: bool) -> Option<Vec<u8>> {
    let lower_hex = |text: &str| {
        !text.is_empty()
            && text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    let mut bytes = Vec::new();
    let mut rest = shown;
    while let Some(character) = rest.chars().next() {
        if character != '\\' {
            let mut buffer = [0; 4];
            bytes.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
            rest = &rest[character.len_utf8()..];
            continue;
        }
        let after = &rest[1..];
        match after.chars().next() {
            Some('\\') => {
                bytes.push(b'\\');
                rest = &after[1..];
            }
            Some('t') => {
                bytes.push(b'\t');
                rest = &after[1..];
            }
            Some('r') => {
                bytes.push(b'\r');
                rest = &after[1..];
            }
            Some('n') if quoted => {
                bytes.push(b'\n');
                rest = &after[1..];
            }
            Some('"') if quoted => {
                bytes.push(b'"');
                rest = &after[1..];
            }
            Some('x') => {
                let digits = after.get(1..3).filter(|digits| lower_hex(digits))?;
                bytes.push(u8::from_str_radix(digits, 16).ok()?);
                rest = &after[3..];
            }
            Some('u') => {
                let inside = after.strip_prefix("u{")?;
                let (digits, past) = inside.split_once('}')?;
                if !lower_hex(digits) {
                    return None;
                }
                let character = char::from_u32(u32::from_str_radix(digits, 16).ok()?)?;
                let mut buffer = [0; 4];
                bytes.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
                rest = past;
            }
            _ => {
                bytes.push(b'\\');
                rest = after;
            }
        }
    }
    Some(bytes)
}

/// Bytes that reach every class the escaped form tells apart: letters,
/// the letters that name an escape, backslashes, line feeds, tabs and
/// carriage returns, other C0 controls and DELETE, C1 and bidirectional
/// characters, other characters of two to four bytes, and malformed bytes.
fn texts() -> impl Strategy<Value = Vec<u8>> {
    let piece = prop_oneof![
        proptest::sample::select(vec![
            &b"a"[..],
            b"t",
            b"r",
            b"x",
            b"u",
            b"n",
            b"\"",
            b"{",
            b"}",
            b"1b",
            b"\\",
            b"\n",
            b"\t",
            b"\r",
            b"\x1b",
            b"\x00",
            b"\x7f",
            "\u{9b}".as_bytes(),
            "\u{202e}".as_bytes(),
            "\u{2066}".as_bytes(),
            "\u{e9}".as_bytes(),
            "\u{65e5}".as_bytes(),
            "\u{1f680}".as_bytes(),
            b"\xff",
            b"\xc3",
            b"\xe2\x80",
        ])
        .prop_map(<[u8]>::to_vec),
        proptest::collection::vec(any::<u8>(), 1..4),
    ];
    proptest::collection::vec(piece, 0..24).prop_map(|pieces| pieces.concat())
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-OUT-1. Technique: property. Oracle: invariant (no
    /// character ECMA-48 or UAX #9 says acts, but the line feed).
    #[test]
    fn the_escaped_form_hands_a_terminal_nothing_that_acts_but_the_line_feed(bytes in texts()) {
        let shown = Foreign::new(&bytes).escaped();
        prop_assert!(!acts(&shown), "{:?} shown as {:?}", bytes, shown);
    }

    /// Verifies: REQ-OUT-2. Technique: property. Oracle: relation (a round
    /// trip by the form's grammar: a form read back into the bytes it was
    /// made of is the form of those bytes alone, so no two are alike).
    #[test]
    fn the_escaped_form_reads_back_into_exactly_its_bytes(bytes in texts()) {
        let shown = Foreign::new(&bytes).escaped();
        prop_assert_eq!(read_back(&shown), Some(bytes));
    }

    /// Verifies: REQ-OUT-2, REQ-OUT-5. Technique: property. Oracle: relation
    /// (a round trip by the quoted form's grammar), and invariant (one line,
    /// nothing that acts).
    #[test]
    fn the_quoted_form_is_one_line_and_reads_back_into_exactly_its_bytes(bytes in texts()) {
        let quoted = Foreign::new(&bytes).quoted();
        prop_assert!(!acts(&quoted) && !quoted.contains('\n'), "{:?} quoted as {:?}", bytes, quoted);
        prop_assert_eq!(read_quoted(&quoted), Some(bytes.clone()));
        prop_assert_eq!(unquoted(&quoted), Some(bytes));
    }

    /// Verifies: REQ-OUT-5. Technique: property, differential, over texts
    /// of the quoted form's alphabet. Oracle: reference (the quoted form's
    /// grammar as this test reads it).
    #[test]
    fn the_crate_reads_any_text_back_as_the_quoted_form_s_grammar_does(
        shown in "\"[\\\\\"\ntrnxu{}0-9a-fA-F ]{0,24}\"?"
    ) {
        prop_assert_eq!(unquoted(&shown), read_quoted(&shown));
    }

    /// Verifies: REQ-OUT-2. Technique: property, over any bytes at all.
    /// Oracle: relation.
    #[test]
    fn any_bytes_read_back_from_their_escaped_form(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        let shown = Foreign::new(&bytes).escaped();
        prop_assert!(!acts(&shown));
        prop_assert_eq!(read_back(&shown), Some(bytes));
    }

    /// Verifies: REQ-OUT-2. Technique: property. Oracle: specification (a
    /// text with nothing to escape is shown as it is).
    #[test]
    fn a_text_with_nothing_to_escape_is_shown_as_it_is(text in "[^\\\\\\p{Cc}\u{61c}\u{200e}\u{200f}\u{202a}-\u{202e}\u{2066}-\u{2069}]{0,40}") {
        prop_assert_eq!(Foreign::from(text.as_str()).escaped(), text);
    }
}
