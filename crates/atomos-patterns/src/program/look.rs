// SPDX-License-Identifier: Apache-2.0

//! What an assertion reads of a position: the kind of byte on each side of
//! it. Every assertion a dialect reader writes is a function of the byte
//! before and the byte after a position alone -- the text's edges, a line
//! feed, a carriage return, a word byte -- so a position is described by
//! two [`Side`]s, and an automaton that remembers the side of the last byte
//! it consumed and decides an assertion only when it sees the next byte
//! decides every assertion exactly.

use regex_automata::util::look::{Look, LookSet};

/// The kind of byte on one side of a position, as far as an assertion can
/// tell bytes apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Side {
    /// No byte: the start of the text before it, or its end after it.
    Edge,
    /// A line feed, `\n`.
    LineFeed,
    /// A carriage return, `\r`.
    CarriageReturn,
    /// An ASCII word byte: a letter, a digit or `_`.
    Word,
    /// Any other byte.
    Other,
}

impl Side {
    /// The side `byte` gives a position next to it.
    pub(crate) fn of(byte: u8) -> Self {
        match byte {
            b'\n' => Self::LineFeed,
            b'\r' => Self::CarriageReturn,
            _ if byte.is_ascii_alphanumeric() || byte == b'_' => Self::Word,
            _ => Self::Other,
        }
    }

    /// The side as a small number, part of an automaton state's identity.
    pub(crate) fn number(self) -> u8 {
        match self {
            Self::Edge => 0,
            Self::LineFeed => 1,
            Self::CarriageReturn => 2,
            Self::Word => 3,
            Self::Other => 4,
        }
    }

    /// Whether this side is a word byte.
    fn is_word(self) -> bool {
        self == Self::Word
    }
}

/// The assertions the runners decide: every one whose truth is a function
/// of the bytes on either side of a position. Unicode's word boundaries
/// need more than one byte of context and are no dialect's reading in byte
/// mode; a program that holds one is refused.
pub(crate) fn decided() -> LookSet {
    [
        Look::Start,
        Look::End,
        Look::StartLF,
        Look::EndLF,
        Look::StartCRLF,
        Look::EndCRLF,
        Look::WordAscii,
        Look::WordAsciiNegate,
        Look::WordStartAscii,
        Look::WordEndAscii,
        Look::WordStartHalfAscii,
        Look::WordEndHalfAscii,
    ]
    .into_iter()
    .fold(LookSet::empty(), LookSet::insert)
}

/// Whether `look` holds at a position with `before` and `after` on its
/// sides; `false` for an assertion outside [`decided`], which no program
/// holds.
pub(crate) fn holds(look: Look, before: Side, after: Side) -> bool {
    match look {
        Look::Start => before == Side::Edge,
        Look::End => after == Side::Edge,
        Look::StartLF => matches!(before, Side::Edge | Side::LineFeed),
        Look::EndLF => matches!(after, Side::Edge | Side::LineFeed),
        Look::StartCRLF => {
            matches!(before, Side::Edge | Side::LineFeed)
                || (before == Side::CarriageReturn && after != Side::LineFeed)
        }
        Look::EndCRLF => {
            matches!(after, Side::Edge | Side::CarriageReturn)
                || (after == Side::LineFeed && before != Side::CarriageReturn)
        }
        Look::WordAscii => before.is_word() != after.is_word(),
        Look::WordAsciiNegate => before.is_word() == after.is_word(),
        Look::WordStartAscii => !before.is_word() && after.is_word(),
        Look::WordEndAscii => before.is_word() && !after.is_word(),
        Look::WordStartHalfAscii => !before.is_word(),
        Look::WordEndHalfAscii => !after.is_word(),
        Look::WordUnicode
        | Look::WordUnicodeNegate
        | Look::WordStartUnicode
        | Look::WordEndUnicode
        | Look::WordStartHalfUnicode
        | Look::WordEndHalfUnicode => false,
    }
}

#[cfg(test)]
mod tests {
    use regex_automata::util::look::Look;

    use super::{Side, decided, holds};

    /// Every side, in the order of their numbers.
    const SIDES: [Side; 5] = [
        Side::Edge,
        Side::LineFeed,
        Side::CarriageReturn,
        Side::Word,
        Side::Other,
    ];

    /// Verifies: REQ-PATTERN-3. Technique: partition. Oracle: specification.
    #[test]
    fn each_byte_has_the_side_an_assertion_reads() {
        assert_eq!(Side::of(b'\n'), Side::LineFeed);
        assert_eq!(Side::of(b'\r'), Side::CarriageReturn);
        for byte in *b"aZ0_" {
            assert_eq!(Side::of(byte), Side::Word, "{byte}");
        }
        for byte in [b' ', b'-', 0x80, 0xFF, 0] {
            assert_eq!(Side::of(byte), Side::Other, "{byte}");
        }
    }

    /// Verifies: REQ-PATTERN-3. Technique: partition. Oracle: specification.
    #[test]
    fn every_side_has_a_number_of_its_own() {
        let numbers: Vec<u8> = SIDES.iter().map(|side| side.number()).collect();
        assert_eq!(numbers, [0, 1, 2, 3, 4]);
    }

    /// Verifies: REQ-PATTERN-3. Technique: partition. Oracle: specification.
    #[test]
    fn the_edges_and_the_lines_hold_where_their_bytes_are() {
        assert!(holds(Look::Start, Side::Edge, Side::Word));
        assert!(!holds(Look::Start, Side::LineFeed, Side::Word));
        assert!(holds(Look::End, Side::Word, Side::Edge));
        assert!(!holds(Look::End, Side::Word, Side::LineFeed));
        assert!(holds(Look::StartLF, Side::LineFeed, Side::Word));
        assert!(holds(Look::StartLF, Side::Edge, Side::Word));
        assert!(!holds(Look::StartLF, Side::CarriageReturn, Side::Word));
        assert!(holds(Look::EndLF, Side::Word, Side::LineFeed));
        assert!(holds(Look::EndLF, Side::Word, Side::Edge));
        assert!(!holds(Look::EndLF, Side::Word, Side::CarriageReturn));
    }

    /// Verifies: REQ-PATTERN-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_carriage_return_and_a_line_feed_are_one_line_end_together() {
        assert!(holds(Look::StartCRLF, Side::CarriageReturn, Side::Word));
        assert!(!holds(
            Look::StartCRLF,
            Side::CarriageReturn,
            Side::LineFeed
        ));
        assert!(holds(Look::StartCRLF, Side::LineFeed, Side::Word));
        assert!(holds(Look::EndCRLF, Side::Word, Side::CarriageReturn));
        assert!(holds(Look::EndCRLF, Side::Word, Side::LineFeed));
        assert!(!holds(Look::EndCRLF, Side::CarriageReturn, Side::LineFeed));
        assert!(holds(Look::EndCRLF, Side::Word, Side::Edge));
    }

    /// Verifies: REQ-PATTERN-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_word_boundary_is_where_a_word_byte_meets_another() {
        assert!(holds(Look::WordAscii, Side::Edge, Side::Word));
        assert!(holds(Look::WordAscii, Side::Word, Side::Other));
        assert!(!holds(Look::WordAscii, Side::Word, Side::Word));
        assert!(holds(Look::WordAsciiNegate, Side::Other, Side::LineFeed));
        assert!(!holds(Look::WordAsciiNegate, Side::Word, Side::Edge));
        assert!(holds(Look::WordStartAscii, Side::Other, Side::Word));
        assert!(!holds(Look::WordStartAscii, Side::Word, Side::Word));
        assert!(holds(Look::WordEndAscii, Side::Word, Side::Edge));
        assert!(!holds(Look::WordEndAscii, Side::Other, Side::Edge));
        assert!(holds(Look::WordStartHalfAscii, Side::Edge, Side::Other));
        assert!(!holds(Look::WordStartHalfAscii, Side::Word, Side::Other));
        assert!(holds(Look::WordEndHalfAscii, Side::Word, Side::Other));
        assert!(!holds(Look::WordEndHalfAscii, Side::Word, Side::Word));
    }

    /// Verifies: REQ-PATTERN-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_unicode_word_boundary_is_decided_by_no_runner() {
        for look in [
            Look::WordUnicode,
            Look::WordUnicodeNegate,
            Look::WordStartUnicode,
            Look::WordEndUnicode,
            Look::WordStartHalfUnicode,
            Look::WordEndHalfUnicode,
        ] {
            assert!(!decided().contains(look), "{look:?}");
            for before in SIDES {
                for after in SIDES {
                    assert!(!holds(look, before, after), "{look:?}");
                }
            }
        }
        assert!(decided().contains(Look::WordAscii));
        assert_eq!(decided().len(), 12);
    }
}
