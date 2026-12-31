// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/utf8.cc, src/utf8.hh): Bjoern Hoehrmann's decoder,
// under the MIT licence, with Christian Persch's states that reject a byte
// to be read again; the notice is in this crate's ATTRIBUTION.md; changed
// for atomos as docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/utf8.cc`, `src/utf8.hh`; translated into Rust.
//!
//! The UTF-8 decoder: what a program writes, byte by byte, into characters.
//!
//! The decoder is Bjoern Hoehrmann's deterministic automaton
//! (<https://bjoern.hoehrmann.de/utf-8/decoder/dfa/>), a table of the
//! classes of bytes and a table of transitions, as VTE extends it: a byte
//! that cannot continue the sequence begun rejects the sequence, which
//! becomes one U+FFFD REPLACEMENT CHARACTER, and is then read again as the
//! start of what follows. So each maximal subpart of an ill-formed
//! sequence becomes one U+FFFD, as Unicode recommends (chapter 3, "U+FFFD
//! Substitution of Maximal Subparts") and the W3C's Encoding standard
//! decodes.

/// The state that accepts: a character is whole, or none begun.
const ACCEPT: u8 = 0;
/// The state that rejects the byte read, which is consumed.
const REJECT: u8 = 12;
/// The state that rejects the sequence begun before the byte read, which
/// is read again.
const REJECT_REWIND: u8 = 108;

/// The class of each byte, which the transitions are indexed by:
/// 0x00 to 0x7f class 0, 0x80 to 0x8f 1, 0x90 to 0x9f 9, 0xa0 to 0xbf 7,
/// 0xc0 and 0xc1 8, 0xc2 to 0xdf 2, 0xe0 10, 0xe1 to 0xec 3, 0xed 4, 0xee
/// and 0xef 3, 0xf0 11, 0xf1 to 0xf3 6, 0xf4 5, 0xf5 to 0xff 8.
const CLASSES: [u8; 256] = {
    let mut classes = [0_u8; 256];
    let mut byte = 0x80;
    while byte < 256 {
        classes[byte] = match byte {
            0x80..=0x8f => 1,
            0x90..=0x9f => 9,
            0xa0..=0xbf => 7,
            0xc2..=0xdf => 2,
            0xe0 => 10,
            0xe1..=0xec | 0xee | 0xef => 3,
            0xed => 4,
            0xf0 => 11,
            0xf1..=0xf3 => 6,
            0xf4 => 5,
            _ => 8,
        };
        byte += 1;
    }
    classes
};

/// The state after each state (a row, by its number divided by 12) reads a
/// byte of each class (a column). Of the states that need more bytes, 24
/// needs one more of 0x80 to 0xbf; 36 two more; 48 two, the next of 0xa0
/// to 0xbf; 60 two, the next of 0x80 to 0x9f; 72 three, the next of 0x90
/// to 0xbf; 84 three; 96 three, the next of 0x80 to 0x8f.
#[rustfmt::skip]
const TRANSITIONS: [u8; 108] = {
    const RJ: u8 = REJECT;
    const RW: u8 = REJECT_REWIND;
    [
    //   0   1   2   3   4   5   6   7   8   9  10  11
         0, RJ, 24, 36, 60, 96, 84, RJ, RJ, RJ, 48, 72, // 0, accept
        RJ, RJ, RJ, RJ, RJ, RJ, RJ, RJ, RJ, RJ, RJ, RJ, // 12, reject
        RW,  0, RW, RW, RW, RW, RW,  0, RW,  0, RW, RW, // 24
        RW, 24, RW, RW, RW, RW, RW, 24, RW, 24, RW, RW, // 36
        RW, RW, RW, RW, RW, RW, RW, 24, RW, RW, RW, RW, // 48
        RW, 24, RW, RW, RW, RW, RW, RW, RW, 24, RW, RW, // 60
        RW, RW, RW, RW, RW, RW, RW, 36, RW, 36, RW, RW, // 72
        RW, 36, RW, RW, RW, RW, RW, 36, RW, 36, RW, RW, // 84
        RW, 36, RW, RW, RW, RW, RW, RW, RW, RW, RW, RW, // 96
    ]
};

/// What one byte fed to the decoder completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decoded {
    /// Nothing yet: the byte begins or continues a sequence.
    Pending,
    /// A character, whole.
    Character(char),
    /// An ill-formed byte, consumed: it stands for one U+FFFD.
    Rejected,
    /// The sequence begun before the byte is ill-formed: it stands for one
    /// U+FFFD, and the byte is to be fed again, as the start of what
    /// follows.
    RejectedRewind,
}

/// The UTF-8 decoder (VTE's `vte::base::UTF8Decoder`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Decoder {
    /// The automaton's state: [`ACCEPT`], or a state awaiting more bytes.
    state: u8,
    /// The bits of the character decoded so far.
    code_point: u32,
}

impl Decoder {
    /// A decoder with no sequence begun.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: ACCEPT,
            code_point: 0,
        }
    }

    /// Feeds one byte; says what it completed. After [`Decoded::Rejected`]
    /// and [`Decoded::RejectedRewind`] the decoder stands at the start of a
    /// sequence again.
    pub fn decode(&mut self, byte: u8) -> Decoded {
        let class = CLASSES[usize::from(byte)];
        self.code_point = if self.state == ACCEPT {
            (0xff_u32 >> class) & u32::from(byte)
        } else {
            u32::from(byte & 0x3f) | (self.code_point << 6)
        };
        self.state = TRANSITIONS
            .get(usize::from(self.state) + usize::from(class))
            .copied()
            .unwrap_or(REJECT);
        match self.state {
            ACCEPT => Decoded::Character(
                char::from_u32(self.code_point).unwrap_or(char::REPLACEMENT_CHARACTER),
            ),
            REJECT => {
                self.reset();
                Decoded::Rejected
            }
            REJECT_REWIND => {
                self.reset();
                Decoded::RejectedRewind
            }
            _ => Decoded::Pending,
        }
    }

    /// Ends the input: a sequence begun and not ended stands for one
    /// U+FFFD, which is returned, and the decoder starts anew.
    pub fn flush(&mut self) -> Option<char> {
        if self.state == ACCEPT {
            return None;
        }
        self.reset();
        Some(char::REPLACEMENT_CHARACTER)
    }

    /// Forgets the sequence begun.
    pub fn reset(&mut self) {
        self.state = ACCEPT;
        self.code_point = 0;
    }

    /// Whether a sequence is begun and not yet ended.
    #[must_use]
    pub const fn is_pending(&self) -> bool {
        self.state != ACCEPT
    }

    /// Decodes `bytes`, handing each character, and U+FFFD for each
    /// ill-formed sequence, to `sink`; a sequence the bytes end inside
    /// stays begun, for the next bytes to end.
    pub fn decode_into(&mut self, bytes: &[u8], sink: &mut impl FnMut(char)) {
        for &byte in bytes {
            match self.decode(byte) {
                Decoded::Pending => {}
                Decoded::Character(character) => sink(character),
                Decoded::Rejected => sink(char::REPLACEMENT_CHARACTER),
                Decoded::RejectedRewind => {
                    sink(char::REPLACEMENT_CHARACTER);
                    // At the start of a sequence, a byte is accepted,
                    // rejected or begins one: it is never rewound twice.
                    match self.decode(byte) {
                        Decoded::Character(character) => sink(character),
                        Decoded::Rejected | Decoded::RejectedRewind => {
                            sink(char::REPLACEMENT_CHARACTER);
                        }
                        Decoded::Pending => {}
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};
    use proptest::{collection, prop_assert, prop_assert_eq};

    use super::{Decoded, Decoder};

    /// The characters `bytes` decode to, the input ended after them, as
    /// VTE's test decodes them.
    fn decoded(bytes: &[u8]) -> String {
        let mut decoder = Decoder::new();
        let mut text = String::new();
        decoder.decode_into(bytes, &mut |character| text.push(character));
        text.extend(decoder.flush());
        text
    }

    /// Verifies: REQ-TERMINAL-1. Technique: exhaustive. Oracle: VTE 0.80.1's
    /// utf8-test (`test_utf8_decoder_decode`).
    #[test]
    fn every_scalar_value_encoded_decodes_to_itself() {
        let mut decoder = Decoder::new();
        let mut buffer = [0; 4];
        for character in (0..=0x10_ffff).filter_map(char::from_u32) {
            let bytes = character.encode_utf8(&mut buffer).as_bytes();
            let (last, first) = bytes.split_last().unwrap_or((&0, &[]));
            for &byte in first {
                assert_eq!(decoder.decode(byte), Decoded::Pending);
                assert!(decoder.is_pending());
            }
            assert_eq!(decoder.decode(*last), Decoded::Character(character));
            assert!(!decoder.is_pending());
        }
    }

    /// Verifies: REQ-TERMINAL-1. Technique: boundary. Oracle: VTE 0.80.1's
    /// utf8-test (`test_utf8_decoder_replacement`), whose vectors are
    /// `encoding_rs`'s (src/utf8.rs, the Mozilla Foundation, under the MIT
    /// licence).
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one table of VTE's vectors, read against utf8-test.cc"
    )]
    fn each_ill_formed_sequence_becomes_replacement_characters_as_vte_s() {
        let r = '\u{fffd}';
        let cases: &[(&[u8], String)] = &[
            // Empty, NUL, ASCII.
            (b"", String::new()),
            (b"\0", "\0".into()),
            (b"ab", "ab".into()),
            // Low BMP, high BMP, astral.
            (b"a\xC3\xA4Z", "a\u{e4}Z".into()),
            (b"a\xE2\x98\x83Z", "a\u{2603}Z".into()),
            (b"a\xF0\x9F\x92\xa9Z", "a\u{1f4a9}Z".into()),
            // The last byte missing.
            (b"a\xC3Z", format!("a{r}Z")),
            (b"a\xC3", format!("a{r}")),
            (b"a\xE2\x98Z", format!("a{r}Z")),
            (b"a\xE2\x98", format!("a{r}")),
            (b"a\xF0\x9F\x92Z", format!("a{r}Z")),
            (b"a\xF0\x9F\x92", format!("a{r}")),
            // Lone continuations.
            (b"a\xBFZ", format!("a{r}Z")),
            (b"a\xBF", format!("a{r}")),
            (b"a\xBF\xBFZ", format!("a{r}{r}Z")),
            (b"a\xBF\xBF", format!("a{r}{r}")),
            (b"a\xC3\xA4\x80Z", format!("a\u{e4}{r}Z")),
            (b"a\xC3\xA4\x80", format!("a\u{e4}{r}")),
            (b"a\xC3\xA4\xBFZ", format!("a\u{e4}{r}Z")),
            (b"a\xC3\xA4\xBF", format!("a\u{e4}{r}")),
            (b"a\xE2\x98\x83\x80Z", format!("a\u{2603}{r}Z")),
            (b"a\xE2\x98\x83\x80", format!("a\u{2603}{r}")),
            (b"a\xE2\x98\x83\xBFZ", format!("a\u{2603}{r}Z")),
            (b"a\xE2\x98\x83\xBF", format!("a\u{2603}{r}")),
            (b"a\xF0\x9F\x92\xA9\x80Z", format!("a\u{1f4a9}{r}Z")),
            (b"a\xF0\x9F\x92\xA9\x80", format!("a\u{1f4a9}{r}")),
            (b"a\xF0\x9F\x92\xA9\xBFZ", format!("a\u{1f4a9}{r}Z")),
            (b"a\xF0\x9F\x92\xA9\xBF", format!("a\u{1f4a9}{r}")),
            // Boundaries: the lowest single byte, and overlong forms of it.
            (b"Z\x00", "Z\0".into()),
            (b"Z\x00Z", "Z\0Z".into()),
            (b"a\xC0\x80", format!("a{r}{r}")),
            (b"a\xC0\x80Z", format!("a{r}{r}Z")),
            (b"a\xE0\x80\x80", format!("a{r}{r}{r}")),
            (b"a\xE0\x80\x80Z", format!("a{r}{r}{r}Z")),
            (b"a\xF0\x80\x80\x80", format!("a{r}{r}{r}{r}")),
            (b"a\xF0\x80\x80\x80Z", format!("a{r}{r}{r}{r}Z")),
            (b"a\xFF", format!("a{r}")),
            (b"a\xFFZ", format!("a{r}Z")),
            // The highest single byte, and overlong forms of it.
            (b"a\x7F", "a\u{7f}".into()),
            (b"a\x7FZ", "a\u{7f}Z".into()),
            (b"a\xC1\xBF", format!("a{r}{r}")),
            (b"a\xC1\xBFZ", format!("a{r}{r}Z")),
            (b"a\xE0\x81\xBF", format!("a{r}{r}{r}")),
            (b"a\xE0\x81\xBFZ", format!("a{r}{r}{r}Z")),
            (b"a\xF0\x80\x81\xBF", format!("a{r}{r}{r}{r}")),
            (b"a\xF0\x80\x81\xBFZ", format!("a{r}{r}{r}{r}Z")),
            // One to four lone continuations.
            (b"a\x80Z", format!("a{r}Z")),
            (b"a\x80", format!("a{r}")),
            (b"a\x80\x80Z", format!("a{r}{r}Z")),
            (b"a\x80\x80", format!("a{r}{r}")),
            (b"a\x80\x80\x80Z", format!("a{r}{r}{r}Z")),
            (b"a\x80\x80\x80", format!("a{r}{r}{r}")),
            (b"a\x80\x80\x80\x80Z", format!("a{r}{r}{r}{r}Z")),
            (b"a\x80\x80\x80\x80", format!("a{r}{r}{r}{r}")),
            // The lowest two-byte, and overlong forms of it.
            (b"a\xC2\x80", "a\u{80}".into()),
            (b"a\xC2\x80Z", "a\u{80}Z".into()),
            (b"a\xE0\x82\x80", format!("a{r}{r}{r}")),
            (b"a\xE0\x82\x80Z", format!("a{r}{r}{r}Z")),
            (b"a\xF0\x80\x82\x80", format!("a{r}{r}{r}{r}")),
            (b"a\xF0\x80\x82\x80Z", format!("a{r}{r}{r}{r}Z")),
            (b"a\xC1\x80", format!("a{r}{r}")),
            (b"a\xC1\x80Z", format!("a{r}{r}Z")),
            (b"a\xC2\x7F", format!("a{r}\u{7f}")),
            (b"a\xC2\x7FZ", format!("a{r}\u{7f}Z")),
            // The highest two-byte, and overlong forms of it.
            (b"a\xDF\xBF", "a\u{7ff}".into()),
            (b"a\xDF\xBFZ", "a\u{7ff}Z".into()),
            (b"a\xE0\x9F\xBF", format!("a{r}{r}{r}")),
            (b"a\xE0\x9F\xBFZ", format!("a{r}{r}{r}Z")),
            (b"a\xF0\x80\x9F\xBF", format!("a{r}{r}{r}{r}")),
            (b"a\xF0\x80\x9F\xBFZ", format!("a{r}{r}{r}{r}Z")),
            // The lowest three-byte, and an overlong form of it.
            (b"a\xE0\xA0\x80", "a\u{800}".into()),
            (b"a\xE0\xA0\x80Z", "a\u{800}Z".into()),
            (b"a\xF0\x80\xA0\x80", format!("a{r}{r}{r}{r}")),
            (b"a\xF0\x80\xA0\x80Z", format!("a{r}{r}{r}{r}Z")),
            // Around the surrogates.
            (b"a\xED\x9F\xBF", "a\u{d7ff}".into()),
            (b"a\xED\x9F\xBFZ", "a\u{d7ff}Z".into()),
            (b"a\xF0\x8D\x9F\xBF", format!("a{r}{r}{r}{r}")),
            (b"a\xF0\x8D\x9F\xBFZ", format!("a{r}{r}{r}{r}Z")),
            (b"a\xED\xA0\x80", format!("a{r}{r}{r}")),
            (b"a\xED\xA0\x80Z", format!("a{r}{r}{r}Z")),
            (b"a\xF0\x8D\xA0\x80", format!("a{r}{r}{r}{r}")),
            (b"a\xF0\x8D\xA0\x80Z", format!("a{r}{r}{r}{r}Z")),
            (b"a\xED\xBF\xBF", format!("a{r}{r}{r}")),
            (b"a\xED\xBF\xBFZ", format!("a{r}{r}{r}Z")),
            (b"a\xF0\x8D\xBF\xBF", format!("a{r}{r}{r}{r}")),
            (b"a\xF0\x8D\xBF\xBFZ", format!("a{r}{r}{r}{r}Z")),
            (b"a\xEE\x80\x80", "a\u{e000}".into()),
            (b"a\xEE\x80\x80Z", "a\u{e000}Z".into()),
            (b"a\xF0\x8E\x80\x80", format!("a{r}{r}{r}{r}")),
            (b"a\xF0\x8E\x80\x80Z", format!("a{r}{r}{r}{r}Z")),
            // The highest three-byte, and an overlong form of it.
            (b"a\xEF\xBF\xBF", "a\u{ffff}".into()),
            (b"a\xEF\xBF\xBFZ", "a\u{ffff}Z".into()),
            (b"a\xF0\x8F\xBF\xBF", format!("a{r}{r}{r}{r}")),
            (b"a\xF0\x8F\xBF\xBFZ", format!("a{r}{r}{r}{r}Z")),
            // The lowest and highest four-byte, and one past it.
            (b"a\xF0\x90\x80\x80", "a\u{10000}".into()),
            (b"a\xF0\x90\x80\x80Z", "a\u{10000}Z".into()),
            (b"a\xF4\x8F\xBF\xBF", "a\u{10ffff}".into()),
            (b"a\xF4\x8F\xBF\xBFZ", "a\u{10ffff}Z".into()),
            (b"a\xF4\x90\x80\x80", format!("a{r}{r}{r}{r}")),
            (b"a\xF4\x90\x80\x80Z", format!("a{r}{r}{r}{r}Z")),
            // The highest four-byte with its last byte 0xFF.
            (b"a\xF4\x8F\xBF\xFF", format!("a{r}{r}")),
            (b"a\xF4\x8F\xBF\xFFZ", format!("a{r}{r}Z")),
            // The five- and six-byte forms of old, and 0xFE.
            (b"\xF8\x80\x80\x80\x80", r.to_string().repeat(5)),
            (b"\xF8\xBF\xBF\xBF\xBF", r.to_string().repeat(5)),
            (b"\xFC\x80\x80\x80\x80\x80", r.to_string().repeat(6)),
            (b"\xFD\xBF\xBF\xBF\xBF\xBF", r.to_string().repeat(6)),
            (b"\xFE\x80\x80\x80\x80\x80\x80", r.to_string().repeat(7)),
            (b"\xFE\xBF\xBF\xBF\xBF\xBF\xBF", r.to_string().repeat(7)),
        ];
        for (bytes, expected) in cases {
            assert_eq!(&decoded(bytes), expected, "{bytes:x?}");
        }
    }

    /// Verifies: REQ-TERMINAL-1. Technique: state-transition. Oracle: VTE
    /// 0.80.1's utf8.hh (`REJECT`, `REJECT_REWIND`, `flush`).
    #[test]
    fn a_rejected_byte_is_consumed_and_a_rejected_sequence_rewinds() {
        let mut decoder = Decoder::new();
        assert_eq!(decoder.decode(0x80), Decoded::Rejected);
        assert!(!decoder.is_pending());
        assert_eq!(decoder.decode(0xe2), Decoded::Pending);
        assert_eq!(decoder.decode(b'a'), Decoded::RejectedRewind);
        assert!(!decoder.is_pending());
        assert_eq!(decoder.decode(b'a'), Decoded::Character('a'));
        assert_eq!(decoder.flush(), None);
        assert_eq!(decoder.decode(0xf0), Decoded::Pending);
        assert_eq!(decoder.flush(), Some('\u{fffd}'));
        assert_eq!(decoder.flush(), None);
        assert_eq!(decoder.decode(0xc3), Decoded::Pending);
        decoder.reset();
        assert_eq!(decoder.decode(0xa4), Decoded::Rejected);
        // A lead byte that rejects a sequence begins its own.
        assert_eq!(decoded(b"\xe2\xc3\xa4"), "\u{fffd}\u{e4}");
        // A byte that rejects a sequence and is itself rejected anew.
        assert_eq!(decoded(b"\xe2\xff"), "\u{fffd}\u{fffd}");
        assert_eq!(Decoder::default(), Decoder::new());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-TERMINAL-1. Technique: property. Oracle: reference
        /// (Rust's `String::from_utf8_lossy`, which substitutes maximal
        /// subparts as Unicode recommends).
        #[test]
        fn any_bytes_decode_as_the_standard_library_decodes_them(
            bytes in collection::vec(any::<u8>(), 0..64),
        ) {
            prop_assert_eq!(decoded(&bytes), String::from_utf8_lossy(&bytes));
        }

        /// Verifies: REQ-TERMINAL-2. Technique: property. Oracle: invariant
        /// (a sequence begun holds at most three bytes).
        #[test]
        fn no_more_than_three_bytes_are_ever_pending(
            bytes in collection::vec(any::<u8>(), 0..64),
        ) {
            let mut decoder = Decoder::new();
            let mut pending = 0_usize;
            for byte in bytes {
                match decoder.decode(byte) {
                    Decoded::Pending => pending += 1,
                    _ => pending = 0,
                }
                prop_assert!(pending <= 3);
                prop_assert_eq!(decoder.is_pending(), pending > 0);
            }
        }
    }
}
