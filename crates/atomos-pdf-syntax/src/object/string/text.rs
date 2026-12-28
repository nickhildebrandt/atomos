// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Text strings (ISO 32000-2 section 7.9.2.2): the strings a person reads
//! -- an outline item's title, the document's information, a form field's
//! value, an annotation's contents, a signature's name and reason -- and
//! the one decoder of their text.
//!
//! A text string is written in one of three encodings, which its first
//! bytes name (7.9.2.2.1):
//!
//! - after the byte order mark `FE FF`, UTF-16BE: two bytes a code unit,
//!   the high-order byte first, a character beyond the Basic Multilingual
//!   Plane written as a surrogate pair;
//! - after `EF BB BF`, new in PDF 2.0, UTF-8;
//! - otherwise `PDFDocEncoding` (Annex D), one byte a character, by the
//!   table generated from Apache PDFBox's (`pdf_doc_encoding`).
//!
//! The mark is not part of the text. In the two Unicode encodings the
//! character U+001B ESCAPE opens a language escape (7.9.2.2.1): a language
//! code of two bytes, an optional country code of two more, and a second
//! U+001B; it says what language the text after it is in, and is no part
//! of the text. It is left out whatever it holds, and the language it
//! names is not kept. In `PDFDocEncoding` the byte 0x1B is the character
//! U+02D9 DOT ABOVE, and no escape.
//!
//! # What the clause does not define
//!
//! The decoding is total -- every string has a text -- and what the clause
//! leaves undefined is read one way, the way PDFBox, pdf.js and qpdf read
//! it where they agree, and said (CONTRIBUTING section 6a):
//!
//! - Bytes the encoding does not define read as U+FFFD REPLACEMENT
//!   CHARACTER: a code `PDFDocEncoding` leaves undefined (0x7F, 0x9F,
//!   0xAD), one for each; in UTF-16, an odd last byte, and a surrogate
//!   without its pair, one for each; in UTF-8, each maximal run of bytes
//!   that begins no character, as Unicode's substitution of maximal
//!   subparts (section 3.9) and the standard library's lossy decoding read
//!   it; a U+001B no second one closes, the text after it kept as text.
//!   Said as [`Code::TextStringUndecodable`].
//! - The mark `FF FE`, which the clause does not define, is read as
//!   UTF-16LE's, as PDFBox, pdf.js and qpdf all read it: read as
//!   `PDFDocEncoding`, such a string's text would be `\u{FF}\u{FE}` and
//!   then every other character NUL. Said as
//!   [`Code::TextStringLittleEndian`]. This reading is the coordinator's
//!   ruling (2026-12-26, REQ-PDF-208): a reader that verifies signatures
//!   shows the text the common readers show, and says that it departed;
//!   [`Text::is_repaired`] tells a view of one string -- a signer's name or
//!   reason -- that it did.
//!
//! Each is said of the object the string was read in, with no offset: the
//! string keeps where it was read, not where in the file it stands. The
//! text's bytes, counted by a first pass of the decode, are reserved of
//! the document's budget before they are allocated (REQ-PDF-5), and held
//! while the [`Text`] lives; a string read from bytes on their own is held
//! of no budget. The decode walks bytes the string's own reading walked
//! already, twice, and spends no work of its own.

use atomos_budget::{Exhausted, Reservation};

use crate::diagnostic::Code;
use crate::object::Origin;
use crate::object::string::pdf_doc_encoding::PDF_DOC_ENCODING;

/// The mark that opens a UTF-16BE text string.
const UTF_16_BIG_ENDIAN_MARK: [u8; 2] = [0xFE, 0xFF];

/// The mark that opens a UTF-16LE text string, which the clause does not
/// define.
const UTF_16_LITTLE_ENDIAN_MARK: [u8; 2] = [0xFF, 0xFE];

/// The mark that opens a UTF-8 text string (PDF 2.0).
const UTF_8_MARK: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// U+001B ESCAPE, which opens and closes a language escape: one code unit
/// in UTF-16, one byte in UTF-8.
const ESCAPE: u16 = 0x001B;

/// A text string's text, its bytes held of its document's budget while it
/// lives.
#[derive(Debug)]
pub struct Text {
    characters: std::string::String,
    reservation: Option<Reservation>,
    repaired: bool,
}

impl Text {
    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.characters
    }

    /// Whether the string held what the clause does not define, read by
    /// the module's one reading of it and said with the document: bytes
    /// read as U+FFFD, or the mark `FF FE` read as UTF-16LE's.
    #[must_use]
    pub fn is_repaired(&self) -> bool {
        self.repaired
    }

    /// The text, and the reservation that holds its bytes where a
    /// document's budget does: a text kept beside other values keeps the
    /// very bytes its decode reserved.
    #[must_use]
    pub fn into_parts(self) -> (std::string::String, Option<Reservation>) {
        (self.characters, self.reservation)
    }

    /// The text of `bytes`, a text string's, read where `origin` says: its
    /// bytes reserved of `origin`'s budget first, what the decode met said
    /// with its document.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] where the budget refuses the text's bytes, said as
    /// [`Code::BudgetExhausted`] of the object being read.
    pub(super) fn decode(bytes: &[u8], origin: Origin<'_>) -> Result<Self, Exhausted> {
        let mut length = 0_usize;
        decode(bytes, |character| {
            length = length.saturating_add(character.len_utf8());
        });
        let reservation = origin
            .budget()
            .map(|budget| budget.reserve(u64::try_from(length).unwrap_or(u64::MAX)))
            .transpose()
            .inspect_err(|exhausted| origin.refused(*exhausted))?;
        // The same decode again writes as many bytes as the first counted,
        // so the text never grows past the room reserved for it.
        let mut text = std::string::String::with_capacity(length);
        let departures = decode(bytes, |character| text.push(character));
        if departures.undecodable {
            origin.record(Code::TextStringUndecodable);
        }
        if departures.little_endian {
            origin.record(Code::TextStringLittleEndian);
        }
        Ok(Self {
            characters: text,
            reservation,
            repaired: departures.undecodable || departures.little_endian,
        })
    }
}

/// What a decode met that the clause does not define.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Departures {
    /// Bytes the encoding does not define, read as U+FFFD.
    undecodable: bool,
    /// The mark `FF FE`, read as UTF-16LE's.
    little_endian: bool,
}

/// The order of a UTF-16 code unit's two bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByteOrder {
    /// The high-order byte first: UTF-16BE, after `FE FF`.
    BigEndian,
    /// The low-order byte first: UTF-16LE, after `FF FE`.
    LittleEndian,
}

impl ByteOrder {
    /// The code unit `pair` holds in this order.
    fn unit(self, pair: [u8; 2]) -> u16 {
        match self {
            Self::BigEndian => u16::from_be_bytes(pair),
            Self::LittleEndian => u16::from_le_bytes(pair),
        }
    }
}

/// The encoding a text string is written in, as its first bytes name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    /// `PDFDocEncoding`: no mark.
    PdfDoc,
    /// UTF-16, in the order its mark names.
    Utf16(ByteOrder),
    /// UTF-8.
    Utf8,
}

/// The encoding `bytes` are written in, and the bytes after its mark.
fn encoding(bytes: &[u8]) -> (Encoding, &[u8]) {
    if let Some(units) = bytes.strip_prefix(&UTF_16_BIG_ENDIAN_MARK) {
        (Encoding::Utf16(ByteOrder::BigEndian), units)
    } else if let Some(units) = bytes.strip_prefix(&UTF_16_LITTLE_ENDIAN_MARK) {
        (Encoding::Utf16(ByteOrder::LittleEndian), units)
    } else if let Some(text) = bytes.strip_prefix(&UTF_8_MARK) {
        (Encoding::Utf8, text)
    } else {
        (Encoding::PdfDoc, bytes)
    }
}

/// Decodes `bytes`, a text string's, handing each character of its text
/// to `push` in its order; what the clause does not define is read as the
/// module says.
fn decode(bytes: &[u8], mut push: impl FnMut(char)) -> Departures {
    let mut departures = Departures::default();
    match encoding(bytes) {
        (Encoding::PdfDoc, text) => {
            for byte in text {
                match PDF_DOC_ENCODING.get(usize::from(*byte)).copied().flatten() {
                    Some(character) => push(character),
                    None => replace(&mut departures, &mut push),
                }
            }
        }
        (Encoding::Utf16(order), units) => {
            departures.little_endian = order == ByteOrder::LittleEndian;
            let (pairs, odd) = units.as_chunks::<2>();
            for run in Runs::new(pairs, |pair| order.unit(*pair) == ESCAPE) {
                for decoded in char::decode_utf16(run.text.iter().map(|pair| order.unit(*pair))) {
                    match decoded {
                        Ok(character) => push(character),
                        Err(_) => replace(&mut departures, &mut push),
                    }
                }
                if run.unclosed {
                    replace(&mut departures, &mut push);
                }
            }
            if !odd.is_empty() {
                replace(&mut departures, &mut push);
            }
        }
        (Encoding::Utf8, text) => {
            for run in Runs::new(text, |byte| u16::from(*byte) == ESCAPE) {
                for chunk in run.text.utf8_chunks() {
                    chunk.valid().chars().for_each(&mut push);
                    if !chunk.invalid().is_empty() {
                        replace(&mut departures, &mut push);
                    }
                }
                if run.unclosed {
                    replace(&mut departures, &mut push);
                }
            }
        }
    }
    departures
}

/// Reads what an encoding does not define as one U+FFFD, and notes it.
fn replace(departures: &mut Departures, push: &mut impl FnMut(char)) {
    departures.undecodable = true;
    push(char::REPLACEMENT_CHARACTER);
}

/// A run of a Unicode text string's text up to a language escape or its
/// end, and whether what ends it is an escape that no second one closes.
struct Run<'a, T> {
    text: &'a [T],
    unclosed: bool,
}

/// The runs of `items`, code units or bytes, between their language
/// escapes, each escape whole -- its opening, its codes and its closing --
/// left out; after an escape no second one closes, the rest is one run.
/// The one walk of the escapes the two Unicode encodings share.
struct Runs<'a, T, F> {
    rest: Option<&'a [T]>,
    is_escape: F,
}

impl<'a, T, F: Fn(&T) -> bool> Runs<'a, T, F> {
    /// The runs of `items`, an item an escape where `is_escape` says so.
    fn new(items: &'a [T], is_escape: F) -> Self {
        Self {
            rest: Some(items),
            is_escape,
        }
    }
}

impl<'a, T, F: Fn(&T) -> bool> Iterator for Runs<'a, T, F> {
    type Item = Run<'a, T>;

    fn next(&mut self) -> Option<Self::Item> {
        let rest = self.rest.take()?;
        let Some(opening) = rest.iter().position(&self.is_escape) else {
            return Some(Run {
                text: rest,
                unclosed: false,
            });
        };
        let (text, escape) = rest.split_at_checked(opening)?;
        let after = escape.get(1..).unwrap_or_default();
        let closing = after.iter().position(&self.is_escape);
        self.rest = Some(match closing {
            Some(closing) => after.get(closing.saturating_add(1)..).unwrap_or_default(),
            None => after,
        });
        Some(Run {
            text,
            unclosed: closing.is_none(),
        })
    }
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits as BudgetLimits};
    use proptest::prelude::{prop, prop_assume, proptest};

    use crate::context::{Context, Limits};
    use crate::diagnostic::{Code, Diagnostic};
    use crate::object::Origin;
    use crate::object::string::pdf_doc_encoding::PDF_DOC_ENCODING;
    use crate::object::string::text::{Departures, Encoding, Text, decode, encoding};

    /// Nothing the clause leaves undefined met.
    const CLEAN: Departures = Departures {
        undecodable: false,
        little_endian: false,
    };

    /// Bytes read as U+FFFD.
    const UNDECODABLE: Departures = Departures {
        undecodable: true,
        little_endian: false,
    };

    /// The mark `FF FE` read as UTF-16LE's.
    const LITTLE_ENDIAN: Departures = Departures {
        undecodable: false,
        little_endian: true,
    };

    /// The text of `bytes` and what its decode met.
    fn decoded(bytes: &[u8]) -> (std::string::String, Departures) {
        let mut text = std::string::String::new();
        let departures = decode(bytes, |character| text.push(character));
        (text, departures)
    }

    /// Holds each of `cases` -- the bytes, the text they decode to -- to
    /// its text, every case meeting `departures`.
    fn holds(cases: &[(&[u8], &str)], departures: Departures) {
        for (bytes, text) in cases {
            assert_eq!(
                decoded(bytes),
                ((*text).to_owned(), departures),
                "{bytes:02X?}"
            );
        }
    }

    /// A context whose budget holds `bytes`.
    fn context(bytes: u64) -> Context {
        Context::new(
            Budget::new(BudgetLimits {
                bytes,
                work: u64::MAX,
            }),
            Limits::DEFAULT,
        )
    }

    mod pdf_doc_encoding {
        use super::{CLEAN, UNDECODABLE, holds};

        /// Verifies: REQ-PDF-208. Technique: equivalence partitioning
        /// (printable ASCII, and the three control characters Annex D
        /// gives: tab, line feed, carriage return). Oracle: specification
        /// (ISO 32000-2 Annex D: `PDFDocEncoding` agrees with ASCII there).
        #[test]
        fn ascii_and_its_three_white_space_controls_read_as_themselves() {
            holds(
                &[
                    (b"", ""),
                    (b"Annual report 2026", "Annual report 2026"),
                    (b"a\tb\nc\rd", "a\tb\nc\rd"),
                ],
                CLEAN,
            );
        }

        /// Verifies: REQ-PDF-208. Technique: equivalence partitioning (the
        /// blocks where `PDFDocEncoding` departs from ISO 8859-1: the
        /// accents at 0x18 to 0x1F, the typographic block at 0x80 to 0x9E,
        /// the euro at 0xA0). Oracle: specification (ISO 32000-2 Annex D,
        /// Table D.2), on which PDFBox, pdf.js and qpdf agree.
        #[test]
        fn the_codes_that_depart_from_latin_1_read_as_annex_d_gives_them() {
            holds(
                &[
                    (&[0x18], "\u{02D8}"),
                    (&[0x1B], "\u{02D9}"),
                    (&[0x1F], "\u{02DC}"),
                    (&[0x80], "\u{2022}"),
                    (&[0x8D], "\u{201C}"),
                    (&[0x93], "\u{FB01}"),
                    (&[0x9E], "\u{017E}"),
                    (&[0xA0], "\u{20AC}"),
                ],
                CLEAN,
            );
        }

        /// Verifies: REQ-PDF-208. Technique: boundary value analysis (the
        /// first code past the euro, the codes either side of 0xAD, the
        /// last code). Oracle: specification (Annex D: the upper half is
        /// ISO 8859-1's from 0xA1).
        #[test]
        fn the_upper_half_from_0xa1_reads_as_latin_1() {
            holds(
                &[(
                    &[0xA1, 0xAC, 0xAE, 0xC9, 0xE9, 0xFF],
                    "\u{A1}\u{AC}\u{AE}\u{C9}\u{E9}\u{FF}",
                )],
                CLEAN,
            );
        }

        /// Verifies: REQ-PDF-208. Technique: equivalence partitioning
        /// (each code Annex D leaves undefined, between defined ones).
        /// Oracle: specification of the module (one U+FFFD a code, said).
        #[test]
        fn each_undefined_code_reads_as_one_replacement_character() {
            holds(
                &[
                    (&[b'a', 0x7F, b'b'], "a\u{FFFD}b"),
                    (&[0x9F], "\u{FFFD}"),
                    (&[0xAD, 0xAD], "\u{FFFD}\u{FFFD}"),
                ],
                UNDECODABLE,
            );
        }

        /// Verifies: REQ-PDF-208. Technique: error guessing (pdf.js reads
        /// 0x1B as an escape in every encoding). Oracle: specification
        /// (Annex D: 0x1B is U+02D9; escapes are the Unicode encodings').
        #[test]
        fn the_byte_0x1b_is_a_character_and_opens_no_escape() {
            holds(
                &[(
                    &[b'a', 0x1B, b'e', b'n', 0x1B, b'b'],
                    "a\u{02D9}en\u{02D9}b",
                )],
                CLEAN,
            );
        }
    }

    mod marks {
        use super::{CLEAN, LITTLE_ENDIAN, decoded, holds};

        /// Verifies: REQ-PDF-208. Technique: equivalence partitioning (each
        /// mark, with text after it and alone). Oracle: specification
        /// (ISO 32000-2 section 7.9.2.2.1: the mark names the encoding and
        /// is no part of the text).
        #[test]
        fn each_mark_names_its_encoding_and_is_left_out_of_the_text() {
            holds(
                &[
                    (&[0xFE, 0xFF], ""),
                    (&[0xFE, 0xFF, 0x00, 0x41, 0x00, 0xE9], "A\u{E9}"),
                    (&[0xEF, 0xBB, 0xBF], ""),
                    (&[0xEF, 0xBB, 0xBF, 0x41, 0xC3, 0xA9], "A\u{E9}"),
                ],
                CLEAN,
            );
        }

        /// Verifies: REQ-PDF-208. Technique: boundary value analysis (a
        /// mark one byte short, and its first bytes before other text).
        /// Oracle: specification (no whole mark, so `PDFDocEncoding`).
        #[test]
        fn a_mark_cut_short_reads_as_pdf_doc_encoding() {
            holds(
                &[
                    (&[0xFE], "\u{FE}"),
                    (&[0xFF], "\u{FF}"),
                    (&[0xEF, 0xBB], "\u{EF}\u{BB}"),
                    (&[0xEF, 0xBB, 0x41], "\u{EF}\u{BB}A"),
                    (&[0xFE, 0x41], "\u{FE}A"),
                ],
                CLEAN,
            );
        }

        /// Verifies: REQ-PDF-208. Technique: equivalence partitioning (a
        /// mark repeated after the first). Oracle: specification (only the
        /// first bytes are a mark; U+FEFF later is text).
        #[test]
        fn a_mark_after_the_first_is_text() {
            holds(
                &[
                    (&[0xFE, 0xFF, 0xFE, 0xFF, 0x00, 0x41], "\u{FEFF}A"),
                    (&[0xEF, 0xBB, 0xBF, 0xEF, 0xBB, 0xBF], "\u{FEFF}"),
                ],
                CLEAN,
            );
        }

        /// Verifies: REQ-PDF-208. Technique: decision table (the mark
        /// `FF FE` before text, a pair and an escape). Oracle: reference
        /// (PDFBox's `COSString.getString`, pdf.js's `stringToPDFString`
        /// and qpdf's `utf16_to_utf8` read it as UTF-16LE), said.
        #[test]
        fn the_mark_ff_fe_reads_as_utf_16le() {
            holds(
                &[
                    (&[0xFF, 0xFE, 0x41, 0x00, 0xE9, 0x00], "A\u{E9}"),
                    (&[0xFF, 0xFE, 0x3D, 0xD8, 0x00, 0xDE], "\u{1F600}"),
                    (
                        &[0xFF, 0xFE, 0x1B, 0x00, 0x65, 0x6E, 0x1B, 0x00, 0x42, 0x00],
                        "B",
                    ),
                ],
                LITTLE_ENDIAN,
            );
            assert_eq!(decoded(&[0xFF, 0xFE]).0, "");
        }
    }

    mod utf_16 {
        use super::{CLEAN, UNDECODABLE, holds};

        /// Verifies: REQ-PDF-208. Technique: equivalence partitioning (a
        /// character of the Basic Multilingual Plane, one beyond it as a
        /// surrogate pair, U+FFFD written as itself). Oracle:
        /// specification (RFC 2781 section 2.2).
        #[test]
        fn utf_16be_reads_each_character_and_each_surrogate_pair() {
            holds(
                &[
                    (&[0xFE, 0xFF, 0x04, 0x1F, 0x00, 0x21], "\u{041F}!"),
                    (&[0xFE, 0xFF, 0xD8, 0x3D, 0xDE, 0x00], "\u{1F600}"),
                    (&[0xFE, 0xFF, 0xFF, 0xFD], "\u{FFFD}"),
                ],
                CLEAN,
            );
        }

        /// Verifies: REQ-PDF-208. Technique: decision table (an odd last
        /// byte; a high surrogate last, before a character, before another
        /// high one; a low surrogate first). Oracle: specification of the
        /// module (one U+FFFD a broken unit, said), as Java's decoder in
        /// PDFBox reads them.
        #[test]
        fn broken_utf_16_reads_each_broken_unit_as_one_replacement_character() {
            holds(
                &[
                    (&[0xFE, 0xFF, 0x00, 0x41, 0x00], "A\u{FFFD}"),
                    (&[0xFE, 0xFF, 0x00], "\u{FFFD}"),
                    (&[0xFE, 0xFF, 0x00, 0x41, 0xD8, 0x3D], "A\u{FFFD}"),
                    (&[0xFE, 0xFF, 0xD8, 0x3D, 0x00, 0x41], "\u{FFFD}A"),
                    (&[0xFE, 0xFF, 0xDE, 0x00, 0x00, 0x41], "\u{FFFD}A"),
                    (
                        &[0xFE, 0xFF, 0xD8, 0x3D, 0xD8, 0x3D, 0xDE, 0x00],
                        "\u{FFFD}\u{1F600}",
                    ),
                ],
                UNDECODABLE,
            );
        }
    }

    mod utf_8 {
        use super::{UNDECODABLE, decoded, holds};

        /// Verifies: REQ-PDF-208. Technique: decision table (a sequence
        /// cut short before a character and at the end, an overlong form,
        /// an encoded surrogate, a lone continuation byte). Oracle:
        /// specification (Unicode section 3.9, substitution of maximal
        /// subparts) and reference (`String::from_utf8_lossy`).
        #[test]
        fn broken_utf_8_reads_each_maximal_broken_run_as_one_replacement_character() {
            let cases: [(&[u8], &str); 5] = [
                (&[0xF0, 0x9F, 0x98, 0x41], "\u{FFFD}A"),
                (&[0xE2, 0x82], "\u{FFFD}"),
                (&[0xC0, 0xAF], "\u{FFFD}\u{FFFD}"),
                (&[0xED, 0xA0, 0x80], "\u{FFFD}\u{FFFD}\u{FFFD}"),
                (&[0x41, 0x80, 0x42], "A\u{FFFD}B"),
            ];
            for (payload, text) in cases {
                assert_eq!(std::string::String::from_utf8_lossy(payload), text);
                let mut bytes = vec![0xEF, 0xBB, 0xBF];
                bytes.extend_from_slice(payload);
                holds(&[(bytes.as_slice(), text)], UNDECODABLE);
            }
            assert_eq!(decoded(&[0xEF, 0xBB, 0xBF, 0xC3]).0, "\u{FFFD}");
        }
    }

    mod escapes {
        use super::{CLEAN, UNDECODABLE, holds};

        /// Verifies: REQ-PDF-208. Technique: equivalence partitioning (the
        /// clause's form -- a language code of two bytes, with and without
        /// a country code of two more -- the codes written as code units,
        /// two escapes, one at the start, one at the end, an empty one;
        /// and the bytes 1B 00, a whole other unit). Oracle:
        /// specification (ISO 32000-2 section 7.9.2.2.1: the escape is no
        /// part of the text).
        #[test]
        fn a_language_escape_is_left_out_of_utf_16be_text() {
            holds(
                &[
                    (
                        &[
                            0xFE, 0xFF, 0x00, 0x41, 0x00, 0x1B, 0x65, 0x6E, 0x00, 0x1B, 0x00, 0x42,
                        ],
                        "AB",
                    ),
                    (
                        &[
                            0xFE, 0xFF, 0x00, 0x1B, 0x65, 0x6E, 0x55, 0x53, 0x00, 0x1B, 0x00, 0x41,
                        ],
                        "A",
                    ),
                    (
                        &[
                            0xFE, 0xFF, 0x00, 0x1B, 0x00, 0x65, 0x00, 0x6E, 0x00, 0x1B, 0x00, 0x41,
                        ],
                        "A",
                    ),
                    (
                        &[
                            0xFE, 0xFF, 0x00, 0x1B, 0x65, 0x6E, 0x00, 0x1B, 0x00, 0x41, 0x00, 0x1B,
                            0x64, 0x65, 0x00, 0x1B, 0x00, 0x42,
                        ],
                        "AB",
                    ),
                    (
                        &[0xFE, 0xFF, 0x00, 0x41, 0x00, 0x1B, 0x6A, 0x61, 0x00, 0x1B],
                        "A",
                    ),
                    (&[0xFE, 0xFF, 0x00, 0x1B, 0x00, 0x1B], ""),
                    (&[0xFE, 0xFF, 0x1B, 0x00], "\u{1B00}"),
                ],
                CLEAN,
            );
        }

        /// Verifies: REQ-PDF-208. Technique: equivalence partitioning (an
        /// escape between characters, and one with a country code at the
        /// start). Oracle: specification (section 7.9.2.2.1), as pdf.js
        /// reads UTF-8 text strings.
        #[test]
        fn a_language_escape_is_left_out_of_utf_8_text() {
            holds(
                &[
                    (
                        &[0xEF, 0xBB, 0xBF, 0x41, 0x1B, 0x65, 0x6E, 0x1B, 0x42],
                        "AB",
                    ),
                    (
                        &[
                            0xEF, 0xBB, 0xBF, 0x1B, 0x64, 0x65, 0x44, 0x45, 0x1B, 0xC3, 0xA9,
                        ],
                        "\u{E9}",
                    ),
                ],
                CLEAN,
            );
        }

        /// Verifies: REQ-PDF-208. Technique: boundary value analysis (an
        /// escape with no closing one: at the end, and before text).
        /// Oracle: specification of the module (U+FFFD for the opening,
        /// the text after it kept, said).
        #[test]
        fn an_unclosed_escape_reads_as_a_replacement_character_and_the_text_after_it_stays() {
            holds(
                &[
                    (
                        &[0xFE, 0xFF, 0x00, 0x41, 0x00, 0x1B, 0x00, 0x42],
                        "A\u{FFFD}B",
                    ),
                    (&[0xFE, 0xFF, 0x00, 0x1B], "\u{FFFD}"),
                    (&[0xEF, 0xBB, 0xBF, 0x41, 0x1B, 0x42], "A\u{FFFD}B"),
                    (&[0xEF, 0xBB, 0xBF, 0x1B], "\u{FFFD}"),
                ],
                UNDECODABLE,
            );
        }
    }

    mod budget {
        use atomos_budget::{Reservation, Resource};

        use super::{Code, Diagnostic, Origin, Text, context};

        /// Verifies: REQ-PDF-5. Technique: boundary value analysis (a
        /// budget of exactly the text's bytes -- two for U+00E9, four for
        /// U+1F600 -- and one byte less). Oracle: specification of
        /// REQ-PDF-5 (reserved before it is allocated, held while the text
        /// lives, given back after; refused, said and no text).
        #[test]
        fn a_text_reserves_exactly_its_bytes_and_is_refused_a_byte_short() {
            let bytes = [0xFE, 0xFF, 0x00, 0xE9, 0xD8, 0x3D, 0xDE, 0x00];
            let room = context(6);
            let text = Text::decode(&bytes, Origin::Content { context: &room })
                .expect("room for six bytes");
            assert_eq!(text.as_str(), "\u{E9}\u{1F600}");
            assert_eq!(room.budget().drawn(Resource::Bytes), 6);
            let (owned, reservation) = text.into_parts();
            assert_eq!(reservation.as_ref().map(Reservation::bytes), Some(6));
            drop((owned, reservation));
            assert_eq!(room.budget().drawn(Resource::Bytes), 0);
            assert_eq!(room.diagnostics().kept(), []);

            let short = context(5);
            assert!(Text::decode(&bytes, Origin::Content { context: &short }).is_err());
            assert_eq!(
                short.diagnostics().kept(),
                [Diagnostic::new(Code::BudgetExhausted)]
            );
        }

        /// Verifies: REQ-PDF-208. Technique: decision table (a clean
        /// string, an undecodable one, one with the mark `FF FE`, each
        /// read in a document's content and on its own). Oracle:
        /// specification of the module (each departure said once with the
        /// document; bytes on their own held of no budget, said nowhere,
        /// yet repaired all the same).
        #[test]
        fn each_departure_is_said_with_the_document_and_bytes_on_their_own_say_nothing() {
            let document = context(1 << 10);
            let content = Origin::Content { context: &document };
            let clean = Text::decode(b"plain", content).expect("read");
            assert!(!clean.is_repaired());
            assert_eq!(document.diagnostics().kept(), []);
            let broken = Text::decode(&[0xFE, 0xFF, 0xD8, 0x00], content).expect("read");
            assert!(broken.is_repaired());
            let little = Text::decode(&[0xFF, 0xFE, 0x41, 0x00], content).expect("read");
            assert!(little.is_repaired());
            assert_eq!(
                document.diagnostics().kept(),
                [
                    Diagnostic::new(Code::TextStringUndecodable),
                    Diagnostic::new(Code::TextStringLittleEndian),
                ]
            );

            let alone = Text::decode(&[0x7F], Origin::Detached).expect("held of no budget");
            assert_eq!(alone.as_str(), "\u{FFFD}");
            assert!(alone.is_repaired());
            assert!(alone.into_parts().1.is_none());
        }
    }

    /// Every character `PDFDocEncoding` defines, and its code.
    fn defined() -> Vec<(char, u8)> {
        (0..=u8::MAX)
            .filter_map(|code| {
                PDF_DOC_ENCODING
                    .get(usize::from(code))
                    .copied()
                    .flatten()
                    .map(|character| (character, code))
            })
            .collect()
    }

    /// Verifies: REQ-PDF-208. Technique: exhaustive (every code). Oracle:
    /// invariant (`PDFDocEncoding` is one byte a character: each defined
    /// code reads as its row, alone and between others, and no two codes
    /// share a character, so a text of its characters has one encoding).
    #[test]
    fn every_defined_code_reads_as_its_row_and_no_two_share_a_character() {
        let rows = defined();
        let characters: std::collections::BTreeSet<char> =
            rows.iter().map(|(character, _)| *character).collect();
        assert_eq!(characters.len(), rows.len());
        for (character, code) in rows {
            assert_eq!(
                decoded(&[b'<', code, b'>']),
                (format!("<{character}>"), CLEAN),
                "0x{code:02X}"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-PDF-208. Technique: property-based (round trip).
        /// Oracle: invariant (a text of `PDFDocEncoding`'s characters,
        /// written one code a character and not opening with a mark, reads
        /// back as itself, nothing said).
        #[test]
        fn any_text_of_pdf_doc_encodings_characters_reads_back_from_its_codes(
            picks in prop::collection::vec(prop::sample::select(defined()), 0..64),
        ) {
            let text: std::string::String = picks.iter().map(|(character, _)| *character).collect();
            let bytes: Vec<u8> = picks.iter().map(|(_, code)| *code).collect();
            prop_assume!(encoding(&bytes).0 == Encoding::PdfDoc);
            assert_eq!(decoded(&bytes), (text, CLEAN));
        }
    }
}
