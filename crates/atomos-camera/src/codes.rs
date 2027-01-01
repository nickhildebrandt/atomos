// SPDX-License-Identifier: GPL-3.0-or-later

//! What the Camera makes of the QR codes a frame holds (decision 0265),
//! beside the model's choice of what a code offers
//! ([`atomos_camera_model::code`]):
//!
//! - **the text**: each run of a code's bytes converted to UTF-8 by GLib
//!   (`g_convert`, the Text Editor's way) from the character set the code
//!   designates for it, a run none designates from ISO/IEC 8859-1, the
//!   standard's default (ISO/IEC 18004:2024 section 7.3.2); never guessed
//!   from the bytes' shape. A code a run of which does not convert is not
//!   shown ([`text`]);
//! - **the text shown**: every character of the Unicode general categories
//!   Cc but the line feed and the tab, Cf, Zl, Zp, Co and Cn -- a control,
//!   a character that formats or reorders unseen (the bidirectional
//!   controls, which can make a link read as another, the zero-width ones,
//!   the tags), a line or paragraph separator, a private character and one
//!   not assigned -- replaced by U+FFFD, the category GLib's (`g_unichar_type`),
//!   so that what is shown is what the code says. What is copied is the
//!   text as it is ([`visible`]);
//! - **why a frame or a code went unread** ([`Unread`]), said in the
//!   journal once for each kind of reason while the camera's stream runs
//!   ([`Reasons`]), never a line for each frame (CONTRIBUTING §6a): a kind,
//!   never a value read from a frame or a code, so that the lines a stream
//!   says are at most as many as the kinds, whatever the camera is shown.

use std::fmt;
use std::mem::Discriminant;

use atomos_journal::Priority;
use atomos_journal::message::camera::{CAMERA_CODE_NOT_READ, CAMERA_FRAME_NOT_READ_FOR_CODES};
use atomos_lookup::Members;
use atomos_qr::{CharacterSet, Payload};
use glib::Unichar as _;

atomos_error::error! {
    /// Why a frame was not read for codes, or a code found in it not shown.
    #[derive(Debug)]
    pub enum Unread {
        /// The codes' sink has no caps a video frame is read by.
        #[error("the frames read for QR codes have no caps of a video frame")]
        Uncapped(#[source] glib::BoolError),
        /// A frame could not be mapped as its caps and its video meta say.
        #[error("a frame read for QR codes could not be mapped as its caps say")]
        Unmapped(#[source] glib::BoolError),
        /// The reader of QR codes refused the frame.
        #[error("a frame was refused by the reader of QR codes")]
        Refused(#[source] atomos_qr::Refused),
        /// A code was found in the frame and not read.
        #[error("a QR code was found and could not be read")]
        Code(#[source] atomos_qr::Error),
        /// A run of a code's bytes does not convert to UTF-8 from its
        /// character set.
        #[error("a QR code's text in {} does not convert to UTF-8", character_set.word())]
        Unconverted {
            /// The character set the run is in.
            character_set: CharacterSet,
            /// GLib's failure.
            #[source]
            source: glib::CvtError,
        },
    }
}

/// What makes two of [`Unread`] the same reason: its kind -- the variant,
/// the variant of the reader's refusal or error, and for a text that does
/// not convert its character set and the kind of GLib's failure. Never a
/// value read from a frame or a code: a screen that shows the camera codes
/// of ever new values -- a designator of up to 999 999, a malformed
/// value, a version -- would otherwise make a new reason of each, a line
/// for each frame read. Nor GLib's messages, nor where in a run it failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Reason {
    /// [`Unread::Uncapped`].
    Uncapped,
    /// [`Unread::Unmapped`].
    Unmapped,
    /// [`Unread::Refused`].
    Refused(Discriminant<atomos_qr::Refused>),
    /// [`Unread::Code`].
    Code(Discriminant<atomos_qr::Error>),
    /// [`Unread::Unconverted`]: one of the 27 character sets, and the kind
    /// of GLib's failure.
    Unconverted(CharacterSet, Option<Discriminant<glib::ConvertError>>),
}

impl Unread {
    /// The priority it is said at: a warning where the Camera's own frames
    /// cannot be read, information where a code is not what the reader or
    /// the person's system reads.
    #[must_use]
    pub const fn priority(&self) -> Priority {
        match self {
            Self::Uncapped(_) | Self::Unmapped(_) | Self::Refused(_) => Priority::Warning,
            Self::Code(_) | Self::Unconverted { .. } => Priority::Info,
        }
    }

    /// The journal's message it is said as: the Camera's own frames not
    /// read, or a code not read.
    #[must_use]
    pub const fn message(&self) -> &'static atomos_catalogue::Entry {
        match self {
            Self::Uncapped(_) | Self::Unmapped(_) | Self::Refused(_) => {
                &CAMERA_FRAME_NOT_READ_FOR_CODES
            }
            Self::Code(_) | Self::Unconverted { .. } => &CAMERA_CODE_NOT_READ,
        }
    }

    /// Its line in the journal: its priority, and it said whole, every
    /// cause under it (§5d rule 39), the values it carries among them --
    /// an error of GLib's by its code's name, its text withheld
    /// (`atomos_desktop_kit::journal::said`, CONTRIBUTING §12d).
    #[must_use]
    pub fn line(&self) -> (Priority, String) {
        (self.priority(), atomos_desktop_kit::journal::said(self))
    }

    /// Its reason.
    fn reason(&self) -> Reason {
        match self {
            Self::Uncapped(_) => Reason::Uncapped,
            Self::Unmapped(_) => Reason::Unmapped,
            Self::Refused(refused) => Reason::Refused(std::mem::discriminant(refused)),
            Self::Code(error) => Reason::Code(std::mem::discriminant(error)),
            Self::Unconverted {
                character_set,
                source:
                    glib::CvtError::Convert(error)
                    | glib::CvtError::IllegalSequence { source: error, .. },
            } => Reason::Unconverted(
                *character_set,
                error
                    .kind::<glib::ConvertError>()
                    .map(|kind| std::mem::discriminant(&kind)),
            ),
        }
    }
}

/// The reasons said in the journal since the camera's stream started. A
/// stream starts with a pipeline of its own, and so with reasons of its
/// own.
#[derive(Default)]
pub struct Reasons {
    /// The reasons: a set asked, never walked, since a [`Reason`] holds
    /// discriminants, which have no order.
    said: Members<Reason>,
}

/// How many reasons were said, not which: they have no order to be
/// written in.
impl fmt::Debug for Reasons {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Reasons")
            .field("said", &self.said.len())
            .finish()
    }
}

impl Reasons {
    /// Says `unread` in the journal, its [`Unread::line`] as its
    /// [`Unread::message`], where its reason was not said since the stream
    /// started: the line said, none for a reason said already.
    pub fn say(&mut self, unread: &Unread) -> Option<(Priority, String)> {
        if !self.said.insert(unread.reason()) {
            return None;
        }
        let (priority, text) = unread.line();
        atomos_journal::say(priority, unread.message(), &text);
        Some((priority, text))
    }
}

/// The text of `payload`: each run converted to UTF-8 from its character
/// set, a run none is designated for from [`CharacterSet::DEFAULT`].
///
/// # Errors
///
/// [`Unread::Unconverted`] for the first run that does not convert: its
/// bytes are not of its character set, it ends within a character, or the
/// system has no converter of it.
pub fn text(payload: &Payload) -> Result<String, Unread> {
    let mut text = String::new();
    for run in payload.runs() {
        let character_set = run.character_set.unwrap_or(CharacterSet::DEFAULT);
        let unconverted = |source| Unread::Unconverted {
            character_set,
            source,
        };
        let (converted, read) =
            glib::convert(&run.bytes, "UTF-8", character_set.word()).map_err(unconverted)?;
        // GLib says no error for a run that ends within a character where
        // it is asked how much it read -- as the binding always asks --,
        // and leaves the character out (`g_convert_with_iconv`).
        if read < run.bytes.len() {
            return Err(unconverted(glib::CvtError::Convert(glib::Error::new(
                glib::ConvertError::PartialInput,
                "the run ends within a character",
            ))));
        }
        // GLib's conversion into UTF-8 writes UTF-8 alone: read without a
        // second check, which could not fail (the Text Editor reads it
        // alike).
        text.push_str(&String::from_utf8_lossy(&converted));
    }
    Ok(text)
}

/// `text` as it is shown: every character of a category that hides or
/// reorders text replaced by U+FFFD; line feeds and tabs kept.
#[must_use]
pub fn visible(text: &str) -> String {
    text.chars()
        .map(|character| {
            if hidden(character) {
                char::REPLACEMENT_CHARACTER
            } else {
                character
            }
        })
        .collect()
}

/// Whether `character` is replaced where a code's text is shown: of the
/// general category Cc but a line feed or a tab, Cf, Zl, Zp, Co or Cn.
fn hidden(character: char) -> bool {
    !matches!(character, '\n' | '\t')
        && matches!(
            character.unicode_type(),
            glib::UnicodeType::Control
                | glib::UnicodeType::Format
                | glib::UnicodeType::LineSeparator
                | glib::UnicodeType::ParagraphSeparator
                | glib::UnicodeType::PrivateUse
                | glib::UnicodeType::Unassigned
        )
}

#[cfg(test)]
pub(crate) mod tests {
    use atomos_journal::Priority;
    use atomos_journal::message::camera::{CAMERA_CODE_NOT_READ, CAMERA_FRAME_NOT_READ_FOR_CODES};
    use atomos_qr::{CharacterSet, Code, ErrorCorrectionLevel, Grey, Part, Segment, Symbol};

    use super::{Reasons, Unread, text, visible};

    /// The modules of the quiet zone around a symbol (ISO/IEC 18004:2024
    /// section 5.3.8).
    const QUIET_ZONE: usize = 4;

    /// The symbol of `segments`, written by `atomos-qr`'s encoder at level
    /// M.
    pub(crate) fn symbol(segments: &[Segment]) -> Symbol {
        atomos_qr::encode(segments, ErrorCorrectionLevel::Medium, None)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// A picture of `symbol`, dark on light, `scale` pixels a module and
    /// its quiet zone around it, drawn into `pixels`, whose rows are
    /// `stride` bytes apart from byte `offset` on, `left` pixels from a
    /// row's start; its side in pixels.
    pub(crate) fn drawn(
        symbol: &Symbol,
        scale: usize,
        pixels: &mut [u8],
        offset: usize,
        stride: usize,
        left: usize,
    ) -> usize {
        let side = (symbol.side() + 2 * QUIET_ZONE) * scale;
        for row in 0..side {
            for column in 0..side {
                let (module_row, module_column) = (row / scale, column / scale);
                let dark = module_row >= QUIET_ZONE
                    && module_column >= QUIET_ZONE
                    && symbol.is_dark(module_row - QUIET_ZONE, module_column - QUIET_ZONE);
                pixels[offset + row * stride + left + column] = if dark { 0 } else { 255 };
            }
        }
        side
    }

    /// The one code the reader reads from a picture of the symbol of
    /// `segments`, four pixels a module.
    fn read_back(segments: &[Segment]) -> Code {
        let symbol = symbol(segments);
        let side = (symbol.side() + 2 * QUIET_ZONE) * 4;
        let mut pixels = vec![0_u8; side * side];
        drawn(&symbol, 4, &mut pixels, 0, side, 0);
        let image = Grey::new(side, side, side, &pixels)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut read = atomos_qr::read(&image);
        assert_eq!(read.len(), 1, "one code is read, not {read:?}");
        read.remove(0)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The text of the code of `segments`, written and read back.
    fn text_of(segments: &[Segment]) -> Result<String, Unread> {
        text(&read_back(segments).payload)
    }

    /// Verifies: REQ-QR-12, REQ-QR-5. Technique: partition. Oracle: specification.
    #[test]
    fn each_run_converts_from_the_character_set_its_code_designates() {
        let shown = |segments: &[Segment]| {
            text_of(segments).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        let latin = [0xc3, 0xa9];
        // ECI 3, ISO/IEC 8859-1: two characters, not one read as UTF-8.
        assert_eq!(
            shown(&[
                Segment::eci(CharacterSet::Iso8859_1),
                Segment::bytes(&latin)
            ]),
            "\u{00c3}\u{00a9}"
        );
        // No ECI: the standard's default, ISO/IEC 8859-1 (section 7.3.2),
        // never guessed from bytes that would be UTF-8.
        assert_eq!(shown(&[Segment::bytes(&latin)]), "\u{00c3}\u{00a9}");
        // ECI 26, UTF-8, as it is.
        assert_eq!(
            shown(&[Segment::eci(CharacterSet::Utf8), Segment::bytes(&latin)]),
            "\u{00e9}"
        );
        // ECI 20, Shift JIS: JIS X 0208's row 37, cell 32 and row 43,
        // cell 48 (0x935F and 0x966F).
        assert_eq!(
            shown(&[
                Segment::eci(CharacterSet::ShiftJis),
                Segment::bytes(&[0x93, 0x5f, 0x96, 0x6f])
            ]),
            "\u{70b9}\u{64b2}"
        );
        // ECI 25, UTF-16 big-endian.
        assert_eq!(
            shown(&[
                Segment::eci(CharacterSet::Utf16BigEndian),
                Segment::bytes(&[0x00, 0x41, 0x26, 0x60])
            ]),
            "A\u{2660}"
        );
        // A numeric and an alphanumeric segment are ASCII under the default.
        assert_eq!(
            shown(&[
                Segment::fitting(b"HTTPS://EXAMPLE.ORG"),
                Segment::fitting(b"2026")
            ]),
            "HTTPS://EXAMPLE.ORG2026"
        );
        // Runs of two character sets, each converted from its own.
        assert_eq!(
            shown(&[
                Segment::bytes(&latin),
                Segment::eci(CharacterSet::Utf8),
                Segment::bytes(&latin)
            ]),
            "\u{00c3}\u{00a9}\u{00e9}"
        );
        // A code of no data is no text.
        assert_eq!(
            text(&atomos_qr::Payload::default()).ok().as_deref(),
            Some("")
        );
    }

    /// Verifies: REQ-QR-12, REQ-QR-11. Technique: partition. Oracle: specification.
    #[test]
    fn a_run_not_of_its_character_set_leaves_the_code_unshown_and_says_why() {
        let unconverted = |segments: &[Segment]| {
            let unread = text_of(segments).expect_err("the run does not convert");
            assert!(
                matches!(unread, Unread::Unconverted { .. }),
                "{}",
                atomos_error::said(&unread)
            );
            unread
        };
        let utf8 = unconverted(&[
            Segment::eci(CharacterSet::Utf8),
            Segment::bytes(&[0x41, 0xff]),
        ]);
        assert!(
            atomos_error::said(&utf8)
                .starts_with("a QR code's text in UTF-8 does not convert to UTF-8: "),
            "{}",
            atomos_error::said(&utf8)
        );
        assert_eq!(utf8.priority(), Priority::Info);
        assert_eq!(utf8.message(), &CAMERA_CODE_NOT_READ);
        let ascii = unconverted(&[Segment::eci(CharacterSet::Ascii), Segment::bytes(&[0xe9])]);
        let japanese = unconverted(&[
            Segment::eci(CharacterSet::ShiftJis),
            Segment::bytes(&[0x93]),
        ]);
        let mut reasons = Reasons::default();
        assert_eq!(reasons.say(&utf8), Some(utf8.line()));
        assert_eq!(
            reasons.say(&unconverted(&[
                Segment::eci(CharacterSet::Utf8),
                Segment::bytes(&[0x80, 0x41])
            ])),
            None,
            "another failure of the same character set and kind is the same reason"
        );
        assert!(
            reasons.say(&ascii).is_some(),
            "another character set is another reason"
        );
        assert!(reasons.say(&japanese).is_some());
        // A run cut within a character is no text either, though GLib says
        // nothing of it: another kind of failure, another reason.
        assert_eq!(
            atomos_error::said(&japanese),
            "a QR code's text in SHIFT_JIS does not convert to UTF-8: the run ends within a character"
        );
        let cut = unconverted(&[
            Segment::eci(CharacterSet::Utf8),
            Segment::bytes(&[0x41, 0xc3]),
        ]);
        assert!(reasons.say(&cut).is_some());
        assert_eq!(
            reasons.say(&unconverted(&[
                Segment::eci(CharacterSet::Utf8),
                Segment::bytes(&[0xe2, 0x82])
            ])),
            None
        );
    }

    /// Verifies: REQ-QR-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_part_of_a_message_is_read_with_its_place() {
        let part = Part {
            index: 1,
            total: 3,
            parity: 0x5a,
        };
        let header =
            Segment::part(part).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let code = read_back(&[header, Segment::bytes(b"middle")]);
        assert_eq!(code.part, Some(part));
        assert_eq!(text(&code.payload).ok().as_deref(), Some("middle"));
        assert_eq!(read_back(&[Segment::bytes(b"whole")]).part, None);
    }

    /// Verifies: REQ-QR-12. Technique: partition. Oracle: specification.
    #[test]
    fn each_hidden_category_is_replaced_and_line_feeds_and_tabs_stay() {
        for (hidden, category) in [
            ('\u{0007}', "Cc"),
            ('\r', "Cc"),
            ('\u{007f}', "Cc"),
            ('\u{0085}', "Cc"),
            ('\u{200b}', "Cf"),
            ('\u{2060}', "Cf"),
            ('\u{feff}', "Cf"),
            ('\u{e0041}', "Cf"),
            ('\u{202e}', "Cf"),
            ('\u{2066}', "Cf"),
            ('\u{200e}', "Cf"),
            ('\u{061c}', "Cf"),
            ('\u{00ad}', "Cf"),
            ('\u{2028}', "Zl"),
            ('\u{2029}', "Zp"),
            ('\u{e000}', "Co"),
            ('\u{10fffd}', "Co"),
            ('\u{0378}', "Cn"),
            ('\u{ffff}', "Cn"),
        ] {
            assert_eq!(
                visible(&format!("a{hidden}b")),
                "a\u{fffd}b",
                "U+{:04X}, {category}",
                u32::from(hidden)
            );
        }
        assert_eq!(visible("one\ntwo\tthree"), "one\ntwo\tthree");
    }

    /// Verifies: REQ-QR-12. Technique: partition. Oracle: specification.
    #[test]
    fn every_other_category_is_shown_as_it_is() {
        let shown = "Aa\u{01c5}\u{02b0}\u{05d0}\u{0301}\u{0903}\u{20dd}9\u{2167}\u{00bd}_-()\u{00ab}\u{00bb}!+$^\u{00a9} \u{00a0}\u{3000}\u{fffd}\u{70b9}";
        assert_eq!(visible(shown), shown);
        assert_eq!(visible(""), "");
    }

    /// Verifies: REQ-QR-12. Technique: partition. Oracle: invariant.
    #[test]
    fn what_is_shown_has_as_many_characters_as_the_text_and_none_hidden() {
        let text = "pay\u{202e}321\u{0007} to\nAlice\tnow\u{200f}\u{2066}\u{e0001}";
        let shown = visible(text);
        assert_eq!(
            shown,
            "pay\u{fffd}321\u{fffd} to\nAlice\tnow\u{fffd}\u{fffd}\u{fffd}"
        );
        assert_eq!(shown.chars().count(), text.chars().count());
    }

    /// Verifies: REQ-QR-11. Technique: state-transition. Oracle: specification.
    ///
    /// The reasons of a stream go from none said to each said: a reason's
    /// first occurrence is said, a repeat in the same stream is not, and a
    /// new stream -- reasons of its own -- says it again.
    #[test]
    fn a_reason_is_said_once_until_the_stream_starts_again() {
        let mut reasons = Reasons::default();
        let uncorrectable = || Unread::Code(atomos_qr::Error::Uncorrectable);
        assert_eq!(
            reasons.say(&uncorrectable()),
            Some((
                Priority::Info,
                "a QR code was found and could not be read: a block of codewords holds more errors than its error correction corrects".to_owned()
            )),
            "the first occurrence is said"
        );
        assert_eq!(reasons.say(&uncorrectable()), None, "a repeat is not");
        let format = Unread::Code(atomos_qr::Error::Format);
        assert!(
            reasons.say(&format).is_some(),
            "another error of the reader is another reason"
        );
        let refused = |width| Unread::Refused(atomos_qr::Refused::Empty { width, height: 0 });
        assert!(reasons.say(&refused(0)).is_some());
        assert_eq!(reasons.say(&refused(0)), None);
        // Written by their count: a reason has no order to be written in.
        assert_eq!(format!("{reasons:?}"), "Reasons { said: 3 }");
        assert!(
            reasons
                .say(&Unread::Uncapped(glib::BoolError::new(
                    "no caps",
                    file!(),
                    module_path!(),
                    line!()
                )))
                .is_some()
        );
        assert_eq!(
            reasons.say(&Unread::Uncapped(glib::BoolError::new(
                "other caps",
                file!(),
                module_path!(),
                line!()
            ))),
            None
        );
        assert!(
            reasons
                .say(&Unread::Unmapped(glib::BoolError::new(
                    "unmapped",
                    file!(),
                    module_path!(),
                    line!()
                )))
                .is_some()
        );
        assert_eq!(
            reasons.say(&Unread::Unmapped(glib::BoolError::new(
                "unmapped again",
                file!(),
                module_path!(),
                line!()
            ))),
            None
        );
        let mut next = Reasons::default();
        assert_eq!(
            next.say(&uncorrectable()),
            Some(uncorrectable().line()),
            "said again once the stream starts again"
        );
        assert!(next.say(&format).is_some());
        assert_eq!(next.say(&format), None);
    }

    /// Verifies: REQ-QR-11. Technique: boundary. Oracle: specification.
    ///
    /// Every value a kind of refusal carries -- the least, the greatest
    /// and those beside the reader's own bounds -- is one reason: the
    /// first said with its values, none after it, so that a stream says
    /// no more lines than there are kinds, whatever codes it is shown.
    #[test]
    fn every_value_of_a_kind_is_one_reason_said_with_the_first() {
        use atomos_qr::{Error, Mode, Refused};
        let kinds: [Vec<Unread>; 10] = [
            [
                (Mode::Numeric, 1000),
                (Mode::Eci, 0),
                (Mode::Eci, 999_999),
                (Mode::Eci, 1_000_000),
                (Mode::Eci, u32::MAX),
                (Mode::Alphanumeric, 45),
                (Mode::StructuredAppend, 0),
            ]
            .map(|(mode, value)| Unread::Code(Error::Malformed { mode, value }))
            .into(),
            [0, 899, 999_999, 1_000_000, u32::MAX]
                .map(|designator| Unread::Code(Error::UnknownCharacterSet { designator }))
                .into(),
            [(3, 26), (26, 3), (0, u32::MAX), (u32::MAX, 0)]
                .map(|(first, second)| Unread::Code(Error::SecondCharacterSet { first, second }))
                .into(),
            [(1, 40), (40, 1), (7, 8)]
                .map(|(measured, encoded)| {
                    Unread::Code(Error::VersionMismatch { measured, encoded })
                })
                .into(),
            [0, 0b0110, 0b1111]
                .map(|indicator| Unread::Code(Error::UnknownMode { indicator }))
                .into(),
            [Mode::Numeric, Mode::Byte, Mode::Kanji]
                .map(|mode| Unread::Code(Error::SegmentTruncated { mode }))
                .into(),
            [(0, 1), (1, 0), (0, 0), (usize::MAX, 0)]
                .map(|(width, height)| Unread::Refused(Refused::Empty { width, height }))
                .into(),
            [(atomos_qr::LONGEST_SIDE + 1, 1), (1, usize::MAX)]
                .map(|(width, height)| {
                    Unread::Refused(Refused::TooLarge {
                        width,
                        height,
                        longest_side: atomos_qr::LONGEST_SIDE,
                        most_pixels: atomos_qr::MOST_PIXELS,
                    })
                })
                .into(),
            [(0, 1), (3, 4), (0, atomos_qr::LONGEST_SIDE)]
                .map(|(stride, width)| {
                    Unread::Refused(Refused::StrideShorterThanRow { stride, width })
                })
                .into(),
            [(4, 4, 4, 15, 0), (8, 2, 8, 16, 15)]
                .map(|(width, height, stride, needed, given)| {
                    Unread::Refused(Refused::ShortPixels {
                        width,
                        height,
                        stride,
                        needed,
                        given,
                    })
                })
                .into(),
        ];
        let mut reasons = Reasons::default();
        let mut lines = Vec::new();
        for kind in &kinds {
            for (index, unread) in kind.iter().enumerate() {
                let said = reasons.say(unread);
                if index == 0 {
                    lines.extend(said);
                } else {
                    assert_eq!(said, None, "{}", atomos_error::said(unread));
                }
            }
        }
        assert_eq!(lines.len(), kinds.len());
        assert_eq!(
            lines[0],
            (
                Priority::Info,
                "a QR code was found and could not be read: numeric data holds the value 1000, which its grammar does not allow".to_owned()
            ),
            "the line says the first value seen"
        );
        assert_eq!(
            lines[1].1,
            "a QR code was found and could not be read: the data designates the ECI 0, which names no character set read"
        );
        assert_eq!(
            lines[6],
            (
                Priority::Warning,
                "a frame was refused by the reader of QR codes: an image of 0 by 1 pixels has no pixel".to_owned()
            )
        );
    }

    /// Verifies: REQ-QR-11. Technique: partition. Oracle: specification.
    ///
    /// The journal's line of each class of reason -- a code not read, a
    /// frame refused, one without caps, one not mapped -- is the reason
    /// whole, every cause under it, at the priority of its class and as
    /// its message: a warning, `camera-frame-not-read-for-codes`, where the
    /// Camera's own frames cannot be read, information,
    /// `camera-code-not-read`, where a code is not read.
    #[test]
    fn a_reason_is_said_whole_at_its_priority() {
        let said = |unread: &Unread| Reasons::default().say(unread);
        let code = Unread::Code(atomos_qr::Error::Uncorrectable);
        assert_eq!(code.message(), &CAMERA_CODE_NOT_READ);
        assert_eq!(
            said(&code),
            Some((
                Priority::Info,
                "a QR code was found and could not be read: a block of codewords holds more errors than its error correction corrects".to_owned()
            ))
        );
        let refused = Unread::Refused(atomos_qr::Refused::StrideShorterThanRow {
            stride: 3,
            width: 4,
        });
        assert_eq!(refused.message(), &CAMERA_FRAME_NOT_READ_FOR_CODES);
        assert_eq!(
            said(&refused),
            Some((
                Priority::Warning,
                "a frame was refused by the reader of QR codes: a row of 4 pixels does not fit a stride of 3 bytes".to_owned()
            ))
        );
        let without_caps = Unread::Uncapped(glib::BoolError::new(
            "the sink has no caps",
            file!(),
            module_path!(),
            line!(),
        ));
        assert_eq!(without_caps.message(), &CAMERA_FRAME_NOT_READ_FOR_CODES);
        assert_eq!(
            said(&without_caps),
            Some((
                Priority::Warning,
                "the frames read for QR codes have no caps of a video frame: the sink has no caps"
                    .to_owned()
            ))
        );
        let too_small = Unread::Unmapped(glib::BoolError::new(
            "Failed to map VideoFrame",
            file!(),
            module_path!(),
            line!(),
        ));
        assert_eq!(too_small.message(), &CAMERA_FRAME_NOT_READ_FOR_CODES);
        assert_eq!(
            said(&too_small),
            Some((
                Priority::Warning,
                "a frame read for QR codes could not be mapped as its caps say: Failed to map VideoFrame"
                    .to_owned()
            ))
        );
    }
}
