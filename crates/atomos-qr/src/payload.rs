// SPDX-License-Identifier: Apache-2.0
//
// atomos's own: rqrr 0.11.0 returned a payload's bytes and the first ECI
// designator, and merged every later one under it (ATTRIBUTION.md).

//! What a symbol's data says: its bytes in runs, each run with the
//! character set its bytes are in -- the one an Extended Channel
//! Interpretation designates (ISO/IEC 18004:2015 section 7.4.3; AIM's
//! ECI assignments), Shift JIS for a kanji segment, or none designated --
//! and the header of a symbol that is one part of several (section 8).
//! No character is converted here: the bytes are as the symbol holds them,
//! and the caller converts each run from its character set by name.

/// A character set an ECI designator names (AIM ITS/04-023, the
/// assignments `ZXing` and `zint` read), and which no table of this crate
/// converts: [`CharacterSet::word`] is the name iconv and GLib know it by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CharacterSet {
    /// Code page 437, designators 0 and 2.
    Cp437,
    /// ISO/IEC 8859-1, Latin-1, designators 1 and 3: the standard's
    /// default where no ECI is designated (section 7.4.3).
    Iso8859_1,
    /// ISO/IEC 8859-2, designator 4.
    Iso8859_2,
    /// ISO/IEC 8859-3, designator 5.
    Iso8859_3,
    /// ISO/IEC 8859-4, designator 6.
    Iso8859_4,
    /// ISO/IEC 8859-5, designator 7.
    Iso8859_5,
    /// ISO/IEC 8859-6, designator 8.
    Iso8859_6,
    /// ISO/IEC 8859-7, designator 9.
    Iso8859_7,
    /// ISO/IEC 8859-8, designator 10.
    Iso8859_8,
    /// ISO/IEC 8859-9, designator 11.
    Iso8859_9,
    /// ISO/IEC 8859-10, designator 12.
    Iso8859_10,
    /// ISO/IEC 8859-11, designator 13.
    Iso8859_11,
    /// ISO/IEC 8859-13, designator 15.
    Iso8859_13,
    /// ISO/IEC 8859-14, designator 16.
    Iso8859_14,
    /// ISO/IEC 8859-15, designator 17.
    Iso8859_15,
    /// ISO/IEC 8859-16, designator 18.
    Iso8859_16,
    /// Shift JIS, designator 20, and the bytes of every kanji segment.
    ShiftJis,
    /// Windows code page 1250, designator 21.
    Windows1250,
    /// Windows code page 1251, designator 22.
    Windows1251,
    /// Windows code page 1252, designator 23.
    Windows1252,
    /// Windows code page 1256, designator 24.
    Windows1256,
    /// UTF-16, big-endian, designator 25.
    Utf16BigEndian,
    /// UTF-8, designator 26.
    Utf8,
    /// US-ASCII, designators 27 and 170.
    Ascii,
    /// Big5, designator 28.
    Big5,
    /// GB 18030, designator 29 (GB 2312's superset).
    Gb18030,
    /// EUC-KR, designator 30.
    EucKr,
}

impl CharacterSet {
    /// The character set the standard reads a run in where no ECI is
    /// designated: ISO/IEC 8859-1, ECI 000003 (section 7.4.3).
    pub const DEFAULT: Self = Self::Iso8859_1;

    /// The character set ECI designator `designator` names, where it names
    /// one this crate knows.
    #[must_use]
    pub(crate) fn of_designator(designator: u32) -> Option<Self> {
        Some(match designator {
            0 | 2 => Self::Cp437,
            1 | 3 => Self::Iso8859_1,
            4 => Self::Iso8859_2,
            5 => Self::Iso8859_3,
            6 => Self::Iso8859_4,
            7 => Self::Iso8859_5,
            8 => Self::Iso8859_6,
            9 => Self::Iso8859_7,
            10 => Self::Iso8859_8,
            11 => Self::Iso8859_9,
            12 => Self::Iso8859_10,
            13 => Self::Iso8859_11,
            15 => Self::Iso8859_13,
            16 => Self::Iso8859_14,
            17 => Self::Iso8859_15,
            18 => Self::Iso8859_16,
            20 => Self::ShiftJis,
            21 => Self::Windows1250,
            22 => Self::Windows1251,
            23 => Self::Windows1252,
            24 => Self::Windows1256,
            25 => Self::Utf16BigEndian,
            26 => Self::Utf8,
            27 | 170 => Self::Ascii,
            28 => Self::Big5,
            29 => Self::Gb18030,
            30 => Self::EucKr,
            _ => return None,
        })
    }

    /// The designator an encoder writes for it: the first that names it.
    #[must_use]
    pub(crate) fn designator(self) -> u32 {
        match self {
            Self::Cp437 => 2,
            Self::Iso8859_1 => 3,
            Self::Iso8859_2 => 4,
            Self::Iso8859_3 => 5,
            Self::Iso8859_4 => 6,
            Self::Iso8859_5 => 7,
            Self::Iso8859_6 => 8,
            Self::Iso8859_7 => 9,
            Self::Iso8859_8 => 10,
            Self::Iso8859_9 => 11,
            Self::Iso8859_10 => 12,
            Self::Iso8859_11 => 13,
            Self::Iso8859_13 => 15,
            Self::Iso8859_14 => 16,
            Self::Iso8859_15 => 17,
            Self::Iso8859_16 => 18,
            Self::ShiftJis => 20,
            Self::Windows1250 => 21,
            Self::Windows1251 => 22,
            Self::Windows1252 => 23,
            Self::Windows1256 => 24,
            Self::Utf16BigEndian => 25,
            Self::Utf8 => 26,
            Self::Ascii => 27,
            Self::Big5 => 28,
            Self::Gb18030 => 29,
            Self::EucKr => 30,
        }
    }

    /// The name iconv and GLib's `g_convert` know it by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Cp437 => "CP437",
            Self::Iso8859_1 => "ISO-8859-1",
            Self::Iso8859_2 => "ISO-8859-2",
            Self::Iso8859_3 => "ISO-8859-3",
            Self::Iso8859_4 => "ISO-8859-4",
            Self::Iso8859_5 => "ISO-8859-5",
            Self::Iso8859_6 => "ISO-8859-6",
            Self::Iso8859_7 => "ISO-8859-7",
            Self::Iso8859_8 => "ISO-8859-8",
            Self::Iso8859_9 => "ISO-8859-9",
            Self::Iso8859_10 => "ISO-8859-10",
            Self::Iso8859_11 => "ISO-8859-11",
            Self::Iso8859_13 => "ISO-8859-13",
            Self::Iso8859_14 => "ISO-8859-14",
            Self::Iso8859_15 => "ISO-8859-15",
            Self::Iso8859_16 => "ISO-8859-16",
            Self::ShiftJis => "SHIFT_JIS",
            Self::Windows1250 => "WINDOWS-1250",
            Self::Windows1251 => "WINDOWS-1251",
            Self::Windows1252 => "WINDOWS-1252",
            Self::Windows1256 => "WINDOWS-1256",
            Self::Utf16BigEndian => "UTF-16BE",
            Self::Utf8 => "UTF-8",
            Self::Ascii => "ASCII",
            Self::Big5 => "BIG5",
            Self::Gb18030 => "GB18030",
            Self::EucKr => "EUC-KR",
        }
    }
}

/// Bytes of a symbol's data in one character set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// The character set an ECI designated for them -- Shift JIS for a
    /// kanji segment's --, or `None` where none was: the standard then
    /// reads them as [`CharacterSet::DEFAULT`].
    pub character_set: Option<CharacterSet>,
    /// The bytes: a numeric or an alphanumeric segment's characters as
    /// ASCII, a byte segment's bytes as they are, a kanji segment's
    /// characters as their two bytes of Shift JIS.
    pub bytes: Vec<u8>,
}

/// What a symbol's segments decode to: their bytes, in order, in runs of
/// one character set each, two neighbours never of the same.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Payload {
    /// The runs.
    runs: Vec<Run>,
}

impl Payload {
    /// The runs, in order.
    #[must_use]
    pub fn runs(&self) -> &[Run] {
        &self.runs
    }

    /// Every run's bytes, end to end.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        self.runs
            .iter()
            .flat_map(|run| run.bytes.iter().copied())
            .collect()
    }

    /// Appends `bytes` in `character_set`, to the last run where it is in
    /// the same one.
    pub(crate) fn push(&mut self, character_set: Option<CharacterSet>, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        match self.runs.last_mut() {
            Some(last) if last.character_set == character_set => {
                last.bytes.extend_from_slice(bytes);
            }
            _ => self.runs.push(Run {
                character_set,
                bytes: bytes.to_vec(),
            }),
        }
    }
}

/// The header of a symbol that is one part of a message cut into several
/// (section 8, structured append): which part, of how many, and the parity
/// of the whole message's data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Part {
    /// Its place among the parts, from nought.
    pub index: u8,
    /// How many parts the message has, from 2 to 16 -- a header may say 1,
    /// which the standard does not forbid.
    pub total: u8,
    /// The exclusive-or of every byte of the whole message's data, which
    /// every part carries alike.
    pub parity: u8,
}

#[cfg(test)]
mod tests {
    use super::{CharacterSet, Payload, Run};

    /// Verifies: REQ-QR-5. Technique: exhaustive. Oracle: specification
    /// (AIM's ECI assignments; the names GNU iconv and GLib's `g_convert`
    /// know the character sets by).
    #[test]
    fn every_designator_known_names_a_character_set_by_iconv_s_name() {
        let known: Vec<(u32, &str)> = (0..1000)
            .filter_map(|designator| {
                CharacterSet::of_designator(designator).map(|set| (designator, set.word()))
            })
            .collect();
        assert_eq!(
            known,
            [
                (0, "CP437"),
                (1, "ISO-8859-1"),
                (2, "CP437"),
                (3, "ISO-8859-1"),
                (4, "ISO-8859-2"),
                (5, "ISO-8859-3"),
                (6, "ISO-8859-4"),
                (7, "ISO-8859-5"),
                (8, "ISO-8859-6"),
                (9, "ISO-8859-7"),
                (10, "ISO-8859-8"),
                (11, "ISO-8859-9"),
                (12, "ISO-8859-10"),
                (13, "ISO-8859-11"),
                (15, "ISO-8859-13"),
                (16, "ISO-8859-14"),
                (17, "ISO-8859-15"),
                (18, "ISO-8859-16"),
                (20, "SHIFT_JIS"),
                (21, "WINDOWS-1250"),
                (22, "WINDOWS-1251"),
                (23, "WINDOWS-1252"),
                (24, "WINDOWS-1256"),
                (25, "UTF-16BE"),
                (26, "UTF-8"),
                (27, "ASCII"),
                (28, "BIG5"),
                (29, "GB18030"),
                (30, "EUC-KR"),
                (170, "ASCII"),
            ]
        );
    }

    /// Verifies: REQ-QR-5. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_designator_an_encoder_writes_names_its_character_set_again() {
        // The designators of AIM's assignments this reader knows, 0 to 999.
        let known: Vec<u32> = (0..1000)
            .filter(|designator| CharacterSet::of_designator(*designator).is_some())
            .collect();
        assert_eq!(
            known,
            [
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15, 16, 17, 18, 20, 21, 22, 23, 24,
                25, 26, 27, 28, 29, 30, 170
            ]
        );
        for designator in known {
            let set = CharacterSet::of_designator(designator).expect("a known designator");
            assert_eq!(
                CharacterSet::of_designator(set.designator()),
                Some(set),
                "{designator}"
            );
        }
    }

    /// Verifies: REQ-QR-5. Technique: partition. Oracle: specification.
    #[test]
    fn a_character_set_is_named_as_iconv_names_it() {
        let names = [3, 20, 26, 25, 2, 29]
            .map(|designator| CharacterSet::of_designator(designator).map(CharacterSet::word));
        assert_eq!(
            names,
            [
                Some("ISO-8859-1"),
                Some("SHIFT_JIS"),
                Some("UTF-8"),
                Some("UTF-16BE"),
                Some("CP437"),
                Some("GB18030")
            ]
        );
        assert_eq!(CharacterSet::DEFAULT, CharacterSet::Iso8859_1);
        assert_eq!(CharacterSet::of_designator(14), None, "14 is reserved");
        assert_eq!(
            CharacterSet::of_designator(899),
            None,
            "binary is no character set"
        );
    }

    /// Verifies: REQ-QR-5. Technique: partition. Oracle: specification.
    #[test]
    fn bytes_in_the_same_character_set_join_the_last_run_and_others_begin_one() {
        let mut payload = Payload::default();
        payload.push(None, b"A");
        payload.push(None, b"");
        payload.push(None, b"B");
        payload.push(Some(CharacterSet::ShiftJis), &[0x93, 0x5F]);
        payload.push(None, b"C");
        assert_eq!(
            payload.runs(),
            [
                Run {
                    character_set: None,
                    bytes: b"AB".to_vec()
                },
                Run {
                    character_set: Some(CharacterSet::ShiftJis),
                    bytes: vec![0x93, 0x5F]
                },
                Run {
                    character_set: None,
                    bytes: b"C".to_vec()
                },
            ]
        );
        assert_eq!(payload.bytes(), [0x41, 0x42, 0x93, 0x5F, 0x43]);
    }
}
