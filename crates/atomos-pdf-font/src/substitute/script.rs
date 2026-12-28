// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The writing systems a substitute face is chosen for.
//!
//! A font a document does not embed is drawn from a face of the machine
//! that covers the script of the text the font shows. The scripts here are
//! those the desktop image carries faces for (decision 0254 section 5,
//! Q10): Latin, Greek and Cyrillic in Noto Sans and Noto Serif, Hebrew,
//! Arabic, Devanagari and Thai in their Noto families, and the four
//! regional forms of the Han script with their kana and hangul in Noto
//! Sans and Serif CJK.

/// A writing system, as far as it decides which face draws a text.
///
/// The Han ideographs are one script in Unicode, yet a Japanese, a
/// simplified Chinese, a traditional Chinese and a Korean text draw many
/// of them differently (Unicode's Han unification): the four are kept
/// apart here, because a face is made for one of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Script {
    /// The Latin alphabet, with its accented and extended letters.
    Latin,
    /// The Greek alphabet.
    Greek,
    /// The Cyrillic alphabet.
    Cyrillic,
    /// The Hebrew alphabet.
    Hebrew,
    /// The Arabic script.
    Arabic,
    /// Devanagari.
    Devanagari,
    /// The Thai script.
    Thai,
    /// Japanese: kana and the Han ideographs in their Japanese forms.
    Japanese,
    /// Chinese in its simplified forms.
    ChineseSimplified,
    /// Chinese in its traditional forms.
    ChineseTraditional,
    /// Korean: hangul and the Han ideographs in their Korean forms.
    Korean,
}

impl Script {
    /// Every script, in their order.
    pub const ALL: [Self; 11] = [
        Self::Latin,
        Self::Greek,
        Self::Cyrillic,
        Self::Hebrew,
        Self::Arabic,
        Self::Devanagari,
        Self::Thai,
        Self::Japanese,
        Self::ChineseSimplified,
        Self::ChineseTraditional,
        Self::Korean,
    ];

    /// The script most of `characters` belong to, a tie to the script
    /// declared first; none where no character decides one.
    pub(crate) fn most_common(characters: impl IntoIterator<Item = char>) -> Option<Self> {
        let scripts: Vec<Self> = characters.into_iter().filter_map(Self::of).collect();
        Self::ALL
            .into_iter()
            .map(|script| {
                let count = scripts.iter().filter(|each| **each == script).count();
                (script, count)
            })
            .filter(|(_, count)| *count > 0)
            .fold(
                None,
                |best: Option<(Self, usize)>, (script, count)| match best {
                    Some((_, most)) if most >= count => best,
                    _ => Some((script, count)),
                },
            )
            .map(|(script, _)| script)
    }

    /// The script `c` belongs to, where the character alone decides it.
    ///
    /// A letter of an alphabet or a syllabary decides its script: kana is
    /// Japanese, hangul Korean. A Han ideograph does not -- it is written
    /// in Japan, China and Korea alike -- and neither do digits,
    /// punctuation, spaces and symbols, which every script shares: for
    /// those it is `None`, and the caller decides by what else it knows
    /// (a composite font's character collection, the font's other
    /// characters).
    #[must_use]
    pub fn of(c: char) -> Option<Self> {
        let code = u32::from(c);
        let script = match code {
            0x41..=0x5A
            | 0x61..=0x7A
            | 0xAA
            | 0xBA
            | 0xC0..=0xD6
            | 0xD8..=0xF6
            | 0xF8..=0x24F
            | 0x1E00..=0x1EFF
            | 0x2C60..=0x2C7F
            | 0xA720..=0xA7FF
            | 0xAB30..=0xAB6F
            | 0xFB00..=0xFB06 => Self::Latin,
            0x370..=0x3FF | 0x1F00..=0x1FFF => Self::Greek,
            0x400..=0x52F | 0x1C80..=0x1C8F | 0x2DE0..=0x2DFF | 0xA640..=0xA69F => Self::Cyrillic,
            0x591..=0x5FF | 0xFB1D..=0xFB4F => Self::Hebrew,
            0x600..=0x6FF | 0x750..=0x77F | 0x870..=0x8FF | 0xFB50..=0xFDFF | 0xFE70..=0xFEFF => {
                Self::Arabic
            }
            0x900..=0x97F | 0xA8E0..=0xA8FF => Self::Devanagari,
            0xE00..=0xE7F => Self::Thai,
            0x3040..=0x30FF | 0x31F0..=0x31FF | 0xFF66..=0xFF9F => Self::Japanese,
            0x1100..=0x11FF
            | 0x3130..=0x318F
            | 0xA960..=0xA97F
            | 0xAC00..=0xD7AF
            | 0xD7B0..=0xD7FF
            | 0xFFA0..=0xFFDC => Self::Korean,
            _ => return None,
        };
        Some(script)
    }

    /// A character every face made for the script covers: the first of
    /// [`Self::samples`].
    #[must_use]
    pub fn sample(self) -> char {
        self.samples()[0]
    }

    /// The characters a face must cover to be counted a face of the
    /// script: letters from both ends of its alphabet, and for the Han
    /// scripts an ideograph whose form tells the region (U+56FD "country"
    /// is the simplified form, U+570B the traditional).
    #[must_use]
    pub fn samples(self) -> &'static [char] {
        match self {
            Self::Latin => &['A', 'z', '\u{E9}'],
            Self::Greek => &['\u{391}', '\u{3C9}'],
            Self::Cyrillic => &['\u{416}', '\u{44F}'],
            Self::Hebrew => &['\u{5D0}', '\u{5EA}'],
            Self::Arabic => &['\u{627}', '\u{64A}'],
            Self::Devanagari => &['\u{915}', '\u{939}'],
            Self::Thai => &['\u{E01}', '\u{E2E}'],
            Self::Japanese => &['\u{3042}', '\u{30A2}', '\u{65E5}'],
            Self::ChineseSimplified => &['\u{4E2D}', '\u{56FD}'],
            Self::ChineseTraditional => &['\u{4E2D}', '\u{570B}'],
            Self::Korean => &['\u{AC00}', '\u{D7A3}'],
        }
    }

    /// Whether the script is one of the four forms of the Han script,
    /// whose faces are told apart by their region.
    #[must_use]
    pub(crate) fn is_han(self) -> bool {
        matches!(
            self,
            Self::Japanese | Self::ChineseSimplified | Self::ChineseTraditional | Self::Korean
        )
    }
}

#[cfg(test)]
mod tests {
    use crate::substitute::Script;

    /// Verifies: REQ-PDF-42. Technique: decision-table. Oracle:
    /// specification (the script of the most letters; a tie to the script
    /// declared first; characters of no script decide none).
    #[test]
    fn the_most_letters_decide_the_script() {
        assert_eq!(
            Script::most_common("a\u{5D0}\u{5D1}".chars()),
            Some(Script::Hebrew)
        );
        assert_eq!(
            Script::most_common("\u{3B1}\u{5D0}".chars()),
            Some(Script::Greek)
        );
        assert_eq!(
            Script::most_common("\u{5D0}\u{3B1}".chars()),
            Some(Script::Greek)
        );
        assert_eq!(Script::most_common("12 ,\u{4E2D}".chars()), None);
        assert_eq!(Script::most_common(std::iter::empty()), None);
    }

    /// Verifies: REQ-PDF-42. Technique: partition. Oracle:
    /// specification (the Unicode Standard's blocks: each script's letters
    /// lie in its block).
    #[test]
    fn a_letter_names_its_script() {
        let letters = [
            ('a', Script::Latin),
            ('\u{142}', Script::Latin),
            ('\u{1EA0}', Script::Latin),
            ('\u{3B1}', Script::Greek),
            ('\u{436}', Script::Cyrillic),
            ('\u{5D0}', Script::Hebrew),
            ('\u{627}', Script::Arabic),
            ('\u{915}', Script::Devanagari),
            ('\u{E01}', Script::Thai),
            ('\u{3042}', Script::Japanese),
            ('\u{30A2}', Script::Japanese),
            ('\u{AC00}', Script::Korean),
        ];
        for (letter, script) in letters {
            assert_eq!(Script::of(letter), Some(script), "{letter:?}");
        }
    }

    /// Verifies: REQ-PDF-42. Technique: partition. Oracle:
    /// specification (Han unification: an ideograph is written in all four
    /// regions; digits, punctuation and symbols in every script).
    #[test]
    fn an_ideograph_a_digit_or_a_sign_names_no_script() {
        for shared in [
            '\u{4E2D}', '\u{570B}', '7', ' ', '.', '\u{D7}', '\u{F7}', '\u{3002}',
        ] {
            assert_eq!(Script::of(shared), None, "{shared:?}");
        }
    }

    /// Verifies: REQ-PDF-42. Technique: partition. Oracle:
    /// specification (each sample is a letter of its own script, so a face
    /// that covers the samples covers the script's alphabet at its ends).
    #[test]
    fn every_sample_but_the_ideographs_is_a_letter_of_its_own_script() {
        for script in Script::ALL {
            assert_eq!(script.sample(), script.samples()[0]);
            for sample in script.samples() {
                match Script::of(*sample) {
                    Some(own) => assert_eq!(own, script, "{sample:?}"),
                    None => assert!(script.is_han(), "{sample:?} of {script:?}"),
                }
            }
        }
    }
}
