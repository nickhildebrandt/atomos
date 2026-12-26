// SPDX-License-Identifier: Apache-2.0
//
// From hayro-font's `src/simple.rs` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the differences kept in an ordered map of at most 256 codes in place of
// an FxHash map are atomos's own.

//! What every simple font shares (ISO 32000-2 section 9.6): its encoding
//! -- a base encoding with its `/Differences` (section 9.6.5) -- and its
//! widths, `/Widths` from `/FirstChar` (section 9.6.2).

use std::collections::BTreeMap;

use atomos_pdf_syntax::object::keys::{
    BASE_ENCODING, DIFFERENCES, ENCODING, FIRST_CHAR, LAST_CHAR, MAC_EXPERT_ENCODING,
    MAC_ROMAN_ENCODING, MISSING_WIDTH, STANDARD_ENCODING, WIDTHS, WIN_ANSI_ENCODING,
};
use atomos_pdf_syntax::object::{Array, Dictionary, Name, Object};

use crate::cmap::{BfString, CMap};
use crate::tables::{mac_expert, mac_os_roman, mac_roman, standard, win_ansi};

/// A simple font's encoding: the names `/Differences` gives its codes,
/// over a base encoding.
#[derive(Debug)]
pub(crate) struct SimpleEncoding {
    base: Encoding,
    differences: BTreeMap<u8, String>,
}

impl SimpleEncoding {
    /// The encoding `dictionary`'s `/Encoding` says: a name, a dictionary with
    /// `/BaseEncoding` and `/Differences`, or none, which is the font
    /// program's own.
    pub(crate) fn new(dictionary: &Dictionary<'_>) -> Self {
        let Some(encoding) = dictionary.get::<Dictionary<'_>>(ENCODING) else {
            return Self {
                base: Encoding::from_dictionary(dictionary, ENCODING),
                differences: BTreeMap::new(),
            };
        };
        let mut differences = BTreeMap::new();
        if let Some(array) = encoding.get::<Array<'_>>(DIFFERENCES) {
            let mut code = 0_i64;
            for object in array.iter::<Object<'_>>() {
                match object {
                    Object::Number(number) => code = number.as_i64(),
                    Object::Name(name) => {
                        if let Ok(code) = u8::try_from(code) {
                            differences.insert(code, name.as_str().to_owned());
                        }
                        code = code.saturating_add(1);
                    }
                    _ => {}
                }
            }
        }
        Self {
            base: Encoding::from_dictionary(&encoding, BASE_ENCODING),
            differences,
        }
    }

    /// The encoding with the font program's own as its base, its
    /// differences kept.
    pub(crate) fn with_builtin_base(self) -> Self {
        Self {
            base: Encoding::BuiltIn,
            ..self
        }
    }

    /// Whether `/Differences` names `code`.
    pub(crate) fn differs(&self, code: u8) -> bool {
        self.differences.contains_key(&code)
    }

    /// Whether the base is the font program's own encoding.
    pub(crate) fn is_builtin(&self) -> bool {
        self.base == Encoding::BuiltIn
    }

    /// The glyph name of `code`: its difference, else its base
    /// encoding's, else -- where the base is the program's own -- what
    /// `builtin` says.
    pub(crate) fn glyph_name<'a>(
        &'a self,
        code: u8,
        builtin: impl FnOnce() -> Option<&'a str>,
    ) -> Option<&'a str> {
        if let Some(name) = self.differences.get(&code) {
            return Some(name);
        }
        match self.base {
            Encoding::BuiltIn => builtin(),
            base => base.map_code(code),
        }
    }
}

/// A simple font's widths: `/Widths` from `/FirstChar` to `/LastChar`,
/// and the descriptor's `/MissingWidth` for the codes outside them.
#[derive(Debug)]
pub(crate) struct Widths {
    values: Option<Box<[Option<f32>; 256]>>,
    missing: f32,
}

impl Widths {
    /// No widths: the font's own advances stand.
    pub(crate) fn none() -> Self {
        Self {
            values: None,
            missing: 0.0,
        }
    }

    /// The widths `dictionary` and its `descriptor` state; no widths -- the
    /// program's own advances -- where it states none or `/LastChar` lies
    /// before `/FirstChar`.
    pub(crate) fn new(dictionary: &Dictionary<'_>, descriptor: &Dictionary<'_>) -> Self {
        let missing = descriptor.get::<f32>(MISSING_WIDTH).unwrap_or(0.0);
        let (Some(first), Some(last), Some(array)) = (
            dictionary.get::<usize>(FIRST_CHAR),
            dictionary.get::<usize>(LAST_CHAR),
            dictionary.get::<Array<'_>>(WIDTHS),
        ) else {
            return Self {
                values: None,
                missing,
            };
        };
        let Some(count) = last.checked_sub(first).and_then(|span| span.checked_add(1)) else {
            return Self {
                values: None,
                missing,
            };
        };
        let mut values = Box::new([None; 256]);
        for (slot, width) in values
            .iter_mut()
            .skip(first)
            .zip(array.iter::<f32>().take(count))
        {
            *slot = Some(width);
        }
        Self {
            values: Some(values),
            missing,
        }
    }

    /// The width of `code`: its entry, else the missing width; none where
    /// the font states no widths at all.
    pub(crate) fn get(&self, code: u8) -> Option<f32> {
        let values = self.values.as_ref()?;
        Some(values[usize::from(code)].unwrap_or(self.missing))
    }

    /// The width `/Widths` itself states for `code`.
    pub(crate) fn explicit(&self, code: u8) -> Option<f32> {
        self.values.as_ref()?[usize::from(code)]
    }

    /// Whether `code` is one of the font's: one `/Widths` gives a width,
    /// or any code where it states no widths.
    pub(crate) fn reaches(&self, code: u8) -> bool {
        self.values
            .as_ref()
            .is_none_or(|values| values[usize::from(code)].is_some())
    }

    /// Every width `/Widths` states.
    pub(crate) fn stated(&self) -> impl Iterator<Item = f32> + '_ {
        self.values
            .iter()
            .flat_map(|values| values.iter().flatten().copied())
    }

    /// The width of a code `/Widths` does not reach.
    pub(crate) fn missing(&self) -> f32 {
        self.missing
    }
}

/// A base encoding of ISO 32000-2 Annex D, or the program's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Encoding {
    /// `StandardEncoding`.
    Standard,
    /// `MacRomanEncoding`, with the Mac OS additions (Annex D.2's note).
    MacRoman,
    /// `WinAnsiEncoding`.
    WinAnsi,
    /// `MacExpertEncoding`.
    MacExpert,
    /// The font program's own encoding.
    BuiltIn,
}

impl Encoding {
    /// The glyph name the encoding gives `code`; code 0 is `.notdef` in
    /// every one.
    pub(crate) fn map_code(self, code: u8) -> Option<&'static str> {
        if code == 0 {
            return Some(".notdef");
        }
        match self {
            Self::Standard => standard::get(code),
            Self::MacRoman => mac_roman::get(code).or_else(|| mac_os_roman::get(code)),
            Self::WinAnsi => win_ansi::get(code),
            Self::MacExpert => mac_expert::get(code),
            Self::BuiltIn => None,
        }
    }

    /// The base encoding `dictionary`'s `key` names.
    fn from_dictionary(dictionary: &Dictionary<'_>, key: &[u8]) -> Self {
        match dictionary.get::<Name<'_>>(key).as_deref() {
            Some(WIN_ANSI_ENCODING) => Self::WinAnsi,
            Some(MAC_ROMAN_ENCODING) => Self::MacRoman,
            Some(MAC_EXPERT_ENCODING) => Self::MacExpert,
            Some(STANDARD_ENCODING) => Self::Standard,
            _ => Self::BuiltIn,
        }
    }
}

/// The text `to_unicode` gives `code`, where it gives one other than
/// U+0000: some files map codes to it wrongly.
pub(crate) fn non_nul_to_unicode(to_unicode: Option<&CMap>, code: u32) -> Option<BfString> {
    to_unicode?
        .lookup_bf_string(code)
        .filter(|text| *text != BfString::Char('\0'))
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits};
    use atomos_pdf_syntax::object::{Dictionary, FromBytes};

    use super::{Encoding, SimpleEncoding, Widths, non_nul_to_unicode};
    use crate::cmap::{BfString, CMap};

    fn dictionary(text: &str) -> Dictionary<'_> {
        Dictionary::from_bytes(text.as_bytes()).unwrap_or_default()
    }

    fn widths(text: &str) -> Widths {
        let font = dictionary(text);
        Widths::new(&font, &font)
    }

    /// Verifies: REQ-PDF-41. Technique: boundary.
    /// Oracle: specification (ISO 32000-2 Table 109: `/Widths[i]` is the
    /// width of code `/FirstChar + i`). Ported from upstream's
    /// `widths_are_indexed_by_code`.
    #[test]
    fn widths_are_indexed_from_the_first_code_and_stop_at_the_last_byte() {
        let widths = widths("<< /FirstChar 254 /LastChar 256 /Widths [100 200 300] >>");
        assert_eq!(widths.explicit(253), None);
        assert_eq!(widths.explicit(254), Some(100.0));
        assert_eq!(widths.explicit(255), Some(200.0));
        assert_eq!(widths.stated().collect::<Vec<_>>(), [100.0, 200.0]);
    }

    /// Verifies: REQ-PDF-46. Technique: boundary. Oracle:
    /// specification (a code is one byte). Ported from upstream's
    /// `widths_with_huge_first_char`.
    #[test]
    fn a_first_code_beyond_a_byte_states_no_width() {
        let widths = widths("<< /FirstChar 4000000000 /LastChar 4000000000 /Widths [100] >>");
        assert!((0..=255).all(|code| widths.explicit(code).is_none()));
    }

    /// Verifies: REQ-PDF-41. Technique: partition. Oracle:
    /// specification (Table 122, `/MissingWidth` for codes `/Widths` does
    /// not reach; no widths at all where the font states none or states
    /// a `/LastChar` before its `/FirstChar`).
    #[test]
    fn a_code_outside_the_widths_takes_the_missing_width_and_a_font_without_widths_none() {
        let font = dictionary("<< /FirstChar 65 /LastChar 65 /Widths [500] >>");
        let descriptor = dictionary("<< /MissingWidth 250 >>");
        let stated = Widths::new(&font, &descriptor);
        assert_eq!(stated.get(65), Some(500.0));
        assert_eq!(stated.get(66), Some(250.0));
        assert_eq!(stated.missing(), 250.0);
        let none = Widths::new(&dictionary("<< >>"), &descriptor);
        assert_eq!(none.get(65), None);
        let inverted = Widths::new(
            &dictionary("<< /FirstChar 9 /LastChar 8 /Widths [500] >>"),
            &descriptor,
        );
        assert_eq!(inverted.get(9), None);
        assert_eq!(inverted.stated().count(), 0);
        assert!(inverted.reaches(9) && inverted.reaches(200));
    }

    /// Verifies: REQ-PDF-46. Technique: boundary. Oracle:
    /// specification (codes are bytes). Ported from upstream's
    /// `differences_after_huge_code`.
    #[test]
    fn differences_after_a_code_beyond_a_byte_name_nothing() {
        let font = dictionary("<< /Encoding << /Differences [9223372036854775807 /a /b] >> >>");
        let encoding = SimpleEncoding::new(&font);
        assert_eq!(encoding.glyph_name(255, || None), None);
    }

    /// Verifies: REQ-PDF-39. Technique: decision-table. Oracle:
    /// specification (ISO 32000-2 section 9.6.5.1: differences over the
    /// base encoding over the program's own).
    #[test]
    fn differences_override_the_base_encoding_which_overrides_the_program_s_own() {
        let font = dictionary(
            "<< /Encoding << /BaseEncoding /WinAnsiEncoding /Differences [65 /Alpha /Beta] >> >>",
        );
        let encoding = SimpleEncoding::new(&font);
        assert!(!encoding.is_builtin());
        assert_eq!(encoding.glyph_name(65, || Some("never")), Some("Alpha"));
        assert_eq!(encoding.glyph_name(66, || Some("never")), Some("Beta"));
        assert_eq!(encoding.glyph_name(67, || Some("never")), Some("C"));
        let builtin = SimpleEncoding::new(&dictionary("<< >>"));
        assert!(builtin.is_builtin());
        assert_eq!(builtin.glyph_name(67, || Some("own")), Some("own"));
        let named = SimpleEncoding::new(&dictionary("<< /Encoding /MacRomanEncoding >>"));
        assert_eq!(named.glyph_name(0xDB, || None), Some("currency"));
        let rebased = SimpleEncoding::new(&font).with_builtin_base();
        assert!(rebased.is_builtin());
        assert_eq!(rebased.glyph_name(65, || None), Some("Alpha"));
        assert_eq!(rebased.glyph_name(67, || Some("own")), Some("own"));
    }

    /// Verifies: REQ-PDF-39. Technique: equivalence partitioning (each
    /// base encoding by name, a dictionary without `/Differences`, a
    /// `/Differences` array holding an object neither a code nor a name).
    /// Oracle: specification (ISO 32000-2 Table 112 and section 9.6.5.1:
    /// a `/Differences` entry is a code or a name; Annex D's tables).
    #[test]
    fn every_base_encoding_is_read_by_name_and_differences_pass_over_other_objects() {
        let expert = SimpleEncoding::new(&dictionary(
            "<< /Encoding << /BaseEncoding /MacExpertEncoding >> >>",
        ));
        assert!(!expert.is_builtin());
        assert_eq!(expert.glyph_name(0o141, || None), Some("Asmall"));
        let standard = SimpleEncoding::new(&dictionary("<< /Encoding /StandardEncoding >>"));
        assert_eq!(standard.glyph_name(0o047, || None), Some("quoteright"));
        let mixed = SimpleEncoding::new(&dictionary(
            "<< /Encoding << /Differences [65 /Alpha (not a name) /Beta] >> >>",
        ));
        assert_eq!(mixed.glyph_name(65, || None), Some("Alpha"));
        assert_eq!(mixed.glyph_name(66, || None), Some("Beta"));
    }

    /// Verifies: REQ-PDF-39. Technique: partition. Oracle:
    /// specification (Annex D: code 0 is undefined in every encoding).
    #[test]
    fn code_zero_is_notdef_in_every_base_encoding() {
        for encoding in [
            Encoding::Standard,
            Encoding::MacRoman,
            Encoding::WinAnsi,
            Encoding::MacExpert,
        ] {
            assert_eq!(encoding.map_code(0), Some(".notdef"));
        }
        assert_eq!(Encoding::BuiltIn.map_code(65), None);
        assert_eq!(Encoding::MacExpert.map_code(0x20), Some("space"));
        assert_eq!(Encoding::Standard.map_code(0x41), Some("A"));
    }

    /// Verifies: REQ-PDF-38. Technique: partition. Oracle:
    /// specification (a `ToUnicode` entry of U+0000 is a writer's error,
    /// read as none).
    #[test]
    fn a_to_unicode_entry_of_nul_is_none_and_others_are_kept() {
        let map = CMap::read(
            b"begincmap 1 begincodespacerange <00> <FF> endcodespacerange \
              2 beginbfchar <01> <0000> <02> <0041> endbfchar endcmap",
            &Budget::new(Limits::UNLIMITED),
        )
        .ok();
        assert!(map.is_some());
        assert_eq!(non_nul_to_unicode(map.as_ref(), 1), None);
        assert_eq!(
            non_nul_to_unicode(map.as_ref(), 2),
            Some(BfString::Char('A'))
        );
        assert_eq!(non_nul_to_unicode(None, 2), None);
    }
}
