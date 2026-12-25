// SPDX-License-Identifier: Apache-2.0
//
// From hayro-font's `src/glyph_name.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the documentation is atomos's own.

//! A glyph name to the Unicode text it stands for, by the Adobe Glyph List
//! Specification's rules: a name is cut at its first period, split into
//! components at its underscores, and each component is looked up in the
//! glyph list (and TeX's names, and `ZapfDingbats`' own where the font is
//! that one), or read as `uniXXXX...` (code points of four uppercase
//! hexadecimal digits each) or `uXXXX` to `uXXXXXX`.

use crate::cmap::BfString;
use crate::tables::{glyph_names, tex_glyph_names, zapf_dingbats};

/// The text the glyph `name` stands for, if any of its components maps to
/// some; `is_zapf_dingbats` reads `ZapfDingbats`' own names (`a1` to
/// `a191`) first.
pub(crate) fn glyph_name_to_unicode(name: &str, is_zapf_dingbats: bool) -> Option<BfString> {
    let base = name.split('.').next().unwrap_or_default();
    let mut out = String::new();

    for component in base.split('_') {
        if is_zapf_dingbats && let Some(c) = zapf_dingbats::glyph_name_to_unicode(component) {
            out.push(c);
        } else if let Some(unicode_str) =
            glyph_names::get(component).or_else(|| tex_glyph_names::get(component))
        {
            out.push_str(unicode_str);
        } else if let Some(unicode_str) = uni_component(component) {
            out.push_str(&unicode_str);
        } else if let Some(c) = u_component(component) {
            out.push(c);
        }
    }

    BfString::from_string(out)
}

/// The character a name of the form `uniXXXX` or `uXXXX` gives by its
/// hexadecimal digits, of either case, as fonts write them beyond the
/// specification's strict form.
pub(crate) fn unicode_from_name(name: &str) -> Option<char> {
    let hex = name
        .strip_prefix("uni")
        .or_else(|| name.strip_prefix('u'))?;
    if !hex.bytes().all(|digit| digit.is_ascii_hexdigit()) {
        return None;
    }

    char::from_u32(u32::from_str_radix(hex, 16).ok()?)
}

/// The name a standard font draws for `name`: its no-break space as the
/// space, and its soft hyphen as the hyphen.
pub(crate) fn normalized_glyph_name(name: &str) -> &str {
    match name {
        "nbspace" => "space",
        "sfthyphen" => "hyphen",
        _ => name,
    }
}

/// A component `uni` followed by groups of four uppercase hexadecimal
/// digits, each group a code point outside the surrogates.
fn uni_component(component: &str) -> Option<String> {
    let digits = component.strip_prefix("uni")?.as_bytes();

    if digits.is_empty() || digits.len() % 4 != 0 {
        return None;
    }

    digits
        .as_chunks::<4>()
        .0
        .iter()
        .map(|group| char::from_u32(parse_uppercase_hex(group)?))
        .collect()
}

/// A component `u` followed by four to six uppercase hexadecimal digits,
/// one code point outside the surrogates.
fn u_component(component: &str) -> Option<char> {
    let digits = component.strip_prefix('u')?.as_bytes();

    if !(4..=6).contains(&digits.len()) {
        return None;
    }

    char::from_u32(parse_uppercase_hex(digits)?)
}

/// The number `digits` write in uppercase hexadecimal, at most six digits.
fn parse_uppercase_hex(digits: &[u8]) -> Option<u32> {
    digits.iter().try_fold(0_u32, |value, digit| {
        let digit = match digit {
            b'0'..=b'9' => digit - b'0',
            b'A'..=b'F' => digit - b'A' + 10,
            _ => return None,
        };

        Some(value * 16 + u32::from(digit))
    })
}

#[cfg(test)]
mod tests {
    use crate::cmap::BfString;
    use crate::glyph_list::{glyph_name_to_unicode, normalized_glyph_name, unicode_from_name};

    /// The text `name` maps to, as a string.
    fn map(name: &str) -> Option<String> {
        glyph_name_to_unicode(name, false).map(|unicode| match unicode {
            BfString::Char(c) => c.to_string(),
            BfString::String(s) => s,
        })
    }

    /// Verifies: REQ-PDF-38. Technique: partition. Oracle: specification.
    ///
    /// The Adobe Glyph List Specification's own examples (section 2): a
    /// listed name, `uni` groups, a `u` name, a surrogate refused, lower
    /// case refused, a name of components with a suffix, an unknown name.
    /// Ported from upstream's `agl_specification_examples`.
    #[test]
    fn the_glyph_list_specification_s_examples_map_as_it_says() {
        assert_eq!(map("Lcommaaccent").as_deref(), Some("\u{013B}"));
        assert_eq!(map("uni20AC0308").as_deref(), Some("\u{20AC}\u{0308}"));
        assert_eq!(map("u1040C").as_deref(), Some("\u{1040C}"));
        assert_eq!(map("uniD801DC0C"), None);
        assert_eq!(map("uni20ac"), None);
        assert_eq!(
            map("Lcommaaccent_uni20AC0308_u1040C.alternate").as_deref(),
            Some("\u{013B}\u{20AC}\u{0308}\u{1040C}")
        );
        assert_eq!(map("foo"), None);
        assert_eq!(map(".notdef"), None);
    }

    /// Verifies: REQ-PDF-38. Technique: partition. Oracle: specification.
    ///
    /// Components: a listed name of two code points, a suffix cut, a
    /// ligature of three, an unknown component left out, `uni` control
    /// characters, a `u` name too short and one past the last code point,
    /// a `uni` name of no digits and one of digits not in groups of four.
    /// Ported from upstream's `components`.
    #[test]
    fn each_component_of_a_name_maps_by_its_own_form() {
        assert_eq!(map("dalethatafpatah").as_deref(), Some("\u{05D3}\u{05B2}"));
        assert_eq!(map("hyphen.case").as_deref(), Some("-"));
        assert_eq!(map("f_f_l").as_deref(), Some("ffl"));
        assert_eq!(map("f_g102").as_deref(), Some("f"));
        assert_eq!(map("uni000A0020").as_deref(), Some("\n "));
        assert_eq!(map("u41"), None);
        assert_eq!(map("u110000"), None);
        assert_eq!(map("uni"), None);
        assert_eq!(map("uni20AC0"), None);
    }

    /// Verifies: REQ-PDF-38. Technique: partition. Oracle: specification.
    ///
    /// TeX's names are read where the glyph list has none, and
    /// `ZapfDingbats`' own names only for that font.
    #[test]
    fn tex_names_and_zapf_dingbats_names_map_where_they_apply() {
        assert_eq!(map("Digamma").as_deref(), Some("\u{03DD}"));
        assert_eq!(
            glyph_name_to_unicode("a1", true),
            Some(BfString::Char('\u{2701}'))
        );
        assert_eq!(map("a1"), None);
    }

    /// Verifies: REQ-PDF-38. Technique: partition. Oracle: specification.
    ///
    /// A `uni` or `u` name of either case reads its hexadecimal digits; a
    /// name of another form, or past the last code point, reads nothing.
    #[test]
    fn a_unicode_name_of_either_case_gives_its_code_point() {
        assert_eq!(unicode_from_name("uni0041"), Some('A'));
        assert_eq!(unicode_from_name("uni00e9"), Some('\u{00E9}'));
        assert_eq!(unicode_from_name("u1F600"), Some('\u{1F600}'));
        assert_eq!(unicode_from_name("A"), None);
        assert_eq!(unicode_from_name("uniXYZ"), None);
        assert_eq!(unicode_from_name("u+0041"), None);
        assert_eq!(unicode_from_name("u110000"), None);
    }

    /// Verifies: REQ-PDF-40. Technique: partition. Oracle: specification.
    ///
    /// The no-break space and the soft hyphen are drawn as the space and
    /// the hyphen; every other name stays itself.
    #[test]
    fn the_no_break_space_and_soft_hyphen_are_drawn_as_their_plain_forms() {
        assert_eq!(normalized_glyph_name("nbspace"), "space");
        assert_eq!(normalized_glyph_name("sfthyphen"), "hyphen");
        assert_eq!(normalized_glyph_name("A"), "A");
    }
}
