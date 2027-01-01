// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-font`: `hayro-font/src/query.rs`,
//! `hayro-font/src/standard_font.rs`; the request to the machine's fonts that
//! the query becomes, with the document's names and the script, is atomos's
//! own.
//!
//! What a font descriptor (ISO 32000-2 section 9.8) says of the font a
//! document did not embed: its flags, weight, slant and names, read into
//! the request that chooses its substitute.

use atomos_pdf_syntax::object::keys::{
    BASE_FONT, FLAGS, FONT_FAMILY, FONT_NAME, FONT_WEIGHT, ITALIC_ANGLE,
};
use atomos_pdf_syntax::object::{Dictionary, Name};
use bitflags::bitflags;

use crate::standard::{Family, StandardFont};
use crate::substitute::{Request, Script};

bitflags! {
    /// A font descriptor's `/Flags` (ISO 32000-2 Table 121).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct FontFlags: u32 {
        /// All glyphs have the same width.
        const FIXED_PITCH = 1 << 0;
        /// Glyphs have serifs.
        const SERIF = 1 << 1;
        /// The font has glyphs outside the standard Latin character set.
        const SYMBOLIC = 1 << 2;
        /// Glyphs resemble cursive handwriting.
        const SCRIPT = 1 << 3;
        /// The font uses the standard Latin character set or a subset.
        const NON_SYMBOLIC = 1 << 5;
        /// Glyphs have dominant vertical strokes that are slanted.
        const ITALIC = 1 << 6;
        /// The font has no lowercase letters.
        const ALL_CAP = 1 << 16;
        /// Lowercase letters are small capitals.
        const SMALL_CAP = 1 << 17;
        /// Bold glyphs are painted with extra pixels at small sizes.
        const FORCE_BOLD = 1 << 18;
    }
}

impl FontFlags {
    /// The flags `descriptor` states; none where it states none.
    pub(crate) fn of(descriptor: &Dictionary<'_>) -> Self {
        descriptor
            .get::<u32>(FLAGS)
            .map_or(Self::empty(), Self::from_bits_truncate)
    }
}

/// What a document says of a font it did not embed, read once.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Described {
    /// The font's `/BaseFont`, without a subset's prefix.
    pub(crate) postscript_name: Option<String>,
    /// The descriptor's `/FontName`, without a subset's prefix.
    pub(crate) font_name: Option<String>,
    /// The descriptor's `/FontFamily`.
    pub(crate) family: Option<String>,
    /// The weight, 100 to 900: the descriptor's `/FontWeight`, else 400;
    /// at least 700 where the name or the flags say bold.
    pub(crate) weight: u16,
    /// Whether its glyphs share one advance: the flag, where the widths
    /// do not contradict it.
    pub(crate) fixed_pitch: bool,
    /// Whether its glyphs have serifs.
    pub(crate) serif: bool,
    /// Whether it is italic or oblique: by the flag, a non-zero
    /// `/ItalicAngle` or its name.
    pub(crate) italic: bool,
}

impl Described {
    /// What `dictionary` and its `descriptor` say, the font's widths judging
    /// its fixed pitch: some files set the flag on proportional fonts.
    pub(crate) fn new(
        dictionary: &Dictionary<'_>,
        descriptor: &Dictionary<'_>,
        widths: impl IntoIterator<Item = f32>,
    ) -> Self {
        let postscript_name = dictionary
            .get::<Name<'_>>(BASE_FONT)
            .map(|name| strip_subset_prefix(name.as_str()).to_owned());
        let flags = FontFlags::of(descriptor);
        let (bold, italic) =
            style_from_name_and_descriptor(postscript_name.as_deref().unwrap_or(""), descriptor);
        let stated = descriptor
            .get::<u32>(FONT_WEIGHT)
            .and_then(|weight| u16::try_from(weight.clamp(100, 900)).ok())
            .unwrap_or(400);
        let weight = if bold || flags.contains(FontFlags::FORCE_BOLD) {
            stated.max(700)
        } else {
            stated
        };
        Self {
            font_name: descriptor
                .get::<Name<'_>>(FONT_NAME)
                .map(|name| strip_subset_prefix(name.as_str()).to_owned()),
            family: descriptor
                .get::<Name<'_>>(FONT_FAMILY)
                .map(|name| name.as_str().to_owned()),
            weight,
            fixed_pitch: flags.contains(FontFlags::FIXED_PITCH) && has_uniform_widths(widths),
            serif: flags.contains(FontFlags::SERIF),
            italic: italic || flags.contains(FontFlags::ITALIC),
            postscript_name,
        }
    }

    /// Whether it is bold: semibold and heavier.
    pub(crate) fn bold(&self) -> bool {
        self.weight >= 600
    }

    /// The design of `font`'s family taken over, as a name that says the
    /// family overrides the flags: Times has serifs, Courier one advance,
    /// Helvetica neither.
    pub(crate) fn style_as(&mut self, font: StandardFont) {
        if let Some(family) = font.family() {
            self.serif = family == Family::Times;
            self.fixed_pitch = family == Family::Courier;
        }
    }

    /// The request to the machine's fonts for this font's glyphs of
    /// `script`.
    pub(crate) fn request(&self, script: Script) -> Request {
        let names = [&self.postscript_name, &self.font_name, &self.family]
            .into_iter()
            .flatten()
            .cloned()
            .collect();
        Request {
            script,
            serif: self.serif,
            monospace: self.fixed_pitch,
            weight: self.weight,
            italic: self.italic,
            names,
        }
    }
}

/// Whether a name and a descriptor say bold, and italic.
pub(crate) fn style_from_name_and_descriptor(
    name: &str,
    descriptor: &Dictionary<'_>,
) -> (bool, bool) {
    let lower = name.to_ascii_lowercase();
    let bold = descriptor
        .get::<u32>(FONT_WEIGHT)
        .is_some_and(|weight| weight >= 700)
        || ["bold", "demi", "black", "heavy"]
            .iter()
            .any(|weight| lower.contains(weight));
    let italic = descriptor
        .get::<f32>(ITALIC_ANGLE)
        .is_some_and(|angle| angle != 0.0)
        || lower.contains("italic")
        || lower.contains("oblique");
    (bold, italic)
}

/// A font's name without the six capital letters and `+` a subset's name
/// begins with (ISO 32000-2 section 9.9.2).
pub(crate) fn strip_subset_prefix(name: &str) -> &str {
    match name.split_once('+') {
        Some((prefix, rest))
            if prefix.len() == 6 && prefix.bytes().all(|byte| byte.is_ascii_uppercase()) =>
        {
            rest
        }
        _ => name,
    }
}

/// Whether every non-zero width is the same.
fn has_uniform_widths(widths: impl IntoIterator<Item = f32>) -> bool {
    let mut widths = widths.into_iter().filter(|width| *width != 0.0);
    let first = widths.next();
    widths.all(|width| Some(width) == first)
}

#[cfg(test)]
mod tests {
    use atomos_pdf_syntax::object::{self, Dictionary, Object};

    use super::{Described, FontFlags, strip_subset_prefix};
    use crate::standard::StandardFont;
    use crate::substitute::Script;

    /// Verifies: REQ-PDF-42. Technique: decision-table. Oracle:
    /// specification (a name that says a standard family decides the
    /// design over the flags; a symbol font's name decides none).
    #[test]
    fn a_standard_family_s_design_overrides_the_flags() {
        let flags = dictionary("<< /Flags 3 >>");
        let rows = [
            (StandardFont::TimesBold, true, false),
            (StandardFont::CourierOblique, false, true),
            (StandardFont::Helvetica, false, false),
            (StandardFont::Symbol, true, true),
        ];
        for (font, serif, fixed_pitch) in rows {
            let mut described = Described::new(&dictionary("<< >>"), &flags, [600.0, 600.0]);
            assert!(described.serif && described.fixed_pitch);
            described.style_as(font);
            assert_eq!(
                (described.serif, described.fixed_pitch),
                (serif, fixed_pitch),
                "{font:?}"
            );
        }
    }

    fn dictionary(text: &str) -> Dictionary<'_> {
        object::read(text.as_bytes())
            .ok()
            .and_then(Object::cast)
            .unwrap_or_default()
    }

    /// Verifies: REQ-PDF-42. Technique: partition. Oracle:
    /// specification (ISO 32000-2 section 9.9.2, a subset's tag is six
    /// capitals and a plus).
    #[test]
    fn a_subset_prefix_is_six_capitals_and_a_plus_and_nothing_else_is_one() {
        assert_eq!(strip_subset_prefix("ABCDEF+Garamond"), "Garamond");
        assert_eq!(strip_subset_prefix("Garamond"), "Garamond");
        assert_eq!(strip_subset_prefix("ABCDE+Garamond"), "ABCDE+Garamond");
        assert_eq!(strip_subset_prefix("abcdef+Garamond"), "abcdef+Garamond");
    }

    /// Verifies: REQ-PDF-42. Technique: decision-table. Oracle:
    /// specification (ISO 32000-2 Tables 120 and 121).
    #[test]
    fn a_descriptor_s_flags_weight_slant_and_names_make_the_request() {
        let font = dictionary("<< /BaseFont /ABCDEF+Minion-BoldItalic >>");
        let descriptor = dictionary(
            "<< /Flags 99 /FontName /ABCDEF+Minion-BoldItalic /FontFamily (Minion) \
             /ItalicAngle -12 >>",
        );
        let described = Described::new(&font, &descriptor, [500.0, 500.0, 0.0]);
        assert!(described.fixed_pitch && described.serif && described.italic && described.bold());
        assert_eq!(described.weight, 700);
        let request = described.request(Script::Greek);
        assert_eq!(request.script, Script::Greek);
        assert_eq!(request.names, ["Minion-BoldItalic", "Minion-BoldItalic"]);
        assert!(request.monospace && request.serif && request.italic);
        assert_eq!(request.weight, 700);
    }

    /// Verifies: REQ-PDF-42. Technique: boundary. Oracle:
    /// specification (a fixed pitch the widths contradict is not one; the
    /// weight is held to 100..=900).
    #[test]
    fn widths_that_differ_overrule_the_fixed_pitch_flag_and_a_weight_is_bounded() {
        let font = dictionary("<< /BaseFont /Plain >>");
        let descriptor = dictionary("<< /Flags 1 /FontWeight 2000 >>");
        let described = Described::new(&font, &descriptor, [500.0, 600.0]);
        assert!(!described.fixed_pitch);
        assert_eq!(described.weight, 900);
        assert!(described.bold());
        let light = Described::new(&font, &dictionary("<< /FontWeight 1 >>"), []);
        assert_eq!(light.weight, 100);
        assert!(!light.bold() && !light.italic);
        assert_eq!(FontFlags::of(&dictionary("<< >>")), FontFlags::empty());
    }
}
