// SPDX-License-Identifier: Apache-2.0
//
// From hayro-font's `src/standard_font.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the faces compiled in and read once a process, the
// choice of a face of the machine's fonts by the script of the font's
// text, the synthesis it asks for and its diagnostic are atomos's own.

//! The standard 14 fonts (ISO 32000-2 section 9.6.2.2), and every simple
//! font a document does not embed.
//!
//! The standard 14 are drawn from PDFium's Foxit faces, compiled into the
//! crate: metric-compatible with Adobe's, the same on every machine,
//! Symbol and ZapfDingbats included (decision 0254 section 5). A font
//! named by a standard font's name, or by a family of it (Arial for
//! Helvetica, Times New Roman for Times), is drawn from that face as it
//! is. Any other font a document does not embed -- or whose embedded
//! program cannot be read -- is drawn from a face of the machine's fonts
//! that covers the script of the font's text and is nearest in style, each
//! glyph fitted to the document's `/Widths`; where the machine has none,
//! from the standard face its flags choose.

use std::sync::OnceLock;

use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::object::keys::{BASE_FONT, FONT_DESC};
use atomos_pdf_syntax::object::{Dictionary, Name};

use crate::cmap::{BfString, CMap};
use crate::descriptor::{Described, strip_subset_prefix, style_from_name_and_descriptor};
use crate::font::{Fonts, GlyphId, stretch_factor};
use crate::glyph_list::{glyph_name_to_unicode, normalized_glyph_name};
use crate::outline::OutlineSource;
use crate::program::FontProgram;
use crate::simple::{SimpleEncoding, Widths};
use crate::substitute::{Script, Synthesis};
use crate::tables::{metrics, standard, symbol, zapf_dingbats};

/// The 14 standard fonts of PDF (ISO 32000-2 section 9.6.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StandardFont {
    /// Helvetica.
    Helvetica,
    /// Helvetica Bold.
    HelveticaBold,
    /// Helvetica Oblique.
    HelveticaOblique,
    /// Helvetica Bold Oblique.
    HelveticaBoldOblique,
    /// Courier.
    Courier,
    /// Courier Bold.
    CourierBold,
    /// Courier Oblique.
    CourierOblique,
    /// Courier Bold Oblique.
    CourierBoldOblique,
    /// Times Roman.
    TimesRoman,
    /// Times Bold.
    TimesBold,
    /// Times Italic.
    TimesItalic,
    /// Times Bold Italic.
    TimesBoldItalic,
    /// ZapfDingbats.
    ZapfDingbats,
    /// Symbol.
    Symbol,
}

/// The faces read, one a standard font, each once a process.
static FACES: [OnceLock<Option<FontProgram>>; 14] = [const { OnceLock::new() }; 14];

impl StandardFont {
    /// The 14, in the order of their declaration.
    pub const ALL: [Self; 14] = [
        Self::Helvetica,
        Self::HelveticaBold,
        Self::HelveticaOblique,
        Self::HelveticaBoldOblique,
        Self::Courier,
        Self::CourierBold,
        Self::CourierOblique,
        Self::CourierBoldOblique,
        Self::TimesRoman,
        Self::TimesBold,
        Self::TimesItalic,
        Self::TimesBoldItalic,
        Self::ZapfDingbats,
        Self::Symbol,
    ];

    /// The font's PostScript name, as a document's `/BaseFont` names it.
    #[must_use]
    pub const fn postscript_name(self) -> &'static str {
        match self {
            Self::Helvetica => "Helvetica",
            Self::HelveticaBold => "Helvetica-Bold",
            Self::HelveticaOblique => "Helvetica-Oblique",
            Self::HelveticaBoldOblique => "Helvetica-BoldOblique",
            Self::Courier => "Courier",
            Self::CourierBold => "Courier-Bold",
            Self::CourierOblique => "Courier-Oblique",
            Self::CourierBoldOblique => "Courier-BoldOblique",
            Self::TimesRoman => "Times-Roman",
            Self::TimesBold => "Times-Bold",
            Self::TimesItalic => "Times-Italic",
            Self::TimesBoldItalic => "Times-BoldItalic",
            Self::ZapfDingbats => "ZapfDingbats",
            Self::Symbol => "Symbol",
        }
    }

    /// The bytes of the Foxit face that draws the font: a bare CFF program
    /// (Adobe's Technical Note #5176) whose file PDFium named `.pfb`,
    /// compiled into the crate (`data/standard/`, under the BSD-3-Clause
    /// licence beside it).
    #[must_use]
    pub const fn face(self) -> &'static [u8] {
        match self {
            Self::Helvetica => include_bytes!("../data/standard/FoxitSans.pfb"),
            Self::HelveticaBold => include_bytes!("../data/standard/FoxitSansBold.pfb"),
            Self::HelveticaOblique => include_bytes!("../data/standard/FoxitSansItalic.pfb"),
            Self::HelveticaBoldOblique => {
                include_bytes!("../data/standard/FoxitSansBoldItalic.pfb")
            }
            Self::Courier => include_bytes!("../data/standard/FoxitFixed.pfb"),
            Self::CourierBold => include_bytes!("../data/standard/FoxitFixedBold.pfb"),
            Self::CourierOblique => include_bytes!("../data/standard/FoxitFixedItalic.pfb"),
            Self::CourierBoldOblique => {
                include_bytes!("../data/standard/FoxitFixedBoldItalic.pfb")
            }
            Self::TimesRoman => include_bytes!("../data/standard/FoxitSerif.pfb"),
            Self::TimesBold => include_bytes!("../data/standard/FoxitSerifBold.pfb"),
            Self::TimesItalic => include_bytes!("../data/standard/FoxitSerifItalic.pfb"),
            Self::TimesBoldItalic => include_bytes!("../data/standard/FoxitSerifBoldItalic.pfb"),
            Self::ZapfDingbats => include_bytes!("../data/standard/FoxitDingbats.pfb"),
            Self::Symbol => include_bytes!("../data/standard/FoxitSymbol.pfb"),
        }
    }

    /// The font's face, read once a process.
    pub(crate) fn program(self) -> Option<FontProgram> {
        FACES[self.index()]
            .get_or_init(|| {
                let face: &'static [u8] = self.face();
                FontProgram::compiled(std::sync::Arc::new(face), 0)
            })
            .clone()
    }

    /// The advance AFM metrics give the glyph `name` (Adobe's Core14),
    /// in units of a thousand to the em; `.notdef` advances 250, as
    /// PDFBox has it.
    pub(crate) fn width(self, name: &str) -> Option<f32> {
        if name == ".notdef" {
            return Some(250.0);
        }
        let name = normalized_glyph_name(name);
        let table = match self {
            Self::Helvetica => &metrics::HELVETICA,
            Self::HelveticaBold => &metrics::HELVETICA_BOLD,
            Self::HelveticaOblique => &metrics::HELVETICA_OBLIQUE,
            Self::HelveticaBoldOblique => &metrics::HELVETICA_BOLD_OBLIQUE,
            Self::Courier => &metrics::COURIER,
            Self::CourierBold => &metrics::COURIER_BOLD,
            Self::CourierOblique => &metrics::COURIER_OBLIQUE,
            Self::CourierBoldOblique => &metrics::COURIER_BOLD_OBLIQUE,
            Self::TimesRoman => &metrics::TIMES_ROMAN,
            Self::TimesBold => &metrics::TIMES_BOLD,
            Self::TimesItalic => &metrics::TIMES_ITALIC,
            Self::TimesBoldItalic => &metrics::TIMES_BOLD_ITALIC,
            Self::ZapfDingbats => &metrics::ZAPF_DINGBATS,
            Self::Symbol => &metrics::SYMBOL,
        };
        table.get(name).copied()
    }

    /// The standard font of `family` in a style.
    pub(crate) fn from_style(family: Family, bold: bool, italic: bool) -> Self {
        match (family, bold, italic) {
            (Family::Helvetica, false, false) => Self::Helvetica,
            (Family::Helvetica, true, false) => Self::HelveticaBold,
            (Family::Helvetica, false, true) => Self::HelveticaOblique,
            (Family::Helvetica, true, true) => Self::HelveticaBoldOblique,
            (Family::Courier, false, false) => Self::Courier,
            (Family::Courier, true, false) => Self::CourierBold,
            (Family::Courier, false, true) => Self::CourierOblique,
            (Family::Courier, true, true) => Self::CourierBoldOblique,
            (Family::Times, false, false) => Self::TimesRoman,
            (Family::Times, true, false) => Self::TimesBold,
            (Family::Times, false, true) => Self::TimesItalic,
            (Family::Times, true, true) => Self::TimesBoldItalic,
        }
    }

    /// Its family; none for the two symbol fonts.
    pub(crate) fn family(self) -> Option<Family> {
        match self {
            Self::Helvetica
            | Self::HelveticaBold
            | Self::HelveticaOblique
            | Self::HelveticaBoldOblique => Some(Family::Helvetica),
            Self::Courier | Self::CourierBold | Self::CourierOblique | Self::CourierBoldOblique => {
                Some(Family::Courier)
            }
            Self::TimesRoman | Self::TimesBold | Self::TimesItalic | Self::TimesBoldItalic => {
                Some(Family::Times)
            }
            Self::Symbol | Self::ZapfDingbats => None,
        }
    }

    /// Whether the font's glyphs are symbols, which no other script's
    /// face draws.
    pub(crate) fn is_symbolic(self) -> bool {
        matches!(self, Self::Symbol | Self::ZapfDingbats)
    }

    /// The glyph name the font's own encoding gives `code`.
    fn code_to_name(self, code: u8) -> Option<&'static str> {
        match self {
            Self::Symbol => symbol::get(code),
            Self::ZapfDingbats => zapf_dingbats::get(code),
            _ => standard::get(code),
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Helvetica => 0,
            Self::HelveticaBold => 1,
            Self::HelveticaOblique => 2,
            Self::HelveticaBoldOblique => 3,
            Self::Courier => 4,
            Self::CourierBold => 5,
            Self::CourierOblique => 6,
            Self::CourierBoldOblique => 7,
            Self::TimesRoman => 8,
            Self::TimesBold => 9,
            Self::TimesItalic => 10,
            Self::TimesBoldItalic => 11,
            Self::ZapfDingbats => 12,
            Self::Symbol => 13,
        }
    }
}

/// The three families of the standard fonts' text faces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Family {
    Helvetica,
    Courier,
    Times,
}

/// How a document's name matched a standard font.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StandardMatch {
    /// By the standard font's own name.
    Exact,
    /// By a family metric-compatible with it: Arial for Helvetica.
    Family,
    /// By a word of the name alone: "Sans", "Serif", "Mono".
    Generic,
}

/// A simple font drawn from a face the document did not embed: a standard
/// face or one of the machine's.
#[derive(Debug)]
pub(crate) struct Substituted {
    base_font: StandardFont,
    program: Option<FontProgram>,
    encoding: SimpleEncoding,
    widths: Widths,
    fitted: bool,
    synthesis: Synthesis,
    code_to_glyph: Box<[GlyphId; 256]>,
}

impl Substituted {
    /// The face for `dictionary`, a simple font that embeds no program it can
    /// use: its standard font where its name is one and that face has a
    /// glyph for each letter its codes show; else a face of the machine's
    /// fonts for the script of the letters the standard face lacks, or of
    /// its text. `broken` says that the font
    /// embeds a program that could not be read: its widths are then the
    /// glyphs' whatever its name.
    pub(crate) fn new(
        dictionary: &Dictionary<'_>,
        fonts: &Fonts,
        to_unicode: Option<&CMap>,
        broken: bool,
    ) -> Self {
        let descriptor = dictionary
            .get::<Dictionary<'_>>(FONT_DESC)
            .unwrap_or_default();
        let widths = Widths::new(dictionary, &descriptor);
        let encoding = SimpleEncoding::new(dictionary);
        let selected = select_standard_font(dictionary, &descriptor);
        let mut described = Described::new(dictionary, &descriptor, widths.stated());
        let pick = selected.map_or_else(|| pick_standard_font(&described), |(font, _)| font);
        let characters = characters(&encoding, &widths, to_unicode, pick);
        let script =
            if let Some((_, kind @ (StandardMatch::Exact | StandardMatch::Family))) = selected {
                // The standard face draws the font where it has a glyph for
                // each letter the font's codes show; else a face of the script
                // of the letters it lacks does.
                let lacked = pick
                    .program()
                    .filter(|_| !pick.is_symbolic())
                    .and_then(|program| {
                        Script::most_common(
                            characters
                                .iter()
                                .copied()
                                .filter(|c| program.char_glyph(*c).is_none()),
                        )
                    });
                let Some(script) = lacked else {
                    let fitted = broken || kind != StandardMatch::Exact;
                    return Self::with_face(
                        dictionary,
                        pick,
                        pick.program(),
                        widths,
                        fitted,
                        Synthesis::default(),
                    );
                };
                script
            } else {
                Script::most_common(characters.iter().copied()).unwrap_or(Script::Latin)
            };
        if selected.is_some() {
            described.style_as(pick);
        }
        fonts.said(Code::FontSubstituted, dictionary);
        if !pick.is_symbolic() {
            let request = described.request(script);
            if let Some(face) = fonts.system().find_covering(&request, &characters)
                && let Some(program) = fonts.system_face(&face, dictionary)
            {
                let synthesis = Synthesis::for_face(&request, &face);
                return Self::with_face(dictionary, pick, Some(program), widths, true, synthesis);
            }
        }
        Self::with_face(
            dictionary,
            pick,
            pick.program(),
            widths,
            true,
            Synthesis::default(),
        )
    }

    /// One of the standard 14 by itself, as `Fonts::standard` gives it.
    pub(crate) fn standard(font: StandardFont) -> Self {
        let dictionary = Dictionary::empty();
        Self::with_face(
            &dictionary,
            font,
            font.program(),
            Widths::none(),
            false,
            Synthesis::default(),
        )
    }

    fn with_face(
        dictionary: &Dictionary<'_>,
        base_font: StandardFont,
        program: Option<FontProgram>,
        widths: Widths,
        fitted: bool,
        synthesis: Synthesis,
    ) -> Self {
        let mut encoding = SimpleEncoding::new(dictionary);
        // PDFJS-16464: a non-embedded symbol font's encoding is its own.
        if base_font.is_symbolic() {
            encoding = encoding.with_builtin_base();
        }
        let mut font = Self {
            base_font,
            program,
            encoding,
            widths,
            fitted,
            synthesis,
            code_to_glyph: Box::new([GlyphId::NOTDEF; 256]),
        };
        let mut table = [GlyphId::NOTDEF; 256];
        for (code, glyph) in (0..=u8::MAX).zip(table.iter_mut()) {
            *glyph = font.lookup_glyph(code);
        }
        font.code_to_glyph = Box::new(table);
        font
    }

    /// Where the font's outlines come from.
    pub(crate) fn source(&self) -> OutlineSource {
        self.program
            .clone()
            .map_or(OutlineSource::Absent, OutlineSource::Program)
    }

    /// The glyph of `code`.
    pub(crate) fn map_code(&self, code: u8) -> GlyphId {
        self.code_to_glyph[usize::from(code)]
    }

    /// What the face's glyphs need beyond their outlines.
    pub(crate) fn synthesis(&self) -> Synthesis {
        self.synthesis
    }

    /// The horizontal scale that fits `glyph` to the width of `code`:
    /// the document's `/Widths` for a substitute, the standard font's own
    /// metrics for a standard font, which viewers keep whatever `/Widths`
    /// says.
    pub(crate) fn glyph_stretch(&self, glyph: GlyphId, code: u8) -> f64 {
        let standard_width = || {
            self.code_to_ps_name(code)
                .and_then(|name| self.base_font.width(name))
        };
        let actual = self
            .program
            .as_ref()
            .and_then(|program| program.advance_width(glyph))
            .or_else(standard_width);
        let expected = if self.fitted {
            self.widths.explicit(code)
        } else {
            standard_width()
        };
        match (expected, actual) {
            (Some(expected), Some(actual)) => stretch_factor(expected, actual),
            _ => 1.0,
        }
    }

    /// The width of `code`: the document's, else the standard font's.
    pub(crate) fn glyph_width(&self, code: u8) -> Option<f32> {
        self.widths.get(code).or_else(|| {
            self.code_to_ps_name(code)
                .and_then(|name| self.base_font.width(name))
        })
    }

    /// The text `code` stands for, by its glyph name.
    pub(crate) fn char_code_to_unicode(&self, code: u8) -> Option<BfString> {
        let zapf_dingbats = self.base_font == StandardFont::ZapfDingbats;
        self.code_to_ps_name(code)
            .and_then(|name| glyph_name_to_unicode(name, zapf_dingbats))
    }

    fn lookup_glyph(&self, code: u8) -> GlyphId {
        let Some(program) = &self.program else {
            return GlyphId::NOTDEF;
        };
        self.code_to_ps_name(code)
            .and_then(|name| {
                program
                    .glyph_by_name(name)
                    .or_else(|| {
                        let text = glyph_name_to_unicode(name, false)?;
                        let c = match text {
                            BfString::Char(c) => c,
                            BfString::String(text) => text.chars().next()?,
                        };
                        program.char_glyph(c)
                    })
                    .or_else(|| program.glyph_by_name(normalized_glyph_name(name)))
            })
            .unwrap_or(GlyphId::NOTDEF)
    }

    fn code_to_ps_name(&self, code: u8) -> Option<&str> {
        self.encoding
            .glyph_name(code, || self.base_font.code_to_name(code))
    }
}

/// The first character of the text of each code the font uses -- the
/// codes `/Widths` reaches and those `/Differences` names -- by
/// `ToUnicode`, else by its glyph name.
fn characters(
    encoding: &SimpleEncoding,
    widths: &Widths,
    to_unicode: Option<&CMap>,
    pick: StandardFont,
) -> Vec<char> {
    (0..=u8::MAX)
        .filter(|code| widths.reaches(*code) || encoding.differs(*code))
        .filter_map(|code| {
            let text = to_unicode
                .and_then(|map| map.lookup_bf_string(u32::from(code)))
                .or_else(|| {
                    encoding
                        .glyph_name(code, || pick.code_to_name(code))
                        .and_then(|name| glyph_name_to_unicode(name, false))
                })?;
            match text {
                BfString::Char(c) => Some(c),
                BfString::String(text) => text.chars().next(),
            }
        })
        .collect()
}

/// The standard font a document's name for its font says, and how well.
pub(crate) fn select_standard_font(
    dictionary: &Dictionary<'_>,
    descriptor: &Dictionary<'_>,
) -> Option<(StandardFont, StandardMatch)> {
    let base_font = dictionary.get::<Name<'_>>(BASE_FONT)?;
    let name = strip_subset_prefix(base_font.as_str());
    if let Some(font) = StandardFont::ALL
        .into_iter()
        .find(|font| font.postscript_name() == name)
    {
        return Some((font, StandardMatch::Exact));
    }
    let lower = name.to_ascii_lowercase();
    let (bold, italic) = style_from_name_and_descriptor(name, descriptor);
    let (family, kind) = if lower.contains("helvetica") {
        (Family::Helvetica, StandardMatch::Exact)
    } else if lower.contains("arial") {
        (Family::Helvetica, StandardMatch::Family)
    } else if lower.contains("courier") {
        (Family::Courier, StandardMatch::Exact)
    } else if lower.contains("mono") {
        (Family::Courier, StandardMatch::Generic)
    } else if lower.contains("sans") {
        (Family::Helvetica, StandardMatch::Generic)
    } else if lower.contains("times") {
        (Family::Times, StandardMatch::Exact)
    } else if lower.contains("serif") {
        (Family::Times, StandardMatch::Generic)
    } else if lower.contains("dingbats") {
        return Some((StandardFont::ZapfDingbats, StandardMatch::Generic));
    } else {
        return None;
    };
    Some((StandardFont::from_style(family, bold, italic), kind))
}

/// The standard font a font's descriptor comes nearest to: Courier for a
/// fixed pitch, Times for serifs, Helvetica otherwise.
pub(crate) fn pick_standard_font(described: &Described) -> StandardFont {
    let family = if described.fixed_pitch {
        Family::Courier
    } else if described.serif {
        Family::Times
    } else {
        Family::Helvetica
    };
    StandardFont::from_style(family, described.bold(), described.italic)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use atomos_budget::{Budget, Limits as BudgetLimits};
    use atomos_pdf_syntax::context::{Context, Limits};
    use atomos_pdf_syntax::object::{Dictionary, FromBytes};

    use super::{
        Family, StandardFont, StandardMatch, Substituted, pick_standard_font, select_standard_font,
    };
    use crate::descriptor::Described;
    use crate::font::{Fonts, GlyphId};
    use crate::outline::OutlineSource;
    use crate::simple::Widths;
    use crate::substitute::{Synthesis, SystemFonts};

    fn dictionary(text: &str) -> Dictionary<'_> {
        Dictionary::from_bytes(text.as_bytes()).unwrap_or_default()
    }

    /// The fonts of a document with no budget limit, on a machine without
    /// faces of its own.
    fn without_machine_faces() -> Fonts {
        Fonts::new(
            Context::new(Budget::new(BudgetLimits::UNLIMITED), Limits::DEFAULT),
            Arc::new(SystemFonts::empty()),
        )
    }

    /// Verifies: REQ-PDF-40. Technique: partition. Oracle: specification
    /// (Adobe's Core14 AFM files: Helvetica's `A` advances 667, Courier's
    /// 600; PDFBox's `.notdef` advance of 250).
    #[test]
    fn a_glyph_advances_as_its_afm_says_and_notdef_250() {
        assert_eq!(StandardFont::Helvetica.width(".notdef"), Some(250.0));
        assert_eq!(StandardFont::Courier.width(".notdef"), Some(250.0));
        assert_eq!(StandardFont::Helvetica.width("A"), Some(667.0));
        assert_eq!(StandardFont::Courier.width("A"), Some(600.0));
        assert_eq!(StandardFont::Helvetica.width("nosuchglyph"), None);
    }

    /// Verifies: REQ-PDF-40. Technique: exhaustive. Oracle: specification
    /// (ISO 32000-2 section 9.6.2.2: each family has a regular, a bold, a
    /// slanted and a bold slanted face, named so).
    #[test]
    fn each_family_and_style_names_the_face_of_both() {
        for family in [Family::Helvetica, Family::Courier, Family::Times] {
            for (bold, italic) in [(false, false), (true, false), (false, true), (true, true)] {
                let font = StandardFont::from_style(family, bold, italic);
                let name = font.postscript_name();
                assert_eq!(font.family(), Some(family), "{name}");
                assert_eq!(name.contains("Bold"), bold, "{name}");
                assert_eq!(
                    name.contains("Oblique") || name.contains("Italic"),
                    italic,
                    "{name}"
                );
            }
        }
    }

    /// Verifies: REQ-PDF-41. Technique: decision-table. Oracle:
    /// specification (decision 0254 section 5: a standard font's own name
    /// or family is a match of the font, a metric-compatible family one of
    /// its family, a word of the name alone a generic one).
    #[test]
    fn a_document_s_name_chooses_the_standard_font_and_says_how_well() {
        let rows = [
            (
                "Helvetica",
                Some((StandardFont::Helvetica, StandardMatch::Exact)),
            ),
            (
                "Helvetica-Narrow",
                Some((StandardFont::Helvetica, StandardMatch::Exact)),
            ),
            (
                "Arial,Bold",
                Some((StandardFont::HelveticaBold, StandardMatch::Family)),
            ),
            (
                "CourierNewPSMT",
                Some((StandardFont::Courier, StandardMatch::Exact)),
            ),
            (
                "DejaVuSansMono",
                Some((StandardFont::Courier, StandardMatch::Generic)),
            ),
            (
                "DejaVuSans",
                Some((StandardFont::Helvetica, StandardMatch::Generic)),
            ),
            (
                "TimesNewRoman,BoldItalic",
                Some((StandardFont::TimesBoldItalic, StandardMatch::Exact)),
            ),
            (
                "LiberationSerif",
                Some((StandardFont::TimesRoman, StandardMatch::Generic)),
            ),
            (
                "ITCDingbats",
                Some((StandardFont::ZapfDingbats, StandardMatch::Generic)),
            ),
            ("Garamond", None),
        ];
        for (name, chosen) in rows {
            let text = format!("<< /BaseFont /{name} >>");
            let font = dictionary(&text);
            assert_eq!(
                select_standard_font(&font, &Dictionary::empty()),
                chosen,
                "{name}"
            );
        }
        assert_eq!(
            select_standard_font(&Dictionary::empty(), &Dictionary::empty()),
            None
        );
    }

    /// Verifies: REQ-PDF-41. Technique: partition. Oracle: specification
    /// (ISO 32000-2 Table 121: `FixedPitch` is flag 1, `Serif` flag 2; a
    /// fixed pitch is Courier's, serifs are Times's).
    #[test]
    fn a_descriptor_s_flags_pick_the_nearest_standard_font() {
        let rows = [
            ("<< /Flags 1 >>", StandardFont::Courier),
            ("<< /Flags 3 >>", StandardFont::Courier),
            ("<< /Flags 2 >>", StandardFont::TimesRoman),
            ("<< /Flags 32 >>", StandardFont::Helvetica),
        ];
        for (flags, font) in rows {
            let described =
                Described::new(&Dictionary::empty(), &dictionary(flags), [600.0, 600.0]);
            assert_eq!(pick_standard_font(&described), font, "{flags}");
        }
    }

    /// Verifies: REQ-PDF-41. Technique: partition. Oracle: specification
    /// (decision 0254 section 5: where the machine has no face for the
    /// script, the standard face the flags choose draws the font, each glyph
    /// as it is where the document states no width for it).
    #[test]
    fn a_font_the_machine_has_no_face_for_is_drawn_by_its_standard_face() {
        let font = dictionary("<< /BaseFont /Garamond >>");
        let substituted = Substituted::new(&font, &without_machine_faces(), None, false);
        assert_eq!(substituted.base_font, StandardFont::Helvetica);
        assert!(substituted.fitted);
        assert!(substituted.synthesis().is_none());
        assert!(matches!(substituted.source(), OutlineSource::Program(_)));
        let program = StandardFont::Helvetica.program().unwrap();
        let glyph = substituted.map_code(b'A');
        assert_eq!(Some(glyph), program.glyph_by_name("A"));
        assert!((substituted.glyph_stretch(glyph, b'A') - 1.0).abs() < f64::EPSILON);
    }

    /// Verifies: REQ-PDF-41. Technique: partition. Oracle: specification
    /// (decision 0254 section 5: symbols are drawn by the standard symbol
    /// face, which no script's face replaces; ISO 32000-2 Table D.6 gives
    /// `ZapfDingbats` code 0x21 the glyph `a1`).
    #[test]
    fn a_font_named_for_dingbats_is_drawn_by_the_standard_dingbats_face() {
        let font = dictionary("<< /BaseFont /ITCDingbats >>");
        let substituted = Substituted::new(&font, &without_machine_faces(), None, false);
        assert_eq!(substituted.base_font, StandardFont::ZapfDingbats);
        assert!(substituted.fitted);
        let program = StandardFont::ZapfDingbats.program().unwrap();
        let glyph = substituted.map_code(0x21);
        assert_ne!(glyph, GlyphId::NOTDEF);
        assert_eq!(Some(glyph), program.glyph_by_name("a1"));
    }

    /// Verifies: REQ-PDF-40. Technique: partition. Oracle: specification
    /// (a face that could not be read draws no glyph: every code is
    /// `.notdef`, and the outlines are absent).
    #[test]
    fn a_face_that_could_not_be_read_maps_every_code_to_notdef() {
        let font = Substituted::with_face(
            &Dictionary::empty(),
            StandardFont::Helvetica,
            None,
            Widths::none(),
            false,
            Synthesis::default(),
        );
        assert!(matches!(font.source(), OutlineSource::Absent));
        for code in 0..=u8::MAX {
            assert_eq!(font.map_code(code), GlyphId::NOTDEF, "{code}");
        }
    }

    /// Verifies: REQ-PDF-39. Technique: partition. Oracle: specification
    /// (the Adobe Glyph List specification section 2: a name of components
    /// joined by underscores is the text of its components, `f_i` "fi"; a
    /// face without that glyph draws the text's first letter).
    #[test]
    fn a_ligature_name_the_face_lacks_draws_its_first_letter() {
        let font = dictionary("<< /Encoding << /Differences [65 /f_i] >> >>");
        let program = StandardFont::Helvetica.program();
        let substituted = Substituted::with_face(
            &font,
            StandardFont::Helvetica,
            program.clone(),
            Widths::none(),
            false,
            Synthesis::default(),
        );
        let program = program.unwrap();
        assert_eq!(program.glyph_by_name("f_i"), None);
        let f = program.char_glyph('f').unwrap();
        assert_eq!(substituted.map_code(65), f);
    }

    /// Verifies: REQ-PDF-40. Technique: exhaustive. Oracle: specification
    /// (ISO 32000-2 section 9.6.2.2: the standard 14 are four faces each
    /// of Times, Helvetica and Courier, and Symbol and `ZapfDingbats`).
    #[test]
    fn each_standard_font_belongs_to_the_family_its_name_says() {
        for font in StandardFont::ALL {
            let name = font.postscript_name();
            let family = if name.starts_with("Times") {
                Some(Family::Times)
            } else if name.starts_with("Helvetica") {
                Some(Family::Helvetica)
            } else if name.starts_with("Courier") {
                Some(Family::Courier)
            } else {
                None
            };
            assert_eq!(font.family(), family, "{name}");
            assert_eq!(font.is_symbolic(), family.is_none(), "{name}");
        }
    }
}
