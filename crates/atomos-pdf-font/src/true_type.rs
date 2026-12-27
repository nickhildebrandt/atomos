// SPDX-License-Identifier: Apache-2.0
//
// From hayro-font's `src/true_type.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); both rules of the cmap tried, in the order the
// Symbolic flag gives, and the diagnostic of a broken program are atomos's
// own.

//! TrueType fonts (ISO 32000-2 section 9.6.3), and OpenType fonts a
//! simple font dictionary names, as viewers accept them (PDFBOX-5463).
//!
//! A code finds its glyph through the program's `cmap` (section 9.6.5.4):
//! a *non-symbolic* font by the code's glyph name, its Unicode value in
//! the Microsoft Unicode subtable (3,1), else its Mac Roman code in the
//! Macintosh subtable (1,0), else the name in the program's `post` table;
//! a *symbolic* font by the code itself in the Microsoft symbol subtable
//! (3,0) -- at 0xF000, 0xF100 or 0xF200 above it -- or the (3,1), (1,0)
//! and (0,0) subtables. Files lie about the Symbolic flag, so where the
//! rule the flag selects finds no glyph, the other rule is tried before
//! `.notdef` is taken.

use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::object::keys::{FONT_DESC, FONT_FILE2, FONT_FILE3};
use atomos_pdf_syntax::object::{Dictionary, Stream};

use crate::cmap::{BfString, CMap};
use crate::descriptor::FontFlags;
use crate::font::{Fonts, GlyphId, Shared};
use crate::glyph_list::{glyph_name_to_unicode, unicode_from_name};
use crate::outline::OutlineSource;
use crate::program::{CmapPlatform, CmapSubtable, Error, FontProgram, ProgramKind};
use crate::simple::{Encoding, SimpleEncoding, Widths, non_nul_to_unicode};
use crate::standard::{StandardFont, Substituted, select_standard_font};
use crate::substitute::Synthesis;
use crate::tables::{glyph_names, mac_os_roman, mac_roman};

/// A TrueType font.
#[derive(Debug)]
pub(crate) struct TrueTypeFont {
    kind: Kind,
    to_unicode: Option<Shared<CMap>>,
}

#[derive(Debug)]
enum Kind {
    Embedded(Embedded),
    Substituted(Substituted),
}

#[derive(Debug)]
struct Embedded {
    program: FontProgram,
    widths: Widths,
    flags: FontFlags,
    encoding: SimpleEncoding,
    code_to_glyph: Box<[GlyphId; 256]>,
    zapf_dingbats: bool,
}

impl TrueTypeFont {
    /// The font `dictionary` describes: its embedded program, or a substitute.
    pub(crate) fn new(dictionary: &Dictionary<'_>, fonts: &Fonts) -> Self {
        let to_unicode = fonts.to_unicode(dictionary);
        let kind = match Embedded::new(dictionary, fonts) {
            Ok(embedded) => Kind::Embedded(embedded),
            Err(broken) => Kind::Substituted(Substituted::new(
                dictionary,
                fonts,
                to_unicode.as_deref(),
                broken,
            )),
        };
        Self { kind, to_unicode }
    }

    /// Where the font's outlines come from.
    pub(crate) fn source(&self) -> OutlineSource {
        match &self.kind {
            Kind::Embedded(font) => OutlineSource::Program(font.program.clone()),
            Kind::Substituted(font) => font.source(),
        }
    }

    /// Whether the font is drawn from a face the document did not embed.
    pub(crate) fn is_substituted(&self) -> bool {
        matches!(self.kind, Kind::Substituted(_))
    }

    /// What its glyphs need beyond their outlines.
    pub(crate) fn synthesis(&self) -> Synthesis {
        match &self.kind {
            Kind::Substituted(font) => font.synthesis(),
            Kind::Embedded(_) => Synthesis::default(),
        }
    }

    /// The horizontal scale that fits `glyph` to the width of `code`.
    pub(crate) fn glyph_stretch(&self, glyph: GlyphId, code: u8) -> f64 {
        match &self.kind {
            Kind::Embedded(_) => 1.0,
            Kind::Substituted(font) => font.glyph_stretch(glyph, code),
        }
    }

    /// The glyph of `code`.
    pub(crate) fn map_code(&self, code: u8) -> GlyphId {
        match &self.kind {
            Kind::Embedded(font) => font.code_to_glyph[usize::from(code)],
            Kind::Substituted(font) => font.map_code(code),
        }
    }

    /// The width of `code`.
    pub(crate) fn glyph_width(&self, code: u8) -> f32 {
        match &self.kind {
            Kind::Embedded(font) => font.glyph_width(code),
            Kind::Substituted(font) => font.glyph_width(code).unwrap_or(0.0),
        }
    }

    /// The text `code` stands for: `ToUnicode`'s, else its glyph name's.
    pub(crate) fn char_code_to_unicode(&self, code: u8) -> Option<BfString> {
        non_nul_to_unicode(self.to_unicode.as_deref(), u32::from(code)).or_else(|| {
            match &self.kind {
                Kind::Embedded(font) => font.char_code_to_unicode(code),
                Kind::Substituted(font) => font.char_code_to_unicode(code),
            }
        })
    }
}

impl Embedded {
    /// The embedded program of `dictionary`: `/FontFile2`, else `/FontFile3`,
    /// as an OpenType program (ISO 32000-2 Table 124); `Err(true)` where
    /// it names one that cannot be read as an SFNT, `Err(false)` where it
    /// names none.
    fn new(dictionary: &Dictionary<'_>, fonts: &Fonts) -> Result<Self, bool> {
        let descriptor = dictionary
            .get::<Dictionary<'_>>(FONT_DESC)
            .unwrap_or_default();
        let stream = descriptor
            .get::<Stream<'_>>(FONT_FILE2)
            .or_else(|| descriptor.get::<Stream<'_>>(FONT_FILE3))
            .ok_or(false)?;
        let program = fonts
            .load(&stream)
            .and_then(|program| {
                (program.kind() == ProgramKind::Sfnt)
                    .then_some(program)
                    .ok_or(Error::NoSfnt)
            })
            .map_err(|error| {
                fonts.said_because(Code::FontProgramBroken, dictionary, error.cause());
                true
            })?;
        let widths = Widths::new(dictionary, &descriptor);
        let mut font = Self {
            program,
            widths,
            flags: FontFlags::of(&descriptor),
            encoding: SimpleEncoding::new(dictionary),
            code_to_glyph: Box::new([GlyphId::NOTDEF; 256]),
            zapf_dingbats: matches!(
                select_standard_font(dictionary, &descriptor),
                Some((StandardFont::ZapfDingbats, _))
            ),
        };
        let subtables = font.program.cmap_subtables();
        let mut table = [GlyphId::NOTDEF; 256];
        for (code, glyph) in (0..=u8::MAX).zip(table.iter_mut()) {
            *glyph = font.lookup_glyph(code, &subtables);
        }
        drop(subtables);
        font.code_to_glyph = Box::new(table);
        Ok(font)
    }

    fn is_non_symbolic(&self) -> bool {
        self.flags.contains(FontFlags::NON_SYMBOLIC)
    }

    /// The glyph name of `code`; without a base encoding,
    /// `StandardEncoding`'s (PDFJS-6410).
    fn code_to_name(&self, code: u8) -> Option<&str> {
        self.encoding
            .glyph_name(code, || None)
            .or_else(|| Encoding::Standard.map_code(code))
    }

    fn glyph_width(&self, code: u8) -> f32 {
        self.widths.get(code).unwrap_or_else(|| {
            self.program
                .advance_width(self.code_to_glyph[usize::from(code)])
                .unwrap_or(0.0)
        })
    }

    fn char_code_to_unicode(&self, code: u8) -> Option<BfString> {
        // A symbolic font selects glyphs by code, so the encoding's names
        // need not match its glyphs: the glyph's own name is asked first.
        if self.encoding.is_builtin()
            && !self.is_non_symbolic()
            && let Some(text) = self
                .program
                .glyph_name(self.code_to_glyph[usize::from(code)])
                .and_then(|name| glyph_name_to_unicode(&name, self.zapf_dingbats))
        {
            return Some(text);
        }
        self.code_to_name(code)
            .and_then(|name| glyph_name_to_unicode(name, self.zapf_dingbats))
    }

    fn lookup_glyph(&self, code: u8, subtables: &[CmapSubtable<'_>]) -> GlyphId {
        // Some files embed an OpenType program with CFF outlines here.
        if self.program.has_cff_outlines() {
            return self
                .code_to_name(code)
                .and_then(|name| self.program.glyph_by_name(name))
                .unwrap_or(GlyphId::NOTDEF);
        }
        let by_name = || self.by_name(code, subtables);
        let by_code = || by_code(code, subtables);
        let glyph = if self.is_non_symbolic() {
            by_name().or_else(by_code)
        } else {
            by_code().or_else(by_name)
        };
        glyph.unwrap_or(GlyphId::NOTDEF)
    }

    /// The non-symbolic rule: the code's glyph name through (3,1), (1,0)
    /// and the program's names.
    fn by_name(&self, code: u8, subtables: &[CmapSubtable<'_>]) -> Option<GlyphId> {
        let name = self.code_to_name(code)?;
        let unicode = match glyph_names::get(name) {
            Some(text) => text.chars().next(),
            None => unicode_from_name(name),
        };
        unicode
            .and_then(|c| find(subtables, CmapPlatform::Windows, 1, u32::from(c)))
            .or_else(|| {
                let mac_code =
                    mac_os_roman::get_inverse(name).or_else(|| mac_roman::get_inverse(name))?;
                find(subtables, CmapPlatform::Macintosh, 0, u32::from(mac_code))
            })
            .or_else(|| self.program.glyph_by_name(name))
            .or_else(|| glyph_number_name(name).map(GlyphId::new))
    }
}

/// The symbolic rule: the code itself through (3,0) or (3,1) -- at the
/// code, or 0xF000, 0xF100 or 0xF200 above it -- or (1,0) and (0,0).
fn by_code(code: u8, subtables: &[CmapSubtable<'_>]) -> Option<GlyphId> {
    subtables.iter().find_map(
        |subtable| match (subtable.platform(), subtable.encoding_id()) {
            (CmapPlatform::Windows, 0 | 1) => [0x0000_u32, 0xF000, 0xF100, 0xF200]
                .into_iter()
                .find_map(|offset| mapped(subtable, u32::from(code) + offset)),
            (CmapPlatform::Macintosh | CmapPlatform::Unicode, 0) => {
                mapped(subtable, u32::from(code))
            }
            _ => None,
        },
    )
}

/// The glyph a subtable gives `code`, where it is not `.notdef`.
fn mapped(subtable: &CmapSubtable<'_>, code: u32) -> Option<GlyphId> {
    subtable.map(code).filter(|glyph| *glyph != GlyphId::NOTDEF)
}

/// The glyph the first subtable of `platform` and `encoding` gives `code`.
fn find(
    subtables: &[CmapSubtable<'_>],
    platform: CmapPlatform,
    encoding: u16,
    code: u32,
) -> Option<GlyphId> {
    subtables
        .iter()
        .filter(|subtable| subtable.platform() == platform && subtable.encoding_id() == encoding)
        .find_map(|subtable| mapped(subtable, code))
}

/// The glyph number a name `g<number>` states in decimal digits alone.
fn glyph_number_name(name: &str) -> Option<u32> {
    let digits = name.strip_prefix('g')?;
    if !digits.bytes().all(|digit| digit.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::glyph_number_name;

    /// Verifies: REQ-PDF-44. Technique: partition. Oracle:
    /// specification (a name `g` and digits names the glyph of that number,
    /// as PDFBox and pdf.js read it).
    #[test]
    fn a_name_of_g_and_digits_names_a_glyph_number_and_others_none() {
        assert_eq!(glyph_number_name("g42"), Some(42));
        assert_eq!(glyph_number_name("g"), None);
        assert_eq!(glyph_number_name("gx"), None);
        assert_eq!(glyph_number_name("a42"), None);
        assert_eq!(glyph_number_name("g+5"), None);
    }
}
