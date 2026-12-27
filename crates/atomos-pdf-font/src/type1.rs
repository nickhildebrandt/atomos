// SPDX-License-Identifier: Apache-2.0
//
// From hayro-font's `src/type1.rs` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the diagnostic of a broken program and the substitution's choice are
// atomos's own.

//! Type 1 fonts (ISO 32000-2 section 9.6.2), their multiple-master form
//! (section 9.6.2.3) and Type 1 fonts with a CFF program (`FontFile3`,
//! subtype `Type1C`).
//!
//! A code names a glyph by the encoding's glyph name, looked up in the
//! program by name; where the encoding is the program's own, by the
//! program's encoding directly -- an OpenType program's CFF encoding, not
//! its `cmap`.

use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::object::keys::{FONT_DESC, FONT_FILE, FONT_FILE3};
use atomos_pdf_syntax::object::{Dictionary, Stream};

use crate::cmap::{BfString, CMap};
use crate::font::{Fonts, GlyphId, Shared};
use crate::glyph_list::{glyph_name_to_unicode, normalized_glyph_name};
use crate::outline::OutlineSource;
use crate::program::FontProgram;
use crate::simple::{SimpleEncoding, Widths, non_nul_to_unicode};
use crate::standard::{StandardFont, Substituted, select_standard_font};
use crate::substitute::Synthesis;

/// A Type 1 font.
#[derive(Debug)]
pub(crate) struct Type1Font {
    kind: Kind,
    to_unicode: Option<Shared<CMap>>,
}

#[derive(Debug)]
enum Kind {
    Substituted(Substituted),
    Embedded(Embedded),
}

#[derive(Debug)]
struct Embedded {
    program: FontProgram,
    encoding: SimpleEncoding,
    widths: Widths,
    standard_font: Option<StandardFont>,
}

impl Type1Font {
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

    /// One of the standard 14 by itself.
    pub(crate) fn standard(font: StandardFont) -> Self {
        Self {
            kind: Kind::Substituted(Substituted::standard(font)),
            to_unicode: None,
        }
    }

    /// The glyph of `code`.
    pub(crate) fn map_code(&self, code: u8) -> GlyphId {
        match &self.kind {
            Kind::Substituted(font) => font.map_code(code),
            Kind::Embedded(font) => font.map_code(code),
        }
    }

    /// Where the font's outlines come from.
    pub(crate) fn source(&self) -> OutlineSource {
        match &self.kind {
            Kind::Substituted(font) => font.source(),
            Kind::Embedded(font) => OutlineSource::Program(font.program.clone()),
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
            Kind::Substituted(font) => font.glyph_stretch(glyph, code),
            Kind::Embedded(_) => 1.0,
        }
    }

    /// The width of `code`.
    pub(crate) fn glyph_width(&self, code: u8) -> Option<f32> {
        match &self.kind {
            Kind::Substituted(font) => font.glyph_width(code),
            Kind::Embedded(font) => font.glyph_width(code),
        }
    }

    /// The text `code` stands for: `ToUnicode`'s, else its glyph name's.
    pub(crate) fn char_code_to_unicode(&self, code: u8) -> Option<BfString> {
        non_nul_to_unicode(self.to_unicode.as_deref(), u32::from(code)).or_else(|| {
            match &self.kind {
                Kind::Substituted(font) => font.char_code_to_unicode(code),
                Kind::Embedded(font) => font.char_code_to_unicode(code),
            }
        })
    }
}

impl Embedded {
    /// The embedded program of `dictionary`; `Err(true)` where it names one that
    /// cannot be read, `Err(false)` where it names none.
    fn new(dictionary: &Dictionary<'_>, fonts: &Fonts) -> Result<Self, bool> {
        let descriptor = dictionary.get::<Dictionary<'_>>(FONT_DESC).ok_or(false)?;
        let stream = descriptor
            .get::<Stream<'_>>(FONT_FILE3)
            .or_else(|| descriptor.get::<Stream<'_>>(FONT_FILE))
            .ok_or(false)?;
        let program = fonts.load(&stream).map_err(|error| {
            fonts.said_because(Code::FontProgramBroken, dictionary, error.cause());
            true
        })?;
        let widths = Widths::new(dictionary, &descriptor);
        Ok(Self {
            program,
            encoding: SimpleEncoding::new(dictionary),
            widths,
            standard_font: select_standard_font(dictionary, &descriptor).map(|(font, _)| font),
        })
    }

    fn glyph_by_name(&self, name: &str) -> Option<GlyphId> {
        self.program
            .glyph_by_name(name)
            .or_else(|| self.program.glyph_by_name(normalized_glyph_name(name)))
    }

    fn map_code(&self, code: u8) -> GlyphId {
        match self.encoding.glyph_name(code, || None) {
            Some(name) => self.glyph_by_name(name),
            // The program's own encoding; an OpenType program's CFF
            // encoding, deliberately not its `cmap`.
            None if self.encoding.is_builtin() => self.program.builtin_encoding_glyph(code),
            None => None,
        }
        .unwrap_or(GlyphId::NOTDEF)
    }

    fn code_to_ps_name(&self, code: u8) -> Option<&str> {
        self.encoding
            .glyph_name(code, || self.program.builtin_encoding_glyph_name(code))
    }

    fn glyph_width(&self, code: u8) -> Option<f32> {
        self.widths.get(code).or_else(|| {
            let font = self.standard_font?;
            self.code_to_ps_name(code).and_then(|name| font.width(name))
        })
    }

    fn char_code_to_unicode(&self, code: u8) -> Option<BfString> {
        let zapf_dingbats = self.standard_font == Some(StandardFont::ZapfDingbats);
        self.code_to_ps_name(code)
            .and_then(|name| glyph_name_to_unicode(name, zapf_dingbats))
    }
}
