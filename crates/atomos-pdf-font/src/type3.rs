// SPDX-License-Identifier: Apache-2.0
//
// From hayro-font's `src/type3.rs` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the identity a display list is kept under in place of a SipHash-128 key,
// and the procedures in an ordered list in place of an FxHash map, are
// atomos's own.

//! Type 3 fonts (ISO 32000-2 section 9.6.4): glyphs that are content
//! streams, `/CharProcs`, each run by the interpreter within the font's
//! `/Resources` and drawn through `/FontMatrix`.
//!
//! The font layer only finds a code's procedure, by the glyph name its
//! encoding gives; it runs none. The interpreter draws a procedure once
//! into a display list and keeps it in the document's store under the
//! glyph's [`Type3Glyph::identity`] (upstream #1933).

use std::sync::Arc;

use atomos_geometry::Affine;
use atomos_pdf_syntax::object::keys::{CHAR_PROCS, FONT_MATRIX, RESOURCES};
use atomos_pdf_syntax::object::{Dictionary, Stream};

use crate::cmap::{BfString, CMap};
use crate::font::{Fonts, GlyphId, Shared, UNITS_PER_EM};
use crate::glyph_list::glyph_name_to_unicode;
use crate::simple::{SimpleEncoding, Widths, non_nul_to_unicode};

/// A glyph of a Type 3 font: a content stream of the font.
#[derive(Debug, Clone)]
pub struct Type3Glyph<'a> {
    font: Arc<Type3Font<'a>>,
    id: GlyphId,
    code: u32,
}

impl<'a> Type3Glyph<'a> {
    /// The content stream that draws the glyph; none for `.notdef` or a
    /// name `/CharProcs` lacks.
    #[must_use]
    pub fn procedure(&self) -> Option<&Stream<'a>> {
        self.font.glyph_procedure(self.id)
    }

    /// The glyph's font.
    #[must_use]
    pub fn font(&self) -> &Type3Font<'a> {
        &self.font
    }

    /// The text the glyph stands for: `ToUnicode`'s, else its glyph
    /// name's.
    #[must_use]
    pub fn unicode(&self) -> Option<BfString> {
        self.font.char_code_to_unicode(self.code)
    }

    /// The glyph's number in its font: one more than its procedure's place
    /// among the procedures by name; 0 is `.notdef`.
    #[must_use]
    pub fn glyph_id(&self) -> GlyphId {
        self.id
    }

    /// The character code that chose the glyph.
    #[must_use]
    pub fn code(&self) -> u32 {
        self.code
    }

    /// The glyph's advance in units of [`UNITS_PER_EM`] to the em.
    #[must_use]
    pub fn advance_width(&self) -> f32 {
        self.font.glyph_width(self.code)
    }

    /// The identity under which the glyph's display list is kept: its
    /// font's object and its number. None for a font that is no indirect
    /// object, whose lists are not kept.
    #[must_use]
    pub fn identity(&self) -> Option<(u64, u32)> {
        Some((self.font.identity?, self.id.to_u32()))
    }

    /// The glyph `id` of `font`, shown for `code`, as a font hands it out.
    pub(crate) fn new(font: Arc<Type3Font<'a>>, id: GlyphId, code: u32) -> Self {
        Self { font, id, code }
    }
}

/// A Type 3 font.
#[derive(Debug)]
pub struct Type3Font<'a> {
    widths: Widths,
    encoding: SimpleEncoding,
    resources: Option<Dictionary<'a>>,
    procedures: Vec<(String, Stream<'a>)>,
    matrix: Affine,
    to_unicode: Option<Shared<CMap>>,
    identity: Option<u64>,
}

impl<'a> Type3Font<'a> {
    /// The font's matrix, glyph space to text space; `[0.001 0 0 0.001 0
    /// 0]` where the font states none it can use.
    #[must_use]
    pub fn matrix(&self) -> Affine {
        self.matrix
    }

    /// The font's resources, which its procedures are run within.
    #[must_use]
    pub fn resources(&self) -> Option<&Dictionary<'a>> {
        self.resources.as_ref()
    }

    /// The Type 3 font `dictionary` describes: its procedures by glyph name,
    /// matrix, widths, encoding and text, for [`crate::Fonts::read`].
    pub(crate) fn new(dictionary: &Dictionary<'a>, fonts: &Fonts) -> Self {
        let mut procedures = Vec::new();
        let procedures_dictionary = dictionary
            .get::<Dictionary<'_>>(CHAR_PROCS)
            .unwrap_or_default();
        for name in procedures_dictionary.keys() {
            if let Some(procedure) = procedures_dictionary.get::<Stream<'_>>(&*name) {
                procedures.push((name.as_str().to_owned(), procedure));
            }
        }
        // A glyph's number is its procedure's place by name, plus one.
        procedures.sort_by(|(a, _), (b, _)| a.cmp(b));
        procedures.dedup_by(|(a, _), (b, _)| a == b);
        let matrix = dictionary
            .get::<[f64; 6]>(FONT_MATRIX)
            .filter(|coefficients| coefficients.iter().all(|value| value.is_finite()))
            .map_or(Affine::scale(0.001), Affine::new);
        Self {
            widths: Widths::new(dictionary, dictionary),
            encoding: SimpleEncoding::new(dictionary),
            resources: dictionary.get::<Dictionary<'_>>(RESOURCES),
            procedures,
            matrix,
            to_unicode: fonts.to_unicode(dictionary),
            identity: dictionary
                .object_identifier()
                .map(|id| (u64::from(id.number) << 32) | u64::from(id.generation.cast_unsigned())),
        }
    }

    /// The width of `code`, through the font's matrix, in units of
    /// [`UNITS_PER_EM`] to the em.
    pub(crate) fn glyph_width(&self, code: u32) -> f32 {
        let width = u8::try_from(code)
            .ok()
            .and_then(|code| self.widths.explicit(code))
            .unwrap_or(self.widths.missing());
        // The width is in glyph space; the matrix's first coefficient
        // takes it to text space, where an em is one.
        let scaled = f64::from(width) * self.matrix.as_coeffs()[0] * f64::from(UNITS_PER_EM);
        narrow(scaled)
    }

    /// The glyph of `code`: its glyph name's procedure.
    pub(crate) fn map_code(&self, code: u8) -> GlyphId {
        self.code_to_ps_name(code)
            .and_then(|name| {
                let index = self
                    .procedures
                    .binary_search_by(|(procedure, _)| procedure.as_str().cmp(name))
                    .ok()?;
                Some(GlyphId::new(u32::try_from(index).ok()?.checked_add(1)?))
            })
            .unwrap_or(GlyphId::NOTDEF)
    }

    fn glyph_procedure(&self, glyph: GlyphId) -> Option<&Stream<'a>> {
        let index = usize::try_from(glyph.to_u32().checked_sub(1)?).ok()?;
        self.procedures.get(index).map(|(_, procedure)| procedure)
    }

    fn char_code_to_unicode(&self, code: u32) -> Option<BfString> {
        non_nul_to_unicode(self.to_unicode.as_deref(), code).or_else(|| {
            let name = self.code_to_ps_name(u8::try_from(code).ok()?)?;
            glyph_name_to_unicode(name, false)
        })
    }

    fn code_to_ps_name(&self, code: u8) -> Option<&str> {
        self.encoding
            .glyph_name(code, || (code == 0).then_some(".notdef"))
    }
}

/// A width as `f32`, saturating where a hostile matrix makes it larger.
#[expect(
    clippy::cast_possible_truncation,
    reason = "an advance needs no more than f32's precision, and `as` saturates"
)]
fn narrow(value: f64) -> f32 {
    value as f32
}
