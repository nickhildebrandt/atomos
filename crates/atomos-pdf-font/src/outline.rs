// SPDX-License-Identifier: Apache-2.0
//
// From hayro-font's `src/outline.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); shared between threads (`Arc`), the synthesis of a
// substitute and without the font data upstream hands its SVG and PDF
// writers.

//! The fonts whose glyphs are outlines -- Type 1, TrueType and composite
//! -- behind one interface.

use std::sync::Arc;

use atomos_geometry::Vec2;

use crate::cmap::BfString;
use crate::composite::CompositeFont;
use crate::font::{CharacterCode, GlyphId};
use crate::program::FontProgram;
use crate::substitute::Synthesis;
use crate::true_type::TrueTypeFont;
use crate::type1::Type1Font;

/// Where a font's outlines come from.
#[derive(Debug, Clone)]
pub(crate) enum OutlineSource {
    /// A program: embedded, a standard face, or one of the machine's.
    Program(FontProgram),
    /// A standard face that could not be read: no outlines, the
    /// standard font's metrics alone.
    Absent,
}

impl OutlineSource {
    /// The identity of the source in this process.
    pub(crate) fn identity(&self) -> u64 {
        match self {
            Self::Program(program) => program.identity(),
            // Programs count from 1; a missing face is below them.
            Self::Absent => 0,
        }
    }
}

/// A font whose glyphs are outlines.
#[derive(Debug, Clone)]
pub(crate) enum OutlineFont {
    Type1(Arc<Type1Font>),
    TrueType(Arc<TrueTypeFont>),
    Composite(Arc<CompositeFont>),
}

impl OutlineFont {
    /// The glyph of `code`: a simple font's of its one byte, a composite
    /// font's of its CID; what [`crate::Font::map_code`] answers.
    pub(crate) fn map_code(&self, code: CharacterCode) -> GlyphId {
        match self {
            Self::Type1(font) => font.map_code(code.low_byte()),
            Self::TrueType(font) => font.map_code(code.low_byte()),
            Self::Composite(font) => font.map_code(code),
        }
    }

    /// The horizontal scale that fits `glyph` to the width the document
    /// gives `code`, for [`crate::Font::glyph_stretch`].
    pub(crate) fn glyph_stretch(&self, glyph: GlyphId, code: CharacterCode) -> f64 {
        match self {
            Self::Type1(font) => font.glyph_stretch(glyph, code.low_byte()),
            Self::TrueType(font) => font.glyph_stretch(glyph, code.low_byte()),
            Self::Composite(font) => font.glyph_stretch(glyph, code),
        }
    }

    /// How far `code` moves the text position, along x for a simple font
    /// and as its writing mode says for a composite font, for
    /// [`crate::Font::code_advance`].
    pub(crate) fn code_advance(&self, code: CharacterCode) -> Vec2 {
        match self {
            Self::Composite(font) => font.code_advance(code),
            _ => Vec2::new(f64::from(self.advance_width(code).unwrap_or(0.0)), 0.0),
        }
    }

    /// The horizontal width of `code`, where the font states or has one:
    /// what a glyph's own advance is drawn against.
    pub(crate) fn advance_width(&self, code: CharacterCode) -> Option<f32> {
        match self {
            Self::Type1(font) => font.glyph_width(code.low_byte()),
            Self::TrueType(font) => Some(font.glyph_width(code.low_byte())),
            Self::Composite(font) => Some(narrow(font.code_advance(code).x)),
        }
    }

    /// How far a vertical font's glyph of `code` is drawn from the text
    /// position (`/W2`, `/DW2`); none for horizontal writing.
    pub(crate) fn origin_displacement(&self, code: CharacterCode) -> Vec2 {
        match self {
            Self::Composite(font) => font.origin_displacement(code),
            Self::Type1(_) | Self::TrueType(_) => Vec2::default(),
        }
    }

    /// The code at the start of `bytes`: one byte for a simple font, as
    /// its `CMap`'s code space says for a composite font.
    pub(crate) fn read_code(&self, bytes: &[u8]) -> Option<CharacterCode> {
        match self {
            Self::Composite(font) => font.read_code(bytes),
            Self::Type1(_) | Self::TrueType(_) => {
                bytes.first().copied().map(CharacterCode::single_byte)
            }
        }
    }

    /// Whether the font is written horizontally: every simple font, and a
    /// composite font of a horizontal `CMap`.
    pub(crate) fn is_horizontal(&self) -> bool {
        match self {
            Self::Composite(font) => font.is_horizontal(),
            Self::Type1(_) | Self::TrueType(_) => true,
        }
    }

    /// Where the font's outlines come from, for a glyph to draw itself.
    pub(crate) fn source(&self) -> OutlineSource {
        match self {
            Self::Type1(font) => font.source(),
            Self::TrueType(font) => font.source(),
            Self::Composite(font) => OutlineSource::Program(font.program()),
        }
    }

    /// Whether `.notdef` is drawn as nothing: a standard font's is empty,
    /// and its substitute's box is not the document's.
    pub(crate) fn hides_notdef(&self) -> bool {
        match self {
            Self::Type1(font) => font.is_substituted(),
            Self::TrueType(font) => font.is_substituted(),
            Self::Composite(font) => font.is_substituted(),
        }
    }

    /// What a substitute's glyphs need beyond their outlines, for the
    /// display list to apply.
    pub(crate) fn synthesis(&self) -> Synthesis {
        match self {
            Self::Type1(font) => font.synthesis(),
            Self::TrueType(font) => font.synthesis(),
            Self::Composite(font) => font.synthesis(),
        }
    }

    /// The text of `code`, for [`crate::Font::unicode`].
    pub(crate) fn char_code_to_unicode(&self, code: CharacterCode) -> Option<BfString> {
        match self {
            Self::Type1(font) => font.char_code_to_unicode(code.low_byte()),
            Self::TrueType(font) => font.char_code_to_unicode(code.low_byte()),
            Self::Composite(font) => font.char_code_to_unicode(code),
        }
    }
}

/// An advance as `f32`, saturating where a document's width is larger.
#[expect(
    clippy::cast_possible_truncation,
    reason = "an advance needs no more than f32's precision, and the value is clamped to f32's range first"
)]
fn narrow(value: f64) -> f32 {
    // `as` would turn a value past f32's range into an infinity.
    value.clamp(f64::from(f32::MIN), f64::from(f32::MAX)) as f32
}

#[cfg(test)]
mod tests {
    use super::{OutlineSource, narrow};
    use crate::standard::StandardFont;

    /// Verifies: REQ-PDF-45. Technique: partition. Oracle: specification
    /// (the crate's contract: programs count their identities from 1, and
    /// a standard face that could not be read has the identity 0, below
    /// every program's).
    #[test]
    fn a_missing_face_s_identity_lies_below_every_program_s() {
        assert_eq!(OutlineSource::Absent.identity(), 0);
        let program = StandardFont::Courier.program().unwrap();
        assert_eq!(
            OutlineSource::Program(program.clone()).identity(),
            program.identity()
        );
        assert!(program.identity() >= 1);
    }

    /// Verifies: REQ-PDF-46. Technique: boundary. Oracle: specification
    /// (IEEE 754: f32's largest finite values bound an advance; one within
    /// them is kept).
    #[test]
    fn an_advance_past_f32_s_range_saturates_to_its_bounds() {
        assert_eq!(narrow(500.0), 500.0);
        assert_eq!(narrow(1e300), f32::MAX);
        assert_eq!(narrow(-1e300), f32::MIN);
        assert_eq!(narrow(f64::from(f32::MAX)), f32::MAX);
    }
}
