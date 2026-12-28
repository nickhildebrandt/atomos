// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A bold or an italic a substitute face lacks, made from its regular
//! outlines: a stroke around each outline for the weight, a shear for the
//! slant (the idea of hellbox's PDF renderer; the numbers are FreeType's).
//!
//! The font layer only says how much; the display list draws it, so that a
//! synthesised glyph is one item with its provenance like any other
//! (decision 0254 section 3).

use crate::substitute::{Face, Request};

/// The stroke width, in glyph units of a thousand to the em, that takes a
/// face three hundred weight steps heavier -- regular (400) to bold
/// (700): an em over 24, the strength FreeType's `FT_GlyphSlot_Embolden`
/// thickens an outline by. A stroke of a width adds half of it on either
/// side of the outline's edge, so the stem grows by the width, as
/// FreeType's does.
pub const EMBOLDENING_PER_300: f32 = 1000.0 / 24.0;

/// The horizontal shear of a synthesised oblique, `x += shear * y`:
/// tan 12 degrees, the slant FreeType's `FT_GlyphSlot_Oblique` applies
/// (`0x0366A` in 16.16 fixed point), near the 10 to 12 degrees most
/// designed obliques lean.
pub const OBLIQUE_SHEAR: f32 = 0.212_557;

/// The weight at and above which a request is bold (`SemiBold`, 600, as
/// CSS and the `OS/2` table count).
const BOLD: u16 = 600;

/// What the display list adds to a substitute face's outlines to draw the
/// style a document asked for: nothing where the face has that style.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Synthesis {
    /// The width of the stroke drawn around each outline in the fill's
    /// paint, in glyph units of a thousand to the em; `0.0` for none.
    pub embolden: f32,
    /// The horizontal shear of each outline about its origin, in glyph
    /// space `x += shear * y`; `0.0` for none.
    pub shear: f32,
}

impl Synthesis {
    /// What `face` lacks of what `request` asks for: a stroke where the
    /// request is bold (600 or more) and the face is not, as wide as the
    /// weights lie apart ([`EMBOLDENING_PER_300`] for each three hundred);
    /// a shear of [`OBLIQUE_SHEAR`] where the request is italic and the
    /// face upright.
    #[must_use]
    pub fn for_face(request: &Request, face: &Face) -> Self {
        let embolden = if request.weight >= BOLD && face.weight < BOLD {
            f32::from(request.weight.saturating_sub(face.weight)) * EMBOLDENING_PER_300 / 300.0
        } else {
            0.0
        };
        let shear = if request.italic && !face.italic {
            OBLIQUE_SHEAR
        } else {
            0.0
        };
        Self { embolden, shear }
    }

    /// Whether nothing is to be added.
    #[must_use]
    pub fn is_none(&self) -> bool {
        self.embolden == 0.0 && self.shear == 0.0
    }
}
