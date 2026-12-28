// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's `interpret::state` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the state's pen and colours in `atomos-paint`'s terms
// and its bytes counted for the document's budget are atomos's own.

//! The graphics state (ISO 32000-2 section 8.4): what `q` saves and `Q`
//! restores -- the current transformation matrix, the colours and their
//! spaces, the pen, the text state, the transparency parameters.

use std::sync::Arc;

use atomos_paint::kurbo::Affine;
use atomos_paint::list::paint::Paint;
use atomos_paint::list::stroke::{Cap, Join, Stroke};
use atomos_paint::list::{Blend, SoftMask};

use crate::colour::Space;
use crate::text::TextState;

/// What a painting operator paints with: a space and a colour of it, or a
/// pattern of the `Pattern` space.
#[derive(Debug, Clone)]
pub(crate) struct Painting {
    /// The colour space.
    pub(crate) space: Space,
    /// The colour, held from nought to one over the space's ranges; an
    /// uncoloured pattern's colour in its underlying space.
    pub(crate) colour: Arc<[f32]>,
    /// The pattern's paint, for the `Pattern` space: made when `scn`
    /// named it, in the pattern space its stream's default space then
    /// gave (section 8.7.3.1); none where it could not be made.
    pub(crate) pattern: Option<Paint>,
    /// The constant alpha (`/CA` or `/ca`, section 11.6.4.4).
    pub(crate) alpha: f32,
    /// Whether the colour is the one a Type 3 glyph inherits from the
    /// text that shows it: what it paints is the glyph list's mark of the
    /// shower's colour, which the list takes where it is placed.
    pub(crate) inherited: bool,
}

impl Painting {
    /// `DeviceGray`'s black, opaque: the initial colour of both.
    pub(crate) fn black() -> Self {
        Self {
            space: Space::grey(),
            colour: Arc::from([0.0]),
            pattern: None,
            alpha: 1.0,
            inherited: false,
        }
    }

    /// The space `space`, at its initial colour.
    pub(crate) fn set_space(&mut self, space: Space) {
        self.colour = space.initial();
        self.pattern = None;
        self.space = space;
        self.inherited = false;
    }
}

/// The parameters of the graphics state. No `Debug`: its font is the font
/// layer's, which has none.
#[derive(Clone)]
pub(crate) struct GraphicsState<'a> {
    /// The current transformation matrix: user space into the list's.
    pub(crate) ctm: Affine,
    /// What fills paint with.
    pub(crate) fill: Painting,
    /// What strokes paint with.
    pub(crate) stroke: Painting,
    /// The pen.
    pub(crate) pen: Stroke,
    /// The text state.
    pub(crate) text: TextState<'a>,
    /// The blend mode (`/BM`, section 11.3.5).
    pub(crate) blend: Blend,
    /// The soft mask (`/SMask`, section 11.6.5.2), made in the list's
    /// space when it was set.
    pub(crate) mask: Option<SoftMask>,
}

impl GraphicsState<'_> {
    /// The initial graphics state (section 8.4.1, Table 51), its matrix
    /// `ctm`.
    pub(crate) fn new(ctm: Affine) -> Self {
        Self {
            ctm,
            fill: Painting::black(),
            stroke: Painting::black(),
            pen: Stroke {
                width: 1.0,
                join: Join::Miter,
                cap: Cap::Butt,
                miter_limit: 10.0,
                dash: None,
            },
            text: TextState::default(),
            blend: Blend::Normal,
            mask: None,
        }
    }

    /// The bytes a saved state is reserved as: its record, the dash it
    /// holds and its colours.
    pub(crate) fn bytes(&self) -> u64 {
        let dash = self
            .pen
            .dash
            .as_ref()
            .map_or(0, |(lengths, _)| lengths.len());
        let colours = self.fill.colour.len() + self.stroke.colour.len();
        (core::mem::size_of::<Self>() + (dash + colours) * 8) as u64
    }
}

/// The blend mode `name` names (section 11.3.5, Tables 134 and 135); an
/// unknown one is none, which the caller reads as the next of an array
/// or `Normal` (section 11.6.3).
pub(crate) fn blend(name: &[u8]) -> Option<Blend> {
    Some(match name {
        b"Normal" | b"Compatible" => Blend::Normal,
        b"Multiply" => Blend::Multiply,
        b"Screen" => Blend::Screen,
        b"Overlay" => Blend::Overlay,
        b"Darken" => Blend::Darken,
        b"Lighten" => Blend::Lighten,
        b"ColorDodge" => Blend::ColourDodge,
        b"ColorBurn" => Blend::ColourBurn,
        b"HardLight" => Blend::HardLight,
        b"SoftLight" => Blend::SoftLight,
        b"Difference" => Blend::Difference,
        b"Exclusion" => Blend::Exclusion,
        b"Hue" => Blend::Hue,
        b"Saturation" => Blend::Saturation,
        b"Color" => Blend::Colour,
        b"Luminosity" => Blend::Luminosity,
        _ => return None,
    })
}

/// The line cap `value` names (section 8.4.3.3); another is none.
pub(crate) fn cap(value: i64) -> Option<Cap> {
    match value {
        0 => Some(Cap::Butt),
        1 => Some(Cap::Round),
        2 => Some(Cap::Square),
        _ => None,
    }
}

/// The line join `value` names (section 8.4.3.4); another is none.
pub(crate) fn join(value: i64) -> Option<Join> {
    match value {
        0 => Some(Join::Miter),
        1 => Some(Join::Round),
        2 => Some(Join::Bevel),
        _ => None,
    }
}

/// A dash (section 8.4.3.6): its lengths and phase; `None` for a solid
/// line -- no lengths, or lengths that are all nought or one negative,
/// which section 8.4.3.6 does not allow and readers draw solid.
pub(crate) fn dash(lengths: Vec<f64>, phase: f64) -> Option<(Vec<f64>, f64)> {
    let drawable = !lengths.is_empty()
        && lengths
            .iter()
            .all(|length| *length >= 0.0 && length.is_finite())
        && lengths.iter().any(|length| *length > 0.0)
        && phase.is_finite();
    drawable.then_some((lengths, phase))
}
