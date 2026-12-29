// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A run of glyphs: each glyph's outline from its font handle, where it
//! stands, the text it stands for and its box -- so that text extraction,
//! search, selection and accessibility read the same list the page is
//! drawn from (decision 0254 §3).

use std::fmt;
use std::sync::Arc;

use vello_cpu::kurbo::{Affine, BezPath, Rect};

use super::paint::Paint;
use super::stroke::Stroke;

/// A font as paint needs it: a name for its glyphs in the store, and
/// their outlines.
pub trait Font: Send + Sync + fmt::Debug {
    /// The font's identity within its document: the store's glyph
    /// coverage is kept under it, so two fonts of a document have two.
    fn identity(&self) -> u64;

    /// The outline of `glyph` in glyph space, an em one unit tall, or
    /// `None` for a glyph without one.
    fn outline(&self, glyph: u32) -> Option<BezPath>;
}

/// A glyph of a run. A record.
#[derive(Debug, Clone, PartialEq)]
pub struct Glyph {
    /// The glyph's number in its font.
    pub id: u32,
    /// Its glyph space into the list's: size, place and the text matrix.
    pub transform: Affine,
    /// The text it stands for, as the producer read it (`ToUnicode`,
    /// `ActualText`); empty where none is known.
    pub text: Arc<str>,
    /// Its box in the list's space: the advance by the font's height,
    /// for selection and search.
    pub bounds: Rect,
}

/// How a run's glyphs are drawn (ISO 32000-2 §9.3.6's render modes, the
/// clipping modes as a clip item of the outlines).
#[derive(Debug, Clone)]
pub struct Rendering {
    /// What fills the outlines, or none.
    pub fill: Option<Paint>,
    /// The pen, its width in the list's space, and what strokes the
    /// outlines, or none.
    pub stroke: Option<(Stroke, Paint)>,
}

impl Rendering {
    /// Whether the glyphs are drawn at all: invisible text (mode 3) is in
    /// the list for its text and its boxes alone.
    #[must_use]
    pub fn visible(&self) -> bool {
        self.fill.is_some() || self.stroke.is_some()
    }
}

/// A run of glyphs of one font, drawn alike. A record.
#[derive(Debug, Clone)]
pub struct GlyphRun {
    /// Their font.
    pub font: Arc<dyn Font>,
    /// The glyphs, in the order they are shown.
    pub glyphs: Vec<Glyph>,
    /// How they are drawn.
    pub rendering: Rendering,
}

impl GlyphRun {
    /// The bounds of what the run can mark, in the list's space: the
    /// union of its glyphs' outlines -- and of their stroke's reach --
    /// placed; `None` where it marks nothing.
    #[must_use]
    pub fn bounds(&self) -> Option<Rect> {
        if !self.rendering.visible() {
            return None;
        }
        let reach = self
            .rendering
            .stroke
            .as_ref()
            .map_or(0.0, |(stroke, _)| stroke.reach());
        self.glyphs
            .iter()
            .filter_map(|glyph| {
                let outline = self.font.outline(glyph.id)?;
                let bounds = vello_cpu::kurbo::Shape::bounding_box(&outline);
                Some(
                    glyph
                        .transform
                        .transform_rect_bbox(bounds)
                        .inflate(reach, reach),
                )
            })
            .reduce(|all, bounds| all.union(bounds))
    }
}
