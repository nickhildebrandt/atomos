// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's `interpret::text` and the text state of
// `interpret::state` at upstream commit abc33a272 by Laurenz Stampfl and
// the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md); the glyph
// runs made items of the one display list with each glyph's text and box,
// and a font's outlines handed to the list by a handle that outlives the
// document's borrow, are atomos's own.

//! Text (ISO 32000-2 clause 9): the text state, the text and line
//! matrices, and the glyphs a string shows, each with the text it stands
//! for and its box, so that text extraction, search, selection and
//! accessibility read the list a page is drawn from (decision 0254
//! section 3).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use atomos_paint::kurbo::{Affine, BezPath, Rect, Shape as _, Vec2};
use atomos_paint::list::glyph::{Font as GlyphFont, Glyph};
use atomos_pdf_font::cmap::BfString;
use atomos_pdf_font::{CharacterCode, Font, FontGlyph, OutlineGlyph, Type3Glyph, UNITS_PER_EM};

/// A text rendering mode (section 9.3.6, Table 104).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum RenderMode {
    /// 0: fill.
    #[default]
    Fill,
    /// 1: stroke.
    Stroke,
    /// 2: fill, then stroke.
    FillStroke,
    /// 3: neither: invisible.
    Invisible,
    /// 4: fill, and add to the clip.
    FillClip,
    /// 5: stroke, and add to the clip.
    StrokeClip,
    /// 6: fill, stroke, and add to the clip.
    FillStrokeClip,
    /// 7: add to the clip only.
    Clip,
}

impl RenderMode {
    /// The mode `value` names; another value is fill, as readers draw it.
    pub(crate) fn from_value(value: i64) -> Self {
        match value {
            1 => Self::Stroke,
            2 => Self::FillStroke,
            3 => Self::Invisible,
            4 => Self::FillClip,
            5 => Self::StrokeClip,
            6 => Self::FillStrokeClip,
            7 => Self::Clip,
            _ => Self::Fill,
        }
    }

    /// Whether the glyphs are filled.
    pub(crate) fn fills(self) -> bool {
        matches!(
            self,
            Self::Fill | Self::FillStroke | Self::FillClip | Self::FillStrokeClip
        )
    }

    /// Whether the glyphs are stroked.
    pub(crate) fn strokes(self) -> bool {
        matches!(
            self,
            Self::Stroke | Self::FillStroke | Self::StrokeClip | Self::FillStrokeClip
        )
    }

    /// Whether the glyphs are added to the clip at `ET`.
    pub(crate) fn clips(self) -> bool {
        matches!(
            self,
            Self::FillClip | Self::StrokeClip | Self::FillStrokeClip | Self::Clip
        )
    }
}

/// The font of the text state: the font, and the handle its outlines
/// reach the list by.
#[derive(Clone)]
pub(crate) struct TextFont<'a> {
    /// The font.
    pub(crate) font: Font<'a>,
    /// Its outlines as the list asks for them.
    pub(crate) outlines: Arc<Outlines>,
    /// Whether it is an indirect object of its own: a font written inside
    /// another object has that object's identifier, which two such fonts
    /// share, so its Type 3 glyphs' lists are not kept in the store.
    pub(crate) indirect: bool,
}

/// The text state (section 9.3, Table 102) and the text object's
/// matrices (section 9.4.2).
#[derive(Clone)]
pub(crate) struct TextState<'a> {
    /// `Tc`.
    pub(crate) character_spacing: f64,
    /// `Tw`.
    pub(crate) word_spacing: f64,
    /// `Tz`, as a fraction: 1 for 100 per cent.
    pub(crate) horizontal_scaling: f64,
    /// `TL`.
    pub(crate) leading: f64,
    /// `Tf`'s font, none before the first `Tf`.
    pub(crate) font: Option<TextFont<'a>>,
    /// `Tf`'s size.
    pub(crate) size: f64,
    /// `Tr`.
    pub(crate) mode: RenderMode,
    /// `Ts`.
    pub(crate) rise: f64,
    /// The text matrix, `Tm`.
    pub(crate) matrix: Affine,
    /// The text line matrix, `Tlm`.
    pub(crate) line_matrix: Affine,
}

impl Default for TextState<'_> {
    fn default() -> Self {
        Self {
            character_spacing: 0.0,
            word_spacing: 0.0,
            horizontal_scaling: 1.0,
            leading: 0.0,
            font: None,
            // Table 102 leaves the size unset until `Tf`; one draws text
            // shown before any, as readers do.
            size: 1.0,
            mode: RenderMode::Fill,
            rise: 0.0,
            matrix: Affine::IDENTITY,
            line_matrix: Affine::IDENTITY,
        }
    }
}

impl TextState<'_> {
    /// Moves to the start of the next line, offset by `tx` and `ty` from
    /// the start of the current one (`Td`).
    pub(crate) fn move_line(&mut self, tx: f64, ty: f64) {
        self.line_matrix *= Affine::translate((tx, ty));
        self.matrix = self.line_matrix;
    }

    /// Moves to the start of the next line by the leading (`T*`).
    pub(crate) fn next_line(&mut self) {
        let leading = self.leading;
        self.move_line(0.0, -leading);
    }

    /// Whether the font writes horizontally; text without a font does.
    fn horizontal(&self) -> bool {
        self.font
            .as_ref()
            .is_none_or(|font| font.font.is_horizontal())
    }

    /// The text space, before the text matrix, of a glyph: the size, the
    /// horizontal scaling and the rise (section 9.4.4).
    fn glyph_space(&self) -> Affine {
        Affine::new([
            self.size * self.horizontal_scaling,
            0.0,
            0.0,
            self.size,
            0.0,
            self.rise,
        ])
    }

    /// Moves the text position by a `TJ` adjustment, in thousandths of an
    /// em (section 9.4.3).
    pub(crate) fn adjust(&mut self, adjustment: f64) {
        let moved = -adjustment / f64::from(UNITS_PER_EM) * self.size;
        let (tx, ty) = if self.horizontal() {
            (moved * self.horizontal_scaling, 0.0)
        } else {
            (0.0, moved)
        };
        self.matrix *= Affine::translate((tx, ty));
    }

    /// Moves the text position past the glyph of `code`, its advance
    /// `advance` in thousandths of an em, with the character spacing and,
    /// for the single-byte code 32, the word spacing (section 9.4.4).
    fn advance(&mut self, code: CharacterCode, advance: Vec2) {
        let word = if code == CharacterCode::single_byte(32) {
            self.word_spacing
        } else {
            0.0
        };
        let scale = |advance: f64| {
            advance / f64::from(UNITS_PER_EM) * self.size + self.character_spacing + word
        };
        let (tx, ty) = if self.horizontal() {
            (scale(advance.x) * self.horizontal_scaling, 0.0)
        } else {
            (0.0, scale(advance.y))
        };
        self.matrix *= Affine::translate((tx, ty));
    }
}

/// A font's outline glyphs as the list asks for them: each glyph met is
/// kept, and its outline made when the list draws it, an em one unit
/// tall.
pub(crate) struct Outlines {
    identity: u64,
    glyphs: Mutex<HashMap<u32, OutlineGlyph>>,
}

impl fmt::Debug for Outlines {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Outlines")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

impl Outlines {
    /// The outlines of a font whose program has `identity`.
    pub(crate) fn new(identity: u64) -> Self {
        Self {
            identity,
            glyphs: Mutex::new(HashMap::new()),
        }
    }

    /// Keeps `glyph`, so that the list can ask for its outline.
    fn keep(&self, glyph: &OutlineGlyph) {
        self.glyphs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(glyph.glyph_id().to_u32())
            .or_insert_with(|| glyph.clone());
    }
}

impl GlyphFont for Outlines {
    fn identity(&self) -> u64 {
        self.identity
    }

    fn outline(&self, glyph: u32) -> Option<BezPath> {
        let kept = self
            .glyphs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&glyph)
            .cloned()?;
        let outline = kept.outline();
        (!outline.elements().is_empty())
            .then(|| Affine::scale(1.0 / f64::from(UNITS_PER_EM)) * outline)
    }
}

/// The glyphs strings show: those drawn from outlines as the list holds
/// them, and a Type 3 font's, each with its glyph space into the list's,
/// whose procedures the interpreter runs.
#[derive(Debug, Default)]
pub(crate) struct Glyphs<'a> {
    /// The glyphs drawn from outlines.
    pub(crate) glyphs: Vec<Glyph>,
    /// The Type 3 glyphs, each with the text space of its glyph (the
    /// font matrix not yet applied) and what it stands for.
    pub(crate) type3: Vec<(Type3Glyph<'a>, Affine, Arc<str>)>,
}

/// Shows `bytes` in the text state's font: each code read, its glyph
/// placed by the text matrix and `ctm`, the text position moved past it;
/// a string without a font shows nothing and moves nothing.
pub(crate) fn show<'a>(
    state: &mut TextState<'a>,
    ctm: Affine,
    bytes: &[u8],
    shown: &mut Glyphs<'a>,
) {
    let Some(font) = state.font.clone() else {
        return;
    };
    let mut rest = bytes;
    while let Some(code) = font.font.read_code(rest) {
        rest = rest.get(usize::from(code.length)..).unwrap_or_default();
        let glyph_id = font.font.map_code(code);
        let displacement = font.font.origin_displacement(code);
        let advance = font.font.code_advance(code);
        let space = state.matrix * state.glyph_space();
        let transform = ctm
            * space
            * Affine::scale(1.0 / f64::from(UNITS_PER_EM))
            * Affine::translate(displacement)
            * Affine::scale_non_uniform(font.font.glyph_stretch(glyph_id, code), 1.0)
            * Affine::scale(f64::from(UNITS_PER_EM));
        let text = unicode(font.font.unicode(code));
        let width = if state.horizontal() {
            advance.x
        } else {
            1000.0
        };
        let height = if state.horizontal() {
            1000.0
        } else {
            advance.y.abs()
        };
        let bounds = ctm.transform_rect_bbox(space.transform_rect_bbox(Rect::new(
            0.0,
            -0.2,
            width / 1000.0,
            height / 1000.0 - 0.2,
        )));
        match font.font.glyph(glyph_id, code) {
            FontGlyph::Outline(outline) => {
                font.outlines.keep(&outline);
                shown.glyphs.push(Glyph {
                    id: glyph_id.to_u32(),
                    transform,
                    text,
                    bounds,
                });
            }
            FontGlyph::Type3(glyph) => shown.type3.push((glyph, ctm * space, text)),
        }
        state.advance(code, advance);
    }
}

/// The text `unicode` stands for; empty where none is known.
fn unicode(unicode: Option<BfString>) -> Arc<str> {
    match unicode {
        Some(BfString::Char(character)) => Arc::from(character.to_string()),
        Some(BfString::String(text)) => Arc::from(text.as_str()),
        None => Arc::from(""),
    }
}

/// The union of the outlines of `glyphs` of `font`, placed: the clip a
/// clipping text rendering mode adds.
pub(crate) fn outlines(font: &Outlines, glyphs: &[Glyph]) -> BezPath {
    let mut path = BezPath::new();
    for glyph in glyphs {
        if let Some(outline) = font.outline(glyph.id) {
            let placed = glyph.transform * outline;
            if placed.bounding_box().area().is_finite() {
                path.extend(placed);
            }
        }
    }
    path
}
