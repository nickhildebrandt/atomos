// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's Type 3 glyphs (`font::type3`, `interpret::text`)
// at upstream commit abc33a272 by Laurenz Stampfl and the hayro authors,
// under Apache-2.0 OR MIT (ATTRIBUTION.md); the glyph made a display list
// of its own, kept in the document's store and placed wherever it is
// shown, the colours it inherits marked and taken from its shower, and an
// invisible run carrying its text are atomos's own.

//! Type 3 glyphs (ISO 32000-2 section 9.6.4) as display lists: each
//! glyph's procedure is interpreted once, in its glyph space, into a list
//! kept in the document's store (`EntryKind::GlyphList`, the font's object
//! and the glyph's number), and placed where the glyph is shown -- the
//! text space by the font matrix -- each of its items made by the showing
//! operation.
//!
//! A glyph paints with the colours the text that shows it has, where it
//! sets none of its own (and a glyph of `d1` sets none: its colour
//! operators are ignored). Its list is made once for every colour it is
//! shown in: the fill and the stroke it inherits paint with marks of its
//! own, two spaces no other list holds, which the placing takes to the
//! shower's fill and stroke.
//!
//! The text a glyph stands for travels with it as a glyph run that marks
//! nothing, so that search and selection find it as any glyph's.

use std::sync::Arc;

use atomos_budget::{EntryKind, Held, Key};
use atomos_paint::kurbo::{Affine, Point, Rect};
use atomos_paint::list::colour::{Colour, ColourSpace, Mapping};
use atomos_paint::list::glyph::{Glyph, GlyphRun, Rendering};
use atomos_paint::list::paint::{Paint, Pattern, Shading};
use atomos_paint::list::{Blend, DisplayList, Item, Kind, Provenance, SoftMask};
use atomos_pdf_font::{Type3Glyph, UNITS_PER_EM};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::object::Dictionary;

use crate::colour::CalGrey;
use crate::image::Fnv;
use crate::interpreter::{Colouring, Interpreter, Target};
use crate::provenance::{Source, SourceKind};
use crate::text::TextState;

/// The marks a glyph's list paints its inherited fill and stroke with.
#[derive(Debug, Clone)]
pub(crate) struct Marks {
    fill: Arc<dyn Mapping>,
    stroke: Arc<dyn Mapping>,
}

impl Marks {
    /// Marks of their own: spaces no other list holds -- `CalGray` of no
    /// parameters, whose one colour, black, is what a mark would be drawn
    /// in were it ever drawn unplaced; placing replaces every one.
    fn new() -> Self {
        let mark = || -> Arc<dyn Mapping> { Arc::new(CalGrey::read(&Dictionary::default())) };
        Self {
            fill: mark(),
            stroke: mark(),
        }
    }

    /// The paint of `target`'s mark.
    pub(crate) fn paint(&self, target: Target) -> Paint {
        let space = match target {
            Target::Fill => Arc::clone(&self.fill),
            Target::Stroke => Arc::clone(&self.stroke),
        };
        Paint::Solid(Colour {
            space: ColourSpace::Mapped(space),
            components: Arc::from([]),
            alpha: 1.0,
        })
    }
}

/// A glyph's list, in its glyph space, and the marks of what it inherits.
#[derive(Debug)]
pub(crate) struct GlyphList {
    list: DisplayList,
    marks: Marks,
}

/// Draws the Type 3 glyphs `glyphs` -- each with its text space in the
/// list's and the text it stands for -- shown by the operation of
/// `provenance`.
pub(crate) fn show<'a>(
    interpreter: &mut Interpreter<'a>,
    glyphs: &[(Type3Glyph<'a>, Affine, Arc<str>)],
    provenance: &Provenance,
) {
    let mode = interpreter.state().text.mode;
    let fill = interpreter.paint(Target::Fill, provenance);
    let stroke = interpreter.paint(Target::Stroke, provenance);
    let kept = interpreter
        .state()
        .text
        .font
        .as_ref()
        .is_some_and(|font| font.indirect);
    let mut texts = Vec::new();
    for (glyph, space, text) in glyphs {
        let placement = *space * glyph.font().matrix();
        let width = f64::from(glyph.advance_width()) / f64::from(UNITS_PER_EM);
        texts.push(Glyph {
            id: glyph.glyph_id().to_u32(),
            transform: placement,
            text: Arc::clone(text),
            bounds: space.transform_rect_bbox(Rect::new(0.0, -0.2, width, 0.8)),
        });
        // A glyph is drawn by the modes that fill or stroke; its outline
        // is no path a clipping mode could add (section 9.3.6).
        if !(mode.fills() || mode.strokes()) {
            continue;
        }
        let Some(list) = glyph_list(interpreter, glyph, kept, provenance) else {
            continue;
        };
        let placing = Placing {
            placement,
            marks: &list.marks,
            fill: fill.as_ref(),
            stroke: stroke.as_ref(),
            provenance,
        };
        let items = placing.items(&list.list.items);
        if !items.is_empty() {
            interpreter.paint_object(items, provenance);
        }
    }
    if let Some(font) = interpreter.state().text.font.clone()
        && !texts.is_empty()
    {
        let run = GlyphRun {
            font: font.outlines.clone(),
            glyphs: texts,
            rendering: Rendering {
                fill: None,
                stroke: None,
            },
        };
        interpreter.draw(Item {
            kind: Kind::Glyphs(run),
            provenance: provenance.clone(),
        });
    }
}

/// The list of `glyph`: the store's, or interpreted and kept there where
/// its font is `kept` (an indirect object of its own); none
/// for a glyph without a procedure, one that draws itself, or one the
/// budget or the depth stopped.
fn glyph_list<'a>(
    interpreter: &mut Interpreter<'a>,
    glyph: &Type3Glyph<'a>,
    kept: bool,
    provenance: &Provenance,
) -> Option<Arc<Held<GlyphList>>> {
    let context = interpreter.context();
    // The procedure runs in the shower's graphics state, its matrix the
    // glyph space's (section 9.6.4): its pen and its constant alphas are
    // the shower's; its colours the marks of the shower's, which the list
    // takes where it is placed; the blend mode and soft mask the shower's
    // drawing of it applies.
    let mut state = interpreter.state().clone();
    state.ctm = Affine::IDENTITY;
    state.fill.inherited = true;
    state.stroke.inherited = true;
    state.text = TextState::default();
    state.blend = Blend::Normal;
    state.mask = None;
    // Kept per purpose, as optional content within the procedure is the
    // purpose's, and per what it inherits.
    let mut inherited = Fnv::default();
    inherited.write(
        format!(
            "{:?} {} {}",
            state.pen, state.fill.alpha, state.stroke.alpha
        )
        .as_bytes(),
    );
    let key = glyph.identity().filter(|_| kept).map(|(font, number)| {
        inherited.write(&font.to_le_bytes());
        Key {
            kind: EntryKind::GlyphList,
            object: inherited.finish(),
            part: (interpreter.purpose.part() << 32) | u64::from(number),
        }
    });
    if let Some(key) = &key
        && let Some(kept) = context.store().get::<GlyphList>(key)
    {
        return Some(kept);
    }
    let procedure = glyph.procedure()?;
    let identifier = procedure.object_identifier();
    if let Some(identifier) = identifier
        && interpreter.active().contains(&identifier)
    {
        interpreter.finding(Code::ContentSelfInvoking, provenance, Some(identifier));
        return None;
    }
    let bytes = interpreter.content_of(procedure, provenance)?;
    let resources = glyph.font().resources().cloned().unwrap_or_default();
    let marks = Marks::new();
    let source = interpreter.provenances.source(Source {
        kind: SourceKind::Glyph,
        object: identifier,
    });
    let outer = interpreter.inherit.replace(marks.clone());
    // What `sh` paints and a pattern counts its cells over in the glyph's
    // space: three ems square about its origin, by the font's matrix.
    let em = glyph
        .font()
        .matrix()
        .inverse()
        .transform_rect_bbox(Rect::new(-1.0, -1.0, 2.0, 2.0));
    let bounds = if em.area().is_finite() {
        em
    } else {
        Rect::ZERO
    };
    let met = interpreter.met();
    let list =
        interpreter.sublist_reserved(state, Colouring::Coloured, bounds, provenance, |inner| {
            let active = inner.active().len();
            inner.active().extend(identifier);
            inner.run(&bytes, &resources, source);
            inner.active().truncate(active);
        });
    interpreter.inherit = outer;
    // The list's own reservation holds it in the store; a list the budget
    // stopped is no glyph's whole list, and is not kept.
    let (list, reservation) = list?;
    if interpreter.stopped {
        return None;
    }
    // A list built where something of it was not drawn as written -- a
    // form past the depth, a pattern too deep, a resource unread -- is
    // drawn, said where it was met, and not kept for another showing.
    let key = key.filter(|_| interpreter.met() == met);
    let held = Held::new(GlyphList { list, marks }, reservation);
    Some(match key {
        Some(key) => context.store().adopt(key, held),
        None => Arc::new(held),
    })
}

/// How a glyph's list is placed where it is shown.
struct Placing<'p> {
    /// Its glyph space into the list's.
    placement: Affine,
    /// The marks of its inherited colours.
    marks: &'p Marks,
    /// What its inherited fill and stroke are where it is shown; none
    /// where they mark nothing.
    fill: Option<&'p Paint>,
    stroke: Option<&'p Paint>,
    /// The operation that shows it.
    provenance: &'p Provenance,
}

impl Placing<'_> {
    /// `items` placed: their spaces taken by the placement, their marks
    /// painted with the shower's colours -- an item whose inherited colour
    /// marks nothing left out --, each made by the showing operation.
    fn items(&self, items: &[Item]) -> Vec<Item> {
        items
            .iter()
            .filter_map(|item| {
                let kind = self.kind(&item.kind)?;
                Some(Item {
                    kind,
                    provenance: self.provenance.clone(),
                })
            })
            .collect()
    }

    /// One item's drawing, placed.
    fn kind(&self, kind: &Kind) -> Option<Kind> {
        let placement = self.placement;
        Some(match kind {
            Kind::Fill {
                path,
                rule,
                paint,
                transform,
            } => Kind::Fill {
                path: path.clone(),
                rule: *rule,
                paint: self.paint(paint)?,
                transform: placement * *transform,
            },
            Kind::Stroke {
                path,
                stroke,
                paint,
                transform,
            } => Kind::Stroke {
                path: path.clone(),
                stroke: stroke.clone(),
                paint: self.paint(paint)?,
                transform: placement * *transform,
            },
            Kind::Image(image) => {
                let mut image = image.clone();
                image.transform = placement * image.transform;
                if let Some(stencil) = &image.stencil {
                    image.stencil = Some(self.paint(stencil)?);
                }
                Kind::Image(image)
            }
            Kind::Glyphs(run) => {
                let mut run = run.clone();
                for glyph in &mut run.glyphs {
                    glyph.transform = placement * glyph.transform;
                    glyph.bounds = placement.transform_rect_bbox(glyph.bounds);
                }
                run.rendering.fill = run
                    .rendering
                    .fill
                    .as_ref()
                    .and_then(|fill| self.paint(fill));
                run.rendering.stroke = run.rendering.stroke.as_ref().and_then(|(pen, paint)| {
                    let mut pen = pen.clone();
                    // The pen's width is the list's: scaled as the
                    // placement scales an area's side on average.
                    pen.width *= placement.determinant().abs().sqrt();
                    Some((pen, self.paint(paint)?))
                });
                Kind::Glyphs(run)
            }
            Kind::Clip {
                path,
                rule,
                transform,
                items,
            } => Kind::Clip {
                path: path.clone(),
                rule: *rule,
                transform: placement * *transform,
                items: self.items(items),
            },
            Kind::Group(group) => {
                let mut group = group.clone();
                group.items = self.items(&group.items);
                group.mask = group.mask.as_ref().map(|mask| SoftMask {
                    group: Arc::new(DisplayList {
                        items: self.items(&mask.group.items),
                    }),
                    ..mask.clone()
                });
                Kind::Group(group)
            }
        })
    }

    /// `paint` placed: a mark the shower's colour, none where that marks
    /// nothing; a gradient, a pattern or a shading in the placed space.
    fn paint(&self, paint: &Paint) -> Option<Paint> {
        let placement = self.placement;
        Some(match paint {
            Paint::Solid(colour) => match &colour.space {
                ColourSpace::Mapped(space) if same(space, &self.marks.fill) => self.fill?.clone(),
                ColourSpace::Mapped(space) if same(space, &self.marks.stroke) => {
                    self.stroke?.clone()
                }
                _ => paint.clone(),
            },
            Paint::Gradient(gradient) => {
                let mut gradient = gradient.clone();
                gradient.transform = placement * gradient.transform;
                Paint::Gradient(gradient)
            }
            Paint::Pattern(pattern) => Paint::Pattern(Arc::new(Pattern {
                transform: placement * pattern.transform,
                ..Pattern::clone(pattern)
            })),
            Paint::Shading(shading) => Paint::Shading(Arc::new(Placed {
                shading: Arc::clone(shading),
                placement,
                inverse: placement.inverse(),
            })),
        })
    }
}

/// Whether two spaces are the one mark.
fn same(space: &Arc<dyn Mapping>, mark: &Arc<dyn Mapping>) -> bool {
    std::ptr::addr_eq(Arc::as_ptr(space), Arc::as_ptr(mark))
}

/// A shading of a glyph's list, placed where the glyph is shown.
#[derive(Debug)]
struct Placed {
    shading: Arc<dyn Shading>,
    placement: Affine,
    inverse: Affine,
}

impl Shading for Placed {
    fn colour(&self, point: Point) -> Option<Colour> {
        self.shading.colour(self.inverse * point)
    }

    fn bounds(&self) -> Option<Rect> {
        self.shading
            .bounds()
            .map(|bounds| self.placement.transform_rect_bbox(bounds))
    }
}
