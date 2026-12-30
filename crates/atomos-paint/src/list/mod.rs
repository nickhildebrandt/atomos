// SPDX-License-Identifier: Apache-2.0

//! The display list: PDF's imaging model (ISO 32000-2 clauses 8 and 11)
//! as a tree of items, so that a list turned back into a content stream
//! loses nothing and the drawing kit's objects map onto it.
//!
//! A list is the items of a page, a pattern's cell, a soft mask or a
//! drawing, in painting order. An item is a fill or a stroke of a path, an
//! image, a run of glyphs, or a scope over further items: a clip, which
//! confines them to a path, or a transparency group, which composites them
//! as one. Every item carries its [`Provenance`], which the producer
//! defines -- the PDF interpreter the content stream and the byte range of
//! the operator that made it, the kit its object -- and paint never reads:
//! paint knows no PDF.

pub mod colour;
pub mod glyph;
pub mod image;
pub mod paint;
pub mod stroke;

use std::ops::Range;
use std::sync::Arc;

use atomos_geometry::{Affine, BezPath, Rect, Shape as _};

use self::colour::{Colour, ColourSpace, unit};
use self::glyph::GlyphRun;
use self::image::Image;
use self::paint::Paint;
use self::stroke::Stroke;

/// Where an item comes from, as its producer defines it: the source it
/// was read from (a content stream, an object of the kit), the byte range
/// of the operator or the record that made it, and an opaque tag the
/// producer maps to what it knows besides (marked content, `ActualText`,
/// the structure tree, optional content). A record.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Provenance {
    /// The source the item was made from.
    pub source: u64,
    /// The bytes of the source that made it.
    pub bytes: Range<u64>,
    /// The producer's tag.
    pub tag: u64,
}

/// How a path's inside is decided (ISO 32000-2 §8.5.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum FillRule {
    /// The nonzero winding number rule.
    #[default]
    NonZero,
    /// The even-odd rule.
    EvenOdd,
}

/// A blend mode (ISO 32000-2 §11.3.5; W3C Compositing and Blending
/// Level 1, section 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Blend {
    /// The source alone.
    #[default]
    Normal,
    /// The product.
    Multiply,
    /// The complement of the product of the complements.
    Screen,
    /// Multiply or screen, by the backdrop.
    Overlay,
    /// The darker.
    Darken,
    /// The lighter.
    Lighten,
    /// The backdrop brightened by the source.
    ColourDodge,
    /// The backdrop darkened by the source.
    ColourBurn,
    /// Multiply or screen, by the source.
    HardLight,
    /// Darken or lighten, by the source, softly.
    SoftLight,
    /// The difference.
    Difference,
    /// The difference, with lower contrast.
    Exclusion,
    /// The source's hue, the backdrop's saturation and luminosity.
    Hue,
    /// The source's saturation, the backdrop's hue and luminosity.
    Saturation,
    /// The source's hue and saturation, the backdrop's luminosity.
    Colour,
    /// The source's luminosity, the backdrop's hue and saturation.
    Luminosity,
}

impl Blend {
    /// Every blend mode, in the order of ISO 32000-2's tables 134 and 135.
    pub const ALL: [Self; 16] = [
        Self::Normal,
        Self::Multiply,
        Self::Screen,
        Self::Overlay,
        Self::Darken,
        Self::Lighten,
        Self::ColourDodge,
        Self::ColourBurn,
        Self::HardLight,
        Self::SoftLight,
        Self::Difference,
        Self::Exclusion,
        Self::Hue,
        Self::Saturation,
        Self::Colour,
        Self::Luminosity,
    ];
}

/// The most clips and groups drawn within one another: a clip or group
/// deeper is left out, and named as drawn too deep. The bound keeps every
/// walk of the list -- its bounds, and the drawer's -- within a thread's
/// stack and linear in the list, whatever a producer nests.
pub const NESTING: usize = 64;

/// The most patterns and soft masks drawn within one another: a producer
/// leaves a deeper one out and names it, so that a drawer, which draws
/// each into a layer of its own, holds at most this many layers at once.
pub const PATTERN_DEPTH: usize = 8;

/// How a soft mask's values are taken from its group (ISO 32000-2
/// §11.6.5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MaskKind {
    /// From the group's alpha.
    Alpha,
    /// From the luminosity of the group composited over its backdrop.
    Luminosity,
}

/// A transfer function applied to a soft mask's values: identity, or a
/// table sampled evenly over nought to one, read with linear
/// interpolation between its entries.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum Transfer {
    /// Each value is itself.
    #[default]
    Identity,
    /// The values at evenly spaced inputs, the first at nought and the
    /// last at one.
    Table(Arc<[f32]>),
}

impl Transfer {
    /// The value `value` is taken to, held to nought and one (a value
    /// that is not a number nought).
    #[must_use]
    #[expect(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a place from nought to the table's last entry, which a table of a function's samples keeps far below 2^23"
    )]
    pub fn applied(&self, value: f32) -> f32 {
        let value = unit(value);
        match self {
            Self::Identity => value,
            Self::Table(table) => match table.len() {
                0 => value,
                1 => unit(table[0]),
                entries => {
                    let place = value * (entries - 1) as f32;
                    let below = (place.floor() as usize).min(entries - 2);
                    let share = place - below as f32;
                    unit(table[below] * (1.0 - share) + table[below + 1] * share)
                }
            },
        }
    }
}

/// A soft mask (ISO 32000-2 §11.6.5.2): its group, how its values are
/// taken, the backdrop it is composited over and the transfer applied.
#[derive(Debug, Clone)]
pub struct SoftMask {
    /// How its values are taken.
    pub kind: MaskKind,
    /// The group the mask is made of, in the list's space.
    pub group: Arc<DisplayList>,
    /// The colour the group is composited over for a luminosity mask
    /// (`/BC`); black where none.
    pub backdrop: Option<Colour>,
    /// The transfer function (`/TR`).
    pub transfer: Transfer,
}

/// A transparency group (ISO 32000-2 §11.4.7, §11.6.6): its items
/// composited as one, with its blend mode, opacity and soft mask.
#[derive(Debug, Clone)]
pub struct Group {
    /// The group's items.
    pub items: Vec<Item>,
    /// The blend mode the group is composited with.
    pub blend: Blend,
    /// Its constant opacity.
    pub opacity: f32,
    /// Its soft mask.
    pub mask: Option<SoftMask>,
    /// Whether it is isolated: its items composited over transparency
    /// rather than the group's backdrop.
    pub isolated: bool,
    /// Whether it is a knockout group: each item composited with the
    /// group's initial backdrop, replacing what earlier items left where
    /// it has shape.
    pub knockout: bool,
    /// The space its items are blended in (`/CS`), the parent's where
    /// none.
    pub space: Option<ColourSpace>,
}

/// What an item draws.
#[derive(Debug, Clone)]
pub enum Kind {
    /// A path filled.
    Fill {
        /// The path, in the item's space.
        path: BezPath,
        /// The rule that decides its inside.
        rule: FillRule,
        /// What fills it.
        paint: Paint,
        /// The item's space into the list's.
        transform: Affine,
    },
    /// A path stroked.
    Stroke {
        /// The path, in the item's space.
        path: BezPath,
        /// The pen.
        stroke: Stroke,
        /// What strokes it.
        paint: Paint,
        /// The item's space into the list's.
        transform: Affine,
    },
    /// An image.
    Image(Image),
    /// A run of glyphs.
    Glyphs(GlyphRun),
    /// The items within confined to a path.
    Clip {
        /// The clip path, in the item's space.
        path: BezPath,
        /// The rule that decides its inside.
        rule: FillRule,
        /// The item's space into the list's.
        transform: Affine,
        /// The items it confines.
        items: Vec<Item>,
    },
    /// A transparency group.
    Group(Group),
}

/// An item of the list: what it draws, and where it comes from. A record.
#[derive(Debug, Clone)]
pub struct Item {
    /// What it draws.
    pub kind: Kind,
    /// Where it comes from.
    pub provenance: Provenance,
}

impl Item {
    /// The bounds of what the item can mark, in the list's space, or
    /// `None` where it can mark nothing or its bounds are no rectangle (a
    /// coordinate not finite): a stroke's half width and the miters its
    /// joins may reach included, a clip's the intersection of its path and
    /// its items', a group's the union of its items'. Of a clip or group
    /// within [`NESTING`] clips and groups, which a drawer leaves out,
    /// `None`.
    #[must_use]
    pub fn bounds(&self) -> Option<Rect> {
        self.bounds_within(0)
    }

    /// The item's bounds, within `nesting` clips and groups.
    fn bounds_within(&self, nesting: usize) -> Option<Rect> {
        let bounds = match &self.kind {
            Kind::Clip { .. } | Kind::Group(_) if nesting >= NESTING => None,
            Kind::Fill {
                path, transform, ..
            } => Some(transform.transform_rect_bbox(path.bounding_box())),
            Kind::Stroke {
                path,
                stroke,
                transform,
                ..
            } => {
                let reach = stroke.reach();
                Some(transform.transform_rect_bbox(path.bounding_box().inflate(reach, reach)))
            }
            Kind::Image(image) => Some(
                image
                    .transform
                    .transform_rect_bbox(Rect::new(0.0, 0.0, 1.0, 1.0)),
            ),
            Kind::Glyphs(run) => run.bounds(),
            Kind::Clip {
                path,
                transform,
                items,
                ..
            } => {
                let clip = transform.transform_rect_bbox(path.bounding_box());
                union(items, nesting + 1).map(|inside| inside.intersect(clip))
            }
            // A soft mask scales what the group's items marked and marks
            // nothing of its own: its backdrop shows only where an item
            // is.
            Kind::Group(group) => union(&group.items, nesting + 1),
        }?;
        let finite = [bounds.x0, bounds.y0, bounds.x1, bounds.y1]
            .iter()
            .all(|value| value.is_finite());
        (finite && bounds.x0 <= bounds.x1 && bounds.y0 <= bounds.y1).then_some(bounds)
    }
}

/// The union of the bounds of `items` within `nesting` clips and groups,
/// `None` where none marks anything.
fn union(items: &[Item], nesting: usize) -> Option<Rect> {
    items
        .iter()
        .filter_map(|item| item.bounds_within(nesting))
        .reduce(|all, bounds| all.union(bounds))
}

/// A display list: the items of a page, a cell, a mask or a drawing, in
/// painting order, in the list's own space (a page's default user space,
/// y up or down as its producer decides; the request's transform takes it
/// to the device). A record.
#[derive(Debug, Clone, Default)]
pub struct DisplayList {
    /// The items, in painting order.
    pub items: Vec<Item>,
}

impl DisplayList {
    /// The bounds of what the list can mark, in its own space.
    #[must_use]
    pub fn bounds(&self) -> Option<Rect> {
        union(&self.items, 0)
    }
}
