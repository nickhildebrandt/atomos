// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's `shading` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the shading as a paint the display list's producer evaluates instead of a
// raster, its functions sampled into tables once within the document's
// budget, the bounds on its tables, triangles and their index, and the
// refusals said as findings are atomos's own.

//! Shadings (ISO 32000-2 section 8.7.4.5), types 1 to 7, as paints of the
//! display list.
//!
//! A shading becomes one of two paints:
//!
//! - an axial or radial shading (types 2 and 3) extended at both ends,
//!   without a `/BBox`, a [`Paint::Gradient`] whose stops are its function
//!   sampled, which the rasteriser draws natively: a gradient padded at both
//!   ends paints what the shading does (a radial gradient's two circles by
//!   the rule the canvas took from PDF);
//! - every other one a [`Paint::Shading`], which the producer evaluates
//!   point by point: a function-based shading (type 1), an axial or radial
//!   one that stops at an end, and the meshes (types 4 to 7).
//!
//! A function is never evaluated at a point of the page: a shading's
//! functions are sampled once, when it is read, into a table -- [`SAMPLES`]
//! entries over a parameter, or [`GRID`] by [`GRID`] over a function-based
//! shading's domain -- which a point interpolates in. The evaluations spend
//! the document's work, and the tables, triangles and index hold its bytes
//! for as long as the paint lives.
//!
//! A shading's `/Background` is the pattern's, which the caller applies,
//! and its `/AntiAlias` a hint this reader does not take.
//!
//! # Bounds
//!
//! - [`SAMPLES`] and [`GRID`]: the entries of a shading's tables.
//! - [`TRIANGLES`]: the triangles of a mesh, past which its data is not
//!   read, and [`SUBDIVISION`], the cells a patch is cut into along each
//!   of its sides, fewer where its mesh's patches are many.
//! - [`CELLS`] and [`ENTRIES`]: the index that finds the triangles under a
//!   point.

mod mesh;
mod packed;
mod patch;
mod ramp;
mod surface;

use std::sync::Arc;

use atomos_budget::{Budget, Exhausted, Reservation, Stop};
use atomos_paint::kurbo::{Affine, Point, Rect};
use atomos_paint::list::colour::{Colour, ColourSpace};
use atomos_paint::list::paint::Paint;
use atomos_pdf_syntax::context::Context;
use atomos_pdf_syntax::object::{Dictionary, Object, Rectangle};

use crate::colour::Space;
use crate::function::{self, Failure, Function};

/// The entries of a table of a shading's colours over one parameter: 256,
/// a step of an eighth-bit colour's from one to the next where the
/// function is a straight ramp, and the entries a gradient's lookup table
/// holds.
pub(crate) const SAMPLES: usize = 256;

/// The samples of a function-based shading's function along each side of
/// its domain: 64, so 4,096 evaluations, bilinearly interpolated between;
/// a function smooth over its domain, as a function-based shading's are,
/// is drawn within a step of its colours.
pub(crate) const GRID: usize = 64;

/// The most triangles a mesh shading (types 4 to 7) is drawn with: 65,536,
/// a few megabytes; data past them is not read. A producer's meshes are
/// hundreds to thousands of triangles, a patch mesh's patches cut into
/// fewer where they are many.
pub(crate) const TRIANGLES: usize = 1 << 16;

/// The most cells a patch (types 6 and 7) is cut into along each of its
/// sides: 8, so 128 triangles a patch, while its mesh stays within
/// [`TRIANGLES`]; past 512 patches, 4, 2 and then one.
pub(crate) const SUBDIVISION: usize = 8;

/// The most cells of a mesh's index along each side: 256.
pub(crate) const CELLS: usize = 256;

/// The most entries of a mesh's index, a triangle in each cell it may
/// cover: 2^20, four megabytes; an index that would hold more is made of
/// fewer cells.
pub(crate) const ENTRIES: usize = 1 << 20;

/// The most values a vertex of a mesh carries: as many as a function has
/// outputs, the most components of a colour space.
const VALUES: usize = function::OUTPUTS;

/// Why a shading draws nothing: said as a finding by the operation that
/// named it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unusable {
    /// The shading's dictionary, its function or its data cannot be read
    /// as its type says.
    Unreadable,
    /// The document's budget stopped its reading.
    Exhausted,
}

impl From<Exhausted> for Unusable {
    fn from(_: Exhausted) -> Self {
        Self::Exhausted
    }
}

impl From<Stop> for Unusable {
    fn from(_: Stop) -> Self {
        Self::Exhausted
    }
}

/// The paint of the shading `object` -- a dictionary for types 1 to 3, a
/// stream for 4 to 7 -- its colours in `space` (its `/ColorSpace`, read
/// by the caller), `transform` taking its shading space into the list's.
pub(crate) fn paint(
    object: &Object<'_>,
    space: &Space,
    transform: Affine,
    context: &Context,
) -> Result<Paint, Unusable> {
    let (dictionary, stream) = match object {
        Object::Dictionary(dictionary) => (dictionary, None),
        Object::Stream(stream) => (stream.dictionary(), Some(stream)),
        _ => return Err(Unusable::Unreadable),
    };
    context.budget().spend(1)?;
    // A colour of one to VALUES components, as a vertex carries them.
    space
        .paint()
        .filter(|colours| (1..=VALUES).contains(&colours.components()))
        .ok_or(Unusable::Unreadable)?;
    let frame = Frame::read(dictionary, transform);
    match dictionary.get::<u8>(b"ShadingType") {
        Some(1) => surface::read(dictionary, space, transform, frame, context),
        Some(kind @ (2 | 3)) => ramp::read(dictionary, kind, space, transform, frame, context),
        Some(kind @ 4..=7) => {
            let stream = stream.ok_or(Unusable::Unreadable)?;
            mesh::read(stream, kind, space, transform, frame, context)
        }
        _ => Err(Unusable::Unreadable),
    }
}

/// A shading's `/Function`: one function of all its colour's components,
/// or an array of one function a component, each of one output (section
/// 8.7.4.5.1, Table 77).
#[derive(Debug)]
enum Functions {
    /// One function, its outputs a colour's components.
    One(Function),
    /// One function a component.
    Each(Vec<Function>),
}

impl Functions {
    /// The `/Function` of `dictionary`, of `inputs` inputs, giving a
    /// colour of `components`; `None` where it has none.
    fn read(
        dictionary: &Dictionary<'_>,
        inputs: usize,
        components: usize,
        context: &Context,
    ) -> Result<Option<Self>, Unusable> {
        let Some(object) = dictionary.get::<Object<'_>>(b"Function") else {
            return Ok(None);
        };
        if let Object::Array(array) = &object {
            let mut each = Vec::new();
            for item in array.iter::<Object<'_>>().take(VALUES + 1) {
                let function = function::read(&item, context).map_err(|error| refused(&error))?;
                if function.inputs() != inputs || function.outputs() != 1 {
                    return Err(Unusable::Unreadable);
                }
                each.push(function);
            }
            if each.len() != components {
                return Err(Unusable::Unreadable);
            }
            return Ok(Some(Self::Each(each)));
        }
        let function = function::read(&object, context).map_err(|error| refused(&error))?;
        if function.inputs() != inputs || function.outputs() < components {
            return Err(Unusable::Unreadable);
        }
        Ok(Some(Self::One(function)))
    }

    /// The outputs an evaluation writes: the one function's, or one a
    /// function.
    fn outputs(&self) -> usize {
        match self {
            Self::One(function) => function.outputs(),
            Self::Each(each) => each.len(),
        }
    }

    /// Evaluates the functions at `input` into `output`, as long as
    /// [`Functions::outputs`] says; an evaluation without a result gives
    /// noughts, as a tint transform's does.
    fn evaluate(&self, input: &[f32], output: &mut [f32], budget: &Budget) -> Result<(), Unusable> {
        let evaluated = match self {
            Self::One(function) => function.evaluate(input, output, budget),
            Self::Each(each) => each
                .iter()
                .zip(output.chunks_mut(1))
                .try_for_each(|(function, output)| function.evaluate(input, output, budget)),
        };
        match evaluated {
            Ok(()) => Ok(()),
            Err(Failure::Stopped(_)) => Err(Unusable::Exhausted),
            Err(_) => {
                output.fill(0.0);
                Ok(())
            }
        }
    }
}

/// A function refused when it was read: stopped by the budget, or not
/// readable.
fn refused(error: &function::Error) -> Unusable {
    match error {
        function::Error::Stopped(_) => Unusable::Exhausted,
        _ => Unusable::Unreadable,
    }
}

/// A table of a shading's colours over one parameter: [`SAMPLES`]
/// entries, the first at its first value and the last at its last, each a
/// colour's components held from nought to one, interpolated between.
#[derive(Debug)]
struct Table {
    /// The components of an entry.
    width: usize,
    /// The entries, one after the other.
    entries: Vec<f32>,
    /// The bytes of the budget the entries hold.
    _held: Reservation,
}

impl Table {
    /// The colours of `space` that `functions` give from `first` to
    /// `last`, sampled.
    #[expect(
        clippy::cast_precision_loss,
        reason = "an entry's place, below SAMPLES, which an f32 holds exactly"
    )]
    fn sample(
        functions: &Functions,
        (first, last): (f32, f32),
        space: &Space,
        budget: &Budget,
    ) -> Result<Self, Unusable> {
        let width = space.components();
        let held = budget.reserve(bytes(SAMPLES.saturating_mul(width)))?;
        let mut entries = Vec::with_capacity(SAMPLES.saturating_mul(width));
        let mut output = vec![0.0; functions.outputs()];
        for place in 0..SAMPLES {
            let fraction = place as f32 / (SAMPLES - 1) as f32;
            let value = first + fraction * (last - first);
            functions.evaluate(&[value], &mut output, budget)?;
            entries.extend_from_slice(&space.normalise(&output));
        }
        Ok(Self {
            width,
            entries,
            _held: held,
        })
    }

    /// The entry `place`.
    fn entry(&self, place: usize) -> &[f32] {
        let start = place.saturating_mul(self.width);
        self.entries
            .get(start..start.saturating_add(self.width))
            .unwrap_or_default()
    }

    /// The components at `fraction` of the way from its first value to its
    /// last, held from nought to one, interpolated between the entries
    /// either side.
    #[expect(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a place below SAMPLES from a fraction held to nought and one"
    )]
    #[expect(
        clippy::manual_clamp,
        reason = "clamp keeps a value that is not a number, which max makes nought"
    )]
    fn at(&self, fraction: f32) -> Arc<[f32]> {
        // Held to nought and one, nought where it is not a number.
        let fraction = fraction.max(0.0).min(1.0);
        let place = fraction * (SAMPLES - 1) as f32;
        let below = (place.floor() as usize).min(SAMPLES - 1);
        let above = (below + 1).min(SAMPLES - 1);
        let along = place - below as f32;
        self.entry(below)
            .iter()
            .zip(self.entry(above))
            .map(|(low, high)| low + (high - low) * along)
            .collect()
    }
}

/// Where a shading may paint: its `/BBox` in its shading space, and the
/// list's space taken back into that.
#[derive(Debug, Clone, Copy)]
struct Frame {
    /// The list's space into the shading space; `None` where the shading
    /// space is flattened onto a line, and the shading paints nothing.
    back: Option<Affine>,
    /// The `/BBox`, where the shading has one.
    bounding: Option<Rect>,
    /// The `/BBox` in the list's space.
    bounds: Option<Rect>,
}

impl Frame {
    /// The frame of the shading `dictionary`, its space taken into the
    /// list's by `transform`.
    fn read(dictionary: &Dictionary<'_>, transform: Affine) -> Self {
        let bounding = dictionary
            .get::<Rectangle>(b"BBox")
            .map(|rectangle| Rect::new(rectangle.x0, rectangle.y0, rectangle.x1, rectangle.y1))
            .filter(|rect| {
                [rect.x0, rect.y0, rect.x1, rect.y1]
                    .iter()
                    .all(|value| value.is_finite())
            });
        Self {
            back: inverse(transform),
            bounding,
            bounds: bounding.map(|rect| transform.transform_rect_bbox(rect)),
        }
    }

    /// Whether the shading may paint `point` of the list's space: it lies
    /// within the `/BBox`, where there is one.
    fn admits(&self, point: Point) -> bool {
        match (self.bounding, self.back) {
            (None, _) => true,
            (Some(bounding), Some(back)) => within(bounding, back * point),
            (Some(_), None) => false,
        }
    }

    /// `area` of the list's space within the `/BBox`'s bounds, or the
    /// `/BBox`'s bounds where the area is the plane.
    fn bound(&self, area: Option<Rect>) -> Option<Rect> {
        match (area, self.bounds) {
            (Some(area), Some(bounds)) => Some(area.intersect(bounds)),
            (area, bounds) => area.or(bounds),
        }
    }
}

/// The inverse of `transform`; `None` where it flattens the plane or has
/// no finite inverse.
fn inverse(transform: Affine) -> Option<Affine> {
    let determinant = transform.determinant();
    if determinant == 0.0 || !determinant.is_finite() {
        return None;
    }
    let inverse = transform.inverse();
    inverse
        .as_coeffs()
        .iter()
        .all(|value| value.is_finite())
        .then_some(inverse)
}

/// Whether `point` lies within `rect`, its edges included.
fn within(rect: Rect, point: Point) -> bool {
    point.x >= rect.x0 && point.x <= rect.x1 && point.y >= rect.y0 && point.y <= rect.y1
}

/// The colour of `space` of `components`, opaque.
fn colour(space: &ColourSpace, components: Arc<[f32]>) -> Colour {
    Colour {
        space: space.clone(),
        components,
        alpha: 1.0,
    }
}

/// The bytes `count` numbers of 32 bits hold.
fn bytes(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX).saturating_mul(4)
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits};
    use atomos_paint::kurbo::Affine;
    use atomos_pdf_syntax::context::{self, Context};
    use atomos_pdf_syntax::object;

    use super::{Unusable, paint};
    use crate::colour::Space;

    /// Verifies: REQ-PDF-90. Technique: error guessing (a shading that is
    /// a number, which the interpreter's caller never hands on). Oracle:
    /// specification (section 8.7.4.5: a shading is a dictionary or a
    /// stream).
    #[test]
    fn a_shading_neither_a_dictionary_nor_a_stream_is_unreadable() {
        let object = object::read(b"42").expect("a number reads");
        let context = Context::new(Budget::new(Limits::UNLIMITED), context::Limits::DEFAULT);
        let painted = paint(&object, &Space::grey(), Affine::IDENTITY, &context);
        assert_eq!(painted.err(), Some(Unusable::Unreadable));
    }
}
