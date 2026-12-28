// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's `shading` and `shading::raster::mesh` (its
// triangle and patch meshes) at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the triangles kept in the list's space with an index of cells that finds
// those under a point, a parametric value looked up in a table sampled
// once, and the bounds on the triangles and the index are atomos's own.

//! Mesh shadings (types 4 to 7, ISO 32000-2 sections 8.7.4.5.5 to
//! 8.7.4.5.8) as triangles: a free-form or lattice mesh's own, a patch
//! cut into them. Each vertex carries a colour's components, or a
//! parametric value t where the shading has a `/Function`, interpolated
//! across its triangle; a later triangle paints over an earlier one, as
//! the mesh paints them in order.
//!
//! The triangles are kept in the list's space, with an index of up to
//! [`CELLS`] by [`CELLS`] cells over their bounds, each listing the
//! triangles whose bounds meet it, so that the colour of a point is found
//! among the triangles of one cell; the index holds at most [`ENTRIES`]
//! entries, fewer cells where the triangles are large.

use std::ops::Range;
use std::sync::Arc;

use atomos_budget::{Budget, Reservation};
use atomos_paint::kurbo::{Affine, Point, Rect};
use atomos_paint::list::colour::{Colour, ColourSpace};
use atomos_paint::list::paint::{Paint, Shading};
use atomos_pdf_syntax::context::Context;
use atomos_pdf_syntax::object::Stream;

use super::packed::{Layout, Reader};
use super::{CELLS, ENTRIES, Frame, Functions, TRIANGLES, Table, Unusable, VALUES, bytes, colour};
use crate::colour::Space;

/// A vertex of a mesh: its point in the shading space, and its values --
/// a colour's components, or a parametric value -- as the data gives
/// them.
#[derive(Debug, Clone, Copy)]
pub(super) struct Vertex {
    /// Where it lies.
    pub(super) point: Point,
    /// Its values, as many as the mesh's vertices carry.
    pub(super) values: [f32; VALUES],
}

/// The triangles of a mesh as it is read, in its shading space, at most
/// [`TRIANGLES`], their bytes held of the document's budget.
#[derive(Debug)]
pub(super) struct Triangles<'a> {
    /// The values a vertex carries.
    width: usize,
    /// Each triangle's corners.
    corners: Vec<[Point; 3]>,
    /// Each triangle's corners' values, `width` a corner.
    values: Vec<f32>,
    /// The bytes of the budget the triangles hold.
    held: Reservation,
    /// The document's budget.
    budget: &'a Budget,
}

/// The bytes a triangle of `width` values a corner holds: its three
/// points, their values, and its index's entry.
fn triangle_bytes(width: usize) -> u64 {
    48 + bytes(3 * width + 1)
}

impl<'a> Triangles<'a> {
    /// No triangles yet, of `width` values a vertex, on `budget`.
    pub(super) fn new(width: usize, budget: &'a Budget) -> Self {
        Self {
            width,
            corners: Vec::new(),
            values: Vec::new(),
            held: budget.nothing(),
            budget,
        }
    }

    /// The document's budget.
    pub(super) fn budget(&self) -> &'a Budget {
        self.budget
    }

    /// Adds the triangle of `vertices`; `false`, and nothing added, where
    /// the mesh holds [`TRIANGLES`] already.
    pub(super) fn push(&mut self, vertices: [&Vertex; 3]) -> Result<bool, Unusable> {
        if self.corners.len() >= TRIANGLES {
            return Ok(false);
        }
        self.budget.spend(1)?;
        self.held.grow(triangle_bytes(self.width))?;
        self.corners.push(vertices.map(|vertex| vertex.point));
        for vertex in vertices {
            self.values
                .extend_from_slice(vertex.values.get(..self.width).unwrap_or_default());
        }
        Ok(true)
    }

    /// How many there are.
    pub(super) fn len(&self) -> usize {
        self.corners.len()
    }
}

/// How a mesh's vertices' values are its colours.
#[derive(Debug)]
enum Look {
    /// They are a colour's components, held from nought to one.
    Components,
    /// They are a parametric value from `low` to `high`, its colours
    /// sampled into `table` there.
    Function { table: Table, low: f32, high: f32 },
}

/// A mesh shading, its triangles in the list's space.
#[derive(Debug)]
struct Mesh {
    /// The values a vertex carries.
    width: usize,
    /// Each triangle's corners.
    corners: Vec<[Point; 3]>,
    /// Each triangle's corners' values, `width` a corner.
    values: Vec<f32>,
    /// How the values are colours.
    look: Look,
    /// The index of the triangles under a point.
    index: Index,
    /// The source space of its colours.
    space: ColourSpace,
    /// Its `/BBox`.
    frame: Frame,
    /// The bytes of the budget the triangles and the index hold.
    _held: Reservation,
}

/// The mesh shading (`kind` 4 to 7) `stream`.
pub(super) fn read(
    stream: &Stream<'_>,
    kind: u8,
    space: &Space,
    transform: Affine,
    frame: Frame,
    context: &Context,
) -> Result<Paint, Unusable> {
    let dictionary = stream.dictionary();
    let components = space.components();
    let functions = Functions::read(dictionary, 1, components, context)?;
    let layout = Layout::read(dictionary, kind, functions.is_some(), components)?;
    let decoded = stream.decode(context, None);
    if decoded.is_exhausted() {
        return Err(Unusable::Exhausted);
    }
    let width = layout.width();
    let mut triangles = Triangles::new(width, context.budget());
    let reader = Reader::new(decoded.bytes(), &layout);
    match kind {
        4 => super::packed::free_form(reader, &mut triangles)?,
        5 => {
            let per_row = dictionary
                .get::<usize>(b"VerticesPerRow")
                .filter(|per_row| *per_row >= 2)
                .ok_or(Unusable::Unreadable)?;
            super::packed::lattice(reader, per_row, &mut triangles)?;
        }
        _ => super::patch::read(&reader, kind == 7, &mut triangles)?,
    }
    drop(decoded);
    if triangles.len() == 0 {
        return Err(Unusable::Unreadable);
    }
    let look = match functions {
        Some(functions) => {
            let (low, high) = layout.parameter();
            Look::Function {
                table: Table::sample(&functions, (low, high), space, context.budget())?,
                low,
                high,
            }
        }
        None => Look::Components,
    };
    let Triangles {
        corners,
        mut values,
        mut held,
        budget,
        ..
    } = triangles;
    if matches!(look, Look::Components) {
        for vertex in values.chunks_mut(width) {
            let normalised = space.normalise(vertex);
            for (value, held) in vertex.iter_mut().zip(normalised.iter()) {
                *value = *held;
            }
        }
    }
    let (corners, values) = placed(corners, &values, width, transform);
    let index = Index::build(&corners, budget, &mut held)?;
    Ok(Paint::Shading(Arc::new(Mesh {
        width,
        corners,
        values,
        look,
        index,
        space: space.paint().ok_or(Unusable::Unreadable)?.clone(),
        frame,
        _held: held,
    })))
}

/// The triangles of `corners` and `values` taken into the list's space by
/// `transform`, those that cover no area there, or lie beyond the finite,
/// left out.
fn placed(
    corners: Vec<[Point; 3]>,
    values: &[f32],
    width: usize,
    transform: Affine,
) -> (Vec<[Point; 3]>, Vec<f32>) {
    let mut kept_corners = Vec::with_capacity(corners.len());
    let mut kept_values = Vec::with_capacity(values.len());
    for (corners, values) in corners.into_iter().zip(values.chunks(3 * width)) {
        let [a, b, c] = corners.map(|point| transform * point);
        let area = (b - a).cross(c - a);
        let finite = [a, b, c]
            .iter()
            .all(|point| point.x.is_finite() && point.y.is_finite());
        if finite && area != 0.0 && area.is_finite() {
            kept_corners.push([a, b, c]);
            kept_values.extend_from_slice(values);
        }
    }
    (kept_corners, kept_values)
}

/// The weights of `corners`' at `point`, which sum to one; `None` where
/// the point lies outside the triangle.
fn barycentric(corners: &[Point; 3], point: Point) -> Option<[f64; 3]> {
    /// How far outside an edge a point still counts as on it, in parts of
    /// the triangle: no crack opens between two triangles that share it.
    const EDGE: f64 = 1e-9;
    let [a, b, c] = *corners;
    let area = (b - a).cross(c - a);
    let second = (point - a).cross(c - a) / area;
    let third = (b - a).cross(point - a) / area;
    let first = 1.0 - second - third;
    [first, second, third]
        .iter()
        .all(|weight| *weight >= -EDGE)
        .then_some([first, second, third])
}

impl Mesh {
    /// The colour of the triangle `triangle` at `weights` of its corners.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a value interpolated between three f32s, which an f32 holds"
    )]
    fn blend(&self, triangle: usize, weights: [f64; 3]) -> Colour {
        let start = triangle.saturating_mul(3 * self.width);
        let corners = self
            .values
            .get(start..start.saturating_add(3 * self.width))
            .unwrap_or_default();
        let value = |component: usize| -> f32 {
            weights
                .iter()
                .enumerate()
                .map(|(corner, weight)| {
                    let value = corners
                        .get(corner * self.width + component)
                        .copied()
                        .unwrap_or(0.0);
                    f64::from(value) * weight
                })
                .sum::<f64>() as f32
        };
        let components: Arc<[f32]> = match &self.look {
            Look::Components => (0..self.width)
                .map(|component| value(component).clamp(0.0, 1.0))
                .collect(),
            Look::Function { table, low, high } => {
                let span = high - low;
                let fraction = if span == 0.0 {
                    0.0
                } else {
                    (value(0) - low) / span
                };
                table.at(fraction)
            }
        };
        colour(&self.space, components)
    }
}

impl Shading for Mesh {
    fn colour(&self, point: Point) -> Option<Colour> {
        if !self.frame.admits(point) {
            return None;
        }
        self.index.under(point).iter().rev().find_map(|triangle| {
            let triangle = usize::try_from(*triangle).ok()?;
            let weights = barycentric(self.corners.get(triangle)?, point)?;
            Some(self.blend(triangle, weights))
        })
    }

    fn bounds(&self) -> Option<Rect> {
        self.frame.bound(Some(self.index.area))
    }
}

/// An index of a mesh's triangles: a grid of cells over their bounds,
/// each listing, in the mesh's order, the triangles whose bounds meet it.
/// Its cells are about square, about as many as the triangles.
#[derive(Debug)]
struct Index {
    /// The bounds of the triangles.
    area: Rect,
    /// The cells along x.
    columns: usize,
    /// The cells along y.
    rows: usize,
    /// Where each cell's entries start, row after row, and after the last
    /// cell's, their end.
    starts: Vec<u32>,
    /// The cells' triangles, cell after cell.
    entries: Vec<u32>,
}

impl Index {
    /// The index of the triangles of `corners`, its bytes added to `held`
    /// and the work of making it spent of `budget`.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss,
        reason = "cells below CELLS, from the square root of a count below TRIANGLES"
    )]
    fn build(
        corners: &[[Point; 3]],
        budget: &Budget,
        held: &mut Reservation,
    ) -> Result<Self, Unusable> {
        let area = corners
            .iter()
            .map(triangle_bounds)
            .reduce(|area, bounds| area.union(bounds))
            .unwrap_or(Rect::ZERO);
        let ratio = area.width() / area.height();
        let ratio = if ratio.is_finite() && ratio > 0.0 {
            ratio
        } else {
            1.0
        };
        let count = corners.len() as f64;
        let side = |cells: f64| (cells.sqrt().ceil() as usize).clamp(1, CELLS);
        let mut index = Self {
            area,
            columns: side(count * ratio),
            rows: side(count / ratio),
            starts: Vec::new(),
            entries: Vec::new(),
        };
        // Fewer cells, until the entries are few enough.
        let total = loop {
            let total = corners
                .iter()
                .map(|corners| {
                    let (columns, rows) = index.cells(triangle_bounds(corners));
                    columns.len().saturating_mul(rows.len())
                })
                .fold(0, usize::saturating_add);
            if total <= ENTRIES || (index.columns == 1 && index.rows == 1) {
                break total;
            }
            index.columns = index.columns.div_ceil(2);
            index.rows = index.rows.div_ceil(2);
        };
        let cells = index.columns * index.rows;
        budget.spend(u64::try_from(total).unwrap_or(u64::MAX))?;
        held.grow(bytes(total.saturating_add(cells + 1)))?;
        let mut counts = vec![0_u32; cells];
        index.each(corners, |cell, _| {
            counts
                .get_mut(cell)
                .into_iter()
                .for_each(|count| *count = count.saturating_add(1));
        });
        let mut starts = Vec::with_capacity(cells + 1);
        let mut sum = 0_u32;
        starts.push(0);
        for count in &counts {
            sum = sum.saturating_add(*count);
            starts.push(sum);
        }
        let mut entries = vec![0_u32; total];
        let mut filled = vec![0_u32; cells];
        index.each(corners, |cell, triangle| {
            let start = starts.get(cell).copied().unwrap_or(0);
            filled.get_mut(cell).into_iter().for_each(|filled| {
                let place = usize::try_from(start.saturating_add(*filled)).unwrap_or(usize::MAX);
                *filled = filled.saturating_add(1);
                entries
                    .get_mut(place)
                    .into_iter()
                    .for_each(|entry| *entry = u32::try_from(triangle).unwrap_or(u32::MAX));
            });
        });
        index.starts = starts;
        index.entries = entries;
        Ok(index)
    }

    /// Calls `visit` with each cell each triangle of `corners` meets, and
    /// the triangle, in the triangles' order.
    fn each(&self, corners: &[[Point; 3]], mut visit: impl FnMut(usize, usize)) {
        for (triangle, corners) in corners.iter().enumerate() {
            let (columns, rows) = self.cells(triangle_bounds(corners));
            for row in rows {
                for column in columns.clone() {
                    visit(row * self.columns + column, triangle);
                }
            }
        }
    }

    /// The columns and rows of the cells `bounds` meets.
    fn cells(&self, bounds: Rect) -> (Range<usize>, Range<usize>) {
        let columns = span(
            (bounds.x0, bounds.x1),
            (self.area.x0, self.area.width()),
            self.columns,
        );
        let rows = span(
            (bounds.y0, bounds.y1),
            (self.area.y0, self.area.height()),
            self.rows,
        );
        (columns, rows)
    }

    /// The triangles of the cell `point` lies in, in the mesh's order;
    /// none where it lies outside the triangles' bounds.
    fn under(&self, point: Point) -> &[u32] {
        if !super::within(self.area, point) {
            return &[];
        }
        let column = place(point.x, (self.area.x0, self.area.width()), self.columns);
        let row = place(point.y, (self.area.y0, self.area.height()), self.rows);
        let cell = row * self.columns + column;
        let start = |cell: usize| {
            self.starts
                .get(cell)
                .and_then(|start| usize::try_from(*start).ok())
                .unwrap_or(0)
        };
        self.entries
            .get(start(cell)..start(cell + 1))
            .unwrap_or_default()
    }
}

/// The cells from `low` to `high` of `cells` along a side that starts at
/// `start` and is `length` long.
fn span((low, high): (f64, f64), side: (f64, f64), cells: usize) -> Range<usize> {
    let first = place(low, side, cells);
    let last = place(high, side, cells);
    first..last.max(first) + 1
}

/// The cell `value` falls in of `cells` along a side that starts at
/// `start` and is `length` long.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    reason = "a cell below CELLS from a fraction held to nought and one"
)]
#[expect(
    clippy::manual_clamp,
    reason = "clamp keeps a value that is not a number, which max makes nought"
)]
fn place(value: f64, (start, length): (f64, f64), cells: usize) -> usize {
    // Held to nought and one, nought where it is not a number.
    let fraction = ((value - start) / length).max(0.0).min(1.0);
    ((fraction * cells as f64) as usize).min(cells.saturating_sub(1))
}

/// The bounds of a triangle.
fn triangle_bounds(corners: &[Point; 3]) -> Rect {
    let [a, b, c] = *corners;
    Rect::from_points(a, b).union_pt(c)
}
