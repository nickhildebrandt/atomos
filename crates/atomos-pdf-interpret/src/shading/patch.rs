// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's `shading::mesh_data` (its patch meshes: the order
// of a patch's points in the data, the edges a patch shares with the one
// before, and a Coons patch as a tensor-product patch) at upstream commit
// abc33a272 by Laurenz Stampfl and the hayro authors, under Apache-2.0 OR
// MIT (ATTRIBUTION.md); the patch cut into triangles at a depth its
// mesh's size sets, and the data read up to its first fault, are atomos's
// own.

//! Coons patch meshes (type 6, ISO 32000-2 section 8.7.4.5.7) and
//! tensor-product patch meshes (type 7, section 8.7.4.5.8), cut into
//! triangles.
//!
//! A patch is the surface `S(u, v)`, the sum of its sixteen control
//! points `p[i][j]` each weighted by the Bernstein polynomials `B_i(u)
//! B_j(v)`; a Coons patch's four inner points are made from its twelve
//! by the standard's formulas, so that it is a tensor-product patch too.
//! Its colour at `(u, v)` is its four corners' colours bilinearly
//! interpolated. A patch is cut into [`SUBDIVISION`] by [`SUBDIVISION`]
//! cells of u and v, each two triangles -- fewer where the mesh's patches
//! are many, so that the mesh stays within [`TRIANGLES`] -- in the order
//! of v, then u: where a patch folds over itself, its greater v paints
//! over the lesser, as the standard has it.

use atomos_paint::kurbo::{Point, Vec2};

use super::mesh::{Triangles, Vertex};
use super::packed::Reader;
use super::{SUBDIVISION, TRIANGLES, Unusable, VALUES};

/// The points of the patch before, in the data's order, that a patch of
/// flag 1, 2 or 3 starts with: its edge from its second corner, its third
/// or its fourth.
const EDGE_POINTS: [[usize; 4]; 3] = [[3, 4, 5, 6], [6, 7, 8, 9], [9, 10, 11, 0]];

/// The corners' colours of the patch before that a patch of flag 1, 2 or
/// 3 starts with.
const EDGE_COLOURS: [[usize; 2]; 3] = [[1, 2], [2, 3], [3, 0]];

/// The control points `p[i][j]` -- i along u, j along v -- by their place
/// in the data: p00 p01 p02 p03 p13 p23 p33 p32 p31 p30 p20 p10, and a
/// tensor-product patch's p11 p12 p22 p21 after.
const ORDER: [[usize; 4]; 4] = [[0, 1, 2, 3], [11, 12, 13, 4], [10, 15, 14, 5], [9, 8, 7, 6]];

/// A patch as the data gives it: its points in the data's order, and its
/// corners' values -- at p00, p03, p33 and p30.
#[derive(Debug, Clone, Copy)]
struct Patch {
    /// Its points; a Coons patch's last four unused.
    points: [Point; 16],
    /// Its corners' values.
    colours: [[f32; VALUES]; 4],
}

/// The triangles of the patch mesh of `reader`'s data, of tensor-product
/// patches where `tensor`.
pub(super) fn read(
    reader: &Reader<'_>,
    tensor: bool,
    triangles: &mut Triangles<'_>,
) -> Result<(), Unusable> {
    let budget = triangles.budget();
    let most = TRIANGLES / 2;
    let mut count = 0;
    each(reader.clone(), tensor, |_| {
        budget.spend(1)?;
        count += 1;
        Ok(count < most)
    })?;
    let cells = [SUBDIVISION, 4, 2]
        .into_iter()
        .find(|cells| count.saturating_mul(2 * cells * cells) <= TRIANGLES)
        .unwrap_or(1);
    each(reader.clone(), tensor, |patch| {
        cut(&control(patch, tensor), &patch.colours, cells, triangles)
    })
}

/// Reads each patch of `reader`'s data in turn and hands it to `patch`,
/// until the data ends or faults, or `patch` gives `false`.
fn each(
    mut reader: Reader<'_>,
    tensor: bool,
    mut patch: impl FnMut(&Patch) -> Result<bool, Unusable>,
) -> Result<(), Unusable> {
    let mut previous: Option<Patch> = None;
    while let Some(read) = next(&mut reader, tensor, previous.as_ref()) {
        if !patch(&read)? {
            break;
        }
        previous = Some(read);
    }
    Ok(())
}

/// The next patch of `reader`'s data, which starts where `previous`
/// ends where its flag says so; none where the data ends within it or its
/// flag continues no patch.
fn next(reader: &mut Reader<'_>, tensor: bool, previous: Option<&Patch>) -> Option<Patch> {
    let flag = usize::try_from(reader.flag()?).ok()?;
    let mut patch = Patch {
        points: [Point::ZERO; 16],
        colours: [[0.0; VALUES]; 4],
    };
    let (first_point, first_colour) = if flag == 0 {
        (0, 0)
    } else {
        let previous = previous?;
        let points = EDGE_POINTS.get(flag.checked_sub(1)?)?;
        let colours = EDGE_COLOURS.get(flag - 1)?;
        for (point, place) in patch.points.iter_mut().zip(points) {
            *point = *previous.points.get(*place)?;
        }
        for (colour, place) in patch.colours.iter_mut().zip(colours) {
            *colour = *previous.colours.get(*place)?;
        }
        (4, 2)
    };
    let points = if tensor { 16 } else { 12 };
    for point in patch.points.get_mut(first_point..points)? {
        *point = reader.point()?;
    }
    for colour in patch.colours.get_mut(first_colour..)? {
        reader.values(colour)?;
    }
    Some(patch)
}

/// The control points `p[i][j]` of `patch`, i along u and j along v; a
/// Coons patch's inner four made from its twelve (section 8.7.4.5.8).
fn control(patch: &Patch, tensor: bool) -> [[Point; 4]; 4] {
    let at = |place: usize| patch.points.get(place).copied().unwrap_or(Point::ZERO);
    let mut points = ORDER.map(|row| row.map(at));
    if !tensor {
        let p = points.map(|row| row.map(Point::to_vec2));
        let point = |i: usize, j: usize| {
            p.get(i)
                .and_then(|row| row.get(j))
                .copied()
                .unwrap_or(Vec2::ZERO)
        };
        let inner = |corner: (usize, usize),
                     near: [(usize, usize); 2],
                     far: [(usize, usize); 2],
                     across: [(usize, usize); 2],
                     opposite: (usize, usize)| {
            let sum = |pair: [(usize, usize); 2]| {
                point(pair[0].0, pair[0].1) + point(pair[1].0, pair[1].1)
            };
            ((point(corner.0, corner.1) * -4.0 + sum(near) * 6.0 - sum(far) * 2.0
                + sum(across) * 3.0
                - point(opposite.0, opposite.1))
                / 9.0)
                .to_point()
        };
        let made = [
            (
                (1, 1),
                inner(
                    (0, 0),
                    [(0, 1), (1, 0)],
                    [(0, 3), (3, 0)],
                    [(3, 1), (1, 3)],
                    (3, 3),
                ),
            ),
            (
                (1, 2),
                inner(
                    (0, 3),
                    [(0, 2), (1, 3)],
                    [(0, 0), (3, 3)],
                    [(3, 2), (1, 0)],
                    (3, 0),
                ),
            ),
            (
                (2, 1),
                inner(
                    (3, 0),
                    [(3, 1), (2, 0)],
                    [(3, 3), (0, 0)],
                    [(0, 1), (2, 3)],
                    (0, 3),
                ),
            ),
            (
                (2, 2),
                inner(
                    (3, 3),
                    [(3, 2), (2, 3)],
                    [(3, 0), (0, 3)],
                    [(0, 2), (2, 0)],
                    (0, 0),
                ),
            ),
        ];
        for ((i, j), value) in made {
            points
                .get_mut(i)
                .and_then(|row| row.get_mut(j))
                .into_iter()
                .for_each(|point| *point = value);
        }
    }
    points
}

/// The four Bernstein polynomials of degree three at `t`.
fn bernstein(t: f64) -> [f64; 4] {
    let s = 1.0 - t;
    [s * s * s, 3.0 * t * s * s, 3.0 * t * t * s, t * t * t]
}

/// The point of the patch of `control` at `(u, v)`.
fn surface(control: &[[Point; 4]; 4], u: f64, v: f64) -> Point {
    let (along_u, along_v) = (bernstein(u), bernstein(v));
    let mut sum = Vec2::ZERO;
    for (row, weight_u) in control.iter().zip(along_u) {
        for (point, weight_v) in row.iter().zip(along_v) {
            sum += point.to_vec2() * (weight_u * weight_v);
        }
    }
    sum.to_point()
}

/// The patch of `control` and corners' `colours` cut into `cells` by
/// `cells` cells, each two triangles, added to `triangles`; `false` where
/// the mesh is full.
#[expect(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    reason = "a place below SUBDIVISION, and a colour interpolated between f32s"
)]
fn cut(
    control: &[[Point; 4]; 4],
    colours: &[[f32; VALUES]; 4],
    cells: usize,
    triangles: &mut Triangles<'_>,
) -> Result<bool, Unusable> {
    let side = cells + 1;
    triangles
        .budget()
        .spend(u64::try_from(side * side).unwrap_or(u64::MAX))?;
    let [first, second, third, fourth] = colours;
    let mut grid = Vec::with_capacity(side * side);
    for row in 0..side {
        let v = row as f64 / cells as f64;
        for column in 0..side {
            let u = column as f64 / cells as f64;
            let mut values = [0.0; VALUES];
            for (place, value) in values.iter_mut().enumerate() {
                let corner =
                    |colour: &[f32; VALUES]| f64::from(colour.get(place).copied().unwrap_or(0.0));
                *value = (corner(first) * (1.0 - u) * (1.0 - v)
                    + corner(second) * (1.0 - u) * v
                    + corner(third) * u * v
                    + corner(fourth) * u * (1.0 - v)) as f32;
            }
            grid.push(Vertex {
                point: surface(control, u, v),
                values,
            });
        }
    }
    let vertex = |column: usize, row: usize| grid.get(row * side + column);
    for row in 0..cells {
        for column in 0..cells {
            if let (Some(low_low), Some(high_low), Some(low_high), Some(high_high)) = (
                vertex(column, row),
                vertex(column + 1, row),
                vertex(column, row + 1),
                vertex(column + 1, row + 1),
            ) && (!triangles.push([low_low, high_low, low_high])?
                || !triangles.push([high_low, high_high, low_high])?)
            {
                return Ok(false);
            }
        }
    }
    Ok(true)
}
