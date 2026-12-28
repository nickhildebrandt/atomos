// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's `shading::mesh_data` at upstream commit abc33a272
// by Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the reading without indexing, the free-form mesh's
// data read up to its first fault instead of refused whole, and the bound
// on a lattice's rows are atomos's own.

//! The packed data of a mesh shading (ISO 32000-2 sections 8.7.4.5.5 to
//! 8.7.4.5.8): flags, coordinates and colour components of the widths its
//! dictionary gives, most significant bit first, each mapped onto its pair
//! of `/Decode`; and the triangles of a free-form (type 4) and of a
//! lattice (type 5) mesh.
//!
//! A mesh's data is read up to its first fault -- a vertex cut short by
//! its end, a flag that continues no triangle -- and the triangles read
//! before it are drawn: as a short image keeps the rows it has.

use atomos_paint::kurbo::Point;
use atomos_pdf_syntax::object::{Array, Dictionary};

use super::mesh::{Triangles, Vertex};
use super::{TRIANGLES, Unusable, VALUES};

/// How a mesh's data is packed: the bits of its flags, coordinates and
/// components, and the `/Decode` pairs they map onto.
#[derive(Debug, Clone)]
pub(super) struct Layout {
    /// The bits of a coordinate, 1 to 32.
    coordinate: u8,
    /// The bits of a colour component or a parametric value, 1 to 16.
    component: u8,
    /// The bits of a flag, 1 to 8; none in a lattice mesh.
    flag: u8,
    /// The range of x.
    x: (f64, f64),
    /// The range of y.
    y: (f64, f64),
    /// The range of each value a vertex carries: each colour component,
    /// or the parametric value.
    values: Vec<(f64, f64)>,
}

impl Layout {
    /// The layout of the mesh shading `dictionary` of `kind`, its vertices
    /// carrying a parametric value where it has a `function`, the
    /// `components` of a colour where it has none.
    pub(super) fn read(
        dictionary: &Dictionary<'_>,
        kind: u8,
        function: bool,
        components: usize,
    ) -> Result<Self, Unusable> {
        let coordinate = dictionary
            .get::<u8>(b"BitsPerCoordinate")
            .filter(|bits| (1..=32).contains(bits))
            .ok_or(Unusable::Unreadable)?;
        let component = dictionary
            .get::<u8>(b"BitsPerComponent")
            .filter(|bits| (1..=16).contains(bits))
            .ok_or(Unusable::Unreadable)?;
        let flag = if kind == 5 {
            0
        } else {
            dictionary
                .get::<u8>(b"BitsPerFlag")
                .filter(|bits| (1..=8).contains(bits))
                .ok_or(Unusable::Unreadable)?
        };
        // The components are one to VALUES: the shading's reader checks.
        let width = if function { 1 } else { components };
        let decode: Vec<f64> = dictionary
            .get::<Array<'_>>(b"Decode")
            .ok_or(Unusable::Unreadable)?
            .iter::<f64>()
            .take(4 + 2 * width)
            .collect();
        if decode.len() < 4 + 2 * width || !decode.iter().all(|value| value.is_finite()) {
            return Err(Unusable::Unreadable);
        }
        let pair = |at: usize| {
            (
                decode.get(at).copied().unwrap_or(0.0),
                decode.get(at + 1).copied().unwrap_or(0.0),
            )
        };
        Ok(Self {
            coordinate,
            component,
            flag,
            x: pair(0),
            y: pair(2),
            values: (0..width).map(|value| pair(4 + 2 * value)).collect(),
        })
    }

    /// The values a vertex carries.
    pub(super) fn width(&self) -> usize {
        self.values.len().max(1)
    }

    /// The range of the parametric value, where the vertices carry one.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a function's input is an f32; a finite /Decode pair is one"
    )]
    pub(super) fn parameter(&self) -> (f32, f32) {
        let (low, high) = self.values.first().copied().unwrap_or((0.0, 1.0));
        (low as f32, high as f32)
    }
}

/// A reader of a mesh's packed data, most significant bit first.
#[derive(Debug, Clone)]
pub(super) struct Reader<'a> {
    /// The data.
    data: &'a [u8],
    /// The bit read next, from the data's first.
    position: usize,
    /// How the data is packed.
    layout: &'a Layout,
}

impl<'a> Reader<'a> {
    /// A reader at the start of `data`, packed as `layout` says.
    pub(super) fn new(data: &'a [u8], layout: &'a Layout) -> Self {
        Self {
            data,
            position: 0,
            layout,
        }
    }

    /// The next `width` bits, 1 to 32, as a number; none where the data
    /// ends before them.
    fn bits(&mut self, width: u8) -> Option<u64> {
        let mut value: u64 = 0;
        let mut left = u32::from(width);
        while left > 0 {
            let byte = *self.data.get(self.position / 8)?;
            let offset = u32::try_from(self.position % 8).ok()?;
            let taken = (8 - offset).min(left);
            let bits = (u32::from(byte) >> (8 - offset - taken)) & ((1 << taken) - 1);
            value = (value << taken) | u64::from(bits);
            self.position = self.position.checked_add(usize::try_from(taken).ok()?)?;
            left -= taken;
        }
        Some(value)
    }

    /// The next field of `width` bits mapped onto `range`, its least the
    /// first number of the pair and its greatest the second (section
    /// 8.7.4.5.5's formula).
    #[expect(
        clippy::cast_precision_loss,
        reason = "a field of at most 32 bits, which an f64 holds exactly"
    )]
    fn decoded(&mut self, width: u8, (low, high): (f64, f64)) -> Option<f64> {
        let raw = self.bits(width)?;
        let most = ((1_u64 << width) - 1) as f64;
        Some(low + raw as f64 * (high - low) / most)
    }

    /// Moves on to the next byte, unless the reader is at the start of
    /// one.
    pub(super) fn align(&mut self) {
        self.position = self.position.div_ceil(8).saturating_mul(8);
    }

    /// The next flag; none where the data ends.
    pub(super) fn flag(&mut self) -> Option<u64> {
        self.bits(self.layout.flag)
    }

    /// The next point.
    pub(super) fn point(&mut self) -> Option<Point> {
        let x = self.decoded(self.layout.coordinate, self.layout.x)?;
        let y = self.decoded(self.layout.coordinate, self.layout.y)?;
        Some(Point::new(x, y))
    }

    /// The next vertex's values, into `values`.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a value decoded onto a finite /Decode pair of f32s, which an f32 holds"
    )]
    pub(super) fn values(&mut self, values: &mut [f32; VALUES]) -> Option<()> {
        for (value, range) in values.iter_mut().zip(&self.layout.values) {
            *value = self.decoded(self.layout.component, *range)? as f32;
        }
        Some(())
    }

    /// The next vertex: its point and its values, the data after it
    /// starting at a byte.
    fn vertex(&mut self) -> Option<Vertex> {
        let point = self.point()?;
        let mut values = [0.0; VALUES];
        self.values(&mut values)?;
        self.align();
        Some(Vertex { point, values })
    }

    /// The next vertex of a free-form mesh, with its flag.
    fn flagged(&mut self) -> Option<(u64, Vertex)> {
        let flag = self.flag()?;
        Some((flag, self.vertex()?))
    }
}

/// The triangles of a free-form mesh (type 4, section 8.7.4.5.5): a vertex
/// of flag 0 and the two after it, whatever their flags, make a triangle;
/// one of flag 1 makes another with the last two vertices of the
/// triangle before, one of flag 2 with its first and last.
pub(super) fn free_form(
    mut reader: Reader<'_>,
    triangles: &mut Triangles<'_>,
) -> Result<(), Unusable> {
    let mut previous: Option<[Vertex; 3]> = None;
    while let Some((flag, vertex)) = reader.flagged() {
        let corners = match (flag, previous) {
            (0, _) => {
                let (Some((_, second)), Some((_, third))) = (reader.flagged(), reader.flagged())
                else {
                    break;
                };
                [vertex, second, third]
            }
            (1, Some([_, second, third])) => [second, third, vertex],
            (2, Some([first, _, third])) => [first, third, vertex],
            _ => break,
        };
        let [first, second, third] = &corners;
        if !triangles.push([first, second, third])? {
            break;
        }
        previous = Some(corners);
    }
    Ok(())
}

/// The triangles of a lattice mesh (type 5, section 8.7.4.5.6): rows of
/// `per_row` vertices, each cell between two rows and two columns two
/// triangles; a row the data ends within is no row. A row longer than
/// half of [`TRIANGLES`] is read only so far, as its cells past it would
/// be more than the mesh is drawn with.
pub(super) fn lattice(
    mut reader: Reader<'_>,
    per_row: usize,
    triangles: &mut Triangles<'_>,
) -> Result<(), Unusable> {
    let kept = per_row.min(TRIANGLES / 2 + 1);
    let mut above: Vec<Vertex> = Vec::new();
    let mut row: Vec<Vertex> = Vec::new();
    let mut held = triangles.budget().nothing();
    'rows: loop {
        row.clear();
        for column in 0..per_row {
            let Some(vertex) = reader.vertex() else {
                break 'rows;
            };
            if column < kept {
                if row.len() == row.capacity() {
                    // The row's room doubles: its bytes held first.
                    let more = row.len().max(4).saturating_mul(size_of::<Vertex>());
                    held.grow(u64::try_from(more).unwrap_or(u64::MAX))?;
                }
                row.push(vertex);
            }
        }
        for (top, bottom) in above.windows(2).zip(row.windows(2)) {
            if let ([top_left, top_right], [bottom_left, bottom_right]) = (top, bottom)
                && (!triangles.push([top_left, bottom_left, top_right])?
                    || !triangles.push([bottom_right, bottom_left, top_right])?)
            {
                break 'rows;
            }
        }
        std::mem::swap(&mut above, &mut row);
    }
    Ok(())
}
