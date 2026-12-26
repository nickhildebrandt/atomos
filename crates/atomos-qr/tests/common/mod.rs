// SPDX-License-Identifier: Apache-2.0

//! What the integration tests share: the symbols `make-fixtures.sh` wrote
//! with qrencode, and a renderer that draws them into a greyscale image
//! as a camera sees them -- placed, turned, seen at an angle, each pixel
//! the mean of sixteen samples, so that a module's edge is grey.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::path::Path;

/// A symbol's modules, row after row: `true` dark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Symbol {
    /// Modules a side.
    pub(crate) side: usize,
    /// Each row's modules.
    pub(crate) rows: Vec<Vec<bool>>,
}

impl Symbol {
    /// The symbol of `tests/fixtures/symbols/<name>.txt`: qrencode's
    /// ASCII drawing, `##` a dark module and two spaces a light one.
    pub(crate) fn fixture(name: &str) -> Self {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/symbols")
            .join(format!("{name}.txt"));
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
        let rows: Vec<Vec<bool>> = text
            .lines()
            .map(|line| {
                line.as_bytes()
                    .chunks(2)
                    .map(|module| module[0] == b'#')
                    .collect()
            })
            .collect();
        let side = rows.len();
        assert!(
            rows.iter().all(|row| row.len() == side),
            "{name} is no square"
        );
        Self { side, rows }
    }

    /// The symbol the crate's one encoder wrote.
    pub(crate) fn of(written: &atomos_qr::Symbol) -> Self {
        let side = written.side();
        let rows = (0..side)
            .map(|row| {
                (0..side)
                    .map(|column| written.is_dark(row, column))
                    .collect()
            })
            .collect();
        Self { side, rows }
    }

    /// The symbol mirrored about its main diagonal, as seen from behind.
    pub(crate) fn transposed(&self) -> Self {
        let rows = (0..self.side)
            .map(|row| {
                (0..self.side)
                    .map(|column| self.rows[column][row])
                    .collect()
            })
            .collect();
        Self {
            side: self.side,
            rows,
        }
    }

    /// The symbol with the modules of `rows` by `columns` inverted.
    pub(crate) fn damaged(
        &self,
        rows: std::ops::Range<usize>,
        columns: std::ops::Range<usize>,
    ) -> Self {
        let mut damaged = self.clone();
        for row in rows {
            for column in columns.clone() {
                damaged.rows[row][column] = !damaged.rows[row][column];
            }
        }
        damaged
    }
}

/// The luminance of a dark module, a light one and the background.
const DARK: f64 = 30.0;
const LIGHT: f64 = 225.0;

/// The quiet zone the standard asks around a symbol, in modules.
pub(crate) const QUIET_ZONE: f64 = 4.0;

/// A projective transform as a matrix of three rows, acting on (u, v, 1).
type Matrix3 = [[f64; 3]; 3];

/// The transform from the unit square -- (0, 0), (1, 0), (1, 1), (0, 1) --
/// to the quadrilateral `corners` (Heckbert, "Fundamentals of Texture
/// Mapping and Image Warping", 1989, section 2.2.3).
fn square_to(corners: [(f64, f64); 4]) -> Matrix3 {
    let [(x0, y0), (x1, y1), (x2, y2), (x3, y3)] = corners;
    let (dx1, dx2, dx3) = (x1 - x2, x3 - x2, x0 - x1 + x2 - x3);
    let (dy1, dy2, dy3) = (y1 - y2, y3 - y2, y0 - y1 + y2 - y3);
    let denominator = dx1 * dy2 - dx2 * dy1;
    let g = (dx3 * dy2 - dx2 * dy3) / denominator;
    let h = (dx1 * dy3 - dx3 * dy1) / denominator;
    [
        [x1 - x0 + g * x1, x3 - x0 + h * x3, x0],
        [y1 - y0 + g * y1, y3 - y0 + h * y3, y0],
        [g, h, 1.0],
    ]
}

/// The inverse of a transform, by its adjugate; the scale does not matter.
fn inverse(m: Matrix3) -> Matrix3 {
    [
        [
            m[1][1] * m[2][2] - m[1][2] * m[2][1],
            m[0][2] * m[2][1] - m[0][1] * m[2][2],
            m[0][1] * m[1][2] - m[0][2] * m[1][1],
        ],
        [
            m[1][2] * m[2][0] - m[1][0] * m[2][2],
            m[0][0] * m[2][2] - m[0][2] * m[2][0],
            m[0][2] * m[1][0] - m[0][0] * m[1][2],
        ],
        [
            m[1][0] * m[2][1] - m[1][1] * m[2][0],
            m[0][1] * m[2][0] - m[0][0] * m[2][1],
            m[0][0] * m[1][1] - m[0][1] * m[1][0],
        ],
    ]
}

/// A symbol and the four corners its quiet zone's outer edge is drawn at,
/// clockwise from the top left of the symbol.
pub(crate) struct Placed<'a> {
    /// The symbol.
    pub(crate) symbol: &'a Symbol,
    /// Where its quiet zone's corners fall in the image.
    pub(crate) corners: [(f64, f64); 4],
}

/// The corners of a square of `size` pixels centred on `centre`, turned
/// clockwise by `degrees`.
pub(crate) fn turned(centre: (f64, f64), size: f64, degrees: f64) -> [(f64, f64); 4] {
    let (sin, cos) = degrees.to_radians().sin_cos();
    let half = size / 2.0;
    [(-half, -half), (half, -half), (half, half), (-half, half)].map(|(across, down)| {
        (
            centre.0 + across * cos - down * sin,
            centre.1 + across * sin + down * cos,
        )
    })
}

/// An image of `width` by `height` pixels at a stride of `stride`, the
/// symbols drawn on a light background, the padding of each row black.
pub(crate) fn rendered(
    width: usize,
    height: usize,
    stride: usize,
    placed: &[Placed<'_>],
) -> Vec<u8> {
    sampled(width, height, stride, placed, 4)
}

/// An image of `width` by `height` pixels without padding, the symbols
/// drawn on a light background, each pixel the luminance at its centre:
/// no grey at a module's edge, and a sixteenth of [`rendered`]'s work. A
/// symbol placed upright or turned by quarters with its modules on whole
/// pixels is drawn exactly.
pub(crate) fn sharp(width: usize, height: usize, placed: &[Placed<'_>]) -> Vec<u8> {
    sampled(width, height, width, placed, 1)
}

/// An image of `width` by `height` pixels at a stride of `stride`, the
/// symbols drawn on a light background, the padding of each row black,
/// each pixel the mean of `samples` by `samples` points spread evenly
/// across it.
fn sampled(
    width: usize,
    height: usize,
    stride: usize,
    placed: &[Placed<'_>],
    samples: u32,
) -> Vec<u8> {
    let transforms: Vec<(Matrix3, &Symbol)> = placed
        .iter()
        .map(|placed| (inverse(square_to(placed.corners)), placed.symbol))
        .collect();
    let spread = f64::from(samples);
    let mut pixels = vec![0_u8; stride * (height - 1) + width];
    for y in 0..height {
        for x in 0..width {
            let mut sum = 0.0;
            for sample_y in 0..samples {
                for sample_x in 0..samples {
                    let point = (
                        real(x) + (f64::from(sample_x) + 0.5) / spread,
                        real(y) + (f64::from(sample_y) + 0.5) / spread,
                    );
                    sum += luminance(&transforms, point);
                }
            }
            pixels[y * stride + x] = byte(sum / (spread * spread));
        }
    }
    pixels
}

/// A count as a coordinate: every count here is small.
#[expect(
    clippy::cast_precision_loss,
    reason = "sides and places of a few hundred"
)]
pub(crate) fn real(count: usize) -> f64 {
    count as f64
}

/// A luminance rounded to a byte, from 0 to 255.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a mean of luminances within 0 and 255"
)]
fn byte(luminance: f64) -> u8 {
    luminance.round().clamp(0.0, 255.0) as u8
}

/// The whole module a coordinate inside the symbol falls in.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a coordinate held between nought and the symbol's side"
)]
fn module(coordinate: f64) -> usize {
    coordinate as usize
}

/// The luminance at a point of the image.
fn luminance(transforms: &[(Matrix3, &Symbol)], (x, y): (f64, f64)) -> f64 {
    for (transform, symbol) in transforms {
        let [first, second, third] = transform;
        let weight = third[0] * x + third[1] * y + third[2];
        let (u, v) = (
            (first[0] * x + first[1] * y + first[2]) / weight,
            (second[0] * x + second[1] * y + second[2]) / weight,
        );
        if !(0.0..1.0).contains(&u) || !(0.0..1.0).contains(&v) {
            continue;
        }
        let side = real(symbol.side);
        let span = side + 2.0 * QUIET_ZONE;
        let (column, row) = (u * span - QUIET_ZONE, v * span - QUIET_ZONE);
        let inside = (0.0..side).contains(&column) && (0.0..side).contains(&row);
        if inside && symbol.rows[module(row)][module(column)] {
            return DARK;
        }
        return LIGHT;
    }
    LIGHT
}

/// The image of one symbol, upright, `module` pixels a module, its quiet
/// zone filling the image.
pub(crate) fn upright(symbol: &Symbol, module: usize) -> (usize, Vec<u8>) {
    let size = (symbol.side + 8) * module;
    let edge = real(size);
    let placed = Placed {
        symbol,
        corners: [(0.0, 0.0), (edge, 0.0), (edge, edge), (0.0, edge)],
    };
    (size, rendered(size, size, size, &[placed]))
}

/// `pixels`, `width` by `height` without padding, blurred by a Gaussian of
/// standard deviation `sigma` pixels: a camera's lens out of focus. The
/// kernel reaches three deviations each way, run along the rows and then
/// the columns, the image's edge repeated beyond it.
pub(crate) fn blurred(pixels: &mut [u8], width: usize, height: usize, sigma: f64) {
    let reach = whole((3.0 * sigma).ceil()).max(1);
    // Each tap: how far before the pixel (negative) or after it, and its
    // weight.
    let taps: Vec<(bool, usize, f64)> = (0..=2 * reach)
        .map(|index| {
            let (before, distance) = if index < reach {
                (true, reach - index)
            } else {
                (false, index - reach)
            };
            let along = real(distance);
            (
                before,
                distance,
                (-(along * along) / (2.0 * sigma * sigma)).exp(),
            )
        })
        .collect();
    let total: f64 = taps.iter().map(|(.., weight)| weight).sum();
    let near = |place: usize, before: bool, distance: usize, length: usize| {
        if before {
            place.saturating_sub(distance)
        } else {
            (place + distance).min(length - 1)
        }
    };
    let pass = |source: &[u8], along_rows: bool| -> Vec<u8> {
        let mut out = vec![0_u8; source.len()];
        for y in 0..height {
            for x in 0..width {
                let mut sum = 0.0;
                for (before, distance, weight) in &taps {
                    let (sx, sy) = if along_rows {
                        (near(x, *before, *distance, width), y)
                    } else {
                        (x, near(y, *before, *distance, height))
                    };
                    sum += f64::from(source[sy * width + sx]) * weight;
                }
                out[y * width + x] = byte(sum / total);
            }
        }
        out
    };
    let rows = pass(pixels, true);
    let both = pass(&rows, false);
    pixels.copy_from_slice(&both);
}

/// The numbers of the xorshift generator from `seed`, made odd (Marsaglia,
/// "Xorshift RNGs", 2003: its shifts 13, 7 and 17 of 64 bits): what the
/// tests draw a payload's characters from, the same for the same seed.
pub(crate) fn xorshift(seed: u64) -> impl Iterator<Item = u64> {
    let mut state = seed | 1;
    std::iter::repeat_with(move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    })
}

/// A coordinate or a count as a whole number of pixels, rounded down:
/// every one here is small and not negative.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "sides and places of a few thousand pixels, never negative"
)]
pub(crate) fn whole(value: f64) -> usize {
    value.max(0.0) as usize
}
