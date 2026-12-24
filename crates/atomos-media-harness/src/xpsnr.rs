// SPDX-License-Identifier: Apache-2.0

//! XPSNR, the extended perceptually weighted peak signal-to-noise ratio: a
//! PSNR whose squared errors are weighted block by block by how visible
//! they are. A block of little spatial and temporal activity -- a flat sky,
//! a still wall -- shows its errors plainly and weighs more; a busy or
//! moving block masks them and weighs less. It was published in
//!
//! - C. R. Helmrich, S. Bosse, H. Schwarz, D. Marpe, T. Wiegand, "A Study
//!   of the Extended Perceptually Weighted Peak Signal-to-Noise Ratio
//!   (XPSNR) for Video Compression with Different Resolutions and Bit
//!   Depths", ITU Journal: ICT Discoveries, vol. 3(1), 2020 ("the paper";
//!   equations are numbered as there), and
//! - C. R. Helmrich, M. Siekmann, S. Becker, S. Bosse, D. Marpe, T. Wiegand,
//!   "XPSNR: A Low-Complexity Extension of the Perceptually Weighted Peak
//!   Signal-to-Noise Ratio for High-Resolution Video Quality Assessment",
//!   ICASSP 2020,
//!
//! on the WPSNR of the JVET input documents H0047, K0206 and M0091 the paper
//! cites. This module was written 2026-12-24 from the papers above alone,
//! without reading any implementation; FFmpeg 7.1.6's printed figures serve
//! only as the test oracle. (The ITU paper, its submitted manuscript and
//! the JVET documents were read; the ICASSP paper, which the ITU paper
//! extends, was not at hand. Where they leave a point open, figures
//! printed by FFmpeg's binary, run as a black box on chosen frames,
//! settled it, as named below.)
//!
//! ## The measure
//!
//! A frame's luma plane is cut into blocks of [`block`] samples square
//! (H0047: four times the rounded `16 * sqrt(W * H / (1920 * 1080))`, at
//! most 128). Each block's activity `a` is the square of a quarter of the
//! mean of `|h_s| + 2 |h_t|` over the block, and at least `4^(BD - 8)`
//! (eq. 8 and Sec. 3): `h_s` the spatial
//! highpass `[-1 -2 -1; -2 12 -2; -1 -2 -1]` of the original (eq. 13),
//! taken where its support lies inside the picture (K0206: `0 < x < W - 1`,
//! `0 < y < H - 1`; H0047's inner block), and `h_t` the temporal highpass,
//! the difference to the previous frame up to 30 frames a second and the
//! second difference `s_i - 2 s_(i-1) + s_(i-2)` above (Sec. 3). Above
//! 2048 x 1280 samples both are taken on the 2 x 2 downsampled picture
//! with eq. 14's 6 x 6 kernel and eq. 15's sums of four, a sixteenth of
//! the mean then (Sec. 6). The block's weight is `sqrt(a_pic / a)` with
//! `a_pic = 2^(2 BD - 9) * sqrt(3840 * 2160 / (W * H))` (eq. 9 and 12). At
//! 640 x 480 samples or fewer each weight, in raster order, is lowered to
//! the largest of its left, upper and right neighbours' where it exceeds
//! them all (eq. 16, the left and upper already lowered). A frame measures
//! `10 log10(W H (2^BD - 1)^2 / sum_k w_k SSE_k)` (eq. 3 and 4) and a video
//! the square-mean-root of its frames (eq. 10). Below 2025 samples every
//! weight is one, the PSNR (H0047).
//!
//! ## Where the papers are silent, and where the figures depart from them
//!
//! The papers measure luma alone and leave a few edges open; FFmpeg's
//! figures decide those, and in four places they depart from what the
//! paper writes. Each is named here:
//!
//! - Departure: the block edge is H0047's, a multiple of four (28 at
//!   720 x 480), not the paper's eq. 6,
//!   `round(128 * sqrt(W H / (3840 * 2160)))` (26 there); the two agree at
//!   HD and UHD.
//! - Chroma: a chroma plane's errors are weighted by the luma blocks'
//!   weights over the co-located blocks of half the edge (the papers name
//!   chroma future work).
//! - Before the first frame the previous frames count as zero (the papers
//!   do not say), so the first frame's temporal highpass is the frame.
//! - A block at the picture's edge takes its spatial mean over the samples
//!   the filter reaches (H0047's inner block), its temporal mean over all
//!   its samples; a block cut short by the picture's edge, over its own
//!   samples rather than the full `N^2`.
//! - Departure: the lower activity limit is `4^(BD - 8)`, a sixteenth of
//!   the paper's `a_min^2` with `a_min = 2^(BD - 6)` (Sec. 3).
//! - Departure: the smoothing of eq. 16 lowers the first block too, where
//!   the paper starts at `k = 1`.
//! - Departure: a block that holds no position of the downsampled spatial
//!   filter -- the last column or row of blocks two samples wide -- has an
//!   activity of 1/16, which the papers do not define.
//!
//! FFmpeg 7.1.6 itself differs from the paper in three more places this
//! module does not follow, being outside its figures' cases: it takes the
//! first-order temporal highpass up to 31 frames a second, downsamples
//! above 2048 x 1152 samples, and rounds each frame's weighted sum to a
//! whole number.

use std::mem;

/// The largest block edge, in luma samples (H0047's `B_max`).
const LARGEST_BLOCK: usize = 128;

/// The samples of an ultra-high-definition frame, which `a_pic` is scaled
/// to (eq. 12).
const ULTRA_HIGH_DEFINITION: usize = 3840 * 2160;

/// Above this many samples the activity is taken on the 2 x 2 downsampled
/// picture (Sec. 6).
const DOWNSAMPLED_ABOVE: usize = 2048 * 1280;

/// At this many samples or fewer the block weights are smoothed (Sec. 6).
const SMOOTHED_UP_TO: usize = 640 * 480;

/// The highest frame rate whose temporal highpass is of first order
/// (Sec. 3).
const FIRST_ORDER_UP_TO: u32 = 30;

/// The temporal highpass's weight against the spatial one, gamma (Sec. 3).
const TEMPORAL_WEIGHT: f64 = 2.0;

/// The activity of a block that holds no position of the spatial filter.
const EMPTY_ACTIVITY: f64 = 1.0 / 16.0;

/// The spatial highpass at the input's resolution (eq. 13).
const SPATIAL: [[i32; 3]; 3] = [[-1, -2, -1], [-2, 12, -2], [-1, -2, -1]];

/// The spatial highpass that downsamples 2 x 2 as it filters (eq. 14),
/// its centre the four samples of offsets 2 and 3.
const DOWNSAMPLING: [[i32; 6]; 6] = [
    [0, -1, -1, -1, -1, 0],
    [-1, -2, -3, -3, -2, -1],
    [-1, -3, 12, 12, -3, -1],
    [-1, -3, 12, 12, -3, -1],
    [-1, -2, -3, -3, -2, -1],
    [0, -1, -1, -1, -1, 0],
];

/// The frames XPSNR measures: 4:2:0, even-sized, of one bit depth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Format {
    /// The luma plane's width, in samples.
    pub width: usize,
    /// The luma plane's height, in samples.
    pub height: usize,
    /// The bits of a sample, 8 to 16.
    pub depth: u32,
    /// Whole frames a second: above 30 the temporal highpass is of second
    /// order.
    pub frame_rate: u32,
}

impl Format {
    /// The width and height of plane `component`: the luma plane's for 0,
    /// half of them, rounded up, for the chroma planes 1 and 2.
    #[must_use]
    pub const fn plane(&self, component: usize) -> (usize, usize) {
        if component == 0 {
            (self.width, self.height)
        } else {
            (self.width.div_ceil(2), self.height.div_ceil(2))
        }
    }
}

/// One frame's three planes -- Y, U, V -- each row by row without padding;
/// a sample of 16 bits above `i16::MAX` is held by its bit pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picture {
    /// The Y, U and V planes.
    pub planes: [Vec<i16>; 3],
}

/// Why a frame cannot be measured.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The format is not one XPSNR defines.
    #[error(
        "XPSNR measures even-sized 4:2:0 frames of 8 to 16 bits, not {width} x {height} at {depth} bits"
    )]
    Format {
        /// The width given.
        width: usize,
        /// The height given.
        height: usize,
        /// The bit depth given.
        depth: u32,
    },
    /// A plane's length is not its format's.
    #[error("plane {component} holds {given} samples where the format has {wanted}")]
    Plane {
        /// The plane: 0 for Y, 1 for U, 2 for V.
        component: usize,
        /// The samples it holds.
        given: usize,
        /// The samples the format has.
        wanted: usize,
    },
}

/// The block edge in luma samples for a `width` x `height` picture:
/// `4 * round(16 * sqrt(width * height / (1920 * 1080)))`, at most 128
/// (H0047) -- 32 blocks of four at ultra-high definition, scaled by the
/// root of the area. That is `4 * round(sqrt(q))` for `q = W H / 8100`,
/// and `round(sqrt(q)) = ceil(floor(sqrt(4 q)) / 2)`, so it is exact in
/// integers. Below 2025 samples it is 1: every sample weighs alike.
#[must_use]
pub fn block(width: usize, height: usize) -> usize {
    let fours = (width.saturating_mul(height) / 2025).isqrt().div_ceil(2);
    fours.saturating_mul(4).clamp(1, LARGEST_BLOCK)
}

/// XPSNR over a video's frames, added one by one.
#[derive(Debug, Clone)]
pub struct Xpsnr {
    /// The frames' format.
    format: Format,
    /// The edge, in luma samples, of a block of one weight: [`block`]'s,
    /// or the picture's longer side where every weight is one.
    edge: usize,
    /// The blocks in a row.
    columns: usize,
    /// The activity that weighs the blocks; none below 2025 samples.
    activity: Option<Activity>,
    /// The frames added.
    frames: u32,
    /// Each component's sum over the frames of the root of its weighted
    /// squared error (eq. 10).
    root_sums: [f64; 3],
}

impl Xpsnr {
    /// A measure of frames of `format`.
    ///
    /// # Errors
    ///
    /// [`Error::Format`] unless the width and height are even and above
    /// zero and the depth is 8 to 16 bits.
    pub fn new(format: Format) -> Result<Self, Error> {
        let Format {
            width,
            height,
            depth,
            ..
        } = format;
        let defined = width > 0
            && height > 0
            && width.is_multiple_of(2)
            && height.is_multiple_of(2)
            && (8..=16).contains(&depth);
        let Some(area) = width.checked_mul(height).filter(|_| defined) else {
            return Err(Error::Format {
                width,
                height,
                depth,
            });
        };
        let block = block(width, height);
        let activity = (block > 1).then(|| Activity::new(format, area, block));
        let edge = if activity.is_some() {
            block
        } else {
            width.max(height)
        };
        Ok(Self {
            format,
            edge,
            columns: width.div_ceil(edge),
            activity,
            frames: 0,
            root_sums: [0.0; 3],
        })
    }

    /// Adds a frame: `distorted` against its `original`, whose luma plane
    /// sets the weights. Each component's XPSNR of this frame, in dB,
    /// infinite where the two are equal.
    ///
    /// # Errors
    ///
    /// [`Error::Plane`] where a plane's length is not the format's: the
    /// original's first, the components in order.
    pub fn add(&mut self, original: &Picture, distorted: &Picture) -> Result<[f64; 3], Error> {
        for picture in [original, distorted] {
            for (component, plane) in picture.planes.iter().enumerate() {
                let (width, height) = self.format.plane(component);
                let wanted = width * height;
                if plane.len() != wanted {
                    return Err(Error::Plane {
                        component,
                        given: plane.len(),
                        wanted,
                    });
                }
            }
        }
        let [luma, ..] = &original.planes;
        let weights = match &mut self.activity {
            Some(activity) => activity.weights(luma, self.format.width),
            None => vec![1.0],
        };
        let peak = self.peak();
        let mut figures = [0.0; 3];
        let planes = original.planes.iter().zip(&distorted.planes);
        let outputs = figures.iter_mut().zip(&mut self.root_sums);
        for (component, ((figure, root_sum), (original_plane, distorted_plane))) in
            outputs.zip(planes).enumerate()
        {
            let (width, height) = self.format.plane(component);
            let edge = if component == 0 {
                self.edge
            } else {
                self.edge / 2
            };
            let sums = squared_errors(original_plane, distorted_plane, width, edge, self.columns);
            let weighted: f64 = weights
                .iter()
                .zip(&sums)
                .map(|(&weight, &sum)| weight * real(sum))
                .sum();
            *root_sum += weighted.sqrt();
            *figure = decibels(width * height, peak, weighted);
        }
        self.frames = self.frames.saturating_add(1);
        Ok(figures)
    }

    /// Each component's XPSNR over all frames added, in dB: the
    /// square-mean-root of eq. 10, infinite where every frame was equal;
    /// none before a frame.
    #[must_use]
    pub fn total(&self) -> Option<[f64; 3]> {
        (self.frames > 0).then(|| {
            let peak = self.peak();
            let frames = f64::from(self.frames);
            let mut totals = [0.0; 3];
            for (component, (total, &root_sum)) in
                totals.iter_mut().zip(&self.root_sums).enumerate()
            {
                let (width, height) = self.format.plane(component);
                let mean_root = root_sum / frames;
                *total = decibels(width * height, peak, mean_root * mean_root);
            }
            totals
        })
    }

    /// The largest sample value, `2^BD - 1`.
    fn peak(&self) -> f64 {
        f64::from((1_u32 << self.format.depth) - 1)
    }
}

/// The spatio-temporal activity of a video's blocks, and the weights it
/// gives them.
#[derive(Debug, Clone)]
struct Activity {
    /// Whether the activity is taken on the 2 x 2 downsampled picture.
    downsampled: bool,
    /// Whether the temporal highpass is of second order.
    second_order: bool,
    /// Whether the weights are smoothed (eq. 16).
    smoothed: bool,
    /// `a_pic`, the activity of a block of weight one (eq. 12).
    picture: f64,
    /// The lowest activity a block counts with.
    floor: f64,
    /// The width of the grid the activity is taken on: the picture's, or
    /// half of it downsampled.
    grid_width: usize,
    /// The grid's height.
    grid_height: usize,
    /// A block's edge in grid cells.
    cell_edge: usize,
    /// The blocks in a row.
    columns: usize,
    /// The blocks in a column.
    rows: usize,
    /// The previous frame's input to the temporal highpass, grid cell by
    /// cell; zero before the first frame.
    previous: Vec<i32>,
    /// The input of the frame before the previous one.
    before: Vec<i32>,
}

impl Activity {
    /// The activity of frames of `format`, `area` luma samples, in blocks
    /// of `block` samples square.
    fn new(format: Format, area: usize, block: usize) -> Self {
        let downsampled = area > DOWNSAMPLED_ABOVE;
        let step = if downsampled { 2 } else { 1 };
        let (grid_width, grid_height) = (format.width / step, format.height / step);
        let cells = grid_width * grid_height;
        Self {
            downsampled,
            second_order: format.frame_rate > FIRST_ORDER_UP_TO,
            smoothed: area <= SMOOTHED_UP_TO,
            picture: f64::from(1_u32 << (2 * format.depth - 9))
                * (count(ULTRA_HIGH_DEFINITION) / count(area)).sqrt(),
            floor: f64::from(1_u32 << (2 * (format.depth - 8))),
            grid_width,
            grid_height,
            cell_edge: block / step,
            columns: format.width.div_ceil(block),
            rows: format.height.div_ceil(block),
            previous: vec![0; cells],
            before: vec![0; cells],
        }
    }

    /// The blocks' weights for an original frame of luma plane `luma`,
    /// `width` samples a row, in raster order; remembers the frame for the
    /// temporal highpass of the next.
    fn weights(&mut self, luma: &[i16], width: usize) -> Vec<f64> {
        let rows: Vec<&[i16]> = luma.chunks_exact(width).collect();
        let (spatial, source) = if self.downsampled {
            (
                highpass(&rows, &DOWNSAMPLING, 2, self.grid_width),
                quadruples(&rows),
            )
        } else {
            (
                highpass(&rows, &SPATIAL, 1, self.grid_width),
                rows.iter()
                    .flat_map(|row| row.iter().map(|&value| sample(value)))
                    .collect(),
            )
        };
        let temporal: Vec<u64> = source
            .iter()
            .zip(&self.previous)
            .zip(&self.before)
            .map(|((&current, &previous), &before)| {
                let difference = if self.second_order {
                    current - 2 * previous + before
                } else {
                    current - previous
                };
                u64::from(difference.unsigned_abs())
            })
            .collect();
        self.before = mem::replace(&mut self.previous, source);

        let blocks = self.columns * self.rows;
        let mut spatial_sums = vec![0; blocks];
        for (inner_row, values) in spatial.iter().enumerate() {
            let block_row = (inner_row + 1) / self.cell_edge;
            accumulate(
                &mut spatial_sums,
                self.columns,
                block_row,
                self.cell_edge,
                values,
            );
        }
        let mut temporal_sums = vec![0; blocks];
        for (row, values) in temporal.chunks_exact(self.grid_width).enumerate() {
            let block_row = row / self.cell_edge;
            accumulate(
                &mut temporal_sums,
                self.columns,
                block_row,
                self.cell_edge,
                values,
            );
        }

        let horizontal = spans(self.grid_width, self.cell_edge);
        let vertical = spans(self.grid_height, self.cell_edge);
        let sizes = vertical.iter().flat_map(|&(height, inner_height)| {
            horizontal
                .iter()
                .map(move |&(width, inner_width)| (height * width, inner_height * inner_width))
        });
        let scale = if self.downsampled { 16.0 } else { 4.0 };
        let mut weights: Vec<f64> = sizes
            .zip(spatial_sums.iter().zip(&temporal_sums))
            .map(|((cells, inner), (&spatial_sum, &temporal_sum))| {
                let activity = if inner == 0 {
                    EMPTY_ACTIVITY
                } else {
                    let spatial_mean = real(spatial_sum) / count(inner);
                    let temporal_mean = real(temporal_sum) / count(cells);
                    let mean = (spatial_mean + TEMPORAL_WEIGHT * temporal_mean) / scale;
                    (mean * mean).max(self.floor)
                };
                (self.picture / activity).sqrt()
            })
            .collect();
        if self.smoothed {
            smooth(&mut weights, self.columns);
        }
        weights
    }
}

/// The magnitudes of `kernel` -- `TAPS` square, moved `step` samples at a
/// time -- over the sample `rows`, wherever it lies wholly inside them:
/// one row of `grid_width` cells for each inner grid row, from the
/// second, zero in the first and last cell.
fn highpass<const TAPS: usize>(
    rows: &[&[i16]],
    kernel: &[[i32; TAPS]; TAPS],
    step: usize,
    grid_width: usize,
) -> Vec<Vec<u64>> {
    rows.windows(TAPS)
        .step_by(step)
        .map(|window| {
            let mut filtered = vec![0_i32; grid_width];
            for (row, taps) in window.iter().zip(kernel) {
                let reaches = row.windows(TAPS).step_by(step);
                for (output, samples) in filtered.iter_mut().skip(1).zip(reaches) {
                    *output += samples
                        .iter()
                        .zip(taps)
                        .map(|(&value, &tap)| sample(value) * tap)
                        .sum::<i32>();
                }
            }
            filtered
                .into_iter()
                .map(|value| u64::from(value.unsigned_abs()))
                .collect()
        })
        .collect()
}

/// The sums of each 2 x 2 quadruple of the sample `rows`, row by row: the
/// downsampled picture of eq. 15.
fn quadruples(rows: &[&[i16]]) -> Vec<i32> {
    rows.iter()
        .step_by(2)
        .zip(rows.iter().skip(1).step_by(2))
        .flat_map(|(upper, lower)| {
            let (upper_pairs, _) = upper.as_chunks::<2>();
            let (lower_pairs, _) = lower.as_chunks::<2>();
            upper_pairs
                .iter()
                .zip(lower_pairs)
                .map(|(top, bottom)| top.iter().chain(bottom).map(|&value| sample(value)).sum())
        })
        .collect()
}

/// Adds one grid row's `values` to the sums of the blocks of `block_row`,
/// `columns` blocks of `cell_edge` cells.
fn accumulate(
    sums: &mut [u64],
    columns: usize,
    block_row: usize,
    cell_edge: usize,
    values: &[u64],
) {
    let row_sums = sums
        .chunks_exact_mut(columns)
        .nth(block_row)
        .into_iter()
        .flatten();
    for (sum, part) in row_sums.zip(values.chunks(cell_edge)) {
        *sum += part.iter().sum::<u64>();
    }
}

/// Each block's extent along an axis of `cells` grid cells cut every
/// `cell_edge`: its cells, and those of them inside the outer two, where
/// the spatial filter lies.
fn spans(cells: usize, cell_edge: usize) -> Vec<(usize, usize)> {
    let inner_end = cells.saturating_sub(1);
    (0..cells)
        .step_by(cell_edge)
        .map(|start| {
            let end = (start + cell_edge).min(cells);
            (end - start, end.min(inner_end).saturating_sub(start.max(1)))
        })
        .collect()
}

/// Smooths `weights`, `columns` to a row, in place and in raster order:
/// each is lowered to the largest of its left, upper and right
/// neighbours' where it exceeds them all (eq. 16, from the first block).
fn smooth(weights: &mut [f64], columns: usize) {
    for block in 0..weights.len() {
        let column = block % columns;
        let left = if column > 0 {
            weights.get(block - 1)
        } else {
            None
        };
        let top = block
            .checked_sub(columns)
            .and_then(|above| weights.get(above));
        let right = if column + 1 < columns {
            weights.get(block + 1)
        } else {
            None
        };
        let largest = [left, top, right]
            .into_iter()
            .flatten()
            .copied()
            .reduce(f64::max);
        let lowered = weights.get_mut(block).into_iter().zip(largest);
        for (weight, largest) in lowered {
            *weight = weight.min(largest);
        }
    }
}

/// The squared errors of `distorted` against `original`, planes `width`
/// samples a row, summed by blocks of `edge` samples square, `columns` to
/// a row.
fn squared_errors(
    original: &[i16],
    distorted: &[i16],
    width: usize,
    edge: usize,
    columns: usize,
) -> Vec<u64> {
    let rows = (original.len() / width).div_ceil(edge);
    let mut sums = vec![0_u64; columns * rows];
    let pairs = original
        .chunks_exact(width)
        .zip(distorted.chunks_exact(width));
    for (row, (original_row, distorted_row)) in pairs.enumerate() {
        let row_sums = sums
            .chunks_exact_mut(columns)
            .nth(row / edge)
            .into_iter()
            .flatten();
        let parts = original_row.chunks(edge).zip(distorted_row.chunks(edge));
        for (sum, (original_part, distorted_part)) in row_sums.zip(parts) {
            *sum += original_part
                .iter()
                .zip(distorted_part)
                .map(|(&left, &right)| {
                    let error = u64::from(sample(left).abs_diff(sample(right)));
                    error * error
                })
                .sum::<u64>();
        }
    }
    sums
}

/// `10 log10(area peak^2 / weighted)`: infinite where `weighted` is zero.
fn decibels(area: usize, peak: f64, weighted: f64) -> f64 {
    10.0 * (count(area) * peak * peak / weighted).log10()
}

/// A sample's value: its 16 bits read unsigned.
fn sample(value: i16) -> i32 {
    i32::from(value.cast_unsigned())
}

/// A sum as a real number.
#[expect(
    clippy::cast_precision_loss,
    reason = "a sum's rounding to 53 bits lies far below the measure's precision"
)]
fn real(value: u64) -> f64 {
    value as f64
}

/// A count of samples as a real number.
fn count(value: usize) -> f64 {
    real(u64::try_from(value).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, Format, Picture, Xpsnr, block};

    /// The picture of frame `frame` of the oracle's pattern, original and
    /// distorted (8 bits, every sample taken modulo 256).
    fn pattern(format: Format, frame: i64) -> (Picture, Picture) {
        let byte = |value: i64| i16::try_from(value.rem_euclid(256)).expect("a byte");
        let plane = |component: usize, sample: &dyn Fn(i64, i64) -> i64| {
            let (width, height) = format.plane(component);
            (0..height)
                .flat_map(|y| (0..width).map(move |x| (x, y)))
                .map(|(x, y)| {
                    let x = i64::try_from(x).expect("a small coordinate");
                    let y = i64::try_from(y).expect("a small coordinate");
                    byte(sample(x, y))
                })
                .collect::<Vec<i16>>()
        };
        let original = Picture {
            planes: [
                plane(0, &|x, y| 7 * x + 13 * y + 5 * frame),
                plane(1, &|x, y| 3 * x + 5 * y + frame),
                plane(2, &|x, y| 11 * x + 2 * y + 3 * frame),
            ],
        };
        let distorted = Picture {
            planes: [
                plane(0, &|x, y| {
                    7 * x + 13 * y + 5 * frame + (x * y + frame) % 5 - 2
                }),
                plane(1, &|x, y| 3 * x + 5 * y + frame + (x + y) % 3 - 1),
                plane(2, &|x, y| 11 * x + 2 * y + 3 * frame),
            ],
        };
        (original, distorted)
    }

    /// FFmpeg 7.1.6's `xpsnr` filter printed these for the pattern's three
    /// frames: each frame's Y, U, V, then the totals. They take every path:
    /// first and second temporal order, smoothing (96 x 64, 32 x 32 below
    /// it as PSNR), the plain grid (720 x 480), the downsampled one
    /// (2304 x 1296) and its two-sample block column (2282 x 1296).
    #[test]
    fn every_path_gives_the_reference_filter_s_figures() {
        let cases = [
            (
                96,
                64,
                24,
                "25.9825 27.1453 inf 25.4295 28.4989 inf 26.5852 31.1031 inf 25.9863 28.7647 inf",
            ),
            (
                96,
                64,
                50,
                "25.9825 27.1453 inf 27.7281 33.0977 inf 25.6454 29.8765 inf 26.4052 29.7055 inf",
            ),
            (
                720,
                480,
                24,
                "28.6193 31.7346 inf 25.2186 27.6373 inf 26.0191 27.6521 inf 26.5018 28.8063 inf",
            ),
            (
                2304,
                1296,
                24,
                "31.1934 34.2789 inf 28.1313 30.5317 inf 28.9593 30.5322 inf 29.3343 31.6107 inf",
            ),
            (
                2282,
                1296,
                24,
                "29.5957 32.7358 inf 27.5489 30.1502 inf 28.5642 30.1515 inf 28.5295 30.9300 inf",
            ),
            (
                32,
                32,
                24,
                "20.5684 24.0711 inf 25.3032 49.8832 inf 25.3086 49.8832 inf 23.4250 32.7665 inf",
            ),
        ];
        for (width, height, frame_rate, expected) in cases {
            let format = Format {
                width,
                height,
                depth: 8,
                frame_rate,
            };
            let mut measure = Xpsnr::new(format).expect("a defined format");
            let mut figures = Vec::new();
            for frame in 0..3 {
                let (original, distorted) = pattern(format, frame);
                figures.extend(
                    measure
                        .add(&original, &distorted)
                        .expect("planes of the format"),
                );
            }
            figures.extend(measure.total().expect("three frames"));
            let printed: Vec<String> = figures
                .iter()
                .map(|figure| format!("{figure:.4}"))
                .collect();
            assert_eq!(
                printed.join(" "),
                expected,
                "{width} x {height} at {frame_rate}"
            );
        }
    }

    /// H0047's edge: 128 at UHD, 64 at HD, a multiple of four between,
    /// and 1 -- PSNR -- below 2025 samples.
    #[test]
    fn the_block_edge_is_32_at_uhd_scaled_by_the_root_of_the_area() {
        assert_eq!(block(3840, 2160), 128);
        assert_eq!(block(1920, 1080), 64);
        assert_eq!(block(720, 480), 28);
        assert_eq!(block(32, 32), 1);
    }

    /// An odd, empty or out-of-range format is refused with its own
    /// figures; a measure has no total before a frame; a plane of another
    /// length is named with both lengths.
    #[test]
    fn a_format_it_does_not_define_and_a_plane_of_another_size_are_refused() {
        for (width, height, depth) in [(0, 2, 8), (3, 2, 8), (4, 5, 8), (4, 4, 7), (4, 4, 17)] {
            let format = Format {
                width,
                height,
                depth,
                frame_rate: 24,
            };
            assert_eq!(
                Xpsnr::new(format).err(),
                Some(Error::Format {
                    width,
                    height,
                    depth
                })
            );
        }
        let format = Format {
            width: 4,
            height: 4,
            depth: 8,
            frame_rate: 24,
        };
        let mut measure = Xpsnr::new(format).expect("a defined format");
        assert_eq!(measure.total(), None);
        let original = Picture {
            planes: [vec![0; 16], vec![0; 4], vec![0; 4]],
        };
        let distorted = Picture {
            planes: [vec![0; 16], vec![0; 4], vec![0; 3]],
        };
        assert_eq!(
            measure.add(&original, &distorted),
            Err(Error::Plane {
                component: 2,
                given: 3,
                wanted: 4
            })
        );
    }

    /// 96 x 64 at 24 frames a second, 8 bits.
    const SMALL: Format = Format {
        width: 96,
        height: 64,
        depth: 8,
        frame_rate: 24,
    };

    /// A 96 x 64 picture of random samples.
    fn picture() -> impl Strategy<Value = Picture> {
        (
            proptest::collection::vec(0_i16..256, 96 * 64),
            proptest::collection::vec(0_i16..256, 48 * 32),
            proptest::collection::vec(0_i16..256, 48 * 32),
        )
            .prop_map(|(luma, blue, red)| Picture {
                planes: [luma, blue, red],
            })
    }

    /// The figures of one frame of `original` against itself shifted by
    /// `offset`.
    fn shifted(original: &Picture, offset: i16) -> [f64; 3] {
        let distorted = Picture {
            planes: original
                .planes
                .clone()
                .map(|plane| plane.into_iter().map(|value| value + offset).collect()),
        };
        let mut measure = Xpsnr::new(SMALL).expect("a defined format");
        measure
            .add(original, &distorted)
            .expect("planes of the format")
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Whatever the frames, a frame equal to its original has no
        /// weighted error: infinite per frame and in the total.
        #[test]
        fn equal_frames_are_infinitely_alike(
            frames in proptest::collection::vec(picture(), 1..4),
        ) {
            let infinite = |figures: &[f64; 3]| {
                figures.iter().all(|figure| figure.is_infinite() && *figure > 0.0)
            };
            let mut measure = Xpsnr::new(SMALL).expect("a defined format");
            for frame in &frames {
                let figures = measure.add(frame, frame).expect("planes of the format");
                prop_assert!(infinite(&figures), "{figures:?}");
            }
            let total = measure.total().expect("a frame");
            prop_assert!(infinite(&total), "{total:?}");
        }

        /// The weights come from the original alone, so a larger error on
        /// it measures strictly lower in every component (monotonicity).
        #[test]
        fn a_larger_error_measures_lower(offset in 1_i16..20) {
            let ramp = |samples: i16| -> Vec<i16> {
                (0..samples).map(|index| index % 200).collect()
            };
            let original = Picture {
                planes: [ramp(96 * 64), ramp(48 * 32), ramp(48 * 32)],
            };
            let nearer = shifted(&original, offset);
            let farther = shifted(&original, offset + 1);
            prop_assert!(
                nearer.iter().zip(&farther).all(|(near, far)| far < near),
                "{nearer:?} {farther:?}"
            );
        }
    }
}
