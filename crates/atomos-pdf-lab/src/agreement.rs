// SPDX-License-Identifier: Apache-2.0

//! How far two drawings of one page agree (decision 0254 section 8; the
//! research's strand C, section 2, "Comparison").
//!
//! Two engines never draw a page to the same pixels: one hints its glyphs
//! and another does not, one rounds the page's size up and another cuts
//! it, one filters an image another samples. So the measure that decides
//! is **shift-tolerant**: a pixel of one drawing differs only if no pixel
//! within one step of it in the other -- its own place and the eight
//! around it -- is within [`CHANNEL_TOLERANCE`] in every channel; the
//! fraction of pixels that differ is taken both ways and the larger
//! kept, so that the measure is symmetric and a mark one drawing lacks is
//! counted wherever it is. A page whose drawings differ in size by
//! [`SIZE_TOLERANCE`] pixels or less on each side is compared on the top
//! left part both have; a larger difference is a different page box, a
//! disagreement of geometry no pixel is compared over, counted as
//! differing.
//!
//! That is stricter than strand C, which resized such a pair bilinearly
//! to one size, flagged it and compared it still: 59 of its comparisons
//! differed in size by more than 3 pixels. A resize hides a wrong page
//! box, so the lab does not resize; on those pages this measure's figures
//! and strand C's are not alike, and the one is not to be read against
//! the other.
//!
//! Beside it, for the reader of a disagreement and never deciding: the
//! strict fraction (a pixel differs if any channel differs by more than
//! the tolerance at its own place), the peak signal-to-noise ratio, and
//! the structural similarity index (SSIM) of Wang, Bovik, Sheikh and
//! Simoncelli (IEEE Transactions on Image Processing 13(4), 2004) on the
//! pages' luma, as their reference implementation computes it: an 11 by
//! 11 Gaussian window of standard deviation 1.5, constants `K1 = 0.01`
//! and `K2 = 0.03` over a range of 255, averaged over every window that
//! lies wholly inside the page.

use crate::raster::Raster;

/// The most a channel may differ for two pixels to be alike.
pub const CHANNEL_TOLERANCE: u8 = 32;

/// How far, in pixels, a pixel's match may lie from its own place, in
/// either direction: one, a neighbourhood of three by three.
pub const SHIFT_RADIUS: u32 = 1;

/// The most two drawings of a page may differ in width or height and
/// still be compared, on the part both have.
pub const SIZE_TOLERANCE: u32 = 3;

/// Below this shift-tolerant fraction two drawings agree.
pub const AGREES_BELOW: f64 = 0.01;

/// Below this one, and not below [`AGREES_BELOW`], they differ in a
/// minor way.
pub const MINOR_BELOW: f64 = 0.05;

/// The side of SSIM's window, in pixels.
pub const SSIM_WINDOW: usize = 11;

/// The standard deviation of SSIM's Gaussian window, in pixels.
pub const SSIM_SIGMA: f64 = 1.5;

/// SSIM's constant of the means' term, `(K1 L)^2` with `K1 = 0.01` and
/// `L = 255`.
const SSIM_C1: f64 = (0.01 * 255.0) * (0.01 * 255.0);

/// SSIM's constant of the variances' term, `(K2 L)^2` with `K2 = 0.03`.
const SSIM_C2: f64 = (0.03 * 255.0) * (0.03 * 255.0);

/// Two drawings of a page compared.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Compared {
    /// Of sizes close enough to compare, and compared.
    Pixels(Measures),
    /// Of sizes further apart than [`SIZE_TOLERANCE`]: their page boxes
    /// differ, and no pixel is compared.
    Geometry {
        /// The first drawing's width and height.
        first: (u32, u32),
        /// The second's.
        second: (u32, u32),
    },
}

/// What a comparison measured, each over the part of the page both
/// drawings have.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Measures {
    /// The shift-tolerant fraction of pixels that differ, the larger of
    /// the two directions: what decides.
    pub tolerant: f64,
    /// The fraction of pixels of which any channel differs by more than
    /// [`CHANNEL_TOLERANCE`] at the same place.
    pub strict: f64,
    /// The peak signal-to-noise ratio in decibels over every channel;
    /// infinite for drawings alike to the bit.
    pub psnr: f64,
    /// The mean structural similarity of the pages' luma; none for a page
    /// narrower or lower than [`SSIM_WINDOW`].
    pub ssim: Option<f64>,
    /// The width and height compared.
    pub compared: (u32, u32),
}

/// How two drawings of a page agree, by the shift-tolerant fraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// Below [`AGREES_BELOW`].
    Agrees,
    /// Below [`MINOR_BELOW`].
    Minor,
    /// At [`MINOR_BELOW`] or above, or of a different geometry.
    Differs,
}

impl Compared {
    /// Its class.
    #[must_use]
    pub fn class(&self) -> Class {
        match self {
            Self::Pixels(measures) if measures.tolerant < AGREES_BELOW => Class::Agrees,
            Self::Pixels(measures) if measures.tolerant < MINOR_BELOW => Class::Minor,
            Self::Pixels(_) | Self::Geometry { .. } => Class::Differs,
        }
    }
}

/// `first` and `second` compared.
#[must_use]
pub fn compare(first: &Raster, second: &Raster) -> Compared {
    if first.width().abs_diff(second.width()) > SIZE_TOLERANCE
        || first.height().abs_diff(second.height()) > SIZE_TOLERANCE
    {
        return Compared::Geometry {
            first: (first.width(), first.height()),
            second: (second.width(), second.height()),
        };
    }
    let width = first.width().min(second.width());
    let height = first.height().min(second.height());
    let first = first.cropped(width, height);
    let second = second.cropped(width, height);
    Compared::Pixels(Measures {
        tolerant: unmatched(&first, &second).max(unmatched(&second, &first)),
        strict: strict(&first, &second),
        psnr: psnr(&first, &second),
        ssim: ssim(&first, &second),
        compared: (width, height),
    })
}

/// Whether two pixels are alike: every channel within the tolerance.
fn alike(first: [u8; 3], second: [u8; 3]) -> bool {
    first
        .iter()
        .zip(second)
        .all(|(a, b)| a.abs_diff(b) <= CHANNEL_TOLERANCE)
}

/// `numerator / denominator` in floating point, exact for every count of
/// pixels a page can have (below 2^53); a page is never empty
/// ([`Raster::new`]), so a count of its pixels is never nought.
fn ratio(numerator: u64, denominator: u64) -> f64 {
    let wide = |value: u64| {
        let high = u32::try_from(value >> 32).unwrap_or(u32::MAX);
        let low = u32::try_from(value & u64::from(u32::MAX)).unwrap_or(u32::MAX);
        f64::from(high) * 4_294_967_296.0 + f64::from(low)
    };
    wide(numerator) / wide(denominator)
}

/// The fraction of `from`'s pixels with no alike pixel in `to` within
/// [`SHIFT_RADIUS`] of their place; both of one size.
fn unmatched(from: &Raster, to: &Raster) -> f64 {
    let (width, height) = (from.width(), from.height());
    let places = (0..height).flat_map(|y| (0..width).map(move |x| (x, y)));
    let mut count = 0_u64;
    for (&pixel, (x, y)) in from.pixels().iter().zip(places) {
        let ys = y.saturating_sub(SHIFT_RADIUS)..=(y + SHIFT_RADIUS).min(height - 1);
        let matched = ys.into_iter().any(|near_y| {
            let xs = x.saturating_sub(SHIFT_RADIUS)..=(x + SHIFT_RADIUS).min(width - 1);
            xs.into_iter()
                .filter_map(|near_x| to.pixel(near_x, near_y))
                .any(|other| alike(pixel, other))
        });
        count += u64::from(!matched);
    }
    ratio(count, u64::from(width) * u64::from(height))
}

/// The fraction of places whose pixels are not alike; both of one size.
fn strict(first: &Raster, second: &Raster) -> f64 {
    let count = first
        .pixels()
        .iter()
        .zip(second.pixels())
        .filter(|(a, b)| !alike(**a, **b))
        .count();
    ratio(
        u64::try_from(count).unwrap_or(u64::MAX),
        u64::try_from(first.pixels().len()).unwrap_or(u64::MAX),
    )
}

/// The peak signal-to-noise ratio over every channel; both of one size.
fn psnr(first: &Raster, second: &Raster) -> f64 {
    let mut squares = 0.0_f64;
    for (a, b) in first.pixels().iter().zip(second.pixels()) {
        for (x, y) in a.iter().zip(b) {
            let difference = f64::from(x.abs_diff(*y));
            squares += difference * difference;
        }
    }
    if squares == 0.0 {
        return f64::INFINITY;
    }
    let samples = u64::try_from(first.pixels().len()).unwrap_or(u64::MAX) * 3;
    let mean = squares / ratio(samples, 1);
    10.0 * (255.0 * 255.0 / mean).log10()
}

/// A page's luma, ITU-R BT.601's weights, row by row.
fn luma(raster: &Raster) -> Vec<f64> {
    raster
        .pixels()
        .iter()
        .map(|[r, g, b]| 0.299 * f64::from(*r) + 0.587 * f64::from(*g) + 0.114 * f64::from(*b))
        .collect()
}

/// How far SSIM's window reaches from its middle: five pixels each way.
const SSIM_REACH: i32 = 5;

/// SSIM's window as one dimension of its separable Gaussian, summing to
/// one.
fn gaussian() -> [f64; SSIM_WINDOW] {
    let mut weights = [0.0; SSIM_WINDOW];
    let mut sum = 0.0;
    for (offset, weight) in (-SSIM_REACH..=SSIM_REACH).zip(weights.iter_mut()) {
        let offset = f64::from(offset);
        *weight = (-(offset * offset) / (2.0 * SSIM_SIGMA * SSIM_SIGMA)).exp();
        sum += *weight;
    }
    weights.map(|weight| weight / sum)
}

/// `plane` of `width` by `height` filtered by the window in both
/// directions, keeping only the places where the window lies wholly
/// inside: `width - 10` by `height - 10`.
fn filtered(plane: &[f64], width: usize, height: usize, window: &[f64; SSIM_WINDOW]) -> Vec<f64> {
    let inner_width = width + 1 - SSIM_WINDOW;
    let inner_height = height + 1 - SSIM_WINDOW;
    let mut across: Vec<f64> = Vec::with_capacity(inner_width * height);
    for row in plane.chunks_exact(width) {
        for x in 0..inner_width {
            across.push(
                row[x..x + SSIM_WINDOW]
                    .iter()
                    .zip(window)
                    .map(|(value, weight)| value * weight)
                    .sum(),
            );
        }
    }
    let mut down: Vec<f64> = Vec::with_capacity(inner_width * inner_height);
    for y in 0..inner_height {
        for x in 0..inner_width {
            down.push(
                window
                    .iter()
                    .enumerate()
                    .map(|(step, weight)| across[(y + step) * inner_width + x] * weight)
                    .sum(),
            );
        }
    }
    down
}

/// The mean structural similarity of two pages' luma; both of one size,
/// none where the page is smaller than the window.
fn ssim(first: &Raster, second: &Raster) -> Option<f64> {
    let width = usize::try_from(first.width()).ok()?;
    let height = usize::try_from(first.height()).ok()?;
    if width < SSIM_WINDOW || height < SSIM_WINDOW {
        return None;
    }
    let window = gaussian();
    let x = luma(first);
    let y = luma(second);
    let product =
        |a: &[f64], b: &[f64]| -> Vec<f64> { a.iter().zip(b).map(|(p, q)| p * q).collect() };
    let mean_x = filtered(&x, width, height, &window);
    let mean_y = filtered(&y, width, height, &window);
    let square_x = filtered(&product(&x, &x), width, height, &window);
    let square_y = filtered(&product(&y, &y), width, height, &window);
    let cross = filtered(&product(&x, &y), width, height, &window);
    let mut total = 0.0;
    for index in 0..mean_x.len() {
        let (mx, my) = (mean_x[index], mean_y[index]);
        let variance_x = square_x[index] - mx * mx;
        let variance_y = square_y[index] - my * my;
        let covariance = cross[index] - mx * my;
        total += ((2.0 * mx * my + SSIM_C1) * (2.0 * covariance + SSIM_C2))
            / ((mx * mx + my * my + SSIM_C1) * (variance_x + variance_y + SSIM_C2));
    }
    Some(total / ratio(u64::try_from(mean_x.len()).ok()?, 1))
}

#[cfg(test)]
mod tests {
    use super::{SSIM_REACH, SSIM_WINDOW, gaussian, ratio};

    /// Verifies: REQ-PDF-30. Technique: equivalence partitioning.
    /// Oracle: the definition of a normalised Gaussian window.
    #[test]
    fn the_window_sums_to_one_and_is_symmetric_about_its_middle() {
        let window = gaussian();
        assert_eq!(usize::try_from(2 * SSIM_REACH + 1), Ok(SSIM_WINDOW));
        assert!((window.iter().sum::<f64>() - 1.0).abs() < 1e-12);
        for index in 0..SSIM_WINDOW {
            assert_eq!(
                window[index].to_bits(),
                window[SSIM_WINDOW - 1 - index].to_bits()
            );
        }
        assert!(window[SSIM_WINDOW / 2] > window[0]);
    }

    /// Verifies: REQ-PDF-30. Technique: boundary value analysis.
    /// Oracle: integer division done by hand.
    #[test]
    fn a_ratio_is_exact_beyond_the_thirty_two_bits() {
        assert_eq!(ratio(1 << 40, 1 << 39).to_bits(), 2.0_f64.to_bits());
        assert_eq!(ratio(3, 4).to_bits(), 0.75_f64.to_bits());
    }
}
