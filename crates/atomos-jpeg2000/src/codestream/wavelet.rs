// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `j2c::idwt` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// its scalar path alone (the SIMD paths are not taken), the buffers held
// of the budget, the work spent per level and the slicing that cannot
// panic are atomos's own.

//! The inverse discrete wavelet transformation of T.800 Annex F: level by
//! level from the LL band up, each a horizontal pass that interleaves the
//! low and high bands of each row and lifts them (F.3.8), then a vertical
//! pass over the columns (F.3.5), with the 5-3 reversible or the 9-7
//! irreversible lifting steps (F.3.8.1 and F.3.8.2) and the symmetric
//! extension of F.3.7.

use atomos_budget::Budget;

use super::header::Wavelet;
use super::rectangle::Rectangle;
use super::structure::{Decomposition, Storage};
use crate::Error;
use crate::held::{Held, spend_rows};

/// The buffers of the transform, kept from tile to tile.
#[derive(Debug)]
pub(crate) struct WaveletBuffers {
    /// The transform's result.
    pub(crate) output: Held<f32>,
    /// The rectangle of `output`.
    pub(crate) rectangle: Rectangle,
    scratch: Held<f32>,
    row: Held<f32>,
}

impl WaveletBuffers {
    /// Empty buffers drawing on `budget`.
    pub(crate) fn new(budget: &Budget) -> Self {
        Self {
            output: Held::new(budget),
            rectangle: Rectangle::from_edges(0, 0, 0, 0),
            scratch: Held::new(budget),
            row: Held::new(budget),
        }
    }
}

/// Transforms `component`'s sub-bands into `buffers.output`, up to the
/// resolution `reduction` levels below the top.
pub(crate) fn apply(
    storage: &Storage<'_>,
    buffers: &mut WaveletBuffers,
    component: usize,
    reduction: u8,
    wavelet: Wavelet,
    budget: &Budget,
) -> Result<(), Error> {
    // The tile's structure was built for each of its components.
    let tile = storage
        .tile_decompositions
        .get(component)
        .cloned()
        .unwrap_or_default();
    let own = storage
        .decompositions
        .get(tile.decompositions.clone())
        .unwrap_or_default();
    let decompositions = own
        .get(..own.len().saturating_sub(usize::from(reduction)))
        .unwrap_or_default();
    let ll = storage
        .sub_bands
        .get(tile.first_ll_sub_band)
        .cloned()
        .unwrap_or_default();
    let ll_coefficients = storage
        .coefficients
        .get(ll.coefficients.clone())
        .unwrap_or_default();

    let Some(last) = decompositions.last() else {
        buffers.output.clear();
        buffers.output.extend_from_slice(budget, ll_coefficients)?;
        buffers.rectangle = ll.rectangle;
        return Ok(());
    };
    let row_length = last.rectangle.width() as usize + 4;
    if buffers.row.len() < row_length {
        buffers.row.resize(budget, row_length, 0.0)?;
    }

    // Start with the buffer that makes the last level land in `output`.
    let mut into_scratch = decompositions.len().is_multiple_of(2);
    for (level, decomposition) in decompositions.iter().enumerate() {
        let (input, output) = match (level, into_scratch) {
            (0, true) => (ll_coefficients, &mut buffers.scratch),
            (0, false) => (ll_coefficients, &mut buffers.output),
            (_, true) => (&buffers.output[..], &mut buffers.scratch),
            (_, false) => (&buffers.scratch[..], &mut buffers.output),
        };
        filter_2d(
            input,
            output,
            decomposition,
            wavelet,
            storage,
            &mut buffers.row,
            budget,
        )?;
        into_scratch = !into_scratch;
    }
    buffers.rectangle = last.rectangle;
    Ok(())
}

/// One level: `input`, the level's LL band, and its three other bands
/// into `output`.
fn filter_2d(
    input: &[f32],
    output: &mut Held<f32>,
    decomposition: &Decomposition,
    wavelet: Wavelet,
    storage: &Storage<'_>,
    row: &mut [f32],
    budget: &Budget,
) -> Result<(), Error> {
    let width = decomposition.rectangle.width() as usize;
    let height = decomposition.rectangle.height() as usize;
    spend_rows(budget, width as u64, height as u64)?;
    // Interleaving writes every sample, so what was there is not cleared.
    output.truncate(width * height);
    output.resize(budget, width * height, 0.0)?;
    if width == 0 || height == 0 {
        return Ok(());
    }
    interleave_and_filter_horizontal(input, output, decomposition, wavelet, storage, row);
    filter_1d(
        wavelet,
        &mut VerticalFilter {
            coefficients: output,
            width,
            height,
            low_first: decomposition.rectangle.y0.is_multiple_of(2),
        },
    );
    Ok(())
}

/// The horizontal pass: each row of the level, from the low band's row
/// and the high band's, filtered (T.800 F.3.4).
fn interleave_and_filter_horizontal(
    ll: &[f32],
    output: &mut [f32],
    decomposition: &Decomposition,
    wavelet: Wavelet,
    storage: &Storage<'_>,
    row: &mut [f32],
) {
    let Rectangle { x0, x1, y0, .. } = decomposition.rectangle;
    let width = decomposition.rectangle.width() as usize;
    let band = |index: usize| {
        storage
            .sub_bands
            .get(index)
            .and_then(|band| storage.coefficients.get(band.coefficients.clone()))
            .unwrap_or_default()
    };
    let [hl, lh, hh] = decomposition.sub_bands.map(band);
    let low_count = (x1.div_ceil(2) - x0.div_ceil(2)) as usize;
    let high_count = (x1 / 2 - x0 / 2) as usize;
    let (low, rest) = row.split_at_mut(low_count + 2);
    let high = &mut rest[..high_count + 2];
    let mut filter = HorizontalFilter {
        low_first: x0.is_multiple_of(2),
        low_count,
        high_count,
        low,
        high,
    };
    let (low_rows, high_rows) = if y0.is_multiple_of(2) { (0, 1) } else { (1, 0) };
    filter.filter_rows(
        wavelet,
        ll,
        hl,
        output.chunks_exact_mut(width).skip(low_rows).step_by(2),
    );
    filter.filter_rows(
        wavelet,
        lh,
        hh,
        output.chunks_exact_mut(width).skip(high_rows).step_by(2),
    );
}

/// A row's low and high samples, each with a sample of padding on each
/// side for the symmetric extension.
struct HorizontalFilter<'a> {
    low_first: bool,
    low_count: usize,
    high_count: usize,
    low: &'a mut [f32],
    high: &'a mut [f32],
}

impl HorizontalFilter<'_> {
    fn filter_rows<'a>(
        &mut self,
        wavelet: Wavelet,
        low_band: &[f32],
        high_band: &[f32],
        rows: impl Iterator<Item = &'a mut [f32]>,
    ) {
        for (index, row) in rows.enumerate() {
            copy_row(&mut self.low[1..=self.low_count], low_band, index);
            copy_row(&mut self.high[1..=self.high_count], high_band, index);
            filter_1d(wavelet, self);
            let low = &self.low[1..=self.low_count];
            let high = &self.high[1..=self.high_count];
            if self.low_first {
                interleave_row(low, high, row);
            } else {
                interleave_row(high, low, row);
            }
        }
    }
}

/// Copies row `index` of `band`, rows as long as `into`, into `into`;
/// zeros where the band has no such row.
fn copy_row(into: &mut [f32], band: &[f32], index: usize) {
    let start = index * into.len();
    let row = band.get(start..start + into.len()).unwrap_or_default();
    let values = row.iter().copied().chain(std::iter::repeat(0.0));
    for (into, value) in into.iter_mut().zip(values) {
        *into = value;
    }
}

impl Lifting for HorizontalFilter<'_> {
    fn sample_count(&self) -> usize {
        self.low_count + self.high_count
    }

    fn scale_low(&mut self, factor: f32) {
        scale(&mut self.low[1..=self.low_count], factor);
    }

    fn scale_high(&mut self, factor: f32) {
        scale(&mut self.high[1..=self.high_count], factor);
    }

    fn lift_low(&mut self, step: fn(f32, f32, f32) -> f32) {
        lift_band(self.low, self.high, usize::from(self.low_first), step);
    }

    fn lift_high(&mut self, step: fn(f32, f32, f32) -> f32) {
        lift_band(self.high, self.low, usize::from(!self.low_first), step);
    }
}

/// Lifts each sample of `target` with its two neighbours of `source`,
/// both padded by a sample at each side, the padding the symmetric
/// extension of `source` (T.800 F.3.7).
fn lift_band(
    target: &mut [f32],
    source: &mut [f32],
    offset: usize,
    step: fn(f32, f32, f32) -> f32,
) {
    let last = source.len() - 1;
    source[0] = source[1];
    source[last] = source[last - 1];
    let length = target.len() - 2;
    for (index, sample) in target[1..=length].iter_mut().enumerate() {
        *sample = step(
            *sample,
            source[index + 1 - offset],
            source[index + 2 - offset],
        );
    }
}

/// Writes `first` and `second` alternately into `output`, `first`'s
/// extra sample last.
fn interleave_row(first: &[f32], second: &[f32], output: &mut [f32]) {
    for (pair, (first, second)) in output
        .as_chunks_mut::<2>()
        .0
        .iter_mut()
        .zip(first.iter().zip(second))
    {
        pair[0] = *first;
        pair[1] = *second;
    }
    if first.len() > second.len()
        && let (Some(last), Some(value)) =
            (output.get_mut(second.len() * 2), first.get(second.len()))
    {
        *last = *value;
    }
}

/// The vertical pass over the rows of a level, in place.
struct VerticalFilter<'a> {
    coefficients: &'a mut [f32],
    width: usize,
    height: usize,
    low_first: bool,
}

impl VerticalFilter<'_> {
    fn scale_rows(&mut self, first_row: usize, factor: f32) {
        for row in self
            .coefficients
            .chunks_exact_mut(self.width)
            .skip(first_row)
            .step_by(2)
        {
            scale(row, factor);
        }
    }

    fn lift_rows(&mut self, first_row: usize, step: fn(f32, f32, f32) -> f32) {
        let (width, height) = (self.width, self.height);
        for row in (first_row..height).step_by(2) {
            // The symmetric extension: the row beyond an edge is the one
            // before it.
            let above = if row == 0 { 1 } else { row - 1 };
            let below = if row == height - 1 {
                height - 2
            } else {
                row + 1
            };
            let (before, rest) = self.coefficients.split_at_mut(row * width);
            let (current, after) = rest.split_at_mut(width);
            let neighbour = |other: usize| {
                if other < row {
                    &before[other * width..][..width]
                } else {
                    &after[(other - row - 1) * width..][..width]
                }
            };
            for ((sample, top), bottom) in current
                .iter_mut()
                .zip(neighbour(above))
                .zip(neighbour(below))
            {
                *sample = step(*sample, *top, *bottom);
            }
        }
    }
}

impl Lifting for VerticalFilter<'_> {
    fn sample_count(&self) -> usize {
        self.height
    }

    fn scale_low(&mut self, factor: f32) {
        self.scale_rows(usize::from(!self.low_first), factor);
    }

    fn scale_high(&mut self, factor: f32) {
        self.scale_rows(usize::from(self.low_first), factor);
    }

    fn lift_low(&mut self, step: fn(f32, f32, f32) -> f32) {
        self.lift_rows(usize::from(!self.low_first), step);
    }

    fn lift_high(&mut self, step: fn(f32, f32, f32) -> f32) {
        self.lift_rows(usize::from(self.low_first), step);
    }
}

/// A signal the lifting steps work on: its low (even) and high (odd)
/// samples.
trait Lifting {
    fn sample_count(&self) -> usize;
    fn scale_low(&mut self, factor: f32);
    fn scale_high(&mut self, factor: f32);
    fn lift_low(&mut self, step: fn(f32, f32, f32) -> f32);
    fn lift_high(&mut self, step: fn(f32, f32, f32) -> f32);
}

/// The one-dimensional synthesis (T.800 F.3.6): a signal of one sample
/// is itself, or halved where it is odd (F.3.7).
fn filter_1d(wavelet: Wavelet, signal: &mut impl Lifting) {
    if signal.sample_count() == 1 {
        signal.scale_high(0.5);
        return;
    }
    match wavelet {
        // T.800 equation F-5.
        Wavelet::Reversible53 => {
            signal.lift_low(|sample, left, right| sample - ((left + right) * 0.25 + 0.5).floor());
            signal.lift_high(|sample, left, right| sample + f32::midpoint(left, right).floor());
        }
        // T.800 equation F-6 and Table F.4.
        Wavelet::Irreversible97 => {
            signal.scale_low(KAPPA);
            signal.scale_high(1.0 / KAPPA);
            signal.lift_low(|sample, left, right| (left + right) * NEGATIVE_DELTA + sample);
            signal.lift_high(|sample, left, right| (left + right) * NEGATIVE_GAMMA + sample);
            signal.lift_low(|sample, left, right| (left + right) * NEGATIVE_BETA + sample);
            signal.lift_high(|sample, left, right| (left + right) * NEGATIVE_ALPHA + sample);
        }
    }
}

/// The lifting parameters of T.800 Table F.4, negated.
const NEGATIVE_ALPHA: f32 = 1.586_134_3;
const NEGATIVE_BETA: f32 = 0.052_980_117;
const NEGATIVE_GAMMA: f32 = -0.882_911_1;
const NEGATIVE_DELTA: f32 = -0.443_506_87;
const KAPPA: f32 = 1.230_174_1;

fn scale(samples: &mut [f32], factor: f32) {
    for sample in samples {
        *sample *= factor;
    }
}
