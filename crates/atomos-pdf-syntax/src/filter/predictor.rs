// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `filter::predictor` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the reading of the parameters, the PNG row filters
// written from the PNG specification in place of the png crate's, and the
// work in place are atomos's own.

//! The predictors of `LZWDecode`, `FlateDecode` and `BrotliDecode` (ISO
//! 32000-2 section 7.4.4.4), undone in place on the decoded bytes.
//!
//! The parameters describe the image the data are rows of: `/Colors`
//! components per sample (at least 1), each `/BitsPerComponent` bits (1,
//! 2, 4, 8 or 16), `/Columns` samples per row (at least 1); a row is
//! `ceil(Colors * BitsPerComponent * Columns / 8)` bytes. `/Predictor` 1,
//! the default, is no prediction; 2 is TIFF's horizontal differencing;
//! 10 to 15 are PNG's filters, where each row is preceded by a byte naming
//! its own filter, whichever of 10 to 15 the stream names.
//!
//! - TIFF predictor 2 (TIFF 6.0 section 14): each component of a row but
//!   the first sample's is stored as its difference, modulo
//!   `2^BitsPerComponent`, from the same component of the sample to its
//!   left; the bits that pad a row to a whole byte are left alone.
//! - PNG filters (PNG specification, third edition, section 9.2): with
//!   `a` the byte one whole pixel (`ceil(Colors * BitsPerComponent / 8)`
//!   bytes) to the left, `b` the byte above and `c` the byte above `a`, all
//!   0 beyond the image, type 0 (None) stores `x`, 1 (Sub) `x - a`, 2 (Up)
//!   `x - b`, 3 (Average) `x - floor((a + b) / 2)` and 4 (Paeth) `x -
//!   PaethPredictor(a, b, c)`, all modulo 256. A row naming another type
//!   is left as it is stored, as the png crate and hayro read it, and
//!   said ([`Code::PredictorRowTypeUnknown`]).
//!
//! Undoing a prediction needs no memory beside the data: TIFF's works
//! within each row; PNG's moves each row down over the filter-type bytes
//! before it, so the row above is always the one just undone. A last row
//! that the data cut short is undone as far as it goes, and said
//! ([`Code::PredictorRowShort`]): the parameters promised a whole row.
//!
//! [`Code::PredictorRowTypeUnknown`]: crate::diagnostic::Code::PredictorRowTypeUnknown
//! [`Code::PredictorRowShort`]: crate::diagnostic::Code::PredictorRowShort

use std::cell::Cell;

use super::Output;
use crate::object::Dictionary;
use crate::object::keys::{BITS_PER_COMPONENT, COLORS, COLUMNS, PREDICTOR};

/// A predictor's parameters out of range: the data are left as decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct OutOfRange;

/// What undoing a prediction met that the parameters did not promise: each
/// is said by the caller as a diagnostic of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct Undone {
    /// The data ended inside a row, which was undone as far as it goes.
    pub(super) short_row: bool,
    /// A PNG row named a filter type of none of 0 to 4, and was left as
    /// it is stored.
    pub(super) unknown_row_type: bool,
}

/// The image the predicted data are rows of.
#[derive(Debug, Clone, Copy)]
struct Rows {
    colours: usize,
    bits_per_component: usize,
    columns: usize,
}

/// Undoes the predictor `parameters` name on the bytes of `output`.
pub(super) fn apply(
    output: &mut Output,
    parameters: &Dictionary<'_>,
) -> Result<Undone, OutOfRange> {
    let predictor = parameter(parameters, PREDICTOR, 1)?;
    if predictor == 1 {
        return Ok(Undone::default());
    }
    let colours = parameter(parameters, COLORS, 1)?;
    let bits_per_component = parameter(parameters, BITS_PER_COMPONENT, 8)?;
    let columns = parameter(parameters, COLUMNS, 1)?;
    if colours == 0 || columns == 0 || !matches!(bits_per_component, 1 | 2 | 4 | 8 | 16) {
        return Err(OutOfRange);
    }
    let bits_per_pixel = colours.checked_mul(bits_per_component).ok_or(OutOfRange)?;
    let length = columns
        .checked_mul(bits_per_pixel)
        .ok_or(OutOfRange)?
        .div_ceil(8);
    let rows = Rows {
        colours,
        bits_per_component,
        columns,
    };
    match predictor {
        2 => {
            let data = output.bytes_mut();
            let short_row = !data.len().is_multiple_of(length);
            for row in data.chunks_mut(length) {
                tiff_row(rows, row);
            }
            Ok(Undone {
                short_row,
                unknown_row_type: false,
            })
        }
        10..=15 => {
            let (kept, undone) = png(output.bytes_mut(), bits_per_pixel.div_ceil(8), length);
            output.truncate(kept);
            Ok(undone)
        }
        _ => Err(OutOfRange),
    }
}

/// The parameter `key` of `parameters`, or `default` where it is absent; out
/// of range where it is there but no whole number from 0.
fn parameter(parameters: &Dictionary<'_>, key: &[u8], default: usize) -> Result<usize, OutOfRange> {
    if !parameters.contains_key(key) {
        return Ok(default);
    }
    parameters.get::<usize>(key).ok_or(OutOfRange)
}

/// Undoes TIFF's horizontal differencing on one row: each sample, in
/// order, gains the sample `colours` before it, which was undone first.
/// The row's bytes are cells, so that one sample is read while another is
/// written.
fn tiff_row(rows: Rows, row: &mut [u8]) {
    let Rows {
        colours,
        bits_per_component,
        columns,
    } = rows;
    let components = columns.saturating_mul(colours);
    let cells = Cell::from_mut(row).as_slice_of_cells();
    if bits_per_component == 16 {
        let (pairs, _) = cells.as_chunks::<2>();
        let samples = pairs.iter().take(components);
        for ([left_high, left_low], [high, low]) in samples.clone().zip(samples.skip(colours)) {
            let left = u16::from_be_bytes([left_high.get(), left_low.get()]);
            let value = u16::from_be_bytes([high.get(), low.get()]).wrapping_add(left);
            let [new_high, new_low] = value.to_be_bytes();
            high.set(new_high);
            low.set(new_low);
        }
        return;
    }
    // One field of 1, 2, 4 or 8 bits: its byte and its shift from the
    // byte's low end, the most significant field first.
    let per_byte = 8 / bits_per_component;
    let mask = u8::MAX >> (8 - bits_per_component);
    let fields = cells
        .iter()
        .flat_map(|cell| (1..=per_byte).map(move |place| (cell, 8 - bits_per_component * place)))
        .take(components);
    for ((left, left_shift), (cell, shift)) in fields.clone().zip(fields.skip(colours)) {
        let value = (cell.get() >> shift).wrapping_add(left.get() >> left_shift) & mask;
        cell.set((cell.get() & !(mask << shift)) | (value << shift));
    }
}

/// Undoes PNG's filters on `data`, rows of `length` bytes each after a
/// filter-type byte, moving each row over the type bytes before it;
/// returns how many bytes the rows hold, and what it met that the
/// parameters did not promise.
fn png(data: &mut [u8], bytes_per_pixel: usize, length: usize) -> (usize, Undone) {
    let mut read = 0;
    let mut written = 0;
    let mut undone = Undone::default();
    while let Some(&kind) = data.get(read) {
        let from = read + 1;
        let to = from.saturating_add(length).min(data.len());
        data.copy_within(from..to, written);
        let (done, rest) = data.split_at_mut(written);
        let above = done
            .get(written.saturating_sub(length)..)
            .unwrap_or_default();
        let row = rest.get_mut(..to - from).unwrap_or_default();
        undone.short_row |= row.len() < length;
        undone.unknown_row_type |= kind > 4;
        png_row(kind, bytes_per_pixel, above, row);
        written += to - from;
        read = to;
    }
    (written, undone)
}

/// Undoes one PNG filter on `row`, `above` the row before it (empty for
/// the first). The row's bytes are cells, so that the byte to the left,
/// undone first, is read while the next is written.
fn png_row(kind: u8, bytes_per_pixel: usize, above: &[u8], row: &mut [u8]) {
    let cells = Cell::from_mut(row).as_slice_of_cells();
    for (index, cell) in cells.iter().enumerate() {
        let left = index.checked_sub(bytes_per_pixel);
        let a = left.and_then(|left| cells.get(left)).map_or(0, Cell::get);
        let b = above.get(index).copied().unwrap_or(0);
        let c = left.and_then(|left| above.get(left)).copied().unwrap_or(0);
        let prediction = match kind {
            1 => a,
            2 => b,
            3 => a.midpoint(b),
            4 => paeth(a, b, c),
            _ => 0,
        };
        cell.set(cell.get().wrapping_add(prediction));
    }
}

/// The Paeth predictor (PNG specification, section 9.4): of `a`, `b` and
/// `c`, the nearest to `a + b - c`, ties going to `a`, then `b`.
fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let (a16, b16, c16) = (i16::from(a), i16::from(b), i16::from(c));
    let estimate = a16 + b16 - c16;
    let distance_a = (estimate - a16).abs();
    let distance_b = (estimate - b16).abs();
    let distance_c = (estimate - c16).abs();
    if distance_a <= distance_b && distance_a <= distance_c {
        a
    } else if distance_b <= distance_c {
        b
    } else {
        c
    }
}
