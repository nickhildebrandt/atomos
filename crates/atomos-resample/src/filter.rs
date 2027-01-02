// SPDX-License-Identifier: Apache-2.0

//! The filter: Lanczos's window of three lobes, its weights along each
//! side, and the rows of the target filtered in bands, each row of the
//! picture read once into a window of rows filtered along.

use std::f64::consts::PI;
use std::num::NonZeroUsize;

use crate::Samples;
use crate::transfer::{Transfer, steps};

/// The lobes of Lanczos's window on each side of its centre.
const LOBES: f64 = 3.0;

/// What one band of the target's rows is filtered in, made before its
/// thread starts, so that a thread allocates nothing of its own: a row of
/// the picture in linear light, the window of rows filtered along, and
/// the row of the target summed down them.
struct Room<const LANES: usize> {
    /// A row of the picture, linear.
    line: Vec<[f32; LANES]>,
    /// As many rows filtered along as the filter is tall, each the
    /// target's width: the picture's row `r` in `window[r % taps]`.
    window: Vec<Vec<[f32; LANES]>>,
    /// A row of the target, summed down the window.
    column: Vec<[f32; LANES]>,
}

/// The `pixels` of a picture of `source` -- its width and height -- laid
/// as `samples` and packed, filtered into `target` in `threads` bands.
pub(crate) fn filtered(
    pixels: &[u8],
    samples: Samples,
    source: (u32, u32),
    target: (u32, u32),
    threads: NonZeroUsize,
) -> Vec<u8> {
    let across = Weights::new(source.0, target.0);
    let down = Weights::new(source.1, target.1);
    // Each layout of samples a filter of its own, its channels and lanes
    // known to the compiler: the loops over a pixel's lanes are unrolled
    // and the sums over a row made several lanes at a time.
    match samples {
        Samples::G8 => bands::<1, 1, false, false>(pixels, &across, &down, threads),
        Samples::G8a8 => bands::<2, 2, true, false>(pixels, &across, &down, threads),
        Samples::R8g8b8 => bands::<3, 4, false, false>(pixels, &across, &down, threads),
        Samples::R8g8b8a8 => bands::<4, 4, true, false>(pixels, &across, &down, threads),
        Samples::G16 => bands::<1, 1, false, true>(pixels, &across, &down, threads),
        Samples::G16a16 => bands::<2, 2, true, true>(pixels, &across, &down, threads),
        Samples::R16g16b16 => bands::<3, 4, false, true>(pixels, &across, &down, threads),
        Samples::R16g16b16a16 => bands::<4, 4, true, true>(pixels, &across, &down, threads),
    }
}

/// The `pixels` of a picture of `CHANNELS` channels -- its alpha the
/// last where `ALPHA` -- of eight bits a sample, or sixteen where
/// `SIXTEEN`, filtered `across` and `down` into the target's, each pixel's
/// sums in `LANES` lanes: its colours from the first, its alpha in the
/// last, the rest nought. The target's rows are filtered in `threads`
/// bands, the first on the caller's thread.
fn bands<const CHANNELS: usize, const LANES: usize, const ALPHA: bool, const SIXTEEN: bool>(
    pixels: &[u8],
    across: &Weights,
    down: &Weights,
    threads: NonZeroUsize,
) -> Vec<u8> {
    let stored = CHANNELS * if SIXTEEN { 2 } else { 1 };
    let target_row = across.spans.len() * stored;
    let rows = down.spans.len();
    let band = rows.div_ceil(threads.get());
    let transfer = Transfer::new(SIXTEEN);
    let mut target = vec![0; target_row * rows];
    let mut rooms: Vec<Room<LANES>> = (0..rows.div_ceil(band))
        .map(|_| Room {
            line: vec![[0.0; LANES]; across.source],
            window: vec![vec![[0.0; LANES]; across.spans.len()]; down.taps],
            column: vec![[0.0; LANES]; across.spans.len()],
        })
        .collect();
    let transfer = &transfer;
    // The first band on the caller's own thread, the rest each on its own:
    // a target has a row, so there is a first band and a room for it.
    let (first_band, other_bands) = target.split_at_mut(band * target_row);
    let (first_room, other_rooms) = rooms.split_at_mut(1);
    std::thread::scope(|scope| {
        for (index, (out, room)) in other_bands
            .chunks_mut(band * target_row)
            .zip(other_rooms)
            .enumerate()
        {
            scope.spawn(move || {
                band_filtered::<CHANNELS, LANES, ALPHA, SIXTEEN>(
                    pixels,
                    (across, down),
                    transfer,
                    (index + 1) * band,
                    out,
                    room,
                );
            });
        }
        band_filtered::<CHANNELS, LANES, ALPHA, SIXTEEN>(
            pixels,
            (across, down),
            transfer,
            0,
            first_band,
            &mut first_room[0],
        );
    });
    target
}

/// The target's rows from `first` on, into `out`, in `room`: each row of
/// the picture they are summed from read once, taken into linear light
/// and filtered along into the window, and each of the target's rows
/// summed down the window and put back into the transfer.
fn band_filtered<
    const CHANNELS: usize,
    const LANES: usize,
    const ALPHA: bool,
    const SIXTEEN: bool,
>(
    pixels: &[u8],
    (across, down): (&Weights, &Weights),
    transfer: &Transfer,
    first: usize,
    out: &mut [u8],
    room: &mut Room<LANES>,
) {
    let stored = CHANNELS * if SIXTEEN { 2 } else { 1 };
    let row_bytes = across.source * stored;
    let mut read = down.span(first).0;
    for (row, target_row) in out
        .chunks_exact_mut(across.spans.len() * stored)
        .enumerate()
    {
        let (top, weights) = down.span(first + row);
        while read < top + weights.len() {
            let source = &pixels[read * row_bytes..(read + 1) * row_bytes];
            linear::<CHANNELS, LANES, ALPHA, SIXTEEN>(transfer, source, &mut room.line);
            let filtered = &mut room.window[read % down.taps];
            for (pixel, sums) in filtered.iter_mut().enumerate() {
                let (left, weights) = across.span(pixel);
                *sums = [0.0; LANES];
                for (&weight, value) in weights.iter().zip(&room.line[left..]) {
                    for lane in 0..LANES {
                        sums[lane] += weight * value[lane];
                    }
                }
            }
            read += 1;
        }
        let column = room.column.as_flattened_mut();
        for (offset, &weight) in weights.iter().enumerate() {
            let filtered = room.window[(top + offset) % down.taps].as_flattened();
            if offset == 0 {
                for (sum, &value) in column.iter_mut().zip(filtered) {
                    *sum = weight * value;
                }
            } else {
                for (sum, &value) in column.iter_mut().zip(filtered) {
                    *sum += weight * value;
                }
            }
        }
        for (sums, pixel) in room.column.iter().zip(target_row.chunks_exact_mut(stored)) {
            encode::<CHANNELS, LANES, ALPHA, SIXTEEN>(transfer, *sums, pixel);
        }
    }
}

/// The value of channel `channel` of a pixel's `stored` samples.
fn sample<const SIXTEEN: bool>(stored: &[u8], channel: usize) -> usize {
    if SIXTEEN {
        usize::from(u16::from_le_bytes([
            stored[2 * channel],
            stored[2 * channel + 1],
        ]))
    } else {
        usize::from(stored[channel])
    }
}

/// The pixels of `row`, as stored, into `out` as premultiplied linear
/// light.
#[expect(
    clippy::cast_precision_loss,
    reason = "a sample's value, sixteen bits at most, which a float holds exactly"
)]
fn linear<const CHANNELS: usize, const LANES: usize, const ALPHA: bool, const SIXTEEN: bool>(
    transfer: &Transfer,
    row: &[u8],
    out: &mut [[f32; LANES]],
) {
    let colours = if ALPHA { CHANNELS - 1 } else { CHANNELS };
    let stored = CHANNELS * if SIXTEEN { 2 } else { 1 };
    let table = &transfer.linear[..if SIXTEEN { 1 << 16 } else { 1 << 8 }];
    let top = (table.len() - 1) as f32;
    for (pixel, samples) in out.iter_mut().zip(row.chunks_exact(stored)) {
        let opacity = if ALPHA {
            sample::<SIXTEEN>(samples, CHANNELS - 1) as f32 / top
        } else {
            1.0
        };
        for (lane, sum) in pixel.iter_mut().enumerate().take(colours) {
            *sum = table[sample::<SIXTEEN>(samples, lane)] * opacity;
        }
        if ALPHA {
            pixel[LANES - 1] = opacity;
        }
    }
}

/// A pixel's `sums`, its alpha divided out and its light put back into
/// the transfer, written into `pixel` as the raster stores it.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    reason = "a step of the table and a sample's value, each within its range by the clamps"
)]
fn encode<const CHANNELS: usize, const LANES: usize, const ALPHA: bool, const SIXTEEN: bool>(
    transfer: &Transfer,
    sums: [f32; LANES],
    pixel: &mut [u8],
) {
    let colours = if ALPHA { CHANNELS - 1 } else { CHANNELS };
    let top = (transfer.linear.len() - 1) as f32;
    let table = &transfer.encoded[..steps(SIXTEEN)];
    let last = (table.len() - 1) as f32;
    let opacity = if ALPHA {
        sums[LANES - 1].clamp(0.0, 1.0)
    } else {
        1.0
    };
    let mut put = |channel: usize, value: u16| {
        if SIXTEEN {
            pixel[2 * channel..2 * channel + 2].copy_from_slice(&value.to_le_bytes());
        } else {
            pixel[channel] = value as u8;
        }
    };
    for (channel, &sum) in sums.iter().enumerate().take(colours) {
        let light = if opacity > 0.0 {
            (sum / opacity).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let step = ((light * last + 0.5) as usize).min(table.len() - 1);
        put(channel, table[step]);
    }
    if ALPHA {
        put(CHANNELS - 1, (opacity * top + 0.5) as u16);
    }
}

/// The filter's weights along one side: for each pixel of the target, the
/// first pixel of the picture it is summed from and the weights of those
/// it is, at most `taps` of them, which sum to one.
struct Weights {
    /// The pixels of the picture along the side.
    source: usize,
    /// The most pixels of the picture one of the target is summed from.
    taps: usize,
    /// Each pixel's first, and how many it is summed from.
    spans: Vec<(usize, usize)>,
    /// The weights, `taps` a pixel, those past its count nought.
    values: Vec<f32>,
}

impl Weights {
    /// The weights from `source` pixels to `target`: Lanczos's window
    /// stretched by the reduction where the target is smaller, so that it
    /// filters out what the target cannot hold, and centred on each pixel
    /// of the target where it lies on the picture.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss,
        reason = "a pixel's place, between nought and the picture's side by the clamps, which \
                  a float holds exactly"
    )]
    fn new(source: u32, target: u32) -> Self {
        let scale = f64::from(source) / f64::from(target);
        let stretch = scale.max(1.0);
        let support = LOBES * stretch;
        let taps = support.ceil() as usize * 2 + 1;
        let target = target as usize;
        let mut spans = Vec::with_capacity(target);
        let mut values = vec![0.0; target * taps];
        for (pixel, slot) in values.chunks_exact_mut(taps).enumerate() {
            let centre = (pixel as f64 + 0.5) * scale;
            let first = (centre - support + 0.5).floor().max(0.0) as usize;
            let end = ((centre + support + 0.5).floor() as usize)
                .min(source as usize)
                .min(first + taps);
            let mut total = 0.0;
            for (offset, value) in slot[..end - first].iter_mut().enumerate() {
                let weight = lanczos(((first + offset) as f64 + 0.5 - centre) / stretch);
                *value = weight as f32;
                total += weight;
            }
            for value in &mut slot[..end - first] {
                *value = (f64::from(*value) / total) as f32;
            }
            spans.push((first, end - first));
        }
        Self {
            source: source as usize,
            taps,
            spans,
            values,
        }
    }

    /// The first pixel of the picture the target's `pixel` is summed from,
    /// and the weights it is summed by.
    fn span(&self, pixel: usize) -> (usize, &[f32]) {
        let (first, count) = self.spans[pixel];
        (
            first,
            &self.values[pixel * self.taps..pixel * self.taps + count],
        )
    }
}

/// Lanczos's window of three lobes at `x`: the normalised sinc of `x`
/// under the sinc of a third of it, nought from three on.
fn lanczos(x: f64) -> f64 {
    if x == 0.0 {
        1.0
    } else if x.abs() < LOBES {
        let x = x * PI;
        LOBES * x.sin() * (x / LOBES).sin() / (x * x)
    } else {
        0.0
    }
}
