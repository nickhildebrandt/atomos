// SPDX-License-Identifier: GPL-3.0-or-later

//! A frame resized to the size it is shown at, in the helper, so that only
//! the screen's pixels cross to the program (the research's §2.1; decision
//! 0247, §8): Lanczos3, three lobes a side, by separable convolution --
//! the research's measured choice -- in premultiplied linear light.
//!
//! The resize averages light, so it runs in linear light (the research's
//! §7.4): the samples it is handed carry sRGB's transfer (`colour` hands
//! it no other), and each is taken out of the transfer as its row is
//! read, the frame's sums put back into it as they are written. Averaged
//! as they are stored, a fine pattern of black and white would come out
//! darker than its light, at 128 of 255 where its light is 188. Alpha is
//! multiplied into the linear samples as they are read and divided out of
//! the sums, so that a transparent pixel lends a neighbour no colour.
//!
//! No linear copy of the picture is made: each row of the picture is read
//! once, taken into linear light and filtered along into a window of as
//! many rows, each the frame's width, as the filter is tall, and each of
//! the frame's rows is summed down the window's columns -- a sum over
//! whole rows, which the processor makes several lanes at a time. A
//! pixel's sums are four lanes, its channels padded, so that they too are
//! one vector each. The window is the frame's width, so the room the
//! resize takes is the frame's and the filter's, whatever the picture's.
//! The sums are 32-bit floats; the transfer is a table of the samples'
//! values each way.
//!
//! The frame's rows are filtered in eight bands, each on a thread of its
//! own, the first on the helper's: the helper's list of system calls holds
//! `clone`, which its filter lets make a thread and nothing else (decision
//! 0247, §8 and §9).

use std::f64::consts::PI;

use atomos_picture::protocol::{MemoryFormat, Refusal};

use crate::decode::Raster;

/// The lobes of Lanczos's window on each side of its centre.
const LOBES: f64 = 3.0;

/// The steps of the table that puts linear light back into the transfer,
/// for samples of eight bits where not `SIXTEEN`, of sixteen where: fine
/// enough that a step is less than a sample's value where sRGB's transfer
/// is steepest, by black, at 12.92 times linear light's slope: 2^16 steps
/// make the first value of an eight-bit sample above black 19.9 steps
/// wide, 2^20 make a sixteen-bit sample's 1.24 -- where 2^16 would make
/// it a thirteenth of a step, and twelve of every thirteen values by black
/// would never be written.
const fn steps(sixteen: bool) -> usize {
    if sixteen { 1 << 20 } else { 1 << 16 }
}

/// `raster`, its samples in sRGB's transfer, resized to `width` by
/// `height` in premultiplied linear light: itself where it is that size
/// already.
///
/// # Errors
///
/// [`Refusal::Corrupt`] where the raster's pixels are not its size's, which
/// a decoder's never are not, or the size asked for has no pixel.
pub fn resized(raster: Raster, width: u32, height: u32) -> Result<Raster, Refusal> {
    if (raster.width, raster.height) == (width, height) {
        return Ok(raster);
    }
    let memory = raster.memory;
    let row_bytes =
        usize::try_from(raster.width).map_err(|_| Refusal::Corrupt)? * memory.pixel_bytes();
    let whole = usize::try_from(raster.height).map_or(None, |rows| rows.checked_mul(row_bytes));
    if width == 0 || height == 0 || whole != Some(raster.pixels.len()) {
        return Err(Refusal::Corrupt);
    }
    let across = Weights::new(raster.width, width);
    let down = Weights::new(raster.height, height);
    // Each layout of samples its own filter, its channels and lanes known
    // to the compiler: the loops over a pixel's lanes are unrolled and the
    // sums over a row made several lanes at a time.
    let pixels = match memory {
        MemoryFormat::G8 => filtered::<1, 1, false, false>(&raster.pixels, &across, &down),
        MemoryFormat::G8a8 => filtered::<2, 2, true, false>(&raster.pixels, &across, &down),
        MemoryFormat::R8g8b8 => filtered::<3, 4, false, false>(&raster.pixels, &across, &down),
        MemoryFormat::R8g8b8a8 => filtered::<4, 4, true, false>(&raster.pixels, &across, &down),
        MemoryFormat::G16 => filtered::<1, 1, false, true>(&raster.pixels, &across, &down),
        MemoryFormat::G16a16 => filtered::<2, 2, true, true>(&raster.pixels, &across, &down),
        MemoryFormat::R16g16b16 => filtered::<3, 4, false, true>(&raster.pixels, &across, &down),
        MemoryFormat::R16g16b16a16 => filtered::<4, 4, true, true>(&raster.pixels, &across, &down),
    };
    Ok(Raster {
        width,
        height,
        memory,
        pixels,
    })
}

/// The threads a frame is filtered on: eight bands of its rows, each on a
/// thread of its own, the first on the helper's -- a laptop's hardware
/// threads at the least, while the decode before is one thread's (decision
/// 0247, §8). A number, not the machine's: the standard library counts
/// processors by reading the cgroup's files, which the helper's Landlock
/// and filter refuse.
const THREADS: usize = 8;

/// What one band of the frame's rows is filtered in, made before its
/// thread starts, so that a thread allocates nothing of its own: a row of
/// the picture in linear light, the window of rows filtered along, and
/// the row of the frame summed down them.
struct Room<const LANES: usize> {
    /// A row of the picture, linear.
    line: Vec<[f32; LANES]>,
    /// As many rows filtered along as the filter is tall, each the frame's
    /// width: the picture's row `r` in `window[r % taps]`.
    window: Vec<Vec<[f32; LANES]>>,
    /// A row of the frame, summed down the window.
    column: Vec<[f32; LANES]>,
}

/// The `pixels` of a picture of `CHANNELS` channels -- its alpha the
/// last where `ALPHA` -- of eight bits a sample, or sixteen where
/// `SIXTEEN`, filtered `across` and `down` into the frame's, each pixel's
/// sums in `LANES` lanes: its colours from the first, its alpha in the
/// last, the rest nought. The frame's rows are filtered in bands on
/// [`THREADS`] threads.
fn filtered<const CHANNELS: usize, const LANES: usize, const ALPHA: bool, const SIXTEEN: bool>(
    pixels: &[u8],
    across: &Weights,
    down: &Weights,
) -> Vec<u8> {
    let stored = CHANNELS * if SIXTEEN { 2 } else { 1 };
    let frame_row = across.spans.len() * stored;
    let rows = down.spans.len();
    let band = rows.div_ceil(THREADS);
    let transfer = Transfer::new(SIXTEEN);
    let mut frame = vec![0; frame_row * rows];
    let mut rooms: Vec<Room<LANES>> = (0..rows.div_ceil(band))
        .map(|_| Room {
            line: vec![[0.0; LANES]; across.source],
            window: vec![vec![[0.0; LANES]; across.spans.len()]; down.taps],
            column: vec![[0.0; LANES]; across.spans.len()],
        })
        .collect();
    let transfer = &transfer;
    // The first band on the helper's own thread, the rest each on its own:
    // a frame has a row, so there is a first band and a room for it.
    let (first_band, other_bands) = frame.split_at_mut(band * frame_row);
    let (first_room, other_rooms) = rooms.split_at_mut(1);
    std::thread::scope(|scope| {
        for (index, (out, room)) in other_bands
            .chunks_mut(band * frame_row)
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
    frame
}

/// The frame's rows from `first` on, into `out`, in `room`: each row of
/// the picture they are summed from read once, taken into linear light
/// and filtered along into the window, and each of the frame's rows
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
    for (row, frame_row) in out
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
        for (sums, pixel) in room.column.iter().zip(frame_row.chunks_exact_mut(stored)) {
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

/// The filter's weights along one side: for each pixel of the frame, the
/// first pixel of the picture it is summed from and the weights of those
/// it is, at most `taps` of them, which sum to one.
struct Weights {
    /// The pixels of the picture along the side.
    source: usize,
    /// The most pixels of the picture one of the frame is summed from.
    taps: usize,
    /// Each pixel's first, and how many it is summed from.
    spans: Vec<(usize, usize)>,
    /// The weights, `taps` a pixel, those past its count nought.
    values: Vec<f32>,
}

impl Weights {
    /// The weights from `source` pixels to `target`: Lanczos's window
    /// stretched by the reduction where the frame is smaller, so that it
    /// filters out what the frame cannot hold, and centred on each pixel
    /// of the frame where it lies on the picture.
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

    /// The first pixel of the picture the frame's `pixel` is summed from,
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

/// sRGB's transfer taken off an encoded value from nought to one
/// (IEC 61966-2-1).
fn linear_light(encoded: f64) -> f64 {
    if encoded <= 0.040_45 {
        encoded / 12.92
    } else {
        ((encoded + 0.055) / 1.055).powf(2.4)
    }
}

/// Samples taken out of sRGB's transfer and put back into it, by tables.
struct Transfer {
    /// The linear light of each value a sample may take.
    linear: Vec<f32>,
    /// The sample each step of linear light, of [`steps`], is put back as.
    encoded: Vec<u16>,
}

impl Transfer {
    /// The tables for samples of sixteen bits where `sixteen`, of eight
    /// where not.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss,
        reason = "a sample's value and a step of the table, each within its range by the clamps"
    )]
    fn new(sixteen: bool) -> Self {
        let top: u32 = if sixteen { 65_535 } else { 255 };
        let light = (0..=top)
            .map(|value| linear_light(f64::from(value) / f64::from(top)) as f32)
            .collect();
        // Each value of the sample from the step at which linear light
        // rounds to it on: the first step past the mid-point below it. A
        // step is finer than a value everywhere (`steps`), so each value's
        // first step lies past the one before's, and the table only grows.
        let steps = steps(sixteen);
        let mut encoded = Vec::with_capacity(steps);
        for value in 1..=top {
            let middle = linear_light((f64::from(value) - 0.5) / f64::from(top));
            let step = ((middle * (steps - 1) as f64).ceil() as usize).min(steps);
            encoded.resize(step, (value - 1) as u16);
        }
        encoded.resize(steps, top as u16);
        Self {
            linear: light,
            encoded,
        }
    }
}
