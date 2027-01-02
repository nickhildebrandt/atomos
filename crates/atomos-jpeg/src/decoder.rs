// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A JPEG's header read, and its samples decoded by `zune-jpeg` within a
//! budget.
//!
//! - **Bytes** (REQ-PDF-17). `zune-jpeg` is a dependency as published and
//!   allocates within itself, so what it allocates is reserved before it
//!   does (each term as `zune-jpeg` 0.5.19 sizes its buffers, or above
//!   it). Before the header is read: twice the bytes of the segments whose
//!   bodies the decoder keeps wherever it reads them, before, between and
//!   after the scans -- a copy of each, and of an ICC profile or an
//!   extended XMP packet the copy its parts are joined into -- held until
//!   the decoder is gone. Before a scan is read, its working set
//!   from the frame's header, as the decoder read it:
//!   - the output;
//!   - the coefficients the frame holds until its last scan, 64 a block
//!     over every block of every MCU its sampling makes (T.81 A.2.4) --
//!     two bytes each in a progressive frame, and a mask of eight bytes a
//!     block of which of its coefficients are not zero, four bytes each in
//!     a sequential one whose first scan does not hold every component,
//!     none in one whose first scan does, which is decoded a row of MCUs at
//!     a time;
//!   - the rows of samples a row of MCUs is decoded and upsampled into,
//!     two bytes a sample: for each component its coefficients' row, its
//!     two rows of samples, its first upsampled row and its upsampled rows
//!     -- 27 times the largest vertical factor rows of the padded width at
//!     most -- and the upsampler's 8 rows;
//!   - at a scale, each component's samples at that scale, two bytes each,
//!     no component's more than the padded frame's at the scale;
//!   - for data decoded incrementally -- cut short, their damage concealed
//!     -- the copy the decoder decodes into so that data ending inside a
//!     scan leave the scans before whole: a progressive frame's
//!     coefficients and masks a second time, as its scans are decoded into
//!     a copy of them; a sequential frame's of several scans a row of MCUs'
//!     coefficients, four bytes each, as it backs them up before it decodes
//!     the row.
//!
//!   The working set is given back once the decoder is gone, the output's
//!   bytes kept. The decoder's tables and the one segment's body it reads
//!   at a time, 64 KiB at most, are not reserved.
//! - **Work** (REQ-PDF-18). The decoder polls its cancellation check once
//!   a row of MCUs of each scan, or oftener; each poll spends the work of
//!   a row of MCUs' coefficients -- every coefficient is read whatever the
//!   scale -- and a refusal or a stale request ends the decode at that
//!   poll. A budget that nothing can stop (`Budget::may_stop`) is not
//!   polled, as the decode helper's is not.
//! - **Scale** (REQ-PDF-23, decision 0247 §6). The smallest of the scaled
//!   inverse DCT's sizes that holds the size asked for.

use std::fmt;
use std::num::NonZeroU32;
use std::sync::{Arc, OnceLock};

use atomos_budget::{Budget, Reservation, Stop};
use atomos_colour::YcbcrConversion;
use zune_jpeg::JpegDecoder;
use zune_jpeg::errors::DecodeErrors;
use zune_jpeg::zune_core::bytestream::ZCursor;
use zune_jpeg::zune_core::colorspace::ColorSpace;
use zune_jpeg::zune_core::options::{DecoderOptions, JpegScale};

use crate::markers::{
    adobe_transform, ends_with_end_of_image, first_scan_components, kept_segments,
};
use crate::{Coding, Damage, Decoded, Error, LONGEST_SIDE, Malformed, Output, Size};

/// The scales of the inverse DCT a decode may take, the smallest first.
const SCALES: [JpegScale; 3] = [JpegScale::Eighth, JpegScale::Quarter, JpegScale::Half];

/// The samples of a block's side (ITU-T T.81 A.1.1).
const BLOCK_SIDE: u64 = 8;

/// The coefficients of a block, each a sample's (T.81 A.3).
const COEFFICIENTS_PER_BLOCK: u64 = BLOCK_SIDE * BLOCK_SIDE;

/// The bytes the decoder holds a block of a progressive frame in until its
/// last scan (T.81 G.1.2.1): sixteen bits a coefficient, and since 0.5.19
/// a mask of sixty-four bits saying which of the block's coefficients are
/// not zero, which its refinement scans read in place of the coefficients.
const PROGRESSIVE_BLOCK: u64 = COEFFICIENTS_PER_BLOCK * 2 + 8;

/// The bytes the decoder holds a block of a sequential frame of several
/// scans in until its last: thirty-two bits a coefficient.
const SEQUENTIAL_BLOCK: u64 = COEFFICIENTS_PER_BLOCK * 4;

/// The bytes of a sample the decoder decodes or upsamples a row into.
const ROW_SAMPLE: u64 = 2;

/// The rows of the padded width a component's buffers of a row of MCUs
/// hold at most, per row of the largest vertical factor: 8 of
/// coefficients, 2 of samples, 1 first upsampled and 16 upsampled.
const ROWS_PER_COMPONENT: u64 = 27;

/// The rows of the padded width the upsampler's scratch holds.
const UPSAMPLER_ROWS: u64 = 8;

/// The copies the decoder holds of a segment it keeps at most: the
/// segment's body, and the whole its parts are joined into.
const KEPT_COPIES: u64 = 2;

/// The samples of a frame whose work one unit pays for (REQ-PDF-18).
const SAMPLES_PER_UNIT: u64 = 1024;

/// A JPEG whose header is read.
pub struct Jpeg<'d> {
    decoder: JpegDecoder<ZCursor<&'d [u8]>>,
    options: DecoderOptions,
    width: u32,
    height: u32,
    components: u8,
    coding: Coding,
    adobe: Option<u8>,
    sampling: Sampling,
    block_bytes: u64,
    /// Whether a decode is to say where the data end: concealed damage of
    /// data without their end-of-image marker.
    cut: bool,
    // The bytes of the segments the decoder keeps, held while it lives.
    _kept: Reservation,
}

/// The sampling of a frame's components (T.81 A.1.1, B.2.2), as the
/// decoder read them: the largest horizontal and vertical factors, and the
/// blocks of one MCU, the sum of every component's two factors' product.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Sampling {
    horizontal: u64,
    vertical: u64,
    blocks: u64,
}

impl fmt::Debug for Jpeg<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Jpeg")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("components", &self.components)
            .field("coding", &self.coding)
            .field("adobe", &self.adobe)
            .finish_non_exhaustive()
    }
}

impl<'d> Jpeg<'d> {
    /// The header of `data`, a JPEG, read up to its first scan, the
    /// bytes of the segments the decoder keeps a copy of reserved from
    /// `budget` before it reads them and held while the header is; a frame
    /// that breaks the standard there is refused whatever `damage` says,
    /// and `damage` decides for the scans the decode reads.
    ///
    /// # Errors
    ///
    /// [`Error::Stopped`] where `budget` refuses the bytes of the segments
    /// kept; [`Error::Broken`] where the header breaks T.81 or the data end
    /// within it, or for bands where `damage` refuses damage.
    pub fn read(data: &'d [u8], damage: Damage, budget: &Budget) -> Result<Self, Error> {
        let kept = budget.reserve(kept_segments(data).saturating_mul(KEPT_COPIES))?;
        let longest = usize::try_from(LONGEST_SIDE).unwrap_or(usize::MAX);
        let options = DecoderOptions::default()
            .set_strict_mode(damage == Damage::Refused)
            .set_max_width(longest)
            .set_max_height(longest);
        let mut decoder = JpegDecoder::new_with_options(ZCursor::new(data), options);
        decoder.decode_headers().map_err(broken)?;
        // Read, the header states both sides in sixteen bits, and the
        // components and the coding the decoder resolved from them.
        let (width, height) = decoder.dimensions().unwrap_or_default();
        let info = decoder.info().unwrap_or_default();
        let components = info.components;
        let sampling = decoder
            .raw_output()
            .layout()
            .unwrap_or_default()
            .iter()
            .take(usize::from(components))
            .fold(
                Sampling {
                    horizontal: 1,
                    vertical: 1,
                    blocks: 0,
                },
                |sampling, plane| {
                    let across =
                        u64::try_from(plane.horizontal_sampling_factor).unwrap_or(u64::MAX);
                    let down = u64::try_from(plane.vertical_sampling_factor).unwrap_or(u64::MAX);
                    Sampling {
                        horizontal: sampling.horizontal.max(across),
                        vertical: sampling.vertical.max(down),
                        blocks: sampling.blocks.saturating_add(across.saturating_mul(down)),
                    }
                },
            );
        // The bytes a block of the frame is held in until its last scan,
        // none where the first scan holds every component.
        let block_bytes = if info.sof.is_progressive() {
            PROGRESSIVE_BLOCK
        } else if first_scan_components(data) < components {
            SEQUENTIAL_BLOCK
        } else {
            0
        };
        let coding = match decoder.input_colorspace() {
            Some(ColorSpace::Luma) => Coding::Grey,
            Some(ColorSpace::YCbCr) => Coding::YCbCr,
            Some(ColorSpace::RGB) => Coding::Rgb,
            Some(ColorSpace::CMYK) => Coding::Cmyk,
            Some(ColorSpace::YCCK) => Coding::Ycck,
            // Fewer components than any colour model has: bands.
            _ => Coding::Bands,
        };
        Ok(Self {
            decoder,
            options,
            width: u32::try_from(width).unwrap_or(u32::MAX),
            height: u32::try_from(height).unwrap_or(u32::MAX),
            components,
            coding,
            adobe: adobe_transform(data),
            sampling,
            block_bytes,
            cut: damage == Damage::Concealed && !ends_with_end_of_image(data),
            _kept: kept,
        })
    }

    /// The width the frame states.
    #[must_use]
    pub fn width(&self) -> u32 {
        self.width
    }

    /// The height the frame states: 0 where a DNL marker states it after
    /// the first scan (T.81 B.2.5).
    #[must_use]
    pub fn height(&self) -> u32 {
        self.height
    }

    /// The frame's components: 1 to 4.
    #[must_use]
    pub fn components(&self) -> u8 {
        self.components
    }

    /// The coding of the components, as the header says it.
    #[must_use]
    pub fn coding(&self) -> Coding {
        self.coding
    }

    /// The transform code of the last Adobe `APP14` marker before the
    /// scan (Adobe's Technical Note 5116: 0 none, 1 YCbCr, 2 YCCK), where
    /// the JPEG carries one.
    #[must_use]
    pub fn adobe_transform(&self) -> Option<u8> {
        self.adobe
    }

    /// The ICC profile the JPEG's `APP2` segments carry, their chunks
    /// joined in their order (ICC.1 Annex B.4), where it carries one: a
    /// copy whose bytes the header's reservation holds while it lives.
    #[must_use]
    pub fn icc_profile(&self) -> Option<Vec<u8>> {
        self.decoder.icc_profile()
    }

    /// The size a decode at `size` gives, where the frame states its size
    /// before its scan.
    #[must_use]
    pub fn size_at(&self, size: Size) -> Option<(u32, u32)> {
        let (width, height) = match self.scale(size) {
            Some(scale) => self.decoder.scaled_dimensions(scale),
            None => self.decoder.dimensions(),
        }
        .unwrap_or_default();
        // Both sides are sixteen bits, at a scale no larger.
        (height != 0).then(|| {
            (
                u32::try_from(width).unwrap_or(u32::MAX),
                u32::try_from(height).unwrap_or(u32::MAX),
            )
        })
    }

    /// The denominator of the scale a decode at `size` takes: 8, 4 or 2
    /// for the scaled inverse DCT's eighth, quarter or half, one for the
    /// whole frame -- the reduction a frame of it is said to be at.
    #[must_use]
    pub fn reduction(&self, size: Size) -> u8 {
        self.scale(size).map_or(1, |scale| {
            let ratio = scale.denominator() / scale.numerator().max(1);
            u8::try_from(ratio).unwrap_or(u8::MAX)
        })
    }

    /// The samples in `output` at `size`, their bytes and the decoder's
    /// working set reserved from `budget` before a scan is read, and the
    /// work of every row of blocks spent from it as the row is decoded.
    ///
    /// # Errors
    ///
    /// [`Error::Unsized`] for a frame whose height a DNL marker states;
    /// [`Error::Components`] for bands asked for a screen;
    /// [`Error::Stopped`] where `budget` refuses the bytes or the work, or
    /// its request goes stale; [`Error::Broken`] for a scan the decoder
    /// refuses.
    pub fn decode(mut self, output: Output, size: Size, budget: &Budget) -> Result<Decoded, Error> {
        let (space, ycck) = self.space(output)?;
        let scale = self.scale(size);
        // The scale is the decode's call, not an option: a decoder whose
        // options carry it converts colour the slower way (2 % of a 24-megapixel
        // photo at a half, measured against the call).
        self.decoder
            .set_options(self.options.jpeg_set_out_colorspace(space));
        let (width, height) = self.size_at(size).ok_or(Error::Unsized)?;
        // Known once the frame's size is: an empty output is refused by the
        // decode as too small.
        let length = match scale {
            Some(scale) => self.decoder.scaled_output_buffer_size(scale),
            None => self.decoder.output_buffer_size(),
        }
        .unwrap_or_default();
        let Sampling {
            horizontal,
            vertical,
            blocks,
        } = self.sampling;
        let components = u64::from(self.components);
        // The MCUs across and down, each the largest factors' blocks, and
        // the samples across and down they pad the frame to.
        let across = u64::from(self.width).div_ceil(BLOCK_SIDE * horizontal);
        let down = u64::from(self.height).div_ceil(BLOCK_SIDE * vertical);
        let (padded_width, padded_height) = (
            across.saturating_mul(BLOCK_SIDE * horizontal),
            down.saturating_mul(BLOCK_SIDE * vertical),
        );
        let row = across
            .saturating_mul(blocks)
            .saturating_mul(COEFFICIENTS_PER_BLOCK);
        let coefficients = across
            .saturating_mul(blocks)
            .saturating_mul(down)
            .saturating_mul(self.block_bytes);
        let rows = padded_width
            .saturating_mul(
                ROWS_PER_COMPONENT
                    .saturating_mul(vertical)
                    .saturating_mul(components)
                    .saturating_add(UPSAMPLER_ROWS),
            )
            .saturating_mul(ROW_SAMPLE);
        // A scaled decode holds each component's samples at the scale, a
        // block of the scale's side for each block of 8, two bytes each.
        let planes = scale.map_or(0, |scale| {
            let at_scale = |side: u64| {
                side.saturating_mul(u64::try_from(scale.numerator()).unwrap_or(u64::MAX))
                    .div_ceil(u64::try_from(scale.denominator()).unwrap_or(1))
            };
            at_scale(padded_width)
                .saturating_mul(at_scale(padded_height))
                .saturating_mul(components)
                .saturating_mul(ROW_SAMPLE)
        });
        let copy = self.incremental_copy(coefficients, row);
        let mut reservation = budget.reserve(
            u64::try_from(length)
                .unwrap_or(u64::MAX)
                .saturating_add(coefficients)
                .saturating_add(copy)
                .saturating_add(rows)
                .saturating_add(planes),
        )?;
        let stop = Arc::new(OnceLock::new());
        // A row of MCUs is paid for by the frame's samples it decodes, not
        // the output's: at a scale of an eighth the decoder still reads
        // every coefficient of the row.
        let per_row = row.div_ceil(SAMPLES_PER_UNIT).max(1);
        // A budget nothing can stop -- no limit of work, no request to go
        // stale -- is not asked: the decoder's cancellable decode is the
        // slower (5 % of a whole 24-megapixel baseline frame, measured).
        if budget.may_stop() {
            self.decoder
                .set_cancel(spender(budget.clone(), Arc::clone(&stop), per_row));
            self.decoder.set_cancel_interval(1);
        }
        let mut samples = vec![0; length];
        // Data that end without their end-of-image marker, under concealed
        // damage, are decoded incrementally, so that data ending inside a
        // scan say so: the rows decoded before stand, and the decode is
        // resumed, its data complete, to conceal the rest as the decoder
        // conceals it. Whole data are not: the decoder's incremental mode
        // costs 15 % of a sequential frame of several scans and 43 % of a
        // progressive one (2048 and 4096 a side, measured 2026-12-29).
        self.decoder.set_incremental_mode(self.cut);
        let mut ended_at = None;
        let mut decoded = self.decode_once(scale, &mut samples);
        if self.cut
            && decoded
                .as_ref()
                .is_err_and(DecodeErrors::is_recoverable_eof)
        {
            ended_at = Some(
                self.decoder
                    .decoded_scanlines()
                    .map_or(0, |rows| u32::try_from(rows).unwrap_or(u32::MAX)),
            );
            self.decoder.set_incremental_mode(false);
            decoded = self.decode_once(scale, &mut samples);
        }
        // A decode the spender stopped is cancelled with the stop kept
        // before it answered; any other refusal is the data's.
        decoded.map_err(|cause| {
            stop.get()
                .copied()
                .map_or_else(|| broken(cause), Error::Stopped)
        })?;
        // Adobe's YCCK made CMYK by the one conversion of Y'CbCr: BT.601's
        // matrix in full range (ITU-T T.871 clause 7), each of the three
        // taken from white.
        if ycck {
            YcbcrConversion::bt601_full_range().cmyk_of_interleaved_ycck(&mut samples);
        }
        // The working set is given back once the decoder is gone.
        let components = u8::try_from(space.num_components()).unwrap_or(u8::MAX);
        drop(self);
        reservation.shrink_to(u64::try_from(samples.len()).unwrap_or(u64::MAX));
        Ok(Decoded {
            width,
            height,
            components,
            samples,
            reservation,
            ended_at,
        })
    }

    /// The bytes of the copy data decoded incrementally hold beside the
    /// frame's `coefficients` kept, a row of MCUs being `row` coefficients:
    /// zune-jpeg 0.5.19 decodes a progressive scan into a copy of the
    /// frame's coefficients and masks (`decode_progressive_scan`'s scratch)
    /// and backs up a row of MCUs' coefficients of a sequential frame of
    /// several scans; whole data, decoded in one go, hold none.
    const fn incremental_copy(&self, coefficients: u64, row: u64) -> u64 {
        match (self.cut, self.block_bytes) {
            (true, PROGRESSIVE_BLOCK) => coefficients,
            (true, SEQUENTIAL_BLOCK) => {
                row.saturating_mul(SEQUENTIAL_BLOCK / COEFFICIENTS_PER_BLOCK)
            }
            _ => 0,
        }
    }

    /// The decoder's decode into `samples`, at `scale` where there is one.
    fn decode_once(
        &mut self,
        scale: Option<JpegScale>,
        samples: &mut [u8],
    ) -> Result<(), DecodeErrors> {
        match scale {
            Some(scale) => self.decoder.decode_scaled_into(scale, samples),
            None => self.decoder.decode_into(samples),
        }
    }

    /// The colour space the decoder gives `output` in, and whether YCCK is
    /// then turned to CMYK; none for two bands on a screen.
    fn space(&self, output: Output) -> Result<(ColorSpace, bool), Error> {
        let stored = match self.coding {
            Coding::Grey => return Ok((ColorSpace::Luma, false)),
            Coding::Bands => {
                return match output {
                    Output::Screen => Err(Error::Components(self.components)),
                    Output::Components { .. } => Ok((self.bands(), false)),
                };
            }
            Coding::YCbCr => ColorSpace::YCbCr,
            Coding::Rgb => ColorSpace::RGB,
            Coding::Cmyk => ColorSpace::CMYK,
            Coding::Ycck => ColorSpace::YCCK,
        };
        Ok(match (output, self.components) {
            (Output::Screen, _) | (Output::Components { transformed: true }, 3) => {
                (ColorSpace::RGB, false)
            }
            (Output::Components { transformed }, 4) => (stored, transformed),
            (Output::Components { .. }, _) => (stored, false),
        })
    }

    /// The frame's bands, as the decoder gives them: as stored.
    fn bands(&self) -> ColorSpace {
        ColorSpace::MultiBand(
            NonZeroU32::MIN.saturating_add(u32::from(self.components).saturating_sub(1)),
        )
    }

    /// The scale of the inverse DCT for `size`: the smallest whose size
    /// is at least the size asked for on both sides; none where only the
    /// whole frame is, or the frame is not scaled (a lossless JPEG's).
    fn scale(&self, size: Size) -> Option<JpegScale> {
        let Size::AtLeast { width, height } = size else {
            return None;
        };
        SCALES.into_iter().find(|scale| {
            self.decoder
                .scaled_dimensions(*scale)
                .is_some_and(|(scaled_width, scaled_height)| {
                    u64::try_from(scaled_width).is_ok_and(|scaled| scaled >= u64::from(width))
                        && u64::try_from(scaled_height)
                            .is_ok_and(|scaled| scaled >= u64::from(height))
                })
        })
    }
}

/// The decoder's refusal of `cause`.
fn broken(cause: DecodeErrors) -> Error {
    Error::Broken(Malformed(cause))
}

/// The decoder's cancellation check: spends `per_row` units of `budget`'s
/// work at each poll, once a row of blocks, and keeps the stop that ended
/// it.
fn spender(
    budget: Budget,
    stop: Arc<OnceLock<Stop>>,
    per_row: u64,
) -> impl Fn() -> bool + Send + Sync {
    move || match budget.spend(per_row) {
        Ok(()) => false,
        Err(refusal) => {
            // Only the first stop is kept; a second poll cannot follow one
            // that stopped the decode.
            let _first = stop.set(refusal);
            true
        }
    }
}
