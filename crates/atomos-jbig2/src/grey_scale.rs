// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `gray_scale.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); its SIMD paths replaced by the scalar ones, the
// planes held to the budget, the fuel of every row and plane, and the
// code base's names are atomos's own.

//! Grey-scale image decoding (T.88 section 6.5 and Annex C.5): a
//! halftone region's grey values as bit planes, each a generic region,
//! Gray-coded from the most significant plane down.

use atomos_budget::HeldVec;

use crate::arithmetic_decoder::{ArithmeticDecoder, Context};
use crate::bitmap::Bitmap;
use crate::decode::generic::{
    self, ContextGatherer, decode_bitmap_arithmetic_coding, decode_bitmap_mmr,
};
use crate::decode::{AdaptivePixel, Template};
use crate::error::Error;
use crate::fuel::{self, Fuel};

/// The parameters of a grey-scale image (section 6.5.2).
#[derive(Debug, Clone)]
pub(crate) struct GreyScaleParameters<'a> {
    /// GSMMR.
    pub(crate) mmr: bool,
    /// GSBPP: the bit planes.
    pub(crate) bits_per_pixel: u32,
    /// GSW.
    pub(crate) width: u32,
    /// GSH.
    pub(crate) height: u32,
    /// GSTEMPLATE.
    pub(crate) template: Template,
    /// GSUSESKIP's GSKIP, one bit a grid cell, rows of words.
    pub(crate) skip_mask: Option<&'a [u32]>,
}

/// A grey-scale image: its bit planes, least significant first, each held
/// to the budget.
#[derive(Debug)]
pub(crate) struct GreyScaleImage {
    width: u32,
    planes: HeldVec<Bitmap>,
}

impl GreyScaleImage {
    /// The grey values of row `y` into `row`, one a column.
    pub(crate) fn row_values(&self, y: u32, row: &mut [u32]) {
        row.fill(0);

        for (plane_bit, plane) in self.planes.iter().enumerate() {
            let stride = plane.stride as usize;
            let words = plane.data.get(y as usize * stride..).unwrap_or_default();

            for (x, value) in row.iter_mut().take(self.width as usize).enumerate() {
                let word = words.get(x / 32).copied().unwrap_or(0);
                if (word >> (31 - x % 32)) & 1 != 0 {
                    *value |= 1 << plane_bit;
                }
            }
        }
    }
}

/// Decodes a grey-scale image's planes from `data`.
///
/// # Errors
///
/// [`Error::Truncated`] when the data are exhausted early, or were `cut`
/// short of their stated length and read past their end; what an MMR
/// plane refuses; [`Error::Stopped`] when the budget refuses.
pub(crate) fn decode(
    data: &[u8],
    cut: bool,
    parameters: &GreyScaleParameters<'_>,
    budget: &Fuel<'_>,
) -> Result<GreyScaleImage, Error> {
    if parameters.mmr {
        let mut offset = 0;
        return decode_bitplanes(parameters, budget, |plane| {
            let rest = data.get(offset..).unwrap_or_default();
            offset += decode_bitmap_mmr(plane, rest, budget)?;
            Ok(())
        });
    }

    let template = parameters.template;
    let adaptive_pixels = template.nominal_adaptive_pixels();
    let mut decoder = ArithmeticDecoder::new(data).cut_short(cut);
    let mut contexts = generic::contexts(template.context_bits(), budget)?;

    let Some(skip_mask) = parameters.skip_mask else {
        return decode_bitplanes(parameters, budget, |plane| {
            decode_bitmap_arithmetic_coding(
                plane,
                &mut decoder,
                &mut contexts,
                template,
                false,
                &adaptive_pixels,
                budget,
            )
        });
    };

    let mut skipped = Skipped {
        decoder: &mut decoder,
        contexts: &mut contexts,
        template,
        adaptive_pixels: &adaptive_pixels,
        skip_mask,
        budget,
    };
    match template {
        Template::Template0 => decode_bitplanes(parameters, budget, |plane| {
            skipped.decode(plane, ContextGatherer::gather_template0_default)
        }),
        Template::Template1 => decode_bitplanes(parameters, budget, |plane| {
            skipped.decode(plane, ContextGatherer::gather_template1_default)
        }),
        Template::Template2 => decode_bitplanes(parameters, budget, |plane| {
            skipped.decode(plane, ContextGatherer::gather_template2_default)
        }),
        Template::Template3 => decode_bitplanes(parameters, budget, |plane| {
            skipped.decode(plane, ContextGatherer::gather_template3_default)
        }),
    }
}

/// The planes of an arithmetic-coded image whose skipped cells are not
/// decoded (section 6.5.5, step 3 b, with USESKIP).
struct Skipped<'a, 'b> {
    decoder: &'a mut ArithmeticDecoder<'b>,
    contexts: &'a mut [Context],
    template: Template,
    adaptive_pixels: &'a [AdaptivePixel; 4],
    skip_mask: &'a [u32],
    budget: &'a Fuel<'a>,
}

impl<'a> Skipped<'a, '_> {
    /// Decodes `plane` pixel by pixel, a skipped pixel left white but
    /// its context gathered.
    fn decode(
        &mut self,
        plane: &mut Bitmap,
        gather: impl Fn(&mut ContextGatherer<'a>, &Bitmap, u32) -> u16,
    ) -> Result<(), Error> {
        let mut gatherer = ContextGatherer::new(self.template, self.adaptive_pixels);
        let width = plane.width;
        let stride = width.div_ceil(32) as usize;

        for y in 0..plane.height {
            self.budget.charge(fuel::rows(width, 1))?;
            if self.decoder.past_cut() {
                plane.clear_rows_from((y as usize).saturating_sub(1));
            }
            self.decoder.ensure_data()?;

            gatherer.start_row(plane, y);
            let row = self
                .skip_mask
                .get(y as usize * stride..)
                .unwrap_or_default();
            for x in 0..width {
                gatherer.maybe_reload_buffers(plane, x);
                let context = usize::from(gather(&mut gatherer, &*plane, x));
                let skip = row.get((x / 32) as usize).copied().unwrap_or(0);

                if (skip >> (31 - x % 32)) & 1 == 0
                    && self.decoder.read_bit(&mut self.contexts[context]) != 0
                {
                    plane.set_pixel(x, y, 1);
                    gatherer.update_current_row(x, 1);
                }
            }
        }

        generic::refuse_past_cut(self.decoder.past_cut(), plane)
    }
}

/// Decodes the planes from the most significant down with
/// `decode_next`, each Gray-decoded by the one above it (section 6.5.5,
/// step 3 c).
fn decode_bitplanes(
    parameters: &GreyScaleParameters<'_>,
    budget: &Fuel<'_>,
    mut decode_next: impl FnMut(&mut Bitmap) -> Result<(), Error>,
) -> Result<GreyScaleImage, Error> {
    let (width, height) = (parameters.width, parameters.height);
    let mut planes: HeldVec<Bitmap> =
        HeldVec::with_capacity(Some(&**budget), parameters.bits_per_pixel as usize)?;

    for _ in 0..parameters.bits_per_pixel {
        let mut plane = Bitmap::new(width, height, budget)?;
        decode_next(&mut plane)?;

        if let Some(previous) = planes.last() {
            budget.charge(fuel::words(width, height))?;
            for (word, above) in plane.data.iter_mut().zip(&previous.data) {
                *word ^= *above;
            }
        }

        planes.push(plane)?;
    }

    planes.reverse();

    Ok(GreyScaleImage { width, planes })
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits};

    use super::Skipped;
    use crate::arithmetic_decoder::{ArithmeticDecoder, Context};
    use crate::bitmap::Bitmap;
    use crate::decode::Template;
    use crate::decode::generic::ContextGatherer;
    use crate::error::Error;
    use crate::fuel::Fuel;

    /// Verifies: REQ-PDF-25. Technique: state-transition. Oracle:
    /// specification. (A decoder that has read the data's end as often as
    /// a stream may, met at a row of a bit plane with skipped cells: the
    /// plane stops rather than decode on.)
    #[test]
    fn an_exhausted_decoder_stops_a_plane_at_its_next_row() {
        let budget = Budget::new(Limits::UNLIMITED);
        let fuel = Fuel::new(&budget);
        let mut decoder = ArithmeticDecoder::exhausted(&[]);
        let mut contexts = vec![Context::default(); 1 << 16];
        let adaptive_pixels = Template::Template0.nominal_adaptive_pixels();
        let mut skipped = Skipped {
            decoder: &mut decoder,
            contexts: &mut contexts,
            template: Template::Template0,
            adaptive_pixels: &adaptive_pixels,
            skip_mask: &[0; 4],
            budget: &fuel,
        };
        let mut plane = Bitmap::new(8, 4, &fuel).expect("a plane");
        assert_eq!(
            skipped.decode(&mut plane, ContextGatherer::gather_template0_default),
            Err(Error::Truncated)
        );
    }
}
