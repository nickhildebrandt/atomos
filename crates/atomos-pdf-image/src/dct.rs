// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! `DCTDecode` (ISO 32000-2 section 7.4.8): a JPEG, by atomos's one JPEG
//! decoder, `atomos-jpeg` (C-TECHNOLOGIES-1), read as PDF reads it.
//!
//! - **Colour transform** (Table 13). An Adobe `APP14` marker's transform
//!   code decides where the JPEG carries one, over `/ColorTransform`;
//!   without one, `/ColorTransform` decides, 1 for three components and 0
//!   for four where it is absent. Under a transform, three components are
//!   YCbCr turned to RGB and four YCCK turned to CMYK; without one, the
//!   components are given as they are stored. Any code but 0 is a
//!   transform, as libjpeg, pdf.js and the decoder's own coding read it:
//!   a four-component JPEG under code 1, which Adobe's Technical Note 5116
//!   defines for three components alone, is YCCK. Colour stays in the
//!   space the data is in: the image dictionary's `/ColorSpace` is the
//!   interpreter's.
//! - **Size.** Some producers write a frame larger than the image
//!   dictionary's: where the frame's area exceeds the dictionary's, the
//!   frame is read at the dictionary's size, as hayro and pdf.js read it.
//! - **Scale.** Drawn small, a JPEG is decoded by its scaled inverse DCT at
//!   the smallest of a half, a quarter and an eighth whose size is still at
//!   least the size drawn on both sides (REQ-PDF-23).
//! - **Budget.** The decode's bytes -- the frame's copy where it is read at
//!   another size, its output and the decoder's working set -- are
//!   reserved from the document's budget before a scan is read
//!   (REQ-PDF-17); its work from a child of it fuelled by the frame's
//!   samples and rows and the coded bytes (REQ-PDF-18), the frame's
//!   samples held of the budget, a byte each, while the decode runs, so
//!   that a size the frame states buys no work its bytes do not hold.
//! - **Components.** An image whose colour space states two components
//!   (a `DeviceN` space of two colourants) takes a JPEG of two, as stored;
//!   an image of one component takes its first band, as grey, as other
//!   readers draw it. A JPEG of two components under an image of three or
//!   four, or of none stated, is refused, and so is a JPEG of another
//!   number under an image of two. An image that states other than 1 to 4
//!   components is refused.

use std::num::NonZeroU16;

use atomos_budget::Budget;
use atomos_jpeg::{Coding, Damage, Error, Jpeg, Output, Restated, Size, restated};
use atomos_pdf_syntax::filter::{DecodedImage, ImageDescription, ImageRefusal, SampleLayout};
use atomos_pdf_syntax::object::Dictionary;
use atomos_pdf_syntax::object::keys::COLOR_TRANSFORM;

use crate::{ImageAttributes, Work, fuelled, samples};

/// Decodes `data`, a JPEG, with the stream's `parameters`, for an image
/// `attributes` describe, drawn at `drawn`.
pub(crate) fn decode(
    data: &[u8],
    parameters: &Dictionary<'_>,
    attributes: &ImageAttributes,
    drawn: Option<(u32, u32)>,
    budget: &Budget,
) -> Result<DecodedImage, ImageRefusal> {
    if attributes
        .components
        .is_some_and(|components| !matches!(components, 1..=4))
    {
        return Err(ImageRefusal::Malformed(
            "the image's colour space states a number of components no JPEG has",
        ));
    }
    // A dictionary that states no size, or one no frame can have, leaves
    // the frame as it is.
    let fitted = match (
        u16::try_from(attributes.width)
            .ok()
            .and_then(NonZeroU16::new),
        u16::try_from(attributes.height)
            .ok()
            .and_then(NonZeroU16::new),
    ) {
        (Some(width), Some(height)) => {
            restated(data, width, height, budget).map_err(|error| refused(&error))?
        }
        _ => Restated::from(data),
    };
    let jpeg = Jpeg::read(&fitted, Damage::Concealed, budget).map_err(|error| refused(&error))?;
    // Bands fill an image of two components as they are, and one of one
    // component by the first, as grey, as other readers draw it (the
    // coordinator's ruling, 2026-12-26); an image of any other number, or
    // of none stated, they fill not, nor does a JPEG of other components
    // an image of two.
    let first_band = match (attributes.components, jpeg.coding() == Coding::Bands) {
        (Some(1), true) => true,
        (Some(2), true) | (Some(1 | 3 | 4) | None, false) => false,
        _ => {
            return Err(ImageRefusal::Malformed(
                "the JPEG's components are not those its colour space states",
            ));
        }
    };
    let output = Output::Components {
        transformed: transformed(&jpeg, parameters),
    };
    let size = drawn.map_or(Size::Whole, |(width, height)| Size::AtLeast {
        width,
        height,
    });
    // The frame's samples, a byte each, are held of the budget for as long
    // as the decode runs, before they buy work: a size the frame states
    // buys none until its bytes are held (`Work`), whatever of them the
    // decode's own working set holds -- at a scale, or in a frame of one
    // scan, a part of them alone. The dictionary's size buys none.
    let frame_samples = samples(jpeg.width(), jpeg.height(), jpeg.components());
    let held = budget.reserve(frame_samples)?;
    let fuel = fuelled(
        budget,
        Work {
            samples: frame_samples,
            rows: u64::from(jpeg.height()).saturating_mul(u64::from(jpeg.components())),
            coded_bytes: crate::coded(&fitted),
        },
    );
    let decoded = jpeg
        .decode(output, size, &fuel)
        .map_err(|error| refused(&error))?;
    drop(held);
    let complete = decoded.ended_at.is_none();
    let (mut samples, mut reservation, mut components) =
        (decoded.samples, decoded.reservation, decoded.components);
    if first_band {
        // Every other sample, the first band's, kept in place.
        let mut first = false;
        samples.retain(|_| {
            first = !first;
            first
        });
        samples.shrink_to_fit();
        reservation.shrink_to(u64::try_from(samples.len()).unwrap_or(u64::MAX));
        components = 1;
    }
    Ok(DecodedImage {
        samples,
        reservation,
        description: ImageDescription {
            layout: SampleLayout {
                width: decoded.width,
                height: decoded.height,
                components,
                bits_per_component: 8,
            },
            alpha: None,
            colour: None,
        },
        complete,
    })
}

/// Whether the JPEG's encoder applied its colour transform, by Table 13:
/// the Adobe marker's code, any but 0, where it carries one, else
/// `/ColorTransform`, 1 for three components and 0 for four where it is
/// absent.
fn transformed(jpeg: &Jpeg<'_>, parameters: &Dictionary<'_>) -> bool {
    let parameter = parameters.get::<u8>(COLOR_TRANSFORM);
    match (jpeg.components(), jpeg.adobe_transform()) {
        (4, None) => parameter == Some(1),
        (_, adobe) => adobe.or(parameter).unwrap_or(1) != 0,
    }
}

/// The filter's refusal of the decoder's `error`, by the condition it
/// names, with one fixed sentence for each: the decoder's own words are
/// text of its making, not a static sentence. None is too large: a frame
/// states each side in sixteen bits, and the decoder takes every such side
/// (`atomos_jpeg::LONGEST_SIDE`).
fn refused(error: &Error) -> ImageRefusal {
    match error {
        Error::Stopped(stop) => ImageRefusal::Stopped(*stop),
        Error::Broken(found) if found.ends_early() => {
            ImageRefusal::Truncated("the JPEG data end before a row could be decoded")
        }
        Error::Broken(found) if found.is_unsupported() => {
            ImageRefusal::Unsupported("the JPEG's coding is not supported")
        }
        Error::Broken(_) => ImageRefusal::Malformed("the JPEG data break ITU-T T.81"),
        // A height stated only after the scan (T.81 B.2.5's DNL marker).
        Error::Unsized => {
            ImageRefusal::Unsupported("the JPEG's frame states no size before its scan")
        }
        // Bands asked for a screen, which the filter never asks.
        Error::Components(_) => {
            ImageRefusal::Unsupported("the JPEG's components are not given as asked")
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_jpeg::Error;
    use atomos_pdf_syntax::filter::ImageRefusal;

    use super::refused;

    /// Verifies: REQ-PDF-22. Technique: partition (the decoder's refusals
    /// that are no broken data). Oracle: specification. A height stated
    /// only after the scan, and a count of components the filter does not
    /// ask for, are parts of JPEG the filter does not decode.
    #[test]
    fn a_jpeg_of_no_stated_size_or_other_components_is_unsupported() {
        assert!(matches!(
            refused(&Error::Unsized),
            ImageRefusal::Unsupported(sentence) if sentence.contains("no size")
        ));
        assert!(matches!(
            refused(&Error::Components(2)),
            ImageRefusal::Unsupported(sentence) if sentence.contains("components")
        ));
    }
}
