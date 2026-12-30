// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `filter::jbig2` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the page decoded at the image dictionary's size, the
// rows kept packed for every image and the fuel of the decode are atomos's
// own.

//! `JBIG2Decode` (ISO 32000-2 section 7.4.7): a JBIG2 page embedded in a
//! PDF stream (ITU-T T.88 Annex D.3), by `atomos-jbig2`, with the symbol
//! dictionaries, patterns and tables of the stream's `/JBIG2Globals`.
//!
//! The page is decoded at the size the image dictionary states, so that
//! only that size is ever allocated whatever the page's segments state;
//! where the dictionary states none, at the page's own. Its rows stay
//! packed one bit a pixel (REQ-PDF-24), turned to PDF's sense: JBIG2's 1
//! is black, a PDF image's 1 white under the default `/Decode` (section
//! 7.4.7), and each row's bits past its width are 0.

use atomos_budget::Budget;
use atomos_jbig2::{Error, Globals, Page};
use atomos_pdf_syntax::context::Context;
use atomos_pdf_syntax::filter::{DecodedImage, ImageDescription, ImageRefusal, SampleLayout};
use atomos_pdf_syntax::object::keys::JBIG2_GLOBALS;
use atomos_pdf_syntax::object::{Dictionary, Stream};

use crate::{ImageAttributes, Work, coded, fuelled, samples};

/// Decodes `data`, a JBIG2 page, with the globals `parameters` name, for an
/// image `attributes` describe, of the document `context` reads.
pub(crate) fn decode(
    data: &[u8],
    parameters: &Dictionary<'_>,
    attributes: &ImageAttributes,
    context: &Context,
    budget: &Budget,
) -> Result<DecodedImage, ImageRefusal> {
    let stated = (attributes.width > 0 && attributes.height > 0)
        .then_some((attributes.width, attributes.height));
    // The page's bytes are held before its size buys work, so that a size
    // the budget cannot hold buys none; the codec reserves the page again
    // as it makes it, and this is given back when the decode ends.
    let _page = stated
        .map(|(width, height)| {
            budget.reserve(
                u64::from(width)
                    .div_ceil(8)
                    .saturating_mul(u64::from(height)),
            )
        })
        .transpose()?;
    let globals_data = parameters
        .get::<Stream<'_>>(JBIG2_GLOBALS)
        .map(|stream| stream.decode(context, None));
    let fuel = fuelled(
        budget,
        Work {
            samples: stated.map_or(0, |(width, height)| samples(width, height, 1)),
            rows: stated.map_or(0, |(_, height)| u64::from(height)),
            coded_bytes: coded(data).saturating_add(
                globals_data
                    .as_ref()
                    .map_or(0, |decoded| coded(decoded.bytes())),
            ),
        },
    );
    let globals = match &globals_data {
        Some(decoded) => Some(Globals::read(decoded.bytes(), &fuel).map_err(refused)?),
        None => None,
    };
    let page = Page::embedded(data, globals.as_ref(), &fuel).map_err(refused)?;
    let bitmap = match stated {
        Some((width, height)) => page.decode_at_size(width, height, &fuel),
        None => page.decode(&fuel),
    }
    .map_err(refused)?;
    let (width, height) = (bitmap.width(), bitmap.height());
    let row_bytes = bitmap.row_bytes();
    let complete = bitmap.complete();
    let (mut samples, reservation) = bitmap.into_parts();
    to_pdf_sense(&mut samples, row_bytes, width);
    Ok(DecodedImage {
        samples,
        reservation,
        description: ImageDescription {
            layout: SampleLayout {
                width,
                height,
                components: 1,
                bits_per_component: 1,
            },
            alpha: None,
            colour: None,
        },
        complete,
    })
}

/// The refusal of a codec's `error`, by its condition, with its sentence:
/// data that end early, a part of T.88 not decoded, a size past the
/// decoder's bound, the budget's stop as itself, and every other error
/// malformed data.
fn refused(error: Error) -> ImageRefusal {
    let sentence = error.sentence();
    match error {
        Error::Truncated => ImageRefusal::Truncated(sentence),
        Error::UnsupportedColourExtension => ImageRefusal::Unsupported(sentence),
        Error::BitmapTooLarge
        | Error::GridTooLarge
        | Error::IntegerTooLarge
        | Error::TooManySymbols => ImageRefusal::TooLarge(sentence),
        Error::Stopped(stop) => ImageRefusal::Stopped(stop),
        Error::NotAFile
        | Error::ReservedBits
        | Error::NoPageInformation
        | Error::UnknownPageHeight
        | Error::EmptyPage
        | Error::ReferredCount
        | Error::ForwardReference
        | Error::MissingEndMarker
        | Error::MissingPatternDictionary
        | Error::CombinationOperator
        | Error::RegionSize
        | Error::AdaptivePixel
        | Error::HuffmanCode
        | Error::HuffmanSelection
        | Error::MissingHuffmanTables
        | Error::OutOfBand
        | Error::MoreSymbolsThanStated
        | Error::ExportedCount
        | Error::SymbolOutOfRange
        | Error::SymbolDictionary
        | Error::NegativeSize
        | Error::MmrCode
        | Error::StripDelta
        | Error::Placement
        | Error::Index => ImageRefusal::Malformed(sentence),
    }
}

/// `rows`, packed rows of `row_bytes` bytes and `width` pixels with 1
/// black, turned to 1 white, the bits past the width left 0.
fn to_pdf_sense(rows: &mut [u8], row_bytes: usize, width: u32) {
    let tail = width % 8;
    let last = if tail == 0 {
        0xFF
    } else {
        0xFF_u8 << (8 - tail)
    };
    let row_bytes = row_bytes.max(1);
    for row in rows.chunks_exact_mut(row_bytes) {
        for (at, byte) in row.iter_mut().enumerate() {
            *byte = !*byte;
            if at + 1 == row_bytes {
                *byte &= last;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits, Stop};
    use atomos_jbig2::Error;
    use atomos_pdf_syntax::filter::ImageRefusal;

    use super::refused;

    /// A refusal's condition, made with the codec's sentence.
    type Jbig2Condition = fn(&'static str) -> ImageRefusal;

    /// Verifies: REQ-PDF-140. Technique: partition (one error of each
    /// condition the decoder names). Oracle: specification. Each is
    /// refused for its condition: data that end early, a part not
    /// decoded, a size or count past the decoder's bound, damage, and the
    /// budget's stop as itself.
    #[test]
    fn a_decoder_s_error_is_refused_for_its_condition() {
        let stop = Budget::new(Limits {
            bytes: 0,
            work: u64::MAX,
        })
        .reserve(1)
        .map(drop)
        .map_err(Stop::from)
        .expect_err("a budget of no byte refuses one");
        let conditions: [(Error, Jbig2Condition); 8] = [
            (Error::Truncated, ImageRefusal::Truncated),
            (Error::UnsupportedColourExtension, ImageRefusal::Unsupported),
            (Error::BitmapTooLarge, ImageRefusal::TooLarge),
            (Error::GridTooLarge, ImageRefusal::TooLarge),
            (Error::IntegerTooLarge, ImageRefusal::TooLarge),
            (Error::TooManySymbols, ImageRefusal::TooLarge),
            (Error::NoPageInformation, ImageRefusal::Malformed),
            (Error::NegativeSize, ImageRefusal::Malformed),
        ];
        for (error, condition) in conditions {
            assert_eq!(
                refused(error),
                condition(error.sentence()),
                "{}",
                atomos_error::said(&error)
            );
        }
        assert_eq!(refused(Error::Stopped(stop)), ImageRefusal::Stopped(stop));
    }
}
