// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `filter::jpx` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the palette resolved where no `/Indexed` space stands, the indices kept
// at their own values, `/SMaskInData` heeded, the reduced resolution of an
// image drawn small and the fuel of the decode are atomos's own.

//! `JPXDecode` (ISO 32000-2 section 7.4.9): JPEG 2000, by
//! `atomos-jpeg2000`.
//!
//! - Where the image dictionary names a colour space, a raw codestream is
//!   read as of its components, with one more taken for an opacity; a JP2
//!   file, or a codestream where the dictionary names none, says its own,
//!   which is described ([`EmbeddedColour`]), not applied.
//! - Under `/Indexed` the samples are the palette's indices, one byte
//!   each, at their own values -- never scaled to 8 bits and never
//!   reduced in resolution, which would mix them; an index deeper than 8
//!   bits cannot be one of `/Indexed`'s 256 and refuses the image. Where
//!   no `/Indexed` space stands, a JP2 file's own palette is resolved.
//! - The opacity the data carries is the image's only under
//!   `/SMaskInData` 1 or 2 (Table 89); otherwise it is dropped.
//! - Drawn small, the image decodes at the reduced resolution that is the
//!   smallest still at least the size it is drawn at (REQ-PDF-23).

use atomos_budget::Budget;
use atomos_jpeg2000::{ColourSpace, Error, Image, Settings};
use atomos_pdf_syntax::filter::{
    DecodedImage, EmbeddedColour, ImageDescription, ImageRefusal, SampleLayout,
};

use crate::{ImageAttributes, Work, coded, fuelled, samples};

/// Decodes `data`, a JPEG 2000 image, for an image `attributes` describe,
/// drawn at `drawn` where the caller knows it.
pub(crate) fn decode(
    data: &[u8],
    attributes: &ImageAttributes,
    drawn: Option<(u32, u32)>,
    budget: &Budget,
) -> Result<DecodedImage, ImageRefusal> {
    let settings = Settings {
        resolve_palette_indices: !attributes.indexed,
        target_size: drawn.filter(|_| !attributes.indexed),
    };
    // The header's lists are reserved as they are read; its reading costs
    // what its data names.
    let header = fuelled(
        budget,
        Work {
            coded_bytes: coded(data),
            ..Work::default()
        },
    );
    let image = read(data, attributes, &settings, &header)?;
    let (width, height) = image.decoded_size();
    let components = u8::try_from(image.component_count()).unwrap_or(u8::MAX);
    // The decode reserves the planes of the decoded -- possibly reduced --
    // size before it computes one (`Image::decode`): those samples and rows
    // buy the work, with the data's own length, never the full size a
    // header or a dictionary merely states.
    let fuel = fuelled(
        budget,
        Work {
            samples: samples(width, height, components),
            rows: u64::from(height).saturating_mul(u64::from(components)),
            coded_bytes: coded(data),
        },
    );
    let decoded = image.decode(&fuel).map_err(refused)?;
    let complete = decoded.complete();
    let channels = decoded.channels();
    let colour_channels = channels.saturating_sub(usize::from(image.has_alpha()));
    let (interleaved, held) = decoded.into_parts();
    let (mut samples, alpha, mut reservation) = if image.has_alpha() {
        let (colour, opacity, mut split) = split(&interleaved, channels, budget)?;
        drop(interleaved);
        drop(held);
        let alpha = attributes.alpha_in_data.then_some(opacity);
        if alpha.is_none() {
            split.shrink_to(u64::try_from(colour.len()).unwrap_or(u64::MAX));
        }
        (colour, alpha, split)
    } else {
        (interleaved, None, held)
    };
    let colour = if attributes.indexed {
        to_indices(&mut samples, image.bit_depth())?;
        None
    } else {
        // A profile is copied out of the data: its bytes are reserved first.
        if let ColourSpace::Icc { profile, .. } = image.colour_space() {
            reservation.grow(u64::try_from(profile.len()).unwrap_or(u64::MAX))?;
        }
        embedded(image.colour_space())
    };
    Ok(DecodedImage {
        samples,
        reservation,
        description: ImageDescription {
            layout: SampleLayout {
                width,
                height,
                // The codec's own bound, refused as the codec refuses it.
                components: u8::try_from(colour_channels)
                    .map_err(|_| refused(Error::TooManyChannels))?,
                bits_per_component: 8,
            },
            alpha,
            colour,
        },
        complete,
    })
}

/// The image `data` holds: a raw codestream of the components the image
/// dictionary's colour space has, where it names one that is not
/// `/Indexed`; otherwise the data's own file or codestream.
fn read<'d>(
    data: &'d [u8],
    attributes: &ImageAttributes,
    settings: &Settings,
    budget: &Budget,
) -> Result<Image<'d>, ImageRefusal> {
    if let Some(components) = attributes.components.filter(|_| !attributes.indexed) {
        match Image::read_codestream(data, components, settings, budget) {
            Err(Error::NoSignature) => {}
            read => return read.map_err(refused),
        }
    }
    Image::read(data, settings, budget).map_err(refused)
}

/// The refusal of a codec's `error`, by its condition, with its sentence:
/// data that end early, a colour space or precision not decoded, a count past the
/// decoder's bound, the budget's stop as itself, and every other error
/// malformed data.
fn refused(error: Error) -> ImageRefusal {
    let sentence = error.sentence();
    match error {
        Error::Truncated(_) => ImageRefusal::Truncated(sentence),
        Error::UnsupportedColourSpace | Error::UnsupportedPrecision => {
            ImageRefusal::Unsupported(sentence)
        }
        Error::TooManyTiles
        | Error::TooManyChannels
        | Error::TooManyBitplanes
        | Error::TooManyLengthBits
        | Error::TooManyCodingPasses => ImageRefusal::TooLarge(sentence),
        Error::Stopped(stop) => ImageRefusal::Stopped(stop),
        Error::NoSignature
        | Error::NoFileType
        | Error::BrokenBox
        | Error::NoCodestream
        | Error::NoMarker
        | Error::UnknownMarker
        | Error::MarkerExpected(_)
        | Error::MarkerMissing(_)
        | Error::BrokenMarker(_)
        | Error::TileIndexBeyond
        | Error::TileOffsetsInvalid
        | Error::PpmBesidePpt
        | Error::DimensionsInvalid
        | Error::ComponentInvalid
        | Error::NoStepSizes
        | Error::TooFewStepSizes
        | Error::ExponentInvalid
        | Error::BitplaneCountInvalid
        | Error::PrecinctInvalid
        | Error::ProgressionInvalid
        | Error::PaletteUnresolvable
        | Error::ComponentTransformImpossible
        | Error::YcbcrUnconvertible
        | Error::LabUnconvertible => ImageRefusal::Malformed(sentence),
    }
}

/// The colour channels and the opacity of `interleaved`, whose pixels
/// have `channels` samples, the opacity last; both reserved of `budget`
/// before they are made.
fn split(
    interleaved: &[u8],
    channels: usize,
    budget: &Budget,
) -> Result<(Vec<u8>, Vec<u8>, atomos_budget::Reservation), ImageRefusal> {
    let reservation = budget.reserve(u64::try_from(interleaved.len()).unwrap_or(u64::MAX))?;
    let channels = channels.max(1);
    let pixels = interleaved.len() / channels;
    let mut colour = Vec::with_capacity(interleaved.len() - pixels);
    let mut opacity = Vec::with_capacity(pixels);
    for pixel in interleaved.chunks_exact(channels) {
        // A pixel of at least one sample: the opacity is its last.
        let (rest, last) = pixel.split_at(channels - 1);
        colour.extend_from_slice(rest);
        opacity.extend_from_slice(last);
    }
    Ok((colour, opacity, reservation))
}

/// `samples`, a component of `depth` bits the decoder scaled to 8, brought
/// back to its own values: the indices of an `/Indexed` space. Exact for
/// every depth up to 8, where each value scaled is at least one step from
/// the next; a deeper one is no index of `/Indexed`'s at most 256.
fn to_indices(samples: &mut [u8], depth: u8) -> Result<(), ImageRefusal> {
    if !(1..=8).contains(&depth) {
        return Err(ImageRefusal::Malformed(
            "an /Indexed image's samples are deeper than 8 bits",
        ));
    }
    let most = (1_u16 << depth) - 1;
    for sample in samples {
        // value = round(sample * most / 255), at most `most`: a byte.
        let index = (u16::from(*sample) * most + 127) / 255;
        *sample = u8::try_from(index).unwrap_or(u8::MAX);
    }
    Ok(())
}

/// What the data says of its colour space, as the interface describes it;
/// nothing for a space it does not name.
fn embedded(space: &ColourSpace<'_>) -> Option<EmbeddedColour> {
    match space {
        ColourSpace::Grey => Some(EmbeddedColour::Grey),
        ColourSpace::Rgb => Some(EmbeddedColour::Rgb),
        ColourSpace::Cmyk => Some(EmbeddedColour::Cmyk),
        ColourSpace::Icc { profile, channels } => Some(EmbeddedColour::Icc {
            profile: profile.to_vec(),
            components: *channels,
        }),
        ColourSpace::Unknown { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits, Stop};
    use atomos_jpeg2000::Error;
    use atomos_pdf_syntax::filter::ImageRefusal;

    use super::refused;

    /// A refusal's condition, made with the codec's sentence.
    type JpxCondition = fn(&'static str) -> ImageRefusal;

    /// Verifies: REQ-PDF-140. Technique: partition (one error of each
    /// condition the decoder names). Oracle: specification. Each is
    /// refused for its condition: data that end early, a part not
    /// decoded, a count past the decoder's bound, damage, and the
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
        let conditions: [(Error, JpxCondition); 10] = [
            (Error::Truncated("inside a box"), ImageRefusal::Truncated),
            (Error::UnsupportedColourSpace, ImageRefusal::Unsupported),
            (Error::UnsupportedPrecision, ImageRefusal::Unsupported),
            (Error::TooManyTiles, ImageRefusal::TooLarge),
            (Error::TooManyChannels, ImageRefusal::TooLarge),
            (Error::TooManyBitplanes, ImageRefusal::TooLarge),
            (Error::TooManyLengthBits, ImageRefusal::TooLarge),
            (Error::TooManyCodingPasses, ImageRefusal::TooLarge),
            (Error::NoSignature, ImageRefusal::Malformed),
            (Error::BrokenMarker("SIZ"), ImageRefusal::Malformed),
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
