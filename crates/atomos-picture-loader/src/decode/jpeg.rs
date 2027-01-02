// SPDX-License-Identifier: GPL-3.0-or-later

//! A JPEG decoded by the one JPEG decoder, `atomos-jpeg`, strictly: for a
//! screen, at the smallest scale of its inverse DCT whose region still
//! holds the frame asked for, or whole.
//!
//! The inverse DCT of a block's coefficients at a half, a quarter or an
//! eighth of its eight samples a side gives the block's picture at that
//! scale directly (libjpeg's `scale_num` over `scale_denom`): for a
//! 24-megapixel photo shown on a screen, a half or a quarter of the
//! samples are decoded, and the frame is the region asked for at that
//! scale -- a codec's reduction is decoding; the scaling to the box is
//! drawing, the program's, on the graphics card (decision 0421 point 7).
//! The scale is the smallest of those whose region is at least the box's
//! fit on both sides; a frame larger than the half decodes whole (decision
//! 0247, §6). The frame holds the box either way round: the decode does
//! not wait for the metadata that says which way the picture is shown,
//! which is read beside it.
//!
//! The reduced transform is a low-pass of the samples as they are stored:
//! it averages their code values, not their light, over the factor it
//! reduces by (measurement 0173, its second addendum).
//!
//! Grey JPEGs stay grey, colour ones are RGB: YCbCr converted, and CMYK
//! and YCCK converted by `atomos-colour`'s conversion. Where the planes are
//! asked for, a JPEG of Y'CbCr without a profile is handed as the decoder
//! makes it: its luma and colour differences as three planes, BT.601's in
//! full range on sRGB's primaries and transfer (ITU-T T.871), each at the
//! luma's size -- the decoder upsamples its chroma as it decodes (the
//! chroma's own planes are 04-jpegadopt's). A JPEG whose data end
//! early or break the standard is refused, not shown in part
//! (`Damage::Refused`).
//!
//! Its profile is gathered from its `APP2` segments, found by the one
//! reader of a JPEG's segments (`atomos-metadata`), joined by the
//! profile's door only within its bound (`atomos_colour::Embedded`); one
//! past it is dropped and said.
//!
//! The decode's bytes are held of a budget of the helper's whole address
//! space ([`crate::LIMITS`]), or of the most a request lets its decode
//! hold where that is less: no decode the kernel would let the helper
//! hold is refused by it, and one whose bytes alone exceed it is answered
//! as too many pixels before it allocates. The picture's file and the
//! frame cut from the samples are held beside the budget, so a decode
//! within it may still meet the kernel's limit. Its processor time is the
//! kernel's limit's, so the budget spends work without bounding it.

use atomos_budget::{Budget, Limits, Stop};
use atomos_colour::Embedded;
use atomos_jpeg::{Coding, Damage, Error, Jpeg, Output, Size};
use atomos_metadata::container::jpeg as segments;
use atomos_picture::protocol::{self, Dropped, Refusal, Sides};
use atomos_raster::{
    Alpha, Channels, ChromaLocation, CodePoints, Colour, ColourPrimaries, Form, Layout,
    MatrixCoefficients, Planar, Raster, Sample, SampleRange, Subsampling, TransferCharacteristics,
};

use super::{Decoded, Wanted, bounded, cut, reduction, region};

/// The reductions of the scaled inverse DCT, the largest first, and the
/// whole frame's.
const REDUCTIONS: [u8; 4] = [8, 4, 2, 1];

/// The budget a decode's bytes are held of: the helper's address space;
/// its work unbounded beside the kernel's limit of processor time.
const BUDGET: Limits = Limits {
    bytes: crate::LIMITS.address_space,
    work: u64::MAX,
};

/// `bytes` decoded at the smallest scale whose region holds the frames of
/// its size fitted into the box `wanted` names either way round, or whole
/// where none does or no box is given; the region cut from it; within the
/// most bytes `wanted` lets the decode hold, which its budget is held to
/// as well.
pub(super) fn decode(bytes: &[u8], wanted: Wanted) -> Result<Decoded, Refusal> {
    let budget = Budget::new(Limits {
        bytes: wanted
            .most
            .map_or(BUDGET.bytes, |most| most.min(BUDGET.bytes)),
        ..BUDGET
    });
    let jpeg =
        Jpeg::read(bytes, Damage::Refused, &budget).map_err(|error| refusal(&error, None))?;
    let (width, height) = (jpeg.width(), jpeg.height());
    bounded(width, height)?;
    let sides = Sides { width, height };
    let region = region(wanted, width, height)?;
    // The profile's pieces, slices of the file found by the one reader of
    // a JPEG's segments (atomos-metadata), joined by the profile's door
    // only within its bound.
    let (profile, dropped) = segments::icc_payloads(bytes)
        .ok()
        .and_then(|payloads| segments::icc_pieces(&payloads))
        .map_or((None, None), |pieces| match Embedded::joined(&pieces) {
            Ok(profile) => (Some(profile), None),
            Err(_) => (None, Some(Dropped::ProfileBound)),
        });
    let asked = reduction(region, wanted, &REDUCTIONS);
    let size = if asked == 1 {
        Size::Whole
    } else {
        Size::AtLeast {
            width: width.div_ceil(u32::from(asked)),
            height: height.div_ceil(u32::from(asked)),
        }
    };
    // The scale the decoder takes for the size: the one asked for, or a
    // larger one where the picture is no larger than the reduction asked
    // and the frame the same, a pixel a side. The frame is the asked
    // reduction's then, which holds the box's fit by the picture's own
    // sides, as the client holds it (a cut of it is the same); a decoder
    // that cannot take the scale takes a smaller one, said as it is.
    let reduction = jpeg.reduction(size).min(asked);
    let planar = wanted.planes() && profile.is_none() && jpeg.coding() == Coding::YCbCr;
    // The samples at that scale, grey or RGB -- or the planes, as many
    // bytes -- as the decode gives them: held to the request's bytes, with
    // the region cut from them and their colours' conversion, before they
    // are allocated.
    let channels = if jpeg.components() == 1 {
        Channels::Grey
    } else {
        Channels::Rgb
    };
    let stated = if planar {
        Colour::CodePoints(YCBCR)
    } else {
        Colour::SRGB
    };
    wanted.bounded(
        sides,
        jpeg.size_at(size).unwrap_or((width, height)),
        protocol::reduced(region, reduction),
        (channels, Sample::U8),
        &stated,
        profile.as_ref(),
    )?;
    let output = if planar {
        Output::Components { transformed: false }
    } else {
        Output::Screen
    };
    let decoded = jpeg
        .decode(output, size, &budget)
        .map_err(|error| refusal(&error, Some(sides)))?;
    let (layout, colour, samples) = if planar {
        (
            Layout::Planar(PLANES),
            Colour::CodePoints(YCBCR),
            planes(&decoded.samples),
        )
    } else if decoded.components == 1 {
        (
            Layout::Interleaved(Channels::Grey),
            Colour::SRGB,
            decoded.samples,
        )
    } else {
        (
            Layout::Interleaved(Channels::Rgb),
            Colour::SRGB,
            decoded.samples,
        )
    };
    let form = Form {
        width: decoded.width,
        height: decoded.height,
        layout,
        sample: Sample::U8,
        alpha: Alpha::None,
        colour,
    };
    let raster = Raster::packed(form, samples).map_err(|_| Refusal::Corrupt)?;
    Ok(Decoded {
        raster: cut(raster, region, reduction)?,
        stored_width: width,
        stored_height: height,
        region,
        reduction,
        profile,
        dropped,
        animated: false,
    })
}

/// The planes of a JPEG's Y'CbCr as the decoder makes them: each at the
/// luma's size, its chroma sited between its samples as JFIF sites it.
const PLANES: Planar = Planar {
    subsampling: Subsampling::Chroma444,
    siting: ChromaLocation::Centre,
    alpha: false,
};

/// A JPEG's Y'CbCr: ITU-T T.871's BT.601 matrix in full range, on sRGB's
/// primaries and transfer as every viewer takes a JPEG without a profile.
const YCBCR: CodePoints = CodePoints {
    primaries: ColourPrimaries::Bt709,
    transfer: TransferCharacteristics::Srgb,
    matrix: MatrixCoefficients::Bt470Bg,
    range: SampleRange::Full,
};

/// The interleaved `samples` of three components as three planes, one
/// after another.
fn planes(samples: &[u8]) -> Vec<u8> {
    let pixels = samples.as_chunks::<3>().0;
    (0..3)
        .flat_map(|component| pixels.iter().map(move |pixel| pixel[component]))
        .collect()
}

/// What the helper answers for the decoder's `error`, the picture's
/// `sides` where its header was read: a picture whose decode its budget
/// refuses holds more pixels than the helper may; every other is corrupt.
fn refusal(error: &Error, sides: Option<Sides>) -> Refusal {
    match error {
        Error::Stopped(Stop::Exhausted(_)) => Refusal::TooManyPixels(sides),
        Error::Broken(_)
        | Error::Components(_)
        | Error::Unsized
        | Error::Stopped(Stop::Cancelled(_)) => Refusal::Corrupt,
    }
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Cancellation, Limits};
    use atomos_jpeg::{Damage, Jpeg, Output, Size};
    use atomos_picture::protocol::{Colour, Pixels, Refusal, Sides};
    use atomos_raster::Region;

    use super::{BUDGET, decode, refusal};
    use crate::decode::Wanted;

    /// A grey JPEG of 32 by 24, the one JPEG decoder's fixture.
    const GREY: &[u8] = include_bytes!("../../../atomos-jpeg/data/pictures/grey.jpg");

    /// Its sides, as its header declares them.
    const SIDES: Sides = Sides {
        width: 32,
        height: 24,
    };

    /// `GREY` decoded for a screen, whole, on `budget`'s refusal, said with
    /// `sides`.
    fn refused_on(budget: &Budget, sides: Option<Sides>) -> Refusal {
        let decoded = Jpeg::read(GREY, Damage::Refused, &Budget::new(BUDGET))
            .expect("read")
            .decode(Output::Screen, Size::Whole, budget);
        refusal(&decoded.expect_err("refused"), sides)
    }

    /// Verifies: REQ-FORMAT-260. Technique: partition. Oracle:
    /// specification. A decode the budget refuses bytes holds more pixels
    /// than the helper may, with the sides read before it; data the
    /// decoder refuses, and a decode stopped any other way, are corrupt.
    #[test]
    fn a_refused_budget_is_too_many_pixels_and_every_other_refusal_corrupt() {
        let none = Budget::new(Limits {
            bytes: 0,
            work: u64::MAX,
        });
        assert_eq!(
            refused_on(&none, Some(SIDES)),
            Refusal::TooManyPixels(Some(SIDES))
        );
        // Where the header was not read, the refusal carries no sides.
        assert_eq!(refused_on(&none, None), Refusal::TooManyPixels(None));
        let broken = Jpeg::read(b"no jpeg at all", Damage::Refused, &Budget::new(BUDGET))
            .expect_err("broken");
        assert_eq!(refusal(&broken, None), Refusal::Corrupt);
        let cancellation = Cancellation::new();
        let stale = Budget::new(BUDGET).with_ticket(cancellation.ticket());
        cancellation.advance();
        assert_eq!(refused_on(&stale, Some(SIDES)), Refusal::Corrupt);
    }

    /// Verifies: REQ-FORMAT-52. Technique: metamorphic -- a region of
    /// `GREY` asked for against the whole picture decoded at the same
    /// reduction, and cut. Oracle: decision 0421 point 7: the region's box
    /// fit, 4 by 2, is held by the quarter, where the region is 4 by 2
    /// from the quarter's column 2 and row 2; the eighth makes 2 columns of
    /// it.
    #[test]
    fn a_region_is_cut_from_the_decode_at_the_reduction_that_holds_its_fit() {
        let region = Region {
            x: 8,
            y: 8,
            width: 16,
            height: 8,
        };
        let cut = decode(
            GREY,
            Wanted {
                region: Some(region),
                within: Some((4, 4)),
                pixels: Pixels::Finished(Colour::Native),
                most: None,
            },
        )
        .expect("the region");
        assert_eq!((cut.stored_width, cut.stored_height), (32, 24));
        assert_eq!((cut.region, cut.reduction), (region, 4));
        assert_eq!((cut.raster.width(), cut.raster.height()), (4, 2));
        let whole = decode(
            GREY,
            Wanted {
                region: None,
                within: Some((8, 6)),
                pixels: Pixels::Finished(Colour::Native),
                most: None,
            },
        )
        .expect("the whole picture");
        assert_eq!(whole.reduction, 4);
        let expected = whole
            .raster
            .region(Region {
                x: 2,
                y: 2,
                width: 4,
                height: 2,
            })
            .expect("the quarter's region");
        assert_eq!(cut.raster.packed_bytes(), expected.packed_bytes());
    }
}
