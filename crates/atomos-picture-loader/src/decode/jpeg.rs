// SPDX-License-Identifier: GPL-3.0-or-later

//! A JPEG decoded by the one JPEG decoder, `atomos-jpeg`, strictly: for a
//! screen, at the smallest scale of its inverse DCT that still holds the
//! frame asked for, or whole.
//!
//! The inverse DCT of a block's coefficients at a half, a quarter or an
//! eighth of its eight samples a side gives the block's picture at that
//! scale directly (libjpeg's `scale_num` over `scale_denom`): for a
//! 24-megapixel photo shown on a screen, a half or a quarter of the
//! samples are decoded, and the resize to the frame (in linear light,
//! `resize`) runs from there. The scale is the smallest of those whose
//! size is at least the frame's on both sides, so that the last step is
//! always a reduction by the resize; a frame larger than the half decodes
//! whole (decision 0247, §6). The frame is the box's either way round:
//! the decode does not wait for the metadata that says which way the
//! picture is shown, which is read beside it.
//!
//! The reduced transform is a low-pass of the samples as they are stored:
//! it averages their code values, not their light, over the factor it
//! reduces by -- the error the linear resize avoids, made over that
//! factor alone (measurement 0173, its second addendum).
//!
//! Grey JPEGs stay grey, colour ones are RGB: YCbCr converted, and CMYK
//! and YCCK converted by the decoder's own formula. A JPEG whose data end
//! early or break the standard is refused, not shown in part
//! (`Damage::Refused`).
//!
//! The decode's bytes are held of a budget of the helper's whole address
//! space ([`crate::LIMITS`]): no decode the kernel would let the helper
//! hold is refused by it, and one whose bytes alone exceed it is answered
//! as too many pixels before it allocates. The picture's file and the
//! frame resized from the samples are held beside the budget, so a decode
//! within it may still meet the kernel's limit. Its processor time is the
//! kernel's limit's, so the budget spends work without bounding it.

use atomos_budget::{Budget, Limits, Stop};
use atomos_colour::Embedded;
use atomos_jpeg::{Damage, Error, Jpeg, Output, Size};
use atomos_metadata::container::jpeg as segments;
use atomos_picture::protocol::{self, Dropped, MemoryFormat, Refusal, Sides};

use super::{Decoded, Description, Holding, Raster, bounded};

/// The budget a decode's bytes are held of: the helper's address space;
/// its work unbounded beside the kernel's limit of processor time.
const BUDGET: Limits = Limits {
    bytes: crate::LIMITS.address_space,
    work: u64::MAX,
};

/// `bytes` decoded at the smallest scale whose size holds the frames of
/// its stored size fitted into the box `holding` asks for either way
/// round, or whole where none does or no box is given; within the most
/// bytes `holding` lets the decode hold, which its budget is held to as
/// well.
pub(super) fn decode(bytes: &[u8], holding: &Holding) -> Result<Decoded, Refusal> {
    let budget = Budget::new(Limits {
        bytes: holding
            .most
            .map_or(BUDGET.bytes, |most| most.min(BUDGET.bytes)),
        ..BUDGET
    });
    let jpeg =
        Jpeg::read(bytes, Damage::Refused, &budget).map_err(|error| refusal(&error, None))?;
    let (width, height) = (jpeg.width(), jpeg.height());
    bounded(width, height)?;
    let sides = Some(Sides { width, height });
    // The profile's pieces, slices of the file found by the one reader of
    // a JPEG's segments (atomos-metadata), joined by the profile's door
    // only within its bound.
    let description = segments::icc_payloads(bytes)
        .ok()
        .and_then(|payloads| segments::icc_pieces(&payloads))
        .map_or(Description::Unmanaged, |pieces| {
            Embedded::joined(&pieces).map_or(
                Description::Dropped(Dropped::ProfileBound),
                Description::Icc,
            )
        });
    let size = holding
        .within
        .map_or(Size::Whole, |(box_width, box_height)| {
            let along = protocol::fitted(width, height, box_width, box_height);
            let across = protocol::fitted(width, height, box_height, box_width);
            Size::AtLeast {
                width: along.0.max(across.0),
                height: along.1.max(across.1),
            }
        });
    // The samples at that scale, grey or RGB as the decode gives them:
    // held to the request's bytes, with their colours' conversion and the
    // frame, before they are allocated.
    let memory = if jpeg.components() == 1 {
        MemoryFormat::G8
    } else {
        MemoryFormat::R8g8b8
    };
    holding.bounded(
        Sides { width, height },
        jpeg.size_at(size).unwrap_or((width, height)),
        memory,
        &description,
    )?;
    let decoded = jpeg
        .decode(Output::Screen, size, &budget)
        .map_err(|error| refusal(&error, sides))?;
    Ok(Decoded {
        raster: Raster {
            width: decoded.width,
            height: decoded.height,
            memory,
            pixels: decoded.samples,
        },
        stored_width: width,
        stored_height: height,
        description,
        animated: false,
    })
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
    use atomos_picture::protocol::{Refusal, Sides};

    use super::{BUDGET, refusal};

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
}
